"""Train the Windows EXE / DLL model on the public EMBER2024 dataset (Apache 2.0, github.com/FutureComputing4AI/EMBER2024).

    python train_pe.py --download    # reads 16 training weeks, 2 test weeks and the challenge set, about 3 GB of traffic
    python train_pe.py --data DIR    # the small tables made by --download, somewhere else

EMBER2024 holds measurements of files, not the files. Only one small row per file is kept (``pe_features.vector``, the same
code that reads a scanned file), so the tables need about 0.4 GB in model/ember/. The model learns from files seen
until September 2024; the last of these weeks sets the limits, and weeks from October to December 2024 only measure it.
"""

import argparse
import io
import json
import pickle
import sys
import time
import urllib.request
import zipfile
from pathlib import Path

import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.metrics import roc_auc_score

ROOT = Path(__file__).resolve().parent
ML_DIR = ROOT / "malware_detection_platform" / "apps" / "scanner" / "ml"
sys.path.insert(0, str(ML_DIR.parent))
import pe_features  # noqa: E402

SOURCE = "https://huggingface.co/datasets/joyce8/EMBER2024/resolve/main/"
KINDS = ("Win32", "Win64", "Dot_Net")
TRAIN_WEEKS, LIMIT_WEEK, TEST_WEEKS = (0, 7, 13, 16, 21, 25, 28, 31, 34, 36, 38, 41, 43, 45, 48), 51, (5, 11)
FALSE_ALARMS = {"very_high": .001, "high": .005, "medium": .02}  # allowed on clean files, separately for EXE and DLL
IS_DLL = pe_features.FEATURES.index("coff_DLL")


class WebFile(io.RawIOBase):
    """A file on the web that zipfile can read in pieces, so only the wanted weeks are transferred."""

    def __init__(self, name, block=8 << 20):
        self.url, self.block, self.at, self.start, self.buffer = SOURCE + name, block, 0, 0, b""
        with self._open("0-0") as answer:
            self.size = int(answer.headers["Content-Range"].split("/")[1])

    def _open(self, span):
        return urllib.request.urlopen(urllib.request.Request(self.url, headers={"Range": f"bytes={span}"}), timeout=60)

    def _fill(self):
        for attempt in range(5):
            try:
                with self._open(f"{self.at}-{min(self.size, self.at + self.block) - 1}") as answer:
                    self.buffer, self.start = answer.read(), self.at
                return
            except OSError:
                if attempt == 4:
                    raise
                time.sleep(3 * (attempt + 1))

    def seekable(self):
        return True

    def readable(self):
        return True

    def tell(self):
        return self.at

    def seek(self, offset, whence=0):
        self.at = offset + (0, self.at, self.size)[whence]
        return self.at

    def readinto(self, target):
        if self.at >= self.size:
            return 0
        if not self.start <= self.at < self.start + len(self.buffer):
            self._fill()
        piece = self.buffer[self.at - self.start:][:len(target)]
        target[:len(piece)] = piece
        self.at += len(piece)
        return len(piece)


def download(folder: Path):
    folder.mkdir(parents=True, exist_ok=True)
    jobs = [(f"{kind}_{part}", week) for part, weeks in (("test", TEST_WEEKS), ("train", (LIMIT_WEEK, *TRAIN_WEEKS))) for week in weeks for kind in KINDS]
    for name, week in jobs + [("challenge", i) for i in range(64)]:
        target = folder / f"{name}_{week:02d}.npz"
        if target.exists():
            continue
        archive = zipfile.ZipFile(io.BufferedReader(WebFile(name + ".zip"), 1 << 20))
        member = sorted((i for i in archive.infolist() if i.file_size), key=lambda i: i.filename)[week]
        rows, labels, hashes = [], [], []
        with archive.open(member) as lines:
            for line in lines:
                raw = json.loads(line)
                if hashes and raw["sha256"] == hashes[0]:
                    break  # the published weeks list all their files twice
                try:
                    row = pe_features.vector(raw)
                except (KeyError, TypeError, ValueError):
                    continue  # a few files could not be read by the dataset's authors
                rows.append(row), labels.append(int(raw["label"])), hashes.append(raw["sha256"])
        np.savez_compressed(target.with_suffix(".part.npz"), X=np.array(rows, dtype=np.float32), y=np.array(labels, dtype=np.int8), sha=np.array(hashes))
        target.with_suffix(".part.npz").replace(target)
        print(target.stem, member.filename[:21], len(rows), "files", flush=True)


def load(folder: Path, names):
    rows, labels = [], []
    for name in sorted(names):
        with np.load(folder / f"{name}.npz") as table:
            first = np.sort(np.unique(table["sha"], return_index=True)[1])
            rows.append(table["X"][first]), labels.append(table["y"][first])
    return np.concatenate(rows), np.concatenate(labels)


def report(labels, scores, limits):
    out = {"clean": int((labels == 0).sum()), "malware": int((labels == 1).sum()), "roc_auc": round(float(roc_auc_score(labels, scores)), 4)}
    for level, limit in limits.items():
        out[level] = {"malware_caught": round(100 * float((scores[labels == 1] >= limit).mean()), 2),
                      "false_alarms": round(100 * float((scores[labels == 0] >= limit).mean()), 2)}
    return out


def main():
    args = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    args.add_argument("--download", action="store_true")
    args.add_argument("--data", type=Path, default=ROOT / "model" / "ember")
    args.add_argument("--out", type=Path, default=ML_DIR)
    args.add_argument("--limits-only", action="store_true", help="keep the model in --out, only set the limits and measure again")
    args = args.parse_args()
    if args.download:
        download(args.data)
    start, target = time.time(), args.out / "pe_model.pkl"
    if args.limits_only:
        model, count = pickle.loads(target.read_bytes()), json.loads((args.out / "pe_manifest.json").read_text())["train_rows"]
    else:
        rows, labels = load(args.data, [f"{kind}_train_{week:02d}" for kind in KINDS for week in TRAIN_WEEKS])
        keys = np.array([hash(row.tobytes()) for row in rows])
        _, first, group = np.unique(keys, return_index=True, return_inverse=True)
        share = np.bincount(group, labels) / np.bincount(group)
        keep = np.flatnonzero(share != .5)
        keep = keep[np.argsort(first[keep])]  # file order, because hash() differs from run to run
        first, labels, count = first[keep], (share[keep] > .5).astype(int), len(keep)
        rows = rows[first]
        print("different files:", count, flush=True)
        model = HistGradientBoostingClassifier(max_iter=900, learning_rate=.06, max_leaf_nodes=127, min_samples_leaf=40, l2_regularization=5.,
                                               max_features=.3, early_stopping=False, random_state=42).fit(rows, labels)
        del rows
        args.out.mkdir(parents=True, exist_ok=True)
        target.write_bytes(pickle.dumps(model, protocol=5))

    tables = {"limits": [f"{kind}_train_{LIMIT_WEEK}" for kind in KINDS], "test": [f"{kind}_test_{week:02d}" for kind in KINDS for week in TEST_WEEKS]}
    limits, holdout = {}, {}
    for part, names in tables.items():
        rows, labels = load(args.data, names)
        scores, dll = model.predict_proba(rows)[:, 1], rows[:, IS_DLL] > 0
        for kind, which in (("exe", ~dll), ("dll", dll)):
            if part == "limits":
                clean = scores[which & (labels == 0)]
                limits[kind] = {level: round(float(np.quantile(clean, 1 - rate)), 4) for level, rate in FALSE_ALARMS.items()}
            else:
                holdout[kind] = report(labels[which], scores[which], limits[kind])
                print(kind, limits[kind], holdout[kind], flush=True)
    rows, _ = load(args.data, [f"challenge_{i:02d}" for i in range(64)])
    scores, dll = model.predict_proba(rows)[:, 1], rows[:, IS_DLL] > 0
    hard = {level: round(100 * float((scores >= np.where(dll, limits["dll"][level], limits["exe"][level])).mean()), 2) for level in FALSE_ALARMS}
    print("malware most scanners missed at first:", hard)
    (args.out / "pe_manifest.json").write_text(json.dumps({
        "name": "GradientBoosting", "source": "train_pe.py at the repository root",
        "dataset": "EMBER2024 (Apache 2.0), files first seen from September 2023 to December 2024", "n_features": len(pe_features.FEATURES),
        "thresholds": limits, "train_rows": int(count), "holdout": holdout, "challenge": {"malware": len(rows), "malware_caught": hard}}, indent=1))
    print("done in", round(time.time() - start), "s")


if __name__ == "__main__":
    main()
