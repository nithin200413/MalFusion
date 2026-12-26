"""Train the two Windows EXE / DLL models on the public EMBER2024 dataset (Apache 2.0, github.com/FutureComputing4AI/EMBER2024).

    python train_pe.py --download       # reads 36 training weeks, 2 weeks for the limits, 6 test weeks and the challenge set
    python train_pe.py --data DIR       # the tables made by --download, somewhere else
    python train_pe.py --limits-only    # keep both models, only set the limits and measure again

EMBER2024 holds measurements of files, not the files. One row per file is kept (``pe_text.vector``, the same code that reads a
scanned file). The tables need about 6 GB in model/ember/. The first model sees the structure of a file, the second one also its
bytes and text. They learn from files seen until August 2024; two later weeks set the limits, and weeks from October to
December 2024 only measure. A file counts as found when either model reaches its limit.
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
import pe_text  # noqa: E402

SOURCE = "https://huggingface.co/datasets/joyce8/EMBER2024/resolve/main/"
KINDS = ("Win32", "Win64", "Dot_Net")
STRUCTURE_WEEKS, TEXT_WEEKS = (0, 7, 13, 16, 21, 25, 28, 31, 34, 36, 38, 41, 43, 45, 48), tuple(range(1, 48, 2))
LIMIT_WEEKS, TEST_WEEKS = (49, 51), (1, 3, 5, 7, 9, 11)
FALSE_ALARMS = {"very_high": .001, "high": .005, "medium": .02}  # allowed on clean files for both models together, per kind of file
TEXT_ROWS, TEXT_FEATURES = 560_000, 420
BASE = len(pe_features.FEATURES)
IS_DLL, IS_DOTNET = (pe_features.FEATURES.index(name) for name in ("coff_DLL", "directory_COM_DESCRIPTOR"))
FILE_KINDS = ("exe", "dotnet_exe", "dll")
SETTINGS = {"min_samples_leaf": 40, "l2_regularization": 5., "early_stopping": False, "random_state": 42}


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
    jobs = [(f"{kind}_{part}", week) for part, weeks in (("test", TEST_WEEKS), ("train", sorted({*LIMIT_WEEKS, *STRUCTURE_WEEKS, *TEXT_WEEKS}))) for week in weeks for kind in KINDS]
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
                    row = pe_text.vector(raw)
                except (KeyError, TypeError, ValueError):
                    continue  # a few files could not be read by the dataset's authors
                rows.append(row), labels.append(int(raw["label"])), hashes.append(raw["sha256"])
        np.savez_compressed(target.with_suffix(".part.npz"), X=np.array(rows, dtype=np.float32), y=np.array(labels, dtype=np.int8), sha=np.array(hashes))
        target.with_suffix(".part.npz").replace(target)
        print(target.stem, member.filename[:21], len(rows), "files", flush=True)


def load(folder: Path, names, columns=slice(None), share=1., rng=None):
    rows, labels = [], []
    for name in names:
        with np.load(folder / f"{name}.npz") as table:
            keep = np.sort(np.unique(table["sha"], return_index=True)[1])
            if share < 1:
                keep = np.sort(rng.choice(len(keep), int(len(keep) * share), replace=False))
            rows.append(table["X"][keep][:, columns]), labels.append(table["y"][keep])
    return np.concatenate(rows), np.concatenate(labels)


def train_structure(folder: Path):
    rows, labels = load(folder, sorted(f"{kind}_train_{week:02d}" for kind in KINDS for week in STRUCTURE_WEEKS), slice(BASE))
    keys = np.array([hash(row.tobytes()) for row in rows])
    _, first, group = np.unique(keys, return_index=True, return_inverse=True)
    share = np.bincount(group, labels) / np.bincount(group)
    keep = np.flatnonzero(share != .5)
    keep = keep[np.argsort(first[keep])]  # file order, because hash() differs from run to run
    rows, labels = rows[first[keep]], (share[keep] > .5).astype(int)
    print("structure model:", len(rows), "different files", flush=True)
    return HistGradientBoostingClassifier(max_iter=900, learning_rate=.06, max_leaf_nodes=127, max_features=.3, **SETTINGS).fit(rows, labels), len(rows)


def train_text(folder: Path):
    """Choose the most useful numbers with a quick model on a sample, then learn from many more files with only those."""
    rng, names = np.random.default_rng(1), [f"{kind}_train_{week:02d}" for kind in KINDS for week in TEXT_WEEKS]
    total = 45_000 * len(TEXT_WEEKS)
    rows, labels = load(folder, names, share=110_000 / total, rng=rng)
    quick = HistGradientBoostingClassifier(max_iter=250, learning_rate=.1, max_leaf_nodes=63, max_features=.2, **SETTINGS).fit(rows, labels)
    gain = np.zeros(len(pe_text.FEATURES))
    for (tree,) in quick._predictors:
        nodes = tree.nodes[tree.nodes["is_leaf"] == 0]
        np.add.at(gain, nodes["feature_idx"], nodes["gain"])
    columns = np.sort(np.argsort(-gain)[:TEXT_FEATURES])
    rows, labels = load(folder, names, columns, TEXT_ROWS / total, rng)
    print("text model:", len(rows), "files", flush=True)
    model = HistGradientBoostingClassifier(max_iter=1000, learning_rate=.06, max_leaf_nodes=127, max_features=.3, **SETTINGS).fit(rows, labels)
    return {"model": model, "features": [pe_text.FEATURES[i] for i in columns]}, len(rows)


def scores_of(folder: Path, names, structure, text):
    """(scores of both models, labels, kind of file as an index of FILE_KINDS), one table at a time to save memory"""
    columns, found = [pe_text.FEATURES.index(name) for name in text["features"]], []
    for name in names:
        rows, labels = load(folder, [name])
        dll, dotnet = rows[:, IS_DLL] > 0, rows[:, IS_DOTNET] > 0
        found.append((np.column_stack((structure.predict_proba(rows[:, :BASE])[:, 1], text["model"].predict_proba(rows[:, columns])[:, 1])),
                      labels, np.where(dll, 2, np.where(dotnet, 1, 0))))
    return [np.concatenate(part) for part in zip(*found)]


def limits_for(clean, rate):
    """One limit per model, equally strict for both, so that together they flag this share of the clean files."""
    ordered = -np.sort(-clean, axis=0)
    best = np.sort(np.min([np.searchsorted(-ordered[:, i], -clean[:, i], "right") for i in (0, 1)], axis=0))
    rank = best[max(round(rate * len(clean)), 1) - 1]
    return {name: float(ordered[rank - 1, i]) for i, name in enumerate(("structure", "text"))}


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
    start, paths = time.time(), (args.out / "pe_model.pkl", args.out / "pe_text_model.pkl")
    if args.limits_only:
        structure, text = (pickle.loads(path.read_bytes()) for path in paths)
        counts = json.loads((args.out / "pe_manifest.json").read_text())["train_rows"]
    else:
        (structure, first), (text, second) = train_structure(args.data), train_text(args.data)
        counts = {"structure": first, "text": second}
        args.out.mkdir(parents=True, exist_ok=True)
        for path, model in zip(paths, (structure, text)):
            path.write_bytes(pickle.dumps(model, protocol=5))

    scores, labels, kinds = scores_of(args.data, [f"{kind}_train_{week}" for kind in KINDS for week in LIMIT_WEEKS], structure, text)
    limits = {}
    for i, kind in enumerate(FILE_KINDS):
        clean = scores[(kinds == i) & (labels == 0)]
        by_level = {level: limits_for(clean, rate) for level, rate in FALSE_ALARMS.items()}
        limits[kind] = {model: {level: by_level[level][model] for level in FALSE_ALARMS} for model in ("structure", "text")}

    def flagged(scores, kinds, level):
        border = np.array([[limits[kind][model][level] for model in ("structure", "text")] for kind in FILE_KINDS])
        return (scores >= border[kinds]).any(axis=1)

    scores, labels, kinds = scores_of(args.data, [f"{kind}_test_{week:02d}" for kind in KINDS for week in TEST_WEEKS], structure, text)
    holdout = {}
    for i, kind in enumerate(FILE_KINDS):
        bad, good = (kinds == i) & (labels == 1), (kinds == i) & (labels == 0)
        holdout[kind] = {"clean": int(good.sum()), "malware": int(bad.sum())}
        for level in FALSE_ALARMS:
            hit = flagged(scores, kinds, level)
            holdout[kind][level] = {"malware_caught": round(100 * float(hit[bad].mean()), 2), "false_alarms": round(100 * float(hit[good].mean()), 2)}
        print(kind, holdout[kind], flush=True)
    scores, _, kinds = scores_of(args.data, [f"challenge_{i:02d}" for i in range(64)], structure, text)
    hard = {level: round(100 * float(flagged(scores, kinds, level).mean()), 2) for level in FALSE_ALARMS}
    print("malware most scanners missed at first:", hard)
    (args.out / "pe_manifest.json").write_text(json.dumps({
        "name": "Two models: structure and text", "source": "train_pe.py at the repository root",
        "dataset": "EMBER2024 (Apache 2.0), files first seen from September 2023 to December 2024", "n_features": BASE,
        "thresholds": limits, "train_rows": counts, "holdout": holdout, "challenge": {"malware": len(scores), "malware_caught": hard}}, indent=1))
    print("done in", round(time.time() - start), "s")


if __name__ == "__main__":
    main()
