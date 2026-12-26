"""Train the two Android models on public datasets that hold measurements of apps, not the apps.

    python train_apk.py signs --download    # what an app declares and calls; LAMDA, about 0.25 GB
    python train_apk.py bytes --download    # bytes and text of the whole file; EMBER2024, about 1 GB of traffic
    python train_apk.py signs --test        # train on older apps only and measure on newer ones

LAMDA (MIT licence, huggingface.co/datasets/IQSeC-Lab/LAMDA) covers 2013 to January 2025, EMBER2024 (Apache 2.0) September 2023
to December 2024. The shipped models learned from nearly all of it, so there are no newer apps left to measure them.
`--test` therefore trains twins with the same settings that never saw the newest months, and writes what they
catch there into the manifest ("holdout"). Tables are kept in model/lamda and model/ember, or in --data.

Signs named "RestrictedApiList" are left out: they follow a rule of LAMDA that the scanner cannot repeat exactly. Package names
and web addresses are left out too, because they would only memorise single apps.
"""

import argparse
import csv
import gc
import io
import json
import pickle
import time
import urllib.request
import zipfile
from pathlib import Path

import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.neural_network import MLPClassifier

from train_pe import ML_DIR, ROOT, WebFile, report  # also makes the scanner's modules importable
import apk_bytes
import apk_features

LAMDA = "https://huggingface.co/datasets/IQSeC-Lab/LAMDA/resolve/main/Baseline/"
YEARS = [y for y in range(2013, 2026) if y != 2015]  # the dataset has no 2015
KINDS = ("RequestedPermissionList_", "IntentFilterList_", "HardwareComponentsList_", "SuspiciousApiList_", "ActivityList_", "ServiceList_",
         "BroadcastReceiverList_")
OWN_RULE = {"SuspiciousApiList_Landroidx/core/content/ContextCompat.getSystemService"}  # recorded differently for some apps
PER_CLASS, SIGNS, TREE_SIGNS, SEED = 9000, 2500, 500, 42
# False alarms allowed on clean apps. LAMDA: apps before 2023, which are the hardest to tell apart. EMBER2024: the newest weeks.
SIGN_LIMITS, BYTE_LIMITS = {"high": .01, "medium": .02}, {"high": .001, "medium": .01}


# --------------------------------------------------------------------------- signs
def download_signs(folder: Path):
    folder.mkdir(parents=True, exist_ok=True)
    files = {"map.csv": "feature_mapping.csv"} | {f"{y}_{part}.parquet": f"{y}/{y}_{part}.parquet" for y in YEARS for part in ("train", "test")}
    for name, path in files.items():
        target = folder / name
        if not target.exists():
            print("download", name, flush=True)
            urllib.request.urlretrieve(LAMDA + path, target.with_suffix(".part"))
            target.with_suffix(".part").replace(target)


def read(path: Path, columns):
    import pyarrow.parquet as pq  # only needed here: pip install pyarrow==17.0.0
    from scipy.sparse import csr_matrix
    table = pq.read_table(path, columns=["label", "year_month", *columns])
    rows = np.empty((table.num_rows, len(columns)), dtype=np.uint8)
    for i, column in enumerate(columns):
        rows[:, i] = table.column(column).to_numpy() > 0
    months = np.array([int(str(value)[-2:]) for value in table.column("year_month").to_pylist()])
    return csr_matrix(rows, dtype=np.float32), table.column("label").to_numpy().astype(int), months


def entropy(p):
    return -(p * np.log2(p) + (1 - p) * np.log2(1 - p))


def signs(folder: Path, test: bool):
    from scipy.sparse import vstack
    with open(folder / "map.csv", encoding="utf-8", newline="") as handle:
        names = {row["mapped_name"]: row["feature_name"] for row in csv.DictReader(handle)}
    columns = [c for c, n in names.items() if n.startswith(KINDS) and n not in OWN_RULE]
    rng = np.random.default_rng(SEED)
    train, labels, held, held_labels, held_years, unseen = [], [], [], [], [], {}
    for year in YEARS:
        for part in ("train", "test"):
            rows, y, months = read(folder / f"{year}_{part}.parquet", columns)
            if test and year >= 2024:
                late = months > (6 if year == 2024 else 0)
                unseen.setdefault("July to December 2024" if year == 2024 else "January 2025", []).append((rows[late], y[late]))
                rows, y = rows[~late], y[~late]
            if part == "test" and year < 2024:
                if test:
                    unseen.setdefault("2013 to 2022" if year < 2023 else "2023", []).append((rows, y))
                continue
            if not len(y):
                continue
            order = rng.permutation(len(y))
            hold, rest = order[:len(y) // 7], np.sort(order[len(y) // 7:])
            chosen = np.sort(np.concatenate([rng.choice(rest[y[rest] == k], min(PER_CLASS, (y[rest] == k).sum()), replace=False) for k in (0, 1)]))
            held.append(rows[hold]), held_labels.append(y[hold]), held_years.append(np.full(len(hold), year))
            train.append(rows[chosen]), labels.append(y[chosen])
    rows, y, held_y, held_year = vstack(train).tocsr(), *map(np.concatenate, (labels, held_labels, held_years))

    # One row per distinct app description, with the label most of its apps have.
    keys = np.array([hash(rows.indices[a:b].tobytes()) for a, b in zip(rows.indptr, rows.indptr[1:])])
    _, first, group = np.unique(keys, return_index=True, return_inverse=True)
    share = np.bincount(group, y) / np.bincount(group)
    keep = np.flatnonzero(share != .5)
    keep = keep[np.argsort(first[keep])]  # file order, because hash() differs from run to run
    rows, y = rows[first[keep]], (share[keep] > .5).astype(int)

    # The signs that tell most about the label come first (information gain).
    bad, clean = ((np.asarray(rows[y == k].sum(0)).ravel() + 1) / ((y == k).sum() + 2) for k in (1, 0))
    part = y.mean()
    order = np.argsort(-(entropy(part * bad + (1 - part) * clean) - part * entropy(bad) - (1 - part) * entropy(clean)))[:SIGNS]
    print("signs: different apps", len(y), flush=True)
    trees = HistGradientBoostingClassifier(max_iter=700, learning_rate=.08, max_leaf_nodes=63, min_samples_leaf=30, l2_regularization=2., max_features=.4,
                                           early_stopping=False, random_state=SEED).fit(rows[:, order[:TREE_SIGNS]].toarray(), y)
    nets = []
    for seed in (1, 2, 3):
        net = MLPClassifier((256, 64), alpha=1e-3, batch_size=512, learning_rate_init=1e-3, max_iter=12, random_state=seed).fit(rows[:, order], y)
        del net._optimizer  # only needed to go on training
        nets.append(net)
    model = {"trees": trees, "nets": nets}

    def score(x):
        return np.concatenate([apk_features.score(model, x[i:i + 8000][:, order]) for i in range(0, x.shape[0], 8000)])
    scores = score(vstack(held).tocsr())
    limits = {k: float(np.quantile(scores[(held_y == 0) & (held_year < 2023)], 1 - rate)) for k, rate in SIGN_LIMITS.items()}
    holdout = {name: report(np.concatenate([p[1] for p in parts]), score(vstack([p[0] for p in parts]).tocsr()), limits) for name, parts in unseen.items()}
    return model, limits, len(y), holdout, [names[columns[i]] for i in order]


# --------------------------------------------------------------------------- bytes
def download_bytes(folder: Path):
    folder.mkdir(parents=True, exist_ok=True)
    for name, weeks in (("APK_train", 52), ("APK_test", 12)):
        for week in range(weeks):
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
                    rows.append(apk_bytes.vector(raw)), labels.append(int(raw["label"])), hashes.append(raw["sha256"])
            np.savez_compressed(target.with_suffix(".part.npz"), X=np.array(rows), y=np.array(labels, dtype=np.int8), sha=np.array(hashes))
            target.with_suffix(".part.npz").replace(target)
            print(target.stem, member.filename[:21], len(rows), "apps", flush=True)


def load(folder: Path, weeks):
    rows, labels = [], []
    for name in weeks:
        with np.load(folder / f"{name}.npz") as table:
            first = np.sort(np.unique(table["sha"], return_index=True)[1])
            rows.append(table["X"][first]), labels.append(table["y"][first])
    return np.concatenate(rows), np.concatenate(labels)


def whole_file(folder: Path, test: bool):
    weeks = [f"APK_train_{i:02d}" for i in range(52)] + [f"APK_test_{i:02d}" for i in range(12)]
    # Fifty weeks fit into the memory of a small computer. The shipped model stops two weeks before the end, its twin in August.
    learn, limit, newest = (weeks[:49], weeks[49:52], weeks[52:]) if test else (weeks[12:62], weeks[62:], [])
    rows, y = load(folder, learn)
    print("bytes: apps", len(y), flush=True)
    model = HistGradientBoostingClassifier(max_iter=1000, learning_rate=.06, max_leaf_nodes=127, min_samples_leaf=30, l2_regularization=2., max_features=.3,
                                           early_stopping=False, random_state=SEED).fit(rows, y)
    count = len(y)
    del rows
    gc.collect()
    rows, y = load(folder, limit)
    clean = model.predict_proba(rows)[y == 0, 1]
    limits = {k: float(np.quantile(clean, 1 - rate)) for k, rate in BYTE_LIMITS.items()}
    holdout = {}
    if newest:
        rows, y = load(folder, newest)
        holdout["late September to December 2024"] = report(y, model.predict_proba(rows)[:, 1], limits)
    return model, limits, count, holdout, list(apk_bytes.FEATURES)


def main():
    args = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    args.add_argument("model", choices=("signs", "bytes"))
    args.add_argument("--download", action="store_true")
    args.add_argument("--test", action="store_true")
    args.add_argument("--data", type=Path)
    args.add_argument("--out", type=Path, default=ML_DIR)
    args = args.parse_args()
    is_signs, start = args.model == "signs", time.time()
    folder = args.data or ROOT / "model" / ("lamda" if is_signs else "ember")
    if args.download:
        (download_signs if is_signs else download_bytes)(folder)
    model, limits, rows, holdout, features = (signs if is_signs else whole_file)(folder, args.test)
    prefix = "" if is_signs else "apk_bytes_"
    args.out.mkdir(parents=True, exist_ok=True)
    path = args.out / f"{prefix}manifest.json"
    manifest = json.loads(path.read_text()) if path.exists() else {}
    if args.test:
        manifest["holdout"] = holdout
        print(json.dumps(holdout, indent=1), limits)
    else:
        (args.out / f"{prefix}model.pkl").write_bytes(pickle.dumps(model, protocol=5))
        if is_signs:
            (args.out / "features.json").write_text(json.dumps(features))
        manifest = {"name": "Trees and neural networks" if is_signs else "GradientBoosting", "source": "train_apk.py at the repository root",
                    "dataset": "LAMDA (MIT licence), apps from 2013 to January 2025" if is_signs else "EMBER2024 (Apache 2.0), apps from December 2023 to November 2024",
                    "n_features": len(features), "limits": limits, "train_rows": rows, "holdout": manifest.get("holdout", {})}
    path.write_text(json.dumps(manifest, indent=1))
    print("done in", round(time.time() - start), "s", flush=True)


if __name__ == "__main__":
    main()
