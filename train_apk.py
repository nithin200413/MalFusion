"""Train the Android model on the public LAMDA dataset (MIT licence, huggingface.co/datasets/IQSeC-Lab/LAMDA).

    python train_apk.py --download    # fetches the tables (about 0.25 GB) into model/lamda/ when missing
    python train_apk.py --data DIR    # tables somewhere else

LAMDA lists what each app declares and calls, not the apps themselves. The model learns from the training files of 2013
to 2023, one seventh of them is held back to set the limits, and the test files, 2024 and January 2025 only measure it.

Two kinds of signs are left out: "RestrictedApiList" follows a rule of the dataset that the scanner cannot repeat exactly,
and package names or web addresses would only memorise single apps.
"""

import argparse
import csv
import json
import pickle
import time
import urllib.request
from pathlib import Path

import numpy as np
import pyarrow.parquet as pq  # only needed here: pip install pyarrow==17.0.0
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.metrics import roc_auc_score

ROOT = Path(__file__).resolve().parent
ML_DIR = ROOT / "malware_detection_platform" / "apps" / "scanner" / "ml"
SOURCE = "https://huggingface.co/datasets/IQSeC-Lab/LAMDA/resolve/main/Baseline/"
YEARS = [y for y in range(2013, 2024) if y != 2015]  # the dataset has no 2015
KINDS = ("RequestedPermissionList_", "IntentFilterList_", "HardwareComponentsList_", "SuspiciousApiList_", "ActivityList_", "ServiceList_",
         "BroadcastReceiverList_")
OWN_RULE = {"SuspiciousApiList_Landroidx/core/content/ContextCompat.getSystemService"}  # recorded differently for some apps
PER_CLASS, FEATURES, SEED = 17000, 500, 42


def download(folder: Path):
    folder.mkdir(parents=True, exist_ok=True)
    files = {"map.csv": "feature_mapping.csv"} | {f"{y}_{part}.parquet": f"{y}/{y}_{part}.parquet" for y in [*YEARS, 2024, 2025] for part in ("train", "test")}
    for name, path in files.items():
        target = folder / name
        if not target.exists():
            print("download", name, flush=True)
            urllib.request.urlretrieve(SOURCE + path, target.with_suffix(".part"))
            target.with_suffix(".part").replace(target)


def read(path: Path, columns):
    table = pq.read_table(path, columns=["label", *columns])
    rows = np.empty((table.num_rows, len(columns)), dtype=np.uint8)
    for i, column in enumerate(columns):
        rows[:, i] = table.column(column).to_numpy() > 0
    return rows, table.column("label").to_numpy().astype(int)


def sample(labels, rng):
    return np.sort(np.concatenate([rng.choice(i, min(PER_CLASS, len(i)), replace=False) for i in (np.flatnonzero(labels == k) for k in (0, 1))]))


def unique(rows, labels):
    """One row per distinct app description, with the label most of its apps have."""
    packed = np.ascontiguousarray(np.packbits(rows, axis=1))
    _, first, group = np.unique(packed.view([("", packed.dtype)] * packed.shape[1]).ravel(), return_index=True, return_inverse=True)
    share = np.bincount(group, labels) / np.bincount(group)
    return first[share != .5], (share[share != .5] > .5).astype(int)


def entropy(p):
    return -(p * np.log2(p) + (1 - p) * np.log2(1 - p))


def report(labels, scores, limits):
    out = {"clean": int((labels == 0).sum()), "malware": int((labels == 1).sum()), "roc_auc": round(float(roc_auc_score(labels, scores)), 4)}
    for level, limit in limits.items():
        out[level] = {"malware_caught": round(100 * float((scores[labels == 1] >= limit).mean()), 2),
                      "false_alarms": round(100 * float((scores[labels == 0] >= limit).mean()), 2)}
    return out


def main():
    args = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    args.add_argument("--download", action="store_true")
    args.add_argument("--data", type=Path, default=ROOT / "model" / "lamda")
    args.add_argument("--out", type=Path, default=ML_DIR)
    args = args.parse_args()
    if args.download:
        download(args.data)
    with open(args.data / "map.csv", encoding="utf-8", newline="") as handle:
        names = {row["mapped_name"]: row["feature_name"] for row in csv.DictReader(handle)}
    # "RestrictedApiList" columns stay in the table until the choice below, so the sampling matches the shipped model.
    columns = [c for c, n in names.items() if n.startswith((*KINDS, "RestrictedApiList_"))]
    allowed = np.array([names[c].startswith(KINDS) and names[c] not in OWN_RULE for c in columns])

    rng, start = np.random.default_rng(SEED), time.time()
    train, labels, held, held_labels, held_years = [], [], [], [], []
    for year in YEARS:
        rows, y = read(args.data / f"{year}_train.parquet", columns)
        order = rng.permutation(len(y))
        hold, rest = order[:len(y) // 7], np.sort(order[len(y) // 7:])
        chosen = rest[sample(y[rest], rng)]
        held.append(np.packbits(rows[hold], axis=1)), held_labels.append(y[hold]), held_years.append(np.full(len(hold), year))
        train.append(np.packbits(rows[chosen], axis=1)), labels.append(y[chosen])
        print(year, "clean, malware:", np.bincount(y[chosen]), flush=True)
    y, held_y, held_year = map(np.concatenate, (labels, held_labels, held_years))

    # The signs that tell most about the label (information gain).
    unpack = lambda packed, which: np.unpackbits(packed, axis=1, count=len(columns))[:, which]  # noqa: E731
    count = [sum(np.unpackbits(x[part == k], axis=1, count=len(columns)).sum(0, dtype=np.int64) for x, part in zip(train, labels)) for k in (0, 1)]
    clean, bad = (count[0] + 1) / ((y == 0).sum() + 2), (count[1] + 1) / ((y == 1).sum() + 2)
    share = (y == 1).mean()
    gain = entropy(share * bad + (1 - share) * clean) - share * entropy(bad) - (1 - share) * entropy(clean)
    chosen = np.sort(np.argsort(-np.where(allowed, gain, -1))[:FEATURES])
    rows = np.concatenate([unpack(x, chosen) for x in train])
    first, target = unique(rows, y)
    print("different apps:", len(first), flush=True)
    model = HistGradientBoostingClassifier(max_iter=700, learning_rate=.08, max_leaf_nodes=63, min_samples_leaf=30, l2_regularization=2., max_features=.4,
                                           early_stopping=False, random_state=SEED).fit(rows[first], target)

    # Limits from the held-back apps: strict 1% false alarms (0.5% in 2023), normal 4% (2%). The higher one counts.
    scores = np.concatenate([model.predict_proba(unpack(x, chosen))[:, 1] for x in held])
    quantile = lambda years, rate: float(np.quantile(scores[(held_y == 0) & years], 1 - rate))  # noqa: E731
    limits = {"high": max(quantile(held_year < 2023, .01), quantile(held_year == 2023, .005)),
              "medium": max(quantile(held_year < 2023, .04), quantile(held_year == 2023, .02))}
    used, holdout = [columns[i] for i in chosen], {}
    groups = {"2013-2022": [f"{y}_test" for y in YEARS if y < 2023], "2023": ["2023_test"], "2024": ["2024_train", "2024_test"],
              "January 2025": ["2025_train", "2025_test"]}
    for name, files in groups.items():
        parts = [read(args.data / f"{f}.parquet", used) for f in files]
        holdout[name] = report(np.concatenate([p[1] for p in parts]), model.predict_proba(np.concatenate([p[0] for p in parts]))[:, 1], limits)
        print(name, holdout[name], flush=True)

    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "model.pkl").write_bytes(pickle.dumps(model, protocol=5))
    (args.out / "features.json").write_text(json.dumps([names[c] for c in used]))
    (args.out / "manifest.json").write_text(json.dumps({
        "name": "GradientBoosting", "source": "train_apk.py at the repository root", "dataset": "LAMDA (MIT licence), apps from 2013 to January 2025",
        "threshold": limits["medium"], "threshold_high": limits["high"], "n_features": len(used), "train_rows": len(first), "holdout": holdout}, indent=1))
    print("done in", round(time.time() - start), "s")


if __name__ == "__main__":
    main()
