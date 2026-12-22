"""Train the Windows EXE/DLL classifier and export it to the Django app.

    python train_pe.py --download    # fetches two public feature tables into model/ when missing

Data: Te-k/malware-classification (138,047 files) and ClaMP (5,184 files, headers only: its missing
columns are passed as NaN). Only feature tables are used; no malware file is ever downloaded.

Why the thresholds are strict: legitimate files in these tables are mostly Windows DLLs, so a model
at the usual 0.5 threshold looks ~99% accurate here but flags many ordinary .exe programs. The three
thresholds are therefore set by the false-alarm rate on legitimate non-DLL files in cross-validation.
Builds of the same program (equal code size, data size and entry point) stay on one side of every split.
"""

from __future__ import annotations

import argparse
import json
import pickle
import urllib.request
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.metrics import roc_auc_score
from sklearn.model_selection import GroupKFold, GroupShuffleSplit

ROOT = Path(__file__).resolve().parent
DATA = ROOT / "model"
ML_DIR = ROOT / "malware_detection_platform" / "apps" / "scanner" / "ml"
SEED = 42
URLS = {
    "pe_tek.csv": "https://raw.githubusercontent.com/Te-k/malware-classification/master/data.csv",
    "pe_clamp.csv": "https://raw.githubusercontent.com/urwithajit9/ClaMP/master/dataset/ClaMP_Raw-5184.csv",
}
SAME_BUILD = ["SizeOfCode", "SizeOfInitializedData", "AddressOfEntryPoint"]
FALSE_ALARMS = {"very_high": 0.001, "high": 0.005, "medium": 0.02}  # accepted share of legitimate non-DLL files


def load() -> tuple[pd.DataFrame, list[str]]:
    tek = pd.read_csv(DATA / "pe_tek.csv", sep="|")
    tek["y"], tek["source"] = 1 - tek["legitimate"], "Te-k"
    features = [c for c in tek if c not in ("Name", "md5", "legitimate", "y", "source")]
    clamp = pd.read_csv(DATA / "pe_clamp.csv").rename(columns={"NumberOfSections": "SectionsNb", "class": "y"})
    clamp["source"] = "ClaMP"
    data = pd.concat([f.reindex(columns=features + ["y", "source"]) for f in (tek, clamp)], ignore_index=True)
    data[features] = data[features].astype(float)
    key = pd.util.hash_pandas_object(data[features], index=False)
    share = data["y"].groupby(key).transform("mean")
    data["y"] = (share > 0.5).astype(int)
    data = data[(share != 0.5) & ~key.duplicated()].reset_index(drop=True)
    data["group"] = data.groupby(SAME_BUILD).ngroup()
    data["dll"] = (data["Characteristics"].astype(int) & 0x2000) > 0
    return data, features


def fit(rows: pd.DataFrame, features: list[str]):
    # Every (verdict, DLL or not) cell counts equally up to a cap, so "is a DLL" is not a shortcut for "is clean".
    cell = rows["y"].astype(str) + rows["dll"].astype(str)
    weight = (len(rows) / 4 / cell.map(cell.value_counts())).clip(upper=5)
    model = HistGradientBoostingClassifier(max_iter=400, learning_rate=0.08, l2_regularization=1.0, random_state=SEED)
    return model.fit(rows[features].to_numpy(), rows["y"], sample_weight=weight)


def rates(rows, proba, thresholds) -> dict:
    y, program = rows["y"].to_numpy(), ~rows["dll"].to_numpy()
    out = {"n": len(rows), "roc_auc": round(float(roc_auc_score(y, proba)), 4)}
    for name, t in thresholds.items():
        hit = proba >= t
        out[name] = {"malware_caught": round(100 * float(hit[y == 1].mean()), 2),
                     "false_alarms": round(100 * float(hit[y == 0].mean()), 2),
                     "false_alarms_non_dll": round(100 * float(hit[(y == 0) & program].mean()), 2),
                     "accuracy": round(100 * float((hit == y).mean()), 2)}
    return out


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--download", action="store_true")
    if parser.parse_args().download:
        DATA.mkdir(exist_ok=True)
        for name, url in URLS.items():
            if not (DATA / name).exists():
                with urllib.request.urlopen(url, timeout=120) as response:
                    (DATA / name).write_bytes(response.read())

    data, features = load()
    train_idx, test_idx = next(GroupShuffleSplit(1, test_size=0.25, random_state=SEED).split(data, data["y"], data["group"]))
    train, test = data.iloc[train_idx], data.iloc[test_idx]
    oof = np.zeros(len(train))
    for fold_train, fold_test in GroupKFold(4).split(train, train["y"], train["group"]):
        oof[fold_test] = fit(train.iloc[fold_train], features).predict_proba(train.iloc[fold_test][features].to_numpy())[:, 1]
    clean_programs = oof[(train["y"] == 0) & ~train["dll"]]
    thresholds = {name: round(float(np.quantile(clean_programs, 1 - share)), 4) for name, share in FALSE_ALARMS.items()}

    model = fit(train, features)  # exactly the model that is scored below is the one exported
    proba = model.predict_proba(test[features].to_numpy())[:, 1]
    holdout = {"all": rates(test, proba, thresholds)}
    for source, rows in test.groupby("source"):
        holdout[source] = rates(rows, proba[(test["source"] == source).to_numpy()], thresholds)
    print(json.dumps({"thresholds": thresholds, "holdout": holdout}, indent=1))

    (ML_DIR / "pe_model.pkl").write_bytes(pickle.dumps(model, protocol=pickle.HIGHEST_PROTOCOL))
    (ML_DIR / "pe_manifest.json").write_text(json.dumps({
        "name": "GradientBoosting", "source": "train_pe.py at the repository root", "features": features,
        "thresholds": thresholds, "train_rows": len(train), "holdout": holdout}, indent=1))
    print("pe_model.pkl", round((ML_DIR / "pe_model.pkl").stat().st_size / 1e6, 1), "MB")


if __name__ == "__main__":
    main()
