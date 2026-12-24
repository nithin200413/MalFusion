"""Train the deployed APK classifier on three public datasets and export it to the Django app.

    python train_multisource.py             # train, evaluate, export
    python train_multisource.py --download  # fetch missing datasets into model/ first

Why three sources: a model trained on TUANDROMD alone scores ~97% on its own holdout but misses
most malware from other collections. This script therefore reports every score per source, plus a
leave-one-source-out test, which is the closest available estimate of behaviour on unfamiliar apps.

Method
  * features are those the scanner can extract from an APK: the ones TUANDROMD and Drebin-215 share, plus
    Drebin-215's manifest intents and distinctive API calls. What a dataset does not record is passed as
    a missing value (NaN), not as "absent"
  * one row per distinct feature vector (majority label, ties dropped), so no vector is in both splits
  * model choice, calibration and threshold use training rows only; the holdout is scored once,
    with exactly the calibrated model and threshold that get deployed
"""

from __future__ import annotations

import argparse
import io
import json
import os
import pickle
import sys
import urllib.request
import zipfile
from pathlib import Path

import numpy as np
import pandas as pd
from joblib import Parallel, delayed
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.metrics import balanced_accuracy_score, confusion_matrix, roc_auc_score
from sklearn.model_selection import StratifiedKFold, cross_val_predict, train_test_split

ROOT = Path(__file__).resolve().parent
DATA = ROOT / "model"
ML_DIR = ROOT / "malware_detection_platform" / "apps" / "scanner" / "ml"
sys.path.insert(0, str(ROOT / "malware_detection_platform"))
from apps.scanner.ml_support import DEX_FEATURES, INTENT_PREFIX  # noqa: E402  the scanner defines what it can read

SEED = 42
JOBS = max(1, (os.cpu_count() or 2) - 2)
SOURCES = ("TUANDROMD", "Drebin-215", "NATICUSdroid")
UCI = "https://archive.ics.uci.edu/static/public/"
# local name -> (url, member inside the zip or None for a plain CSV)
DOWNLOADS = {
    "TUANDROMD.csv": (UCI + "855/tuandromd+(tezpur+university+android+malware+dataset).zip", "TUANDROMD.csv"),
    "drebin215.csv": ("https://ndownloader.figshare.com/files/10391991", None),
    "naticusdroid.csv": (UCI + "722/naticusdroid+android+permissions+dataset.zip", "data.csv"),
}

_TM = "Landroid/telephony/TelephonyManager;->"
DREBIN_API = {  # Drebin-215 column -> the descriptor form the scanner searches for
    **{f"TelephonyManager.{m}": _TM + m for m in (
        "getDeviceId", "getLine1Number", "getNetworkOperator", "getSimOperator", "getSimCountryIso",
        "getSimSerialNumber")},
    "sendMultipartTextMessage": "Landroid/telephony/SmsManager;->sendMultipartTextMessage",
    "Runtime.exec": "Ljava/lang/Runtime;->exec",
    "DexClassLoader": "Ldalvik/system/DexClassLoader;->loadClass",
    "Ljavax.crypto.Cipher": "Ljavax/crypto/Cipher;->doFinal",
    "System.loadLibrary": "Ljava/lang/System;->loadLibrary",
}
# Same name, different meaning: a permission in TUANDROMD, an API signature in Drebin-215.
AMBIGUOUS = {"ACCOUNT_MANAGER", "SET_ALARM"}


def download():
    DATA.mkdir(exist_ok=True)
    for name, (url, member) in DOWNLOADS.items():
        if (DATA / name).exists():
            continue
        with urllib.request.urlopen(url, timeout=120) as response:
            blob = response.read()
        if member:
            blob = zipfile.ZipFile(io.BytesIO(blob)).read(member)
        (DATA / name).write_bytes(blob)
        print("downloaded", name)


def _repair(name: str) -> str:
    """TUANDROMD's column names were damaged by a no -> goodware replacement (DIAGgoodwareSTIC)."""
    return (name.replace("goodwareTIFICATION", "NOTIFICATION").replace("DIAGgoodwareSTIC", "DIAGNOSTIC")
            .replace("KgoodwarewnLocation", "KnownLocation"))


def load_sources() -> tuple[pd.DataFrame, list[str]]:
    tuan = pd.read_csv(DATA / "TUANDROMD.csv")
    tuan = tuan[tuan["Label"].notna()]
    label = tuan["Label"].astype(str).str.strip().str.lower()
    tuan = tuan.drop(columns="Label").rename(columns=_repair).fillna(0).astype(int)
    tuan["y"] = (label == "malware").astype(int)

    drebin = pd.read_csv(DATA / "drebin215.csv", low_memory=False).replace("?", 0)
    label = drebin["class"]
    drebin = drebin.drop(columns="class").rename(columns=DREBIN_API).astype(int)
    drebin["y"] = (label == "S").astype(int)

    naticus = pd.read_csv(DATA / "naticusdroid.csv")
    label = naticus["Result"].astype(int)
    naticus = naticus.drop(columns="Result")
    # Vendor permissions can share a short name with a platform one; keep the platform ones only.
    naticus = naticus[[c for c in naticus if c.startswith("android.permission.")]]
    naticus = naticus.rename(columns=lambda c: c.rsplit(".", 1)[-1])
    naticus["y"] = label

    features = sorted((set(tuan) & set(drebin)) - {"y"} - AMBIGUOUS)
    features += sorted(c for c in drebin if c in DEX_FEATURES or c.startswith(INTENT_PREFIX))
    frames = []
    for source, frame in zip(SOURCES, (tuan, drebin, naticus)):
        frame = frame.T.groupby(level=0).max().T  # a repeated column counts as set if any copy is
        frame = frame.reindex(columns=features + ["y"])
        frame["source"] = source
        frames.append(frame)
    data = pd.concat(frames, ignore_index=True)

    key = data[features].fillna(-1).astype(int).astype(str).agg("|".join, axis=1)
    share = data["y"].groupby(key).transform("mean")
    data["y"] = (share > 0.5).astype(int)
    data = data[(share != 0.5) & ~key.duplicated()].reset_index(drop=True)
    return data, features


def candidates():
    # Random forests score about the same here but are over 100 MB: too large for GitHub and serverless hosting.
    boost = dict(class_weight="balanced", random_state=SEED)
    return {
        "GradientBoosting": HistGradientBoostingClassifier(max_iter=300, learning_rate=0.08, **boost),
        "GradientBoosting-reg": HistGradientBoostingClassifier(
            max_iter=400, learning_rate=0.05, l2_regularization=2.0, max_leaf_nodes=63, **boost),
        "GradientBoosting-small": HistGradientBoostingClassifier(
            max_iter=500, learning_rate=0.05, l2_regularization=5.0, max_leaf_nodes=15, max_features=0.3, **boost),
    }


def scores(y, proba, threshold):
    pred = proba >= threshold
    tn, fp, fn, tp = (int(v) for v in confusion_matrix(y, pred, labels=[0, 1]).ravel())
    return {"n": len(y), "accuracy": round(100 * (tp + tn) / len(y), 2),
            "balanced_accuracy": round(100 * balanced_accuracy_score(y, pred), 2),
            "malware_recall": round(100 * tp / (tp + fn), 2), "false_positive_rate": round(100 * fp / (fp + tn), 2),
            "roc_auc": round(float(roc_auc_score(y, proba)), 4),
            "confusion": {"tn": tn, "fp": fp, "fn": fn, "tp": tp}}


def per_source(frame, proba, threshold):
    proba = pd.Series(proba, index=frame.index)
    return {s: scores(g["y"], proba[g.index], threshold) for s, g in frame.groupby("source")}


def mean_source(frame, proba, metric):
    proba = pd.Series(proba, index=frame.index)
    return float(np.mean([metric(g["y"], proba[g.index]) for _, g in frame.groupby("source")]))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--download", action="store_true", help="fetch missing datasets into model/")
    if parser.parse_args().download:
        download()

    data, features = load_sources()
    strata = data["source"] + data["y"].astype(str)
    train, test = train_test_split(data, test_size=0.25, stratify=strata, random_state=SEED)
    print(f"features {len(features)}  train {len(train)}  test {len(test)}")
    print(data.groupby(["source", "y"]).size().to_string())
    X, y = train[features].to_numpy(float), train["y"].to_numpy()
    folds = list(StratifiedKFold(5, shuffle=True, random_state=SEED).split(X, train["source"] + train["y"].astype(str)))

    def oof(estimator, X=X, y=y, folds=folds):
        return cross_val_predict(estimator, X, y, cv=folds, method="predict_proba", n_jobs=min(5, JOBS))[:, 1]

    # 1. choose the model on training folds, giving each source equal weight
    cv_auc = {name: round(mean_source(train, oof(est), roc_auc_score), 4) for name, est in candidates().items()}
    best = max(cv_auc, key=cv_auc.get)
    print("cv AUC (mean of sources):", cv_auc, "->", best)

    # 2. calibrate inside the training set, 3. pick the threshold for that calibrated model
    def calibrated():
        return CalibratedClassifierCV(candidates()[best], method="sigmoid", cv=3)
    grid = np.round(np.arange(0.20, 0.81, 0.01), 2)

    def pick(frame, proba):
        return float(max(grid, key=lambda t: mean_source(frame, proba, lambda a, b: balanced_accuracy_score(a, b >= t))))
    proba = oof(calibrated())
    threshold = pick(train, proba)

    # A stricter level: at most 1% false alarms on average over the sources, for a stronger score.
    strict = float(np.mean([np.quantile(proba[((train["source"] == s) & (train["y"] == 0)).to_numpy()], 0.99)
                            for s in SOURCES]))
    strict = round(max(strict, threshold), 4)

    # 4. score the deployable model once on the holdout
    #    (the leave-one-source-out fits of step 5 are independent, so all four run side by side)
    others = {s: train[train["source"] != s] for s in SOURCES}
    jobs = [(X, y)] + [(d[features].to_numpy(float), d["y"].to_numpy()) for d in others.values()]
    model, *unseen_models = Parallel(n_jobs=min(4, JOBS))(delayed(calibrated().fit)(*job) for job in jobs)
    test_proba = model.predict_proba(test[features].to_numpy(float))[:, 1]
    holdout = {"all": scores(test["y"], test_proba, threshold), **per_source(test, test_proba, threshold)}

    holdout_strict = {"all": scores(test["y"], test_proba, strict), **per_source(test, test_proba, strict)}

    # 5. leave one source out: train on the training rows of two collections, test on the whole third one. The threshold
    #    comes from those two collections as well: the deployed one was chosen with rows of all three.
    unseen = {}
    for source, est in zip(SOURCES, unseen_models):
        target = data[data["source"] == source]
        rest = others[source]
        rX, ry = rest[features].to_numpy(float), rest["y"].to_numpy()
        rfolds = list(StratifiedKFold(5, shuffle=True, random_state=SEED).split(rX, rest["source"] + rest["y"].astype(str)))
        own = pick(rest, oof(calibrated(), rX, ry, rfolds))
        unseen[source] = {**scores(target["y"], est.predict_proba(target[features].to_numpy(float))[:, 1], own), "threshold": own}

    for title, block in (("HOLDOUT", holdout), ("STRICT", holdout_strict), ("UNSEEN SOURCE", unseen)):
        for name, s in block.items():
            print(f"{title:14}{name:14}" + "  ".join(f"{k} {v}" for k, v in s.items() if k != "confusion"))

    ML_DIR.mkdir(parents=True, exist_ok=True)
    (ML_DIR / "model.pkl").write_bytes(pickle.dumps(model, protocol=pickle.HIGHEST_PROTOCOL))
    (ML_DIR / "features.json").write_text(json.dumps(features))
    manifest = {"name": best.split("-")[0], "threshold": threshold, "threshold_high": strict, "n_features": len(features),
                "source": "train_multisource.py at the repository root", "datasets": list(SOURCES),
                "train_rows": len(train), "test_rows": len(test), "cv_auc": cv_auc,
                "test_accuracy_pct": holdout["all"]["accuracy"], "holdout": holdout, "holdout_high": holdout_strict, "unseen_source": unseen}
    (ML_DIR / "manifest.json").write_text(json.dumps(manifest, indent=1))
    print(f"threshold {threshold}  model.pkl {(ML_DIR / 'model.pkl').stat().st_size / 1e6:.1f} MB")


if __name__ == "__main__":
    main()
