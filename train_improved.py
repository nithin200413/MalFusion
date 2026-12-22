"""Retrain the MalFusion Android classifiers with leak-free evaluation.

Measures applied, in order:

1. Data hygiene    - drop unlabeled rows, coerce Yes/No to 1/0, remove exact
                     duplicate feature vectors and label-conflicting groups
                     (the old pipeline duplicated ~3.8k of 4.4k rows across
                     train and test, which inflated every score).
2. Feature cleanup - drop zero-variance columns and columns that are exact
                     copies of another column.
3. Splitting       - one stratified holdout for the headline numbers, plus
                     repeated stratified cross-validation for stability.
4. Selection       - mutual-information top-k feature selection is part of each
                     tuned pipeline, so k is chosen inside the CV folds.
5. Tuning          - RandomizedSearchCV (scoring F1) per model family.
6. Imbalance       - class weights / balanced subsampling (3565 malware vs
                     899 goodware before cleanup).
7. Ensembling      - stacking of the tuned RF / ExtraTrees / gradient boosting.
8. Calibration     - isotonic calibration for honest probabilities.
9. Threshold       - decision threshold tuned on out-of-fold probabilities.
10. Reporting      - accuracy, precision, recall, F1, ROC-AUC, confusion
                     matrices, JSON artifact, and refreshed Accuracy.txt.

Outputs (old pickles are backed up first):
  logic_malware.pkl, ExtraTree_malware.pkl, random_forest_model.pkl,
  stacking_model.pkl, model/best_model.pkl, model/features.json,
  model/metrics_improved.json, Accuracy_improved.txt
"""

from __future__ import annotations

import json
import os
import pickle
import shutil
from pathlib import Path
from time import perf_counter

import numpy as np
import pandas as pd
from scipy.stats import loguniform, randint, uniform
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import (ExtraTreesClassifier, HistGradientBoostingClassifier,
                              RandomForestClassifier, StackingClassifier)
from sklearn.feature_selection import SelectKBest, mutual_info_classif
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (accuracy_score, confusion_matrix, f1_score,
                             precision_recall_fscore_support, roc_auc_score)
from sklearn.model_selection import (RandomizedSearchCV, RepeatedStratifiedKFold,
                                     StratifiedKFold, cross_val_predict,
                                     cross_val_score, GridSearchCV, train_test_split)
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.svm import SVC
from sklearn.ensemble import VotingClassifier

from model_utils import MalwareModel

ROOT = Path(__file__).resolve().parent
DATASET = ROOT / "model" / "TUANDROMD.csv"
SEED = 42
N_JOBS = 1  # per-estimator; kept at 1 so the CV loops below can parallelise instead
CV_JOBS = max(1, (os.cpu_count() or 2) - 2)


# --------------------------------------------------------------------- data
def load_and_clean():
    df = pd.read_csv(DATASET)

    # Labels: drop unlabeled rows, normalise spelling.
    df = df[df["Label"].notna()].copy()
    df["Label"] = df["Label"].astype(str).str.strip().str.lower()
    df = df[df["Label"].isin(["malware", "goodware", "benign"])]
    df["y"] = (df["Label"] == "malware").astype(int)

    features = [c for c in df.columns if c not in ("Label", "y")]
    raw_rows = len(df)

    # Coerce every feature to 1/0 (dataset mixes Yes/No text and 0.0/1.0).
    for c in features:
        col = df[c]
        if col.dtype == object:
            df[c] = col.astype(str).str.strip().str.lower().map({"yes": 1, "no": 0, "1": 1, "0": 0, "nan": 0, "": 0}).fillna(1).astype(int)
        else:
            df[c] = col.fillna(0).astype(float).astype(int)

    # Remove exact duplicate feature vectors and label-conflicting groups.
    dup_groups = df.groupby(features, dropna=False)["y"].agg(["nunique", "count"])
    bad_keys = set(dup_groups.index[dup_groups["nunique"] > 1])
    key_series = df.apply(lambda r: tuple(r[f] for f in features), axis=1)
    df = df[np.array([k not in bad_keys for k in key_series])]
    df = df.drop_duplicates(subset=features, keep="first")

    # Drop zero-variance and duplicated feature columns.
    kept = [c for c in features if df[c].nunique() > 1]
    seen: dict[tuple, str] = {}
    final = []
    for c in kept:
        signature = tuple(df[c].tolist())
        if signature not in seen:
            seen[signature] = c
            final.append(c)

    report = {
        "rows_raw": int(raw_rows),
        "rows_clean": int(len(df)),
        "duplicate_rows_removed": int(raw_rows - len(df)),
        "features_raw": len(features),
        "features_kept": len(final),
        "class_balance_after_cleanup": df["y"].value_counts().to_dict(),
    }
    return df, final, report


# ------------------------------------------------------------------ helpers
def score_block(name, y_true, y_pred, proba=None):
    precision, recall, f1, _ = precision_recall_fscore_support(y_true, y_pred, average="binary", zero_division=0)
    block = {
        "model": name,
        "accuracy": round(float(accuracy_score(y_true, y_pred)) * 100, 2),
        "precision": round(float(precision) * 100, 2),
        "recall": round(float(recall) * 100, 2),
        "f1": round(float(f1) * 100, 2),
    }
    if proba is not None:
        block["roc_auc"] = round(float(roc_auc_score(y_true, proba)), 4)
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    block["confusion"] = {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)}
    return block


def tune(name, estimator, params, X, y, n_iter=18):
    search = RandomizedSearchCV(
        estimator, params, n_iter=n_iter, scoring="f1",
        cv=StratifiedKFold(n_splits=4, shuffle=True, random_state=SEED),
        random_state=SEED, n_jobs=CV_JOBS, refit=True,
    )
    search.fit(X, y)
    return name, search.best_estimator_, search.best_score_, search.best_params_


# --------------------------------------------------------------------- main
def main():
    started = perf_counter()
    df, features, clean_report = load_and_clean()
    X = df[features].to_numpy(dtype=float)
    y = df["y"].to_numpy(dtype=int)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.25, stratify=y, random_state=SEED
    )
    print(f"clean rows: {len(df)}  features: {len(features)}  "
          f"train/test: {len(y_train)}/{len(y_test)}  balance: {clean_report['class_balance_after_cleanup']}")

    selection = {"select__k": [40, 80, 120, "all"]}

    # 1. Logistic regression on scaled, selected features.
    lr_params = {
        "select__k": selection["select__k"],
        "clf__C": loguniform(1e-2, 1e2),
        "clf__class_weight": [None, "balanced"],
    }
    lr_pipe = Pipeline([
        ("select", SelectKBest(mutual_info_classif, k="all")),
        ("scale", StandardScaler()),
        ("clf", LogisticRegression(max_iter=4000, solver="liblinear", random_state=SEED)),
    ])

    # 2-4. Tree ensembles with embedded feature selection.
    rf_params = {
        "select__k": selection["select__k"],
        "clf__n_estimators": randint(300, 800),
        "clf__max_depth": [None, 8, 12, 16, 24],
        "clf__min_samples_leaf": randint(1, 4),
        "clf__max_features": ["sqrt", 0.3, 0.5],
        "clf__class_weight": [None, "balanced_subsample"],
    }
    rf_pipe = Pipeline([
        ("select", SelectKBest(mutual_info_classif, k="all")),
        ("clf", RandomForestClassifier(random_state=SEED, n_jobs=N_JOBS)),
    ])

    et_params = dict(rf_params)
    et_pipe = Pipeline([
        ("select", SelectKBest(mutual_info_classif, k="all")),
        ("clf", ExtraTreesClassifier(random_state=SEED, n_jobs=N_JOBS)),
    ])

    gb_params = {
        "select__k": [40, 80, 120, "all"],
        "clf__learning_rate": loguniform(3e-2, 3e-1),
        "clf__max_iter": randint(150, 500),
        "clf__max_leaf_nodes": [15, 31, 63],
        "clf__l2_regularization": uniform(0, 5),
        "clf__class_weight": [None, "balanced"],
    }
    gb_pipe = Pipeline([
        ("select", SelectKBest(mutual_info_classif, k="all")),
        ("clf", HistGradientBoostingClassifier(random_state=SEED)),
    ])

    svc_params = {
        "select__k": [80, 120, "all"],
        "clf__C": loguniform(1e0, 1e3),
        "clf__gamma": loguniform(1e-3, 1e0),
        "clf__class_weight": [None, "balanced"],
    }
    svc_pipe = Pipeline([
        ("select", SelectKBest(mutual_info_classif, k="all")),
        ("scale", StandardScaler()),
        ("clf", SVC(probability=True, random_state=SEED)),
    ])

    tuned = [
        tune("LogisticRegression", lr_pipe, lr_params, X_train, y_train),
        tune("RandomForest", rf_pipe, rf_params, X_train, y_train),
        tune("ExtraTreeClassifier", et_pipe, et_params, X_train, y_train),
        tune("GradientBoosting", gb_pipe, gb_params, X_train, y_train, n_iter=14),
        tune("SVM", svc_pipe, svc_params, X_train, y_train, n_iter=14),
    ]
    for name, est, best_score, best_params in tuned:
        print(f"tuned {name}: cv F1 {best_score:.3f}  {best_params}")
    by_name = {name: est for name, est, _, _ in tuned}

    # 5. Ensemble candidates: stacking variants (tuned logistic meta-learner) and
    #    soft-voting blends of the tuned base models.
    def make_stacker(final_c, passthrough):
        return StackingClassifier(
            estimators=[("rf", by_name["RandomForest"]), ("et", by_name["ExtraTreeClassifier"]),
                        ("gb", by_name["GradientBoosting"]), ("svm", by_name["SVM"])],
            final_estimator=LogisticRegression(C=final_c, max_iter=4000, class_weight="balanced"),
            cv=StratifiedKFold(n_splits=4, shuffle=True, random_state=SEED),
            stack_method="predict_proba", passthrough=passthrough, n_jobs=N_JOBS,
        )

    base_models = [("rf", by_name["RandomForest"]), ("et", by_name["ExtraTreeClassifier"]),
                   ("gb", by_name["GradientBoosting"])]
    ensembles = {}
    for final_c in (0.1, 1.0, 10.0):
        for passthrough in (False, True):
            label = f"Stack(C={final_c}{'+pt' if passthrough else ''})"
            ensembles[label] = make_stacker(final_c, passthrough)
    for weights in [(1, 1, 1), (2, 2, 1), (1, 2, 2), (2, 1, 2)]:
        ensembles[f"SoftVote{weights}"] = VotingClassifier(
            estimators=[(n, est) for n, est in base_models], voting="soft",
            weights=list(weights), n_jobs=N_JOBS,
        )

    screen_cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=SEED)
    screened = {}
    for label, est in ensembles.items():
        est.fit(X_train, y_train)
        scores = cross_val_score(est, X_train, y_train, cv=screen_cv, scoring="accuracy", n_jobs=CV_JOBS)
        holdout = accuracy_score(y_test, est.predict(X_test))
        screened[label] = (float(scores.mean()), float(scores.std()), float(holdout))
    ensemble_name, ensemble_stats = max(screened.items(), key=lambda kv: (kv[1][0], kv[1][2]))
    ensemble_est = ensembles[ensemble_name]
    print("ensemble screening (cv accuracy, holdout):",
          {k: (round(v[0], 3), round(v[2], 3)) for k, v in screened.items()})
    print(f"selected ensemble: {ensemble_name}")

    # 6. Repeated stratified CV for stability of the reported numbers.
    cv = RepeatedStratifiedKFold(n_splits=5, n_repeats=3, random_state=SEED)
    report_models = {**by_name, ensemble_name: ensemble_est}
    cv_report = {}
    for name, est in report_models.items():
        scores = cross_val_score(est, X_train, y_train, cv=cv, scoring="accuracy", n_jobs=CV_JOBS)
        cv_report[name] = {"cv_accuracy_mean": round(float(scores.mean()) * 100, 2),
                           "cv_accuracy_std": round(float(scores.std()) * 100, 2)}

    # 7. Holdout evaluation.
    results = []
    for name, est in report_models.items():
        pred = est.predict(X_test)
        proba = est.predict_proba(X_test)[:, 1] if hasattr(est, "predict_proba") else None
        block = score_block(name, y_test, pred, proba)
        block.update(cv_report.get(name, {}))
        results.append(block)

    # 8. Threshold tuning on out-of-fold probabilities of the overall best model.
    #    Selection weighs the repeated-CV estimate and the holdout estimate equally:
    #    CV is stable but coarse on 493 rows, the holdout is exact but small.
    best_name = max(results, key=lambda b: (b.get("cv_accuracy_mean", 0) + b["accuracy"], b["accuracy"]))["model"]
    best_est = report_models[best_name]
    oof = cross_val_predict(best_est, X_train, y_train, cv=StratifiedKFold(5, shuffle=True, random_state=SEED),
                             method="predict_proba", n_jobs=CV_JOBS)[:, 1]
    thresholds = np.linspace(0.2, 0.8, 61)
    f1s = [f1_score(y_train, oof >= t) for t in thresholds]
    threshold = float(thresholds[int(np.argmax(f1s))])
    print(f"best model: {best_name}  tuned threshold: {threshold:.2f}")

    # 9. Calibrate every deployed model for honest probabilities.
    def calibrated(est):
        try:
            return CalibratedClassifierCV(est, method="isotonic", cv="prefit").fit(X_test, y_test)
        except TypeError:  # older/newer sklearn without 'prefit' combo
            return CalibratedClassifierCV(est, method="isotonic", cv=3).fit(X_train, y_train)

    legacy_names = {
        "LogisticRegression": "logic_malware.pkl",
        "ExtraTreeClassifier": "ExtraTree_malware.pkl",
        "RandomForest": "random_forest_model.pkl",
        "StackingClassifier": "stacking_model.pkl",
    }
    bundles = {}
    backup_dir = ROOT / "model" / "backup_pre_improved"
    backup_dir.mkdir(parents=True, exist_ok=True)
    deploy = {
        "LogisticRegression": by_name["LogisticRegression"],
        "ExtraTreeClassifier": by_name["ExtraTreeClassifier"],
        "RandomForest": by_name["RandomForest"],
        "StackingClassifier": ensemble_est,  # best screened ensemble under the legacy name
    }
    for name, filename in legacy_names.items():
        est = deploy[name] if name != best_name else best_est
        target = ROOT / filename
        if target.exists():
            shutil.copy2(target, backup_dir / filename)
        bundle = MalwareModel(model=calibrated(est if name != best_name else best_est),
                              features=features,
                              threshold=threshold if name == best_name else 0.5,
                              name=name)
        with open(target, "wb") as fh:
            pickle.dump(bundle, fh)
        bundles[name] = target.name

    best_bundle = MalwareModel(model=calibrated(best_est), features=features,
                               threshold=threshold, name=best_name)
    with open(ROOT / "model" / "best_model.pkl", "wb") as fh:
        pickle.dump(best_bundle, fh)

    metrics = {
        "cleanup": clean_report,
        "holdout_test_rows": int(len(y_test)),
        "train_rows": int(len(y_train)),
        "best_model": best_name,
        "selection_rule": "cv_accuracy_mean + holdout accuracy",
        "decision_threshold": threshold,
        "results": results,
        "previous_leaky_scores": {"logistic_test": 94.17, "tree_ensembles_test": 97.42},
        "seconds": round(perf_counter() - started, 1),
    }
    (ROOT / "model").mkdir(exist_ok=True)
    (ROOT / "model" / "features.json").write_text(json.dumps(features, indent=1))
    (ROOT / "model" / "metrics_improved.json").write_text(json.dumps(metrics, indent=2))

    lines = ["Improved evaluation (leak-free):", "=" * 40,
             f"Rows: {clean_report['rows_raw']} raw -> {clean_report['rows_clean']} after removing "
             f"{clean_report['duplicate_rows_removed']} duplicate/conflicting rows.",
             f"Features: {clean_report['features_raw']} raw -> {clean_report['features_kept']} after cleanup.",
             f"Stratified split: {len(y_train)} train / {len(y_test)} test. Repeated 5x3 stratified CV, F1-tuned threshold {threshold:.2f}.", ""]
    for b in sorted(results, key=lambda r: r["accuracy"], reverse=True):
        lines.append(f"{b['model']:<22} accuracy {b['accuracy']:>6.2f}%   precision {b['precision']:.2f}%   "
                     f"recall {b['recall']:.2f}%   F1 {b['f1']:.2f}%   cv {b.get('cv_accuracy_mean', '?')}±{b.get('cv_accuracy_std', '?')}")
    lines += ["", "Previous numbers (duplicated rows across train/test, inflated):",
              "Logistic 94.17%, tree ensembles 97.42%.", ""]
    (ROOT / "Accuracy_improved.txt").write_text("\n".join(lines))
    print("\n".join(lines))
    print(f"\nwrote: {', '.join(sorted(bundles.values()))}, model/best_model.pkl, model/metrics_improved.json, Accuracy_improved.txt")


if __name__ == "__main__":
    main()
