"""Shared model-bundle helpers for the MalFusion Flask app.

The training script (train_improved.py) saves each classifier as a MalwareModel
bundle instead of a bare estimator, so the app always knows which features the
model expects and which decision threshold to use. Keeping this class in its own
top-level module means pickle can find it again when app.py loads the pickles.
"""

import numpy as np

_TRUTHY = {"1", "yes", "true", "on", "y"}
_FALSY = {"0", "no", "false", "off", "n", ""}


def _to_flag(value):
    """Coerce any Yes/No style input into 1/0."""
    if isinstance(value, (int, float, bool, np.integer, np.floating)):
        return 1 if bool(value) else 0
    text = str(value).strip().lower()
    if text in _TRUTHY:
        return 1
    if text in _FALSY or text in ("nan", "none"):
        return 0
    return 1 if text else 0


class MalwareModel:
    """A classifier plus its feature list and tuned decision threshold.

    predict() returns 1 for malware and 0 for benign, matching the label
    encoding used during training, so existing templates keep working.
    """

    def __init__(self, model, features, threshold=0.5, name="model"):
        self.model = model
        self.features = [str(f) for f in features]
        self.threshold = float(threshold)
        self.name = str(name)

    # ------------------------------------------------------------------ input
    def vectorize(self, sample):
        """Build one feature row from a dict (missing features count as 0)."""
        values = sample if isinstance(sample, dict) else dict(zip(self.features, sample))
        row = [_to_flag(values.get(f, 0)) for f in self.features]
        return np.asarray(row, dtype=float).reshape(1, -1)

    def _matrix(self, samples):
        """Accept a dict, a flat sequence of feature values, or a list of either."""
        if isinstance(samples, dict):
            return self.vectorize(samples)
        items = list(samples)
        if not items:
            return np.zeros((1, len(self.features)), dtype=float)
        first = items[0]
        if isinstance(first, dict):
            return np.vstack([self.vectorize(d) for d in items])
        width = len(self.features)
        if isinstance(first, (list, tuple)) or hasattr(first, "__iter__"):
            rows = [[_to_flag(row[i]) if i < len(row) else 0 for i in range(width)] for row in items]
        else:  # flat sequence: one sample, possibly shorter than the feature list
            padded = items + [0] * (width - len(items))
            rows = [[_to_flag(v) for v in padded[:width]]]
        return np.asarray(rows, dtype=float)

    # ------------------------------------------------------------ prediction
    def probability_of_malware(self, samples):
        matrix = self._matrix(samples)
        if hasattr(self.model, "predict_proba"):
            proba = self.model.predict_proba(matrix)
            return float(proba[0][1]) if proba.ndim == 2 else float(proba[1])
        return float(self.model.predict(matrix)[0])

    def predict(self, samples):
        """Return an array of 0/1 labels using the tuned threshold."""
        matrix = self._matrix(samples)
        raw = self.model.predict(matrix)
        if hasattr(self.model, "predict_proba"):
            proba = self.model.predict_proba(matrix)[:, 1]
            labels = (proba >= self.threshold).astype(int)
            return labels
        return np.asarray(raw).astype(int)

    def predict_proba(self, samples):
        """Compatibility helper returning the legacy probability dict shape."""
        matrix = self._matrix(samples)
        proba = self.model.predict_proba(matrix)[0]
        return {"Benign": proba[0], "Malware": proba[1]}
