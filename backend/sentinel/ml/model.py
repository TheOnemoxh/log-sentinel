"""Isolation Forest anomaly model with per-feature explanations."""

import hashlib
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

from sentinel.ml.features import FEATURE_LABELS, FEATURES, UNBOUNDED, EntityWindow


@dataclass(slots=True)
class Explanation:
    score: float  # Isolation Forest decision function; below 0 is anomalous
    is_anomaly: bool
    out_of_range: list[str] = field(default_factory=list)
    top_features: list[dict[str, Any]] = field(default_factory=list)

    @property
    def severity(self) -> str:
        return "high" if self.out_of_range or self.score < -0.1 else "medium"


class AnomalyModel:
    """Isolation Forest plus a statistical envelope.

    Isolation Forest cannot extrapolate: a point beyond the training range on every feature
    lands in the same leaf as the most extreme training points and can score as normal. The
    envelope catches that case by flagging values more than `envelope_sigmas` standard
    deviations above the 99.9th percentile seen in training.
    """

    envelope_sigmas = 3.0

    def __init__(self, contamination: float = 0.001, seed: int = 42) -> None:
        self.scaler = StandardScaler()
        self.forest = IsolationForest(
            n_estimators=200, contamination=contamination, random_state=seed
        )
        self.version = ""
        self.trained_at: datetime | None = None
        self.training_samples = 0
        self.metrics: dict[str, Any] = {}
        self.upper = np.zeros(len(FEATURES))
        self.spread = np.ones(len(FEATURES))

    @staticmethod
    def matrix(windows: list[EntityWindow]) -> np.ndarray:
        return np.array([w.vector for w in windows], dtype=float).reshape(-1, len(FEATURES))

    def fit(self, windows: list[EntityWindow]) -> "AnomalyModel":
        if len(windows) < 20:
            raise ValueError("need at least 20 windows of normal traffic to train")
        x = self.matrix(windows)
        self.forest.fit(self.scaler.fit_transform(x))
        self.upper = np.quantile(x, 0.999, axis=0)
        self.spread = x.std(axis=0) + 1e-6
        self.trained_at = datetime.now(UTC)
        self.version = self.trained_at.strftime("%Y%m%d%H%M%S")
        self.training_samples = len(windows)
        return self

    def predict(self, windows: list[EntityWindow]) -> list[Explanation]:
        if not windows:
            return []
        x = self.matrix(windows)
        z = self.scaler.transform(x)
        scores = self.forest.decision_function(z)  # < 0 means anomalous
        labels = self.forest.predict(z)
        excess = (x - self.upper) / self.spread
        out = []
        for row, score, label, ex in zip(z, scores, labels, excess, strict=True):
            beyond = [
                FEATURES[i]
                for i in np.flatnonzero(ex > self.envelope_sigmas)
                if FEATURES[i] in UNBOUNDED  # ratios top out at 1 and cannot "exceed" anything
            ]
            # Explain with the features pushed furthest *above* normal: that is what an
            # analyst acts on ("12 usernames tried"), not the absence of something.
            order = [i for i in np.argsort(-row)[:3] if row[i] > 1.0] or list(
                np.argsort(-np.abs(row))[:1]
            )
            out.append(
                Explanation(
                    score=float(score),
                    is_anomaly=bool(label == -1) or bool(beyond),
                    out_of_range=beyond,
                    top_features=[
                        {
                            "feature": FEATURES[i],
                            "label": FEATURE_LABELS[FEATURES[i]],
                            "z_score": round(float(row[i]), 2),
                            "direction": "above" if row[i] > 0 else "below",
                        }
                        for i in order
                    ],
                )
            )
        return out

    def evaluate(self, windows: list[EntityWindow], labels: list[bool]) -> dict[str, Any]:
        preds = [e.is_anomaly for e in self.predict(windows)]
        tp = sum(p and y for p, y in zip(preds, labels, strict=True))
        fp = sum(p and not y for p, y in zip(preds, labels, strict=True))
        fn = sum(y and not p for p, y in zip(preds, labels, strict=True))
        tn = len(preds) - tp - fp - fn
        precision = tp / (tp + fp) if tp + fp else 0.0
        recall = tp / (tp + fn) if tp + fn else 0.0
        f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
        self.metrics = {
            "samples": len(preds),
            "true_positives": tp,
            "false_positives": fp,
            "false_negatives": fn,
            "true_negatives": tn,
            "precision": round(precision, 3),
            "recall": round(recall, 3),
            "f1": round(f1, 3),
        }
        return self.metrics

    def info(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "trained_at": self.trained_at.isoformat() if self.trained_at else None,
            "training_samples": self.training_samples,
            "features": list(FEATURES),
            "envelope_sigmas": self.envelope_sigmas,
            "metrics": self.metrics,
        }

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(self, path)
        _digest_path(path).write_text(_sha256(path) + "\n")

    @staticmethod
    def load(path: Path) -> "AnomalyModel | None":
        """Load a model written by `sentinel train`, refusing one whose checksum does not match.

        joblib uses pickle, which runs code from the file: a tampered model must not load.
        """
        if not path.exists():
            return None
        digest = _digest_path(path)
        if not digest.exists() or digest.read_text().strip() != _sha256(path):
            raise ValueError(f"model checksum missing or wrong for {path}; retrain it")
        model = joblib.load(path)
        return model if isinstance(model, AnomalyModel) else None


_cache: dict[Path, tuple[float, "AnomalyModel | None"]] = {}


def load_cached(path: Path) -> AnomalyModel | None:
    """Load the model once per file version; the API asks for it on every dashboard refresh."""
    try:
        mtime = path.stat().st_mtime
    except FileNotFoundError:
        return None
    hit = _cache.get(path)
    if hit is None or hit[0] != mtime:
        hit = (mtime, AnomalyModel.load(path))
        _cache[path] = hit
    return hit[1]


def _digest_path(path: Path) -> Path:
    return path.with_name(path.name + ".sha256")


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()
