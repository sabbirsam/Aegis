"""ML layer: dependency-free inference of a JSON-serialised model.

Model format (``"format": "logistic"``, ``"schema": 1``)::

    {
      "format": "logistic", "schema": 1, "version": "0.1.0", "created": "...",
      "trained_on": "synthetic-bootstrap", "synthetic": true, "disclaimer": "...",
      "threshold": 0.6,                       # suggested 'suspicious' probability
      "segments": {                           # one logistic model per file kind
        "pe":     {"features": [...], "mean": [...], "scale": [...], "coef": [...],
                   "intercept": -1.2, "clip": [[lo, hi], ...]},
        "script": {...}
      }
    }

A flat single model (``features``/``mean``/``scale``/``coef``/``intercept`` at top level) is also
accepted and applies to every file kind. Kinds without a segment (plain data files) get no ML
opinion. A missing, unreadable or incompatible model disables the layer (``available == False``);
that is never an error for the caller.

Explanations are the features with the largest positive contribution ``coef_i * z_i`` to the
log-odds, phrased with :data:`features.FEATURE_LABELS`.
"""
from __future__ import annotations

import json
import logging
import math
from pathlib import Path

from ..models import LayerResult
from .features import FEATURE_LABELS, file_kind

log = logging.getLogger(__name__)

MODEL_FILENAME = "aegis_model.json"
SUPPORTED_SCHEMA = 1
ANY_KIND = "*"


class _Segment:
    def __init__(self, d: dict):
        feats = list(d["features"])
        n = len(feats)
        self.features = feats
        self.mean = [float(v) for v in d.get("mean", [0.0] * n)]
        self.scale = [float(v) or 1.0 for v in d.get("scale", [1.0] * n)]
        self.coef = [float(v) for v in d["coef"]]
        if not (len(self.mean) == len(self.scale) == len(self.coef) == n) or n == 0:
            raise ValueError("feature/coef length mismatch")
        clip = d.get("clip")
        self.clip = [(float(a), float(b)) for a, b in clip] if clip and len(clip) == n else None
        self.intercept = float(d.get("intercept", 0.0))

    def contributions(self, feats: dict) -> tuple[float, list[tuple[str, float, float]]]:
        z = self.intercept
        out = []
        for i, name in enumerate(self.features):
            # absent == 0.0, exactly like features.extract() fills indicators it did not observe
            x = float(feats.get(name, 0.0) or 0.0)
            if self.clip:
                lo, hi = self.clip[i]
                x = min(max(x, lo), hi)
            c = self.coef[i] * (x - self.mean[i]) / self.scale[i]
            z += c
            out.append((name, c, x))
        return z, out


class MLModel:
    def __init__(self, doc: dict | None = None, source: str = ""):
        self.source = source
        self.available = False
        self.error = ""
        self.metadata: dict = {}
        self.segments: dict[str, _Segment] = {}
        self.threshold = 0.6
        if doc is not None:
            self._load(doc)

    def _load(self, doc: dict) -> None:
        try:
            if not isinstance(doc, dict) or doc.get("format") != "logistic":
                raise ValueError(f"unsupported model format {doc.get('format') if isinstance(doc, dict) else doc!r}")
            if int(doc.get("schema", 1)) > SUPPORTED_SCHEMA:
                raise ValueError(f"model schema {doc.get('schema')} newer than supported {SUPPORTED_SCHEMA}")
            if "segments" in doc:
                self.segments = {k: _Segment(v) for k, v in doc["segments"].items()}
            else:
                self.segments = {ANY_KIND: _Segment(doc)}
            if not self.segments:
                raise ValueError("model has no segments")
            self.threshold = float(doc.get("threshold", 0.6))
            self.metadata = {k: v for k, v in doc.items()
                             if k not in ("segments", "features", "mean", "scale", "coef", "clip", "intercept")}
            self.available = True
        except (KeyError, TypeError, ValueError, AttributeError) as exc:
            self.available = False
            self.segments = {}
            self.error = str(exc)
            log.warning("ML model %s unusable: %s", self.source or "<inline>", exc)

    @classmethod
    def from_file(cls, path: str | Path) -> "MLModel":
        try:
            doc = json.loads(Path(path).read_text("utf-8"))
        except (OSError, ValueError) as exc:
            m = cls(source=str(path))
            m.error = str(exc)
            return m
        return cls(doc, source=str(path))

    @property
    def version(self) -> str:
        return str(self.metadata.get("version", "")) if self.available else ""

    def segment_for(self, feats: dict) -> _Segment | None:
        if not self.available:
            return None
        return self.segments.get(file_kind(feats)) or self.segments.get(ANY_KIND)

    def supports(self, feats: dict) -> bool:
        return self.segment_for(feats) is not None

    def predict(self, feats: dict, top_k: int = 3) -> tuple[float, list[str]]:
        """Return (probability of malicious, top positive contributing reasons).

        Returns ``(0.0, [])`` when the model is unavailable or has no segment for this file kind."""
        seg = self.segment_for(feats)
        if seg is None:
            return 0.0, []
        z, contribs = seg.contributions(feats)
        z = max(-50.0, min(50.0, z))
        prob = 1.0 / (1.0 + math.exp(-z))
        top = sorted((c for c in contribs if c[1] > 0.25), key=lambda c: c[1], reverse=True)[:top_k]
        reasons = [f"ML: {FEATURE_LABELS.get(n, n.replace('_', ' '))} (value {x:g}, weight {c:+.2f})"
                   for n, c, x in top]
        return prob, reasons

    def layer_result(self, feats: dict) -> LayerResult | None:
        """LayerResult for the verdict engine, or ``None`` if the layer cannot judge this file."""
        if not self.supports(feats):
            return None
        prob, reasons = self.predict(feats)
        return LayerResult(name="ml", score=round(prob * 100.0, 2), hit=prob >= self.threshold,
                           detail=f"model {self.version} ({file_kind(feats)}) p={prob:.3f}", reasons=reasons)


# ---------------------------------------------------------------------- module-level helpers
def default_model_paths() -> list[Path]:
    from .. import config
    paths = []
    try:
        paths.append(config.data_dir() / "models" / MODEL_FILENAME)  # updated model wins
    except OSError:
        pass
    paths.append(config.bundled_data_dir() / "models" / MODEL_FILENAME)
    return paths


def load_model(path: str | Path | None = None) -> MLModel:
    """Load ``path`` or the first usable default model. Always returns an MLModel (maybe unavailable)."""
    candidates = [Path(path)] if path else default_model_paths()
    last = MLModel(source="none")
    last.error = "no model file found"
    for p in candidates:
        if p.is_file():
            m = MLModel.from_file(p)
            if m.available:
                return m
            last = m
    return last


_default: MLModel | None = None


def get_default_model(reload: bool = False) -> MLModel:
    global _default
    if _default is None or reload:
        _default = load_model()
    return _default


def predict(feats: dict, model: MLModel | None = None) -> tuple[float, list[str]]:
    return (model or get_default_model()).predict(feats)


__all__ = ["MLModel", "load_model", "get_default_model", "predict", "MODEL_FILENAME"]
