"""URL prediction service.

Loads scikit-learn models lazily, classifies a URL into
``safe / suspicious / phishing``, and returns a structured result
that views and templates render directly.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field, asdict
from pathlib import Path
from threading import Lock
from typing import Any

import joblib
import numpy as np
from django.conf import settings

from ml.feature_extractor import (
    FEATURE_DESCRIPTIONS,
    FEATURE_NAMES,
    Reason,
    explain,
    extract,
    normalize,
    to_vector,
)

from .brand_similarity_service import BrandSimilarityService
from .human_risk_service import HumanRiskService
from .trust_breakdown_service import TrustBreakdownService


log = logging.getLogger(__name__)


@dataclass
class PredictionResult:
    url: str
    risk_level: str            # "safe" | "suspicious" | "phishing"
    risk_score: int            # 0–100  (technical, ML)
    technical_risk_score: int  # alias kept for the UI to label clearly
    human_risk_score: int      # 0–100  (psychological)
    human_risk_level: str      # "low" | "elevated" | "high"
    human_risk_summary: str
    confidence: float          # 0.0–1.0
    confidence_pct: int        # 0–100
    model_name: str
    sensitivity: str
    features: dict[str, float] = field(default_factory=dict)
    reasons: list[dict[str, str]] = field(default_factory=list)
    human_risk_signals: list[dict[str, Any]] = field(default_factory=list)
    brand_match: dict[str, Any] | None = None
    trust_breakdown: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class _ModelRegistry:
    """Process-wide cache of loaded sklearn models."""

    def __init__(self) -> None:
        self._models: dict[str, Any] = {}
        self._metadata: dict | None = None
        self._lock = Lock()

    def _model_dir(self) -> Path:
        return Path(settings.SAFELINK["MODEL_DIR"])

    def get(self, name: str):
        with self._lock:
            if name in self._models:
                return self._models[name]
            path = self._model_dir() / f"{name}.pkl"
            if not path.exists():
                raise FileNotFoundError(
                    f"Model file '{path.name}' not found. "
                    f"Run `python -m ml.train` to generate it."
                )
            log.info("Loading model %s from %s", name, path)
            self._models[name] = joblib.load(path)
            return self._models[name]

    def metadata(self) -> dict:
        with self._lock:
            if self._metadata is None:
                meta_path = self._model_dir() / "metadata.json"
                if meta_path.exists():
                    self._metadata = json.loads(meta_path.read_text())
                else:
                    self._metadata = {"feature_names": list(FEATURE_NAMES),
                                      "feature_importances": {},
                                      "metrics": {},
                                      "samples": 0}
            return self._metadata


_registry = _ModelRegistry()


class PredictionService:
    """High-level API used by views.

    Orchestrates the three analysis layers — ML model, human-risk
    pattern matcher, brand-similarity check — and assembles the trust
    breakdown that the UI renders.
    """

    def __init__(
        self,
        model_name: str | None = None,
        sensitivity: str | None = None,
        *,
        human_risk_service: HumanRiskService | None = None,
        brand_service: BrandSimilarityService | None = None,
        trust_service: TrustBreakdownService | None = None,
    ):
        cfg = settings.SAFELINK
        self.model_name = model_name or cfg["DEFAULT_MODEL"]
        self.sensitivity = sensitivity or cfg["DEFAULT_SENSITIVITY"]
        if self.model_name not in cfg["AVAILABLE_MODELS"]:
            raise ValueError(f"Unknown model: {self.model_name}")
        if self.sensitivity not in cfg["SENSITIVITY_THRESHOLDS"]:
            raise ValueError(f"Unknown sensitivity: {self.sensitivity}")

        self._human_risk = human_risk_service or HumanRiskService()
        self._brand = brand_service or BrandSimilarityService()
        self._trust = trust_service or TrustBreakdownService()

    # ---------- public ----------

    def predict(self, url: str) -> PredictionResult:
        url = (url or "").strip()
        if not url:
            raise ValueError("URL is required.")
        normalized = normalize(url)

        features = extract(normalized)
        vector = np.array([to_vector(features)], dtype=float)

        model = _registry.get(self.model_name)
        proba = self._phishing_probability(model, vector)

        # Layer 1 — ML technical risk.
        technical_score = int(round(proba * 100))

        # Layer 2 — psychological / behavioral risk.
        human_assessment = self._human_risk.assess(normalized)

        # Layer 3 — brand impersonation.
        brand_match = self._brand.find_match(normalized)

        # Layer 4 — structured trust breakdown.
        breakdown = self._trust.build(
            features=features,
            human_risk=human_assessment,
            brand_match=brand_match,
        )

        # Combine layers into the final verdict. Brand impersonation and
        # heavy human-risk signals can promote an otherwise borderline
        # ML score into a stricter bucket.
        combined_proba = self._combine(proba, human_assessment.score, brand_match)
        risk_level = self._classify(combined_proba, brand_match=brand_match)
        confidence = self._confidence(combined_proba)

        reasons = explain(normalized, features)

        return PredictionResult(
            url=normalized,
            risk_level=risk_level,
            risk_score=technical_score,
            technical_risk_score=technical_score,
            human_risk_score=human_assessment.score,
            human_risk_level=human_assessment.level,
            human_risk_summary=human_assessment.summary,
            confidence=round(confidence, 4),
            confidence_pct=int(round(confidence * 100)),
            model_name=self.model_name,
            sensitivity=self.sensitivity,
            features=features,
            reasons=[{"label": r.label, "severity": r.severity, "detail": r.detail}
                     for r in reasons],
            human_risk_signals=[
                {"category": s.category, "label": s.label,
                 "severity": s.severity, "matches": list(s.matches)}
                for s in human_assessment.signals
            ],
            brand_match=brand_match.to_dict() if brand_match else None,
            trust_breakdown=breakdown.to_dict(),
        )

    # ---------- helpers ----------

    @staticmethod
    def _phishing_probability(model, vector: np.ndarray) -> float:
        if hasattr(model, "predict_proba"):
            probs = model.predict_proba(vector)[0]
            classes = list(getattr(model, "classes_", [0, 1]))
            idx = classes.index(1) if 1 in classes else len(classes) - 1
            return float(probs[idx])
        # Fallback: decision_function or hard prediction.
        if hasattr(model, "decision_function"):
            score = float(model.decision_function(vector)[0])
            return 1.0 / (1.0 + np.exp(-score))
        return float(model.predict(vector)[0])

    def _classify(self, proba: float, *, brand_match=None) -> str:
        thresholds = settings.SAFELINK["SENSITIVITY_THRESHOLDS"][self.sensitivity]
        # A high-confidence brand impersonation is treated as phishing
        # regardless of where the ML probability lands. The ML model may
        # not have seen that exact lookalike pattern.
        if brand_match is not None and brand_match.confidence == "high":
            return "phishing"
        if proba >= thresholds["phishing"]:
            return "phishing"
        if proba >= thresholds["suspicious"]:
            return "suspicious"
        return "safe"

    @staticmethod
    def _combine(model_proba: float, human_score: int, brand_match) -> float:
        """Blend the ML probability with human-risk and brand signals.

        The ML signal stays dominant, but heavy human-risk language and
        brand impersonation push borderline probabilities upward.
        """
        proba = model_proba
        # Human-risk acts as a soft additive bump.
        if human_score >= 60:
            proba = max(proba, 0.65)
        elif human_score >= 30:
            proba = min(1.0, proba + 0.12)

        if brand_match is not None:
            if brand_match.confidence == "high":
                proba = max(proba, 0.95)
            elif brand_match.confidence == "medium":
                proba = max(proba, 0.7)
            else:
                proba = min(1.0, proba + 0.1)

        return min(1.0, max(0.0, proba))

    @staticmethod
    def _confidence(proba: float) -> float:
        # Distance from the 0.5 boundary, scaled to [0, 1].
        return min(1.0, max(0.0, abs(proba - 0.5) * 2.0))


def feature_descriptions() -> dict[str, str]:
    return dict(FEATURE_DESCRIPTIONS)


def model_metadata() -> dict:
    return _registry.metadata()
