"""Surface model metadata (feature importances, training metrics) to the UI."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from ml.feature_extractor import FEATURE_DESCRIPTIONS

from .prediction_service import model_metadata


@dataclass
class FeatureImportance:
    name: str
    label: str
    importance: float
    pct: float


@dataclass
class InsightsReport:
    feature_importances: list[FeatureImportance]
    metrics: dict[str, dict[str, float]]
    samples: int
    default_model: str = "random_forest"
    top_features: list[FeatureImportance] = field(default_factory=list)


class InsightsService:
    """Read model metadata.json and prepare it for the dashboard."""

    def report(self) -> InsightsReport:
        meta = model_metadata()
        importances_raw = meta.get("feature_importances") or {}

        # Normalize to percentages of the largest importance for nice bar widths.
        if importances_raw:
            max_val = max(importances_raw.values()) or 1.0
            importances = [
                FeatureImportance(
                    name=name,
                    label=FEATURE_DESCRIPTIONS.get(name, name),
                    importance=round(value, 4),
                    pct=round((value / max_val) * 100, 1),
                )
                for name, value in importances_raw.items()
            ]
        else:
            importances = []

        return InsightsReport(
            feature_importances=importances,
            metrics=meta.get("metrics", {}),
            samples=meta.get("samples", 0),
            default_model=meta.get("default_model", "random_forest"),
            top_features=importances[:5],
        )
