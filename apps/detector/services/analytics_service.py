"""Analytics aggregations over the scan history."""

from __future__ import annotations

from dataclasses import dataclass, asdict
from datetime import timedelta
from typing import Any

from django.db.models import Count
from django.db.models.functions import TruncDate
from django.utils import timezone

from apps.detector.models import RiskLevel, ScanRecord


@dataclass
class AnalyticsSnapshot:
    total_scans: int
    safe_count: int
    suspicious_count: int
    phishing_count: int
    phishing_rate: float
    safe_rate: float
    timeseries: list[dict[str, Any]]
    distribution: list[dict[str, Any]]
    last_seven_days: int

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class AnalyticsService:
    """Read-only aggregations for the dashboard."""

    @staticmethod
    def _percent(numerator: int, denominator: int) -> float:
        return round((numerator / denominator) * 100, 1) if denominator else 0.0

    def snapshot(self, days: int = 14) -> AnalyticsSnapshot:
        qs = ScanRecord.objects.all()
        total = qs.count()
        counts = {row["risk_level"]: row["n"] for row in
                  qs.values("risk_level").annotate(n=Count("id"))}

        safe = counts.get(RiskLevel.SAFE, 0)
        suspicious = counts.get(RiskLevel.SUSPICIOUS, 0)
        phishing = counts.get(RiskLevel.PHISHING, 0)

        end = timezone.now()
        start = end - timedelta(days=days - 1)
        daily = (
            qs.filter(created_at__gte=start.replace(hour=0, minute=0, second=0, microsecond=0))
              .annotate(day=TruncDate("created_at"))
              .values("day", "risk_level")
              .annotate(n=Count("id"))
              .order_by("day")
        )

        # Build a dense day-by-day series so charts are stable.
        buckets: dict[str, dict[str, int]] = {}
        for d in range(days):
            key = (start + timedelta(days=d)).date().isoformat()
            buckets[key] = {"safe": 0, "suspicious": 0, "phishing": 0}

        for row in daily:
            key = row["day"].isoformat()
            if key in buckets:
                buckets[key][row["risk_level"]] = row["n"]

        timeseries = [
            {
                "date": key,
                "safe": v["safe"],
                "suspicious": v["suspicious"],
                "phishing": v["phishing"],
                "total": v["safe"] + v["suspicious"] + v["phishing"],
            }
            for key, v in buckets.items()
        ]

        last_seven = qs.filter(created_at__gte=end - timedelta(days=7)).count()

        return AnalyticsSnapshot(
            total_scans=total,
            safe_count=safe,
            suspicious_count=suspicious,
            phishing_count=phishing,
            phishing_rate=self._percent(phishing, total),
            safe_rate=self._percent(safe, total),
            timeseries=timeseries,
            distribution=[
                {"label": "Safe", "value": safe, "key": "safe"},
                {"label": "Suspicious", "value": suspicious, "key": "suspicious"},
                {"label": "Phishing", "value": phishing, "key": "phishing"},
            ],
            last_seven_days=last_seven,
        )
