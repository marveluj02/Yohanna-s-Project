"""Trust breakdown — explainability layer.

Decomposes the verdict into four user-facing categories so people
understand *why* a URL was flagged, not just *that* it was. Each category
returns a status (good / suspicious / dangerous), a one-line summary, and
a short list of supporting findings.
"""

from __future__ import annotations

from dataclasses import dataclass, asdict, field
from typing import Iterable

from .brand_similarity_service import BrandMatch
from .human_risk_service import HumanRiskAssessment


# Status ordering (worst wins when categories aggregate).
_STATUS_RANK = {"good": 0, "suspicious": 1, "dangerous": 2}


@dataclass
class TrustCategory:
    key: str
    label: str
    status: str          # "good" | "suspicious" | "dangerous"
    summary: str
    details: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class TrustBreakdown:
    overall_status: str
    categories: list[TrustCategory]

    def to_dict(self) -> dict:
        return {
            "overall_status": self.overall_status,
            "categories": [c.to_dict() for c in self.categories],
        }


class TrustBreakdownService:
    """Build the four-category breakdown from already-computed signals."""

    def build(
        self,
        *,
        features: dict[str, float],
        human_risk: HumanRiskAssessment,
        brand_match: BrandMatch | None,
    ) -> TrustBreakdown:
        categories = [
            self._domain_trust(features, brand_match),
            self._url_structure(features),
            self._ssl_status(features),
            self._keyword_suspicion(features, human_risk),
        ]
        overall = self._aggregate(c.status for c in categories)
        return TrustBreakdown(overall_status=overall, categories=categories)

    # ---------- per-category logic ----------

    def _domain_trust(self, f: dict[str, float], brand_match: BrandMatch | None) -> TrustCategory:
        details: list[str] = []
        status = "good"

        if brand_match is not None:
            details.append(
                f"Domain may be impersonating {brand_match.brand} "
                f"({brand_match.similarity_pct}% similar to {brand_match.canonical_domain})."
            )
            status = "dangerous"

        if f.get("has_ip"):
            details.append("Hostname is a raw IP address rather than a registered domain.")
            status = "dangerous"

        if f.get("has_suspicious_tld"):
            details.append("Top-level domain is one frequently abused in phishing campaigns.")
            status = self._worse(status, "suspicious")

        if f.get("uses_shortener"):
            details.append("Hostname is a known URL shortener — final destination is hidden.")
            status = self._worse(status, "suspicious")

        if f.get("num_subdomains", 0) >= 3:
            details.append(
                f"{int(f['num_subdomains'])} subdomain levels — long subdomain chains "
                "are common in lookalike domains."
            )
            status = self._worse(status, "suspicious")

        if not details:
            details.append("Hostname looks structurally normal and is not on the impersonation list.")

        summary = {
            "good": "Domain looks legitimate.",
            "suspicious": "Domain has one or more red flags.",
            "dangerous": "Domain is highly likely to be malicious or impersonating a brand.",
        }[status]

        return TrustCategory(key="domain", label="Domain Trust",
                             status=status, summary=summary, details=details)

    def _url_structure(self, f: dict[str, float]) -> TrustCategory:
        details: list[str] = []
        status = "good"

        url_length = int(f.get("url_length", 0))
        if url_length >= 120:
            details.append(f"URL is very long ({url_length} characters).")
            status = self._worse(status, "dangerous")
        elif url_length >= 75:
            details.append(f"URL is unusually long ({url_length} characters).")
            status = self._worse(status, "suspicious")

        if f.get("num_at"):
            details.append(
                "Contains an '@' symbol — can hide the real destination from inattentive users."
            )
            status = self._worse(status, "dangerous")

        if f.get("has_double_slash_in_path"):
            details.append("Path contains '//' — often used for redirect chains.")
            status = self._worse(status, "suspicious")

        if f.get("num_hyphens", 0) >= 4:
            details.append(f"{int(f['num_hyphens'])} hyphens in URL — common in lookalike domains.")
            status = self._worse(status, "suspicious")

        if f.get("digit_letter_ratio", 0) >= 0.4:
            details.append("High digit-to-letter ratio in URL.")
            status = self._worse(status, "suspicious")

        if not details:
            details.append("URL is short, well-formed, and contains no obfuscation tricks.")

        summary = {
            "good": "URL is well-formed.",
            "suspicious": "URL has structural anomalies.",
            "dangerous": "URL contains active obfuscation tricks.",
        }[status]

        return TrustCategory(key="structure", label="URL Structure Safety",
                             status=status, summary=summary, details=details)

    def _ssl_status(self, f: dict[str, float]) -> TrustCategory:
        details: list[str] = []
        status = "good"

        uses_https = bool(f.get("uses_https"))
        if not uses_https:
            details.append("URL is served over plain HTTP — no transport encryption.")
            status = "dangerous"
        else:
            details.append("URL uses HTTPS for transport encryption.")

        if f.get("has_port"):
            details.append("URL specifies a non-standard port — most legitimate sites do not.")
            status = self._worse(status, "suspicious")

        summary = {
            "good": "Connection is encrypted (HTTPS).",
            "suspicious": "HTTPS in use but with non-standard port.",
            "dangerous": "Plain HTTP — credentials would be sent in clear text.",
        }[status]

        return TrustCategory(key="ssl", label="SSL / HTTPS Status",
                             status=status, summary=summary, details=details)

    def _keyword_suspicion(self, f: dict[str, float], hr: HumanRiskAssessment) -> TrustCategory:
        details: list[str] = []
        status = "good"

        if hr.score >= 60:
            details.append(f"Strong social-engineering language (human risk {hr.score}/100).")
            status = "dangerous"
        elif hr.score >= 30:
            details.append(f"Some persuasive framing detected (human risk {hr.score}/100).")
            status = "suspicious"

        # Surface the top two categories from the human-risk assessment.
        for sig in hr.signals[:2]:
            preview = ", ".join(sig.matches[:3])
            details.append(f"{sig.label}: {preview}")

        if f.get("has_suspicious_keyword") and not details:
            details.append("URL contains a suspicious keyword commonly seen in phishing.")
            status = "suspicious"

        if not details:
            details.append("No phishing-related vocabulary detected in the URL.")

        summary = {
            "good": "URL contains no suspicious vocabulary.",
            "suspicious": "URL contains some persuasive language.",
            "dangerous": "URL is loaded with social-engineering cues.",
        }[status]

        return TrustCategory(key="keywords", label="Keyword Suspicion",
                             status=status, summary=summary, details=details)

    # ---------- aggregation ----------

    @staticmethod
    def _worse(current: str, candidate: str) -> str:
        return candidate if _STATUS_RANK[candidate] > _STATUS_RANK[current] else current

    @staticmethod
    def _aggregate(statuses: Iterable[str]) -> str:
        rank = max((_STATUS_RANK[s] for s in statuses), default=0)
        return {0: "good", 1: "suspicious", 2: "dangerous"}[rank]
