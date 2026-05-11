"""Human Risk scoring — psychological / behavioral analysis layer.

This complements the ML technical score by asking a different question:
"how likely is a *human being* to fall for this URL?"

The score is driven by patterns that have nothing to do with URL structure
(host length, subdomain depth, etc.) and everything to do with the social-
engineering tricks attackers use: urgency, authority, credential
harvesting, financial bait, fear, and greed.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, asdict, field
from typing import Iterable
from urllib.parse import unquote, urlparse


# Each entry: (regex, weight). Higher weight = stronger signal.
_PATTERN_CATALOG: dict[str, list[tuple[str, int]]] = {
    "urgency": [
        (r"\bverify[-_]?now\b", 22),
        (r"\bact[-_]?now\b", 18),
        (r"\bimmediate(ly)?\b", 16),
        (r"\burgent(ly)?\b", 18),
        (r"\b(account[-_]?)?suspend(ed|ing)?\b", 22),
        (r"\bexpir(es?|ed|ing)\b", 14),
        (r"\bfinal[-_]?notice\b", 20),
        (r"\blimited[-_]?time\b", 14),
        (r"\baction[-_]?required\b", 22),
        (r"\b24[-_]?hours?\b", 10),
    ],
    "credential_harvesting": [
        (r"\b(re)?login\b", 18),
        (r"\bsign[-_]?in\b", 14),
        (r"\bpassword[-_]?(reset|update|change)?\b", 22),
        (r"\b(re)?auth(enticate|orization)?\b", 14),
        (r"\bverify[-_]?(account|identity|email|user)?\b", 18),
        (r"\bconfirm[-_]?(account|identity|email)?\b", 14),
        (r"\baccount[-_]?recovery\b", 18),
        (r"\bcredentials?\b", 20),
        (r"\bsecure[-_]?(login|access)?\b", 14),
    ],
    "financial": [
        (r"\bbilling\b", 16),
        (r"\bpayment[-_]?(method|info|details)?\b", 18),
        (r"\binvoice\b", 12),
        (r"\brefund\b", 14),
        (r"\bcredit[-_]?card\b", 22),
        (r"\bbank(ing)?\b", 16),
        (r"\bwallet\b", 18),
        (r"\bcrypto\b", 16),
        (r"\btax(es)?|\birs\b", 18),
    ],
    "reward_bait": [
        (r"\bwinner\b", 22),
        (r"\bprize\b", 22),
        (r"\bgift[-_]?card?\b", 18),
        (r"\bclaim\b", 14),
        (r"\b(free|bonus)\b", 12),
        (r"\bcongratulations?\b", 18),
        (r"\breward\b", 14),
        (r"\bcashback\b", 14),
    ],
    "fear": [
        (r"\b(locked|disabled|blocked)\b", 18),
        (r"\bunauthori[sz]ed\b", 18),
        (r"\bfraud(ulent)?\b", 18),
        (r"\bviolation\b", 14),
        (r"\bunusual[-_]?(activity|sign[-_]?in)?\b", 22),
        (r"\balert\b", 10),
    ],
    "authority": [
        (r"\bsupport[-_]?team?\b", 12),
        (r"\bsecurity[-_]?team?\b", 14),
        (r"\bofficial\b", 10),
        (r"\bcustomer[-_]?service\b", 10),
        (r"\bhelp[-_]?desk\b", 10),
    ],
}

_CATEGORY_LABELS: dict[str, str] = {
    "urgency": "Urgency / time pressure",
    "credential_harvesting": "Credential harvesting",
    "financial": "Financial / billing bait",
    "reward_bait": "Reward / prize bait",
    "fear": "Fear / loss framing",
    "authority": "Authority impersonation",
}

_CATEGORY_SEVERITY: dict[str, str] = {
    "urgency": "high",
    "credential_harvesting": "high",
    "financial": "high",
    "fear": "high",
    "reward_bait": "medium",
    "authority": "medium",
}


@dataclass(frozen=True)
class HumanRiskSignal:
    category: str
    label: str
    severity: str       # "high" | "medium" | "low"
    matches: tuple[str, ...]


@dataclass
class HumanRiskAssessment:
    score: int                                # 0–100
    level: str                                # "low" | "elevated" | "high"
    summary: str
    signals: list[HumanRiskSignal] = field(default_factory=list)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["signals"] = [
            {"category": s.category, "label": s.label,
             "severity": s.severity, "matches": list(s.matches)}
            for s in self.signals
        ]
        return d


class HumanRiskService:
    """Score a URL on a 0–100 axis representing *deception risk to humans*."""

    # Each category caps how much it can contribute to the score, so a single
    # noisy category cannot saturate the meter on its own.
    _CATEGORY_CAP = 30

    def assess(self, url: str) -> HumanRiskAssessment:
        haystack = self._haystack(url)
        signals: list[HumanRiskSignal] = []
        score = 0

        for category, patterns in _PATTERN_CATALOG.items():
            matches: list[str] = []
            cat_score = 0
            for pattern, weight in patterns:
                for m in re.finditer(pattern, haystack, flags=re.IGNORECASE):
                    matches.append(m.group(0))
                    cat_score += weight
            if matches:
                cat_score = min(cat_score, self._CATEGORY_CAP)
                score += cat_score
                signals.append(HumanRiskSignal(
                    category=category,
                    label=_CATEGORY_LABELS[category],
                    severity=_CATEGORY_SEVERITY[category],
                    matches=tuple(dict.fromkeys(m.lower() for m in matches)),
                ))

        # Light multipliers: stacking categories implies coordinated framing.
        if len(signals) >= 3:
            score = int(score * 1.15)
        if len(signals) >= 4:
            score = int(score * 1.10)

        score = max(0, min(100, score))
        level = self._level(score)
        summary = self._summary(level, signals)

        return HumanRiskAssessment(
            score=score, level=level, summary=summary, signals=signals,
        )

    # ---------- helpers ----------

    @staticmethod
    def _haystack(url: str) -> str:
        """Build a text blob that mimics what a human would *read* in the URL."""
        try:
            parsed = urlparse(url)
        except ValueError:
            parsed = None
        parts: list[str] = [url]
        if parsed:
            for chunk in (parsed.netloc, parsed.path, parsed.query, parsed.fragment):
                if chunk:
                    parts.append(unquote(chunk))
        # Splitting separators turns "verify-now" / "act_now" into "verify now".
        joined = " ".join(parts)
        return re.sub(r"[._\-/?=&%+]+", " ", joined)

    @staticmethod
    def _level(score: int) -> str:
        if score >= 60:
            return "high"
        if score >= 30:
            return "elevated"
        return "low"

    @staticmethod
    def _summary(level: str, signals: Iterable[HumanRiskSignal]) -> str:
        names = [s.label for s in signals]
        if not names:
            return "No social-engineering language detected in this URL."
        joined = ", ".join(names[:3])
        if level == "high":
            return f"Strong social-engineering framing detected: {joined}."
        if level == "elevated":
            return f"Some persuasive framing detected: {joined}."
        return f"Mild signals: {joined}."
