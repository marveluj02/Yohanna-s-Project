"""Look-alike brand detection.

Compares the registered domain (eTLD+1) of an input URL against a curated
list of high-value brands. Uses a two-stage approach so we catch both
typo-style lookalikes (paypa1, micr0soft) and edit-distance lookalikes
(paypa-secure, faceboook):

1. Homoglyph normalization — substitute confusables (0→o, 1→l, 5→s, …)
   so that ``paypa1`` becomes ``paypal``. An *exact* post-normalization
   match is the strongest signal.
2. SequenceMatcher ratio — for soft typos that survive normalization.

A match is reported only when the input is similar to a brand but not an
exact match and not a legitimate subdomain of that brand.
"""

from __future__ import annotations

from dataclasses import dataclass, asdict, field
from difflib import SequenceMatcher
from typing import Iterable
from urllib.parse import urlparse

import tldextract


# Curated list of brands attackers most often impersonate. Format:
#   (canonical eTLD+1, display name, list of legitimate eTLD+1 aliases)
_BRANDS: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    ("paypal.com",     "PayPal",        ()),
    ("apple.com",      "Apple",         ("icloud.com",)),
    ("amazon.com",     "Amazon",        ("amazon.co.uk", "amazon.de", "amazon.in",
                                          "amazon.ca", "amazon.fr", "amazon.es",
                                          "amazon.it", "amazon.com.au", "amazon.co.jp")),
    ("google.com",     "Google",        ("google.co.uk", "google.de", "google.fr",
                                          "google.co.in", "googlemail.com", "gmail.com",
                                          "youtube.com")),
    ("microsoft.com",  "Microsoft",     ("office.com", "office365.com", "live.com",
                                          "outlook.com", "msn.com")),
    ("facebook.com",   "Facebook",      ("fb.com",)),
    ("instagram.com",  "Instagram",     ()),
    ("netflix.com",    "Netflix",       ()),
    ("linkedin.com",   "LinkedIn",      ()),
    ("twitter.com",    "Twitter / X",   ("x.com",)),
    ("github.com",     "GitHub",        ()),
    ("dropbox.com",    "Dropbox",       ()),
    ("chase.com",      "Chase",         ()),
    ("wellsfargo.com", "Wells Fargo",   ()),
    ("bankofamerica.com", "Bank of America", ()),
    ("ebay.com",       "eBay",          ()),
    ("stripe.com",     "Stripe",        ()),
    ("docusign.com",   "DocuSign",      ()),
    ("adobe.com",      "Adobe",         ()),
    ("whatsapp.com",   "WhatsApp",      ()),
)


# Common confusables. Lowercase only.
_HOMOGLYPHS: dict[str, str] = {
    "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "6": "g", "7": "t",
    "8": "b", "9": "g",
    "rn": "m",
    "vv": "w",
}


@dataclass(frozen=True)
class CharDiff:
    char: str
    role: str   # "match" | "diff" | "extra" | "missing"


@dataclass
class BrandMatch:
    brand: str
    canonical_domain: str
    input_domain: str
    similarity: float         # 0.0 – 1.0
    similarity_pct: int       # 0 – 100
    confidence: str           # "high" | "medium" | "low"
    reason: str
    diff: list[CharDiff] = field(default_factory=list)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["diff"] = [{"char": c.char, "role": c.role} for c in self.diff]
        return d


class BrandSimilarityService:
    """Look up the closest brand impersonation for a given URL."""

    SOFT_MATCH_THRESHOLD = 0.78
    HOMOGLYPH_MATCH_THRESHOLD = 0.70

    def __init__(self, brands: Iterable[tuple[str, str, tuple[str, ...]]] | None = None):
        self._brands = tuple(brands) if brands is not None else _BRANDS

    # ---------- public API ----------

    def find_match(self, url: str) -> BrandMatch | None:
        registered, host = self._registered_domain(url)
        if not registered:
            return None

        # Skip when the user is clearly on a legitimate brand domain.
        for canonical, _, aliases in self._brands:
            if registered == canonical or registered in aliases:
                return None
            if host.endswith("." + canonical) or any(host.endswith("." + a) for a in aliases):
                return None

        best: BrandMatch | None = None
        for canonical, display, aliases in self._brands:
            candidates = (canonical, *aliases)
            for cand in candidates:
                input_label = self._label(registered)
                cand_label = self._label(cand)

                # Stage 1: homoglyph collapse.
                normalized = self._normalize_homoglyphs(input_label)
                if normalized == cand_label and input_label != cand_label:
                    return self._build_match(
                        display, canonical, registered, input_label, cand_label,
                        similarity=0.99,
                        confidence="high",
                        reason=("Homoglyph substitution detected — "
                                "the domain spells the brand name using look-alike characters."),
                    )

                # Stage 1b: brand name embedded inside a longer label.
                # E.g. "google-login.net", "paypal-secure.tk", "g00gle-secure.com".
                if (
                    len(cand_label) >= 5
                    and input_label != cand_label
                    and (cand_label in input_label or cand_label in normalized)
                ):
                    candidate = self._build_match(
                        display, canonical, registered, input_label, cand_label,
                        similarity=0.92,
                        confidence="high",
                        reason=(f"Domain wraps the brand name '{cand_label}' inside a longer "
                                "label — a common impersonation pattern."),
                    )
                    if best is None or candidate.similarity > best.similarity:
                        best = candidate
                    continue

                # Stage 2: edit-distance similarity on the brand label.
                ratio = SequenceMatcher(None, input_label, cand_label).ratio()
                normalized_ratio = SequenceMatcher(None, normalized, cand_label).ratio()
                ratio = max(ratio, normalized_ratio)

                if ratio < self.HOMOGLYPH_MATCH_THRESHOLD:
                    continue

                # Skip dead-equal matches (caught by the alias check above).
                if ratio >= 0.999:
                    continue

                if ratio >= self.SOFT_MATCH_THRESHOLD or (
                    ratio >= self.HOMOGLYPH_MATCH_THRESHOLD and normalized != input_label
                ):
                    confidence = "high" if ratio >= 0.9 else (
                        "medium" if ratio >= 0.83 else "low"
                    )
                    candidate = self._build_match(
                        display, canonical, registered, input_label, cand_label,
                        similarity=ratio,
                        confidence=confidence,
                        reason=(
                            "Domain label is a near-miss for the brand "
                            f"({int(ratio * 100)}% character similarity)."
                        ),
                    )
                    if best is None or candidate.similarity > best.similarity:
                        best = candidate

        return best

    # ---------- helpers ----------

    @staticmethod
    def _registered_domain(url: str) -> tuple[str, str]:
        try:
            host = (urlparse(url).hostname or "").lower()
        except ValueError:
            host = ""
        if not host:
            return "", ""
        ext = tldextract.extract(url)
        if not ext.domain or not ext.suffix:
            return "", host
        return f"{ext.domain}.{ext.suffix}".lower(), host

    @staticmethod
    def _label(domain: str) -> str:
        """Return the registrable label without the TLD (e.g. paypal.com → paypal)."""
        return domain.split(".", 1)[0]

    @staticmethod
    def _normalize_homoglyphs(value: str) -> str:
        out = value.lower()
        # Multi-character substitutions first, then single characters.
        for src, dst in sorted(_HOMOGLYPHS.items(), key=lambda kv: -len(kv[0])):
            out = out.replace(src, dst)
        return out

    @classmethod
    def _build_match(
        cls,
        brand: str,
        canonical_domain: str,
        input_domain: str,
        input_label: str,
        canonical_label: str,
        *,
        similarity: float,
        confidence: str,
        reason: str,
    ) -> BrandMatch:
        return BrandMatch(
            brand=brand,
            canonical_domain=canonical_domain,
            input_domain=input_domain,
            similarity=round(similarity, 4),
            similarity_pct=int(round(similarity * 100)),
            confidence=confidence,
            reason=reason,
            diff=cls._char_diff(input_label, canonical_label),
        )

    @staticmethod
    def _char_diff(input_label: str, canonical_label: str) -> list[CharDiff]:
        """Per-character diff used by the UI to highlight imitation characters."""
        out: list[CharDiff] = []
        matcher = SequenceMatcher(None, input_label, canonical_label)
        for op, i1, i2, j1, j2 in matcher.get_opcodes():
            if op == "equal":
                for ch in input_label[i1:i2]:
                    out.append(CharDiff(char=ch, role="match"))
            elif op == "replace":
                for ch in input_label[i1:i2]:
                    out.append(CharDiff(char=ch, role="diff"))
            elif op == "insert":
                # Characters present in the brand but missing from the input.
                for ch in canonical_label[j1:j2]:
                    out.append(CharDiff(char=ch, role="missing"))
            elif op == "delete":
                for ch in input_label[i1:i2]:
                    out.append(CharDiff(char=ch, role="extra"))
        return out
