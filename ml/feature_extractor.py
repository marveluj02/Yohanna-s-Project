"""URL feature extraction for the SafeLink phishing detector.

Each feature has both a numeric column (used by the model) and a
human-readable label (surfaced in the UI under "Key reasons").
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Iterable
from urllib.parse import urlparse

import tldextract


SUSPICIOUS_KEYWORDS = (
    "login", "secure", "account", "update", "verify", "bank",
    "confirm", "signin", "wallet", "password", "ebay", "paypal",
    "free", "bonus", "gift", "support", "auth", "webscr",
)

SHORTENERS = (
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd",
    "buff.ly", "rebrand.ly", "shorturl.at", "rb.gy", "cutt.ly",
)

SUSPICIOUS_TLDS = (
    "zip", "review", "country", "kim", "cricket", "science",
    "work", "party", "gq", "link", "click", "top", "xyz", "tk",
)


FEATURE_NAMES: tuple[str, ...] = (
    "url_length",
    "hostname_length",
    "path_length",
    "num_dots",
    "num_hyphens",
    "num_at",
    "num_question_marks",
    "num_equals",
    "num_digits",
    "num_subdomains",
    "has_ip",
    "uses_https",
    "uses_shortener",
    "has_suspicious_tld",
    "has_suspicious_keyword",
    "has_port",
    "has_double_slash_in_path",
    "digit_letter_ratio",
)


FEATURE_DESCRIPTIONS: dict[str, str] = {
    "url_length": "Total URL length",
    "hostname_length": "Hostname length",
    "path_length": "Path length",
    "num_dots": "Number of dots",
    "num_hyphens": "Number of hyphens",
    "num_at": "Presence of '@' symbol",
    "num_question_marks": "Number of '?' parameters",
    "num_equals": "Number of '=' parameters",
    "num_digits": "Digit count in URL",
    "num_subdomains": "Number of subdomains",
    "has_ip": "Hostname is a raw IP address",
    "uses_https": "HTTPS usage",
    "uses_shortener": "Known URL shortener",
    "has_suspicious_tld": "Suspicious top-level domain",
    "has_suspicious_keyword": "Suspicious keyword in URL",
    "has_port": "Non-standard port specified",
    "has_double_slash_in_path": "Double slashes in path",
    "digit_letter_ratio": "Digit-to-letter ratio",
}


@dataclass(frozen=True)
class Reason:
    """A human-readable explanation of why a feature flagged a URL."""

    label: str
    severity: str  # "high" | "medium" | "low"
    detail: str


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _digit_letter_ratio(url: str) -> float:
    digits = sum(c.isdigit() for c in url)
    letters = sum(c.isalpha() for c in url)
    return digits / letters if letters else 0.0


def normalize(url: str) -> str:
    """Return a URL with a scheme, accepting bare hostnames."""
    url = (url or "").strip()
    if not url:
        return url
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+\-.]*://", url):
        url = "http://" + url
    return url


def extract(url: str) -> dict[str, float]:
    """Extract the numeric feature dict consumed by the model."""
    url = normalize(url)
    parsed = urlparse(url)
    host = parsed.hostname or ""
    path = parsed.path or ""
    extracted = tldextract.extract(url)
    tld = (extracted.suffix or "").lower()
    subdomain = extracted.subdomain or ""

    features = {
        "url_length": float(len(url)),
        "hostname_length": float(len(host)),
        "path_length": float(len(path)),
        "num_dots": float(url.count(".")),
        "num_hyphens": float(url.count("-")),
        "num_at": float(url.count("@")),
        "num_question_marks": float(url.count("?")),
        "num_equals": float(url.count("=")),
        "num_digits": float(sum(c.isdigit() for c in url)),
        "num_subdomains": float(len([s for s in subdomain.split(".") if s])),
        "has_ip": 1.0 if _is_ip(host) else 0.0,
        "uses_https": 1.0 if parsed.scheme == "https" else 0.0,
        "uses_shortener": 1.0 if host.lower() in SHORTENERS else 0.0,
        "has_suspicious_tld": 1.0 if tld in SUSPICIOUS_TLDS else 0.0,
        "has_suspicious_keyword": 1.0 if any(k in url.lower() for k in SUSPICIOUS_KEYWORDS) else 0.0,
        "has_port": 1.0 if parsed.port else 0.0,
        "has_double_slash_in_path": 1.0 if "//" in path else 0.0,
        "digit_letter_ratio": round(_digit_letter_ratio(url), 4),
    }
    return features


def to_vector(features: dict[str, float]) -> list[float]:
    """Project a feature dict into the model's column order."""
    return [float(features[name]) for name in FEATURE_NAMES]


def explain(url: str, features: dict[str, float]) -> list[Reason]:
    """Generate human-readable reasons for the prediction."""
    reasons: list[Reason] = []

    if features["has_ip"]:
        reasons.append(Reason(
            label="Raw IP address used as hostname",
            severity="high",
            detail="Legitimate sites almost never expose a raw IP in the URL.",
        ))

    if not features["uses_https"]:
        reasons.append(Reason(
            label="No HTTPS",
            severity="medium",
            detail="The URL is served over plain HTTP without transport encryption.",
        ))

    if features["uses_shortener"]:
        reasons.append(Reason(
            label="URL shortener detected",
            severity="medium",
            detail="Shorteners can mask the real destination of a link.",
        ))

    if features["has_suspicious_tld"]:
        reasons.append(Reason(
            label="Suspicious top-level domain",
            severity="medium",
            detail="The TLD is frequently abused in phishing campaigns.",
        ))

    if features["has_suspicious_keyword"]:
        reasons.append(Reason(
            label="Suspicious keyword in URL",
            severity="medium",
            detail="Words like 'login', 'verify', or 'secure' often appear in phishing links.",
        ))

    if features["num_at"]:
        reasons.append(Reason(
            label="'@' symbol present",
            severity="high",
            detail="The '@' character can hide the true destination from inattentive users.",
        ))

    if features["url_length"] >= 75:
        reasons.append(Reason(
            label="Unusually long URL",
            severity="low",
            detail=f"The URL is {int(features['url_length'])} characters long.",
        ))

    if features["num_subdomains"] >= 3:
        reasons.append(Reason(
            label="Many subdomains",
            severity="low",
            detail="Deep subdomain chains are common in lookalike domains.",
        ))

    if features["has_double_slash_in_path"]:
        reasons.append(Reason(
            label="Double slashes inside path",
            severity="low",
            detail="Often used to redirect through an intermediate URL.",
        ))

    if features["has_port"]:
        reasons.append(Reason(
            label="Non-standard port specified",
            severity="low",
            detail="Most legitimate web traffic does not specify ports.",
        ))

    if not reasons:
        reasons.append(Reason(
            label="No risk signals detected",
            severity="low",
            detail="None of the configured heuristics flagged this URL.",
        ))

    return reasons


def batch_extract(urls: Iterable[str]) -> list[list[float]]:
    return [to_vector(extract(u)) for u in urls]
