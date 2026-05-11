from django import template
from django.conf import settings
from django.utils.safestring import mark_safe


register = template.Library()


RISK_BADGE_CLASSES = {
    "safe": "badge badge--safe",
    "suspicious": "badge badge--warn",
    "phishing": "badge badge--danger",
}

SEVERITY_CLASSES = {
    "high": "text-red-600",
    "medium": "text-amber-600",
    "low": "text-ink-500",
}

RISK_LABELS = {
    "safe": "Safe",
    "suspicious": "Suspicious",
    "phishing": "Phishing",
}


@register.filter
def model_label(value: str) -> str:
    return settings.SAFELINK["AVAILABLE_MODELS"].get(value, value)


@register.filter
def risk_badge_class(value: str) -> str:
    return RISK_BADGE_CLASSES.get(value, "badge")


@register.filter
def risk_label(value: str) -> str:
    return RISK_LABELS.get(value, value.title())


@register.filter
def severity_class(value: str) -> str:
    return SEVERITY_CLASSES.get(value, "text-ink-500")


@register.filter
def humanize_feature(value: str) -> str:
    return value.replace("_", " ").capitalize()


@register.filter
def percent(value, decimals: int = 1) -> str:
    try:
        return f"{float(value):.{decimals}f}%"
    except (TypeError, ValueError):
        return "—"


@register.simple_tag
def risk_color_token(level: str) -> str:
    """Hex tokens used by Chart.js where Tailwind classes don't apply."""
    return {
        "safe": "#10b981",
        "suspicious": "#f59e0b",
        "phishing": "#ef4444",
    }.get(level, "#94a3b8")


@register.simple_tag
def query_replace(request, **kwargs):
    """Build a query string copying current params and overriding the given keys."""
    params = request.GET.copy()
    for key, value in kwargs.items():
        if value is None or value == "":
            params.pop(key, None)
        else:
            params[key] = value
    return mark_safe(params.urlencode())


@register.filter
def risk_icon(value: str) -> str:
    """Heroicon name for a given risk level."""
    return {
        "safe": "check-circle",
        "suspicious": "exclamation-triangle",
        "phishing": "x-circle",
    }.get(value, "info")


@register.filter
def severity_dot_class(value: str) -> str:
    return {
        "high": "dot dot--high",
        "medium": "dot dot--medium",
        "low": "dot dot--low",
    }.get(value, "dot")


@register.filter
def round1(value) -> str:
    try:
        return f"{float(value):.1f}"
    except (TypeError, ValueError):
        return "0.0"


@register.filter
def progress_color(value: str) -> str:
    return {
        "safe": "bg-emerald-500",
        "suspicious": "bg-amber-500",
        "phishing": "bg-rose-500",
    }.get(value, "bg-accent-500")


@register.filter
def trust_icon(value: str) -> str:
    """Heroicon name per trust-breakdown category."""
    return {
        "domain": "globe",
        "structure": "link",
        "ssl": "lock",
        "keywords": "fingerprint",
    }.get(value, "info")


@register.filter
def status_label(value: str) -> str:
    return {
        "good": "Good",
        "suspicious": "Suspicious",
        "dangerous": "Dangerous",
    }.get(value, value.title())


@register.filter
def dict_get(mapping, key):
    if not mapping:
        return None
    try:
        return mapping.get(key)
    except AttributeError:
        return None


@register.filter
def filter_options(_active):
    return [
        ("all", "All"),
        ("safe", "Safe"),
        ("suspicious", "Suspicious"),
        ("phishing", "Phishing"),
    ]
