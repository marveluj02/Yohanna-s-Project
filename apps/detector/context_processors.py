"""Inject app-wide preferences into every template."""

from django.conf import settings

from apps.detector.models import AppPreference


def app_settings(request):
    prefs = AppPreference.load()
    return {
        "app_name": "SafeLink",
        "preferences": prefs,
        "dark_mode": prefs.dark_mode,
        "available_models": settings.SAFELINK["AVAILABLE_MODELS"],
    }
