"""Settings view — model selection, sensitivity, dark mode, API key."""

from __future__ import annotations

from django.contrib import messages
from django.shortcuts import redirect, render
from django.urls import reverse
from django.views import View

from apps.detector.forms import PreferencesForm
from apps.detector.models import AppPreference


class SettingsView(View):
    template_name = "detector/settings.html"

    def _initial(self, prefs: AppPreference) -> dict:
        return {
            "model_name": prefs.model_name,
            "sensitivity": prefs.sensitivity,
            "api_key": prefs.api_key,
            "dark_mode": prefs.dark_mode,
        }

    def get(self, request):
        prefs = AppPreference.load()
        form = PreferencesForm(initial=self._initial(prefs))
        return render(request, self.template_name, {
            "form": form,
            "preferences": prefs,
            "active_tab": "settings",
        })

    def post(self, request):
        prefs = AppPreference.load()
        form = PreferencesForm(request.POST)
        if not form.is_valid():
            return render(request, self.template_name, {
                "form": form,
                "preferences": prefs,
                "active_tab": "settings",
            }, status=400)

        data = form.cleaned_data
        prefs.model_name = data["model_name"]
        prefs.sensitivity = data["sensitivity"]
        prefs.api_key = data["api_key"]
        prefs.dark_mode = bool(data["dark_mode"])
        prefs.save()

        messages.success(request, "Preferences saved.")
        return redirect(reverse("detector:settings"))
