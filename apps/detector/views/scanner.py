"""URL Scanner views — the primary feature of the dashboard."""

from __future__ import annotations

import logging

from django.shortcuts import render
from django.views import View

from apps.detector.forms import URLScanForm
from apps.detector.models import AppPreference, ScanRecord
from apps.detector.services import PredictionService


log = logging.getLogger(__name__)


class ScannerView(View):
    """GET renders the scanner shell. Result is fetched via HTMX."""

    template_name = "detector/scanner.html"

    def get(self, request):
        return render(request, self.template_name, {
            "form": URLScanForm(),
            "active_tab": "scanner",
        })


class ScanResultView(View):
    """POST endpoint that runs prediction and returns an HTMX partial."""

    partial = "detector/partials/scan_result.html"
    error_partial = "detector/partials/scan_error.html"

    def post(self, request):
        form = URLScanForm(request.POST)
        if not form.is_valid():
            return render(request, self.error_partial, {
                "message": next(iter(form.errors.values()))[0],
            }, status=400)

        prefs = AppPreference.load()
        try:
            service = PredictionService(
                model_name=prefs.model_name,
                sensitivity=prefs.sensitivity,
            )
            result = service.predict(form.cleaned_data["url"])
        except FileNotFoundError as exc:
            log.warning("Model missing: %s", exc)
            return render(request, self.error_partial, {
                "message": "Model file is missing. Run `python -m ml.train` to train it.",
            }, status=503)
        except Exception:                              # noqa: BLE001
            log.exception("Prediction failed")
            return render(request, self.error_partial, {
                "message": "Something went wrong while analyzing the URL.",
            }, status=500)

        record = ScanRecord.objects.create(
            url=result.url,
            risk_level=result.risk_level,
            risk_score=result.risk_score,
            human_risk_score=result.human_risk_score,
            human_risk_level=result.human_risk_level,
            confidence=result.confidence,
            model_name=result.model_name,
            sensitivity=result.sensitivity,
            features=result.features,
            reasons=result.reasons,
            human_risk_signals=result.human_risk_signals,
            brand_match=result.brand_match,
            trust_breakdown=result.trust_breakdown,
        )
        return render(request, self.partial, {
            "result": result,
            "record": record,
        })
