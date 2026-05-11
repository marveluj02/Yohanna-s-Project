"""Model Insights view — feature importance and how the model works."""

from __future__ import annotations

import json

from django.shortcuts import render
from django.views import View

from apps.detector.services import InsightsService


class InsightsView(View):
    template_name = "detector/insights.html"

    def get(self, request):
        report = InsightsService().report()
        chart_data = [
            {"label": fi.label, "name": fi.name, "value": fi.importance}
            for fi in report.feature_importances
        ]
        return render(request, self.template_name, {
            "report": report,
            "chart_data_json": json.dumps(chart_data),
            "active_tab": "insights",
        })
