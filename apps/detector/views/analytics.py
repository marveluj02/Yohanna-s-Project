"""Analytics dashboard view."""

from __future__ import annotations

import json

from django.shortcuts import render
from django.views import View

from apps.detector.services import AnalyticsService


class AnalyticsView(View):
    template_name = "detector/analytics.html"

    def get(self, request):
        snapshot = AnalyticsService().snapshot(days=14)
        return render(request, self.template_name, {
            "snapshot": snapshot,
            "timeseries_json": json.dumps(snapshot.timeseries),
            "distribution_json": json.dumps(snapshot.distribution),
            "active_tab": "analytics",
        })
