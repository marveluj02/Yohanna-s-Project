"""Scan history list and detail views."""

from __future__ import annotations

from django.core.paginator import Paginator
from django.http import Http404
from django.shortcuts import render
from django.views import View

from apps.detector.models import RiskLevel, ScanRecord


VALID_FILTERS = {"all"} | {c.value for c in RiskLevel}


class HistoryView(View):
    template_name = "detector/history.html"
    partial = "detector/partials/history_table.html"

    def get(self, request):
        query = (request.GET.get("q") or "").strip()
        risk = (request.GET.get("risk") or "all").strip().lower()
        if risk not in VALID_FILTERS:
            risk = "all"

        qs = ScanRecord.objects.all()
        if query:
            qs = qs.filter(url__icontains=query)
        if risk != "all":
            qs = qs.filter(risk_level=risk)

        paginator = Paginator(qs, 20)
        page_obj = paginator.get_page(request.GET.get("page"))

        ctx = {
            "page_obj": page_obj,
            "records": page_obj.object_list,
            "query": query,
            "active_filter": risk,
            "active_tab": "history",
        }

        if request.headers.get("HX-Request"):
            return render(request, self.partial, ctx)
        return render(request, self.template_name, ctx)


class HistoryDetailView(View):
    template_name = "detector/history_detail.html"

    def get(self, request, pk: int):
        try:
            record = ScanRecord.objects.get(pk=pk)
        except ScanRecord.DoesNotExist as exc:
            raise Http404("Scan record not found.") from exc
        return render(request, self.template_name, {
            "record": record,
            "active_tab": "history",
        })
