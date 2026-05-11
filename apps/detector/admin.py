from django.contrib import admin

from apps.detector.models import AppPreference, ScanRecord


@admin.register(ScanRecord)
class ScanRecordAdmin(admin.ModelAdmin):
    list_display = ("url", "risk_level", "risk_score", "confidence", "model_name", "created_at")
    list_filter = ("risk_level", "model_name", "sensitivity")
    search_fields = ("url",)
    readonly_fields = ("created_at",)
    ordering = ("-created_at",)


@admin.register(AppPreference)
class AppPreferenceAdmin(admin.ModelAdmin):
    list_display = ("model_name", "sensitivity", "dark_mode", "updated_at")
