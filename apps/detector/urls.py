from django.urls import path

from apps.detector import views


app_name = "detector"


urlpatterns = [
    path("", views.ScannerView.as_view(), name="scanner"),
    path("scan/", views.ScanResultView.as_view(), name="scan"),

    path("analytics/", views.AnalyticsView.as_view(), name="analytics"),

    path("history/", views.HistoryView.as_view(), name="history"),
    path("history/<int:pk>/", views.HistoryDetailView.as_view(), name="history_detail"),

    path("insights/", views.InsightsView.as_view(), name="insights"),

    path("settings/", views.SettingsView.as_view(), name="settings"),
]
