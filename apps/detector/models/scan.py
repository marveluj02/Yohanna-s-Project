from django.db import models


class RiskLevel(models.TextChoices):
    SAFE = "safe", "Safe"
    SUSPICIOUS = "suspicious", "Suspicious"
    PHISHING = "phishing", "Phishing"


class ScanRecord(models.Model):
    """A single URL scan, persisted for analytics and history."""

    url = models.TextField()
    risk_level = models.CharField(max_length=16, choices=RiskLevel.choices)
    risk_score = models.PositiveSmallIntegerField()        # 0–100  (technical / ML)
    human_risk_score = models.PositiveSmallIntegerField(default=0)   # 0–100
    human_risk_level = models.CharField(max_length=16, default="low")
    confidence = models.FloatField()                       # 0.0–1.0
    model_name = models.CharField(max_length=64)
    sensitivity = models.CharField(max_length=8, default="medium")
    features = models.JSONField(default=dict)
    reasons = models.JSONField(default=list)
    human_risk_signals = models.JSONField(default=list)
    brand_match = models.JSONField(null=True, blank=True)
    trust_breakdown = models.JSONField(default=dict)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]
        indexes = [
            models.Index(fields=["-created_at"]),
            models.Index(fields=["risk_level"]),
        ]

    def __str__(self) -> str:
        return f"{self.risk_level}: {self.url[:60]}"

    @property
    def is_phishing(self) -> bool:
        return self.risk_level == RiskLevel.PHISHING

    @property
    def is_safe(self) -> bool:
        return self.risk_level == RiskLevel.SAFE


class AppPreference(models.Model):
    """Singleton row holding user-configurable settings (model, sensitivity)."""

    SINGLETON_ID = 1

    id = models.PositiveIntegerField(primary_key=True, default=SINGLETON_ID, editable=False)
    model_name = models.CharField(max_length=64, default="random_forest")
    sensitivity = models.CharField(max_length=8, default="medium")
    api_key = models.CharField(max_length=128, blank=True, default="")
    dark_mode = models.BooleanField(default=False)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = "App preference"
        verbose_name_plural = "App preferences"

    def __str__(self) -> str:
        return f"Preferences (model={self.model_name}, sensitivity={self.sensitivity})"

    def save(self, *args, **kwargs):
        self.id = self.SINGLETON_ID
        super().save(*args, **kwargs)

    @classmethod
    def load(cls) -> "AppPreference":
        obj, _ = cls.objects.get_or_create(id=cls.SINGLETON_ID)
        return obj
