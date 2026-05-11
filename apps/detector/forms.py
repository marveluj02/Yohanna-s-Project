from django import forms
from django.conf import settings


class URLScanForm(forms.Form):
    url = forms.CharField(
        max_length=2048,
        widget=forms.TextInput(attrs={
            "placeholder": "https://example.com/login",
            "autocomplete": "off",
            "autocorrect": "off",
            "spellcheck": "false",
        }),
    )

    def clean_url(self) -> str:
        value = (self.cleaned_data.get("url") or "").strip()
        if not value:
            raise forms.ValidationError("Please enter a URL.")
        if " " in value:
            raise forms.ValidationError("URLs cannot contain spaces.")
        return value


class PreferencesForm(forms.Form):
    model_name = forms.ChoiceField(label="Model")
    sensitivity = forms.ChoiceField(
        label="Detection sensitivity",
        choices=[("low", "Low"), ("medium", "Medium"), ("high", "High")],
    )
    api_key = forms.CharField(label="API key", required=False, max_length=128,
                              widget=forms.TextInput(attrs={"placeholder": "Optional"}))
    dark_mode = forms.BooleanField(required=False, label="Dark mode")

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["model_name"].choices = list(settings.SAFELINK["AVAILABLE_MODELS"].items())
