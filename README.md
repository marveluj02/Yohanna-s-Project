# SafeLink — Phishing URL Detection System

A clean, production-style Django web application that classifies URLs as
**safe**, **suspicious**, or **phishing** using a scikit-learn classifier
trained on URL-structural features. Built with Django + Tailwind + HTMX +
Chart.js, no front-end build step required.

## Features

- **URL Scanner** — paste a URL, get a risk score (0–100), confidence,
  and feature-level reasons. Runs over HTMX for snappy, no-reload feedback.
- **Analytics** — KPI cards plus a 14-day time series and risk-distribution
  doughnut, rendered with Chart.js.
- **Scan History** — searchable, filterable list of every scan, paginated,
  click-through to a detailed report.
- **Model Insights** — feature importance bar chart, top-features list,
  training metrics, and a plain-English explanation of how the model works.
- **Settings** — model selector (Random Forest / Logistic Regression),
  detection sensitivity (low / medium / high), dark mode, API-key placeholder.

## Stack

- **Django 5.x** with class-based views and a clean service-layer split
- **scikit-learn** with two models shipped (Random Forest, Logistic Regression)
- **Tailwind CSS** (Play CDN) for utility styling, plus a small custom
  component layer in `static/css/app.css`
- **HTMX** for partial swaps (scanner result, history filters)
- **Chart.js** for visualizations
- **Heroicons** (inlined SVG) — no emojis anywhere in the UI
- **SQLite** by default; PostgreSQL switch is documented in `core/settings.py`

## Project layout

```
SafeLink/
├── core/                       # Django project (settings, urls, wsgi)
├── apps/
│   └── detector/
│       ├── views/              # Thin class-based views
│       ├── services/           # Prediction, analytics, insights services
│       ├── models/             # ScanRecord, AppPreference
│       ├── templatetags/       # detector_extras (filters, badges)
│       ├── forms.py
│       ├── urls.py
│       ├── admin.py
│       └── context_processors.py
├── ml/
│   ├── feature_extractor.py    # Pure-Python URL → feature vector
│   ├── train.py                # Trains both models, writes metadata.json
│   ├── random_forest.pkl       # Generated
│   ├── logistic_regression.pkl # Generated
│   └── metadata.json           # Generated
├── templates/
│   ├── base.html
│   └── detector/
│       ├── scanner.html
│       ├── analytics.html
│       ├── history.html
│       ├── history_detail.html
│       ├── insights.html
│       ├── settings.html
│       └── partials/           # sidebar, topbar, icon, scan_*, history_table
├── static/
│   └── css/app.css
├── requirements.txt
└── manage.py
```

## Setup

### 1. Clone and create a virtualenv

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 2. Train the model

A built-in synthetic dataset of safe / phishing URLs is included so the
project trains out of the box:

```bash
python -m ml.train
```

This writes `ml/random_forest.pkl`, `ml/logistic_regression.pkl`, and
`ml/metadata.json` (feature names, importances, accuracy, F1).

To use a real dataset, pass a CSV with `url` and `label` (0=safe, 1=phishing) columns:

```bash
python -m ml.train --csv path/to/dataset.csv
```

### 3. Apply migrations and run the server

```bash
python manage.py migrate
python manage.py runserver
```

Open <http://127.0.0.1:8000/>.

### 4. (Optional) Create an admin user

```bash
python manage.py createsuperuser
```

The admin is mounted at `/admin/` and lets you browse `ScanRecord` rows and
adjust `AppPreference`.

## Architecture notes

- **Thin views, thick services.** Every view in `apps/detector/views/` is a
  small class-based view. All logic lives in `apps/detector/services/`:
  - `PredictionService` — loads models lazily, classifies a URL, returns a
    structured `PredictionResult` with risk level, score, confidence, and
    reasons.
  - `AnalyticsService` — builds a 14-day timeseries and the verdict
    distribution from the database.
  - `InsightsService` — surfaces `metadata.json` (importances + metrics).

- **Feature extraction is pure.** `ml/feature_extractor.py` has no Django
  dependency, so the same code runs in training and at inference time. The
  feature columns are declared in `FEATURE_NAMES` and stay in lockstep
  between training and serving.

- **Sensitivity** is just a threshold map. The model always returns a
  phishing probability; the `low / medium / high` setting in `core/settings.py`
  controls which probability triggers each verdict.

- **No build step.** Tailwind is pulled via the Play CDN and Heroicons are
  inlined SVG. The custom CSS in `static/css/app.css` adds named
  components (`.card`, `.badge`, `.btn`, `.nav-item`, `.toggle-switch`)
  for readability.

## Switching to PostgreSQL

In `core/settings.py`, replace the `DATABASES["default"]` block with the
PostgreSQL stanza commented out below it, then `pip install psycopg[binary]`
and re-run migrations.

## Manual smoke test

After setup, try these in the URL Scanner:

| URL                                                         | Expected verdict |
| ----------------------------------------------------------- | ---------------- |
| `https://www.python.org/downloads/`                         | Safe             |
| `https://github.com/explore`                                | Safe             |
| `http://192.168.1.1/login.php?account=verify-paypal`        | Phishing         |
| `http://secure-paypal-login.tk/verify?id=abc123`            | Phishing         |

## License

MIT.
