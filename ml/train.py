"""Train the SafeLink phishing detection models.

Run from the project root::

    python -m ml.train

This produces ``ml/random_forest.pkl`` and ``ml/logistic_regression.pkl``
along with ``ml/metadata.json`` (feature names, importances, accuracy).

A synthetic but realistic dataset of safe / phishing URLs is bundled so
the project trains out-of-the-box. To swap in a real dataset, point the
``--csv`` flag at a CSV with ``url`` and ``label`` (0=safe, 1=phishing)
columns.
"""

from __future__ import annotations

import argparse
import json
import logging
import random
import string
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, f1_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from ml.feature_extractor import FEATURE_NAMES, batch_extract


log = logging.getLogger("ml.train")
logging.basicConfig(level=logging.INFO, format="[%(levelname)s] %(message)s")

MODEL_DIR = Path(__file__).resolve().parent
RANDOM_STATE = 42


SAFE_URLS: list[str] = [
    "https://www.google.com",
    "https://github.com/explore",
    "https://stackoverflow.com/questions",
    "https://en.wikipedia.org/wiki/Main_Page",
    "https://www.python.org/downloads/",
    "https://www.djangoproject.com/start/",
    "https://news.ycombinator.com",
    "https://www.cloudflare.com/learning/",
    "https://aws.amazon.com/console/",
    "https://azure.microsoft.com/en-us/",
    "https://cloud.google.com/products",
    "https://www.nytimes.com/section/technology",
    "https://www.bbc.com/news/world",
    "https://www.linkedin.com/feed/",
    "https://twitter.com/home",
    "https://www.reddit.com/r/programming/",
    "https://docs.python.org/3/library/index.html",
    "https://developer.mozilla.org/en-US/docs/Web/JavaScript",
    "https://kubernetes.io/docs/concepts/",
    "https://www.docker.com/products/docker-desktop/",
    "https://nodejs.org/en/about",
    "https://www.npmjs.com/package/react",
    "https://reactjs.org/docs/getting-started.html",
    "https://vuejs.org/guide/introduction.html",
    "https://angular.io/guide/architecture",
    "https://www.postgresql.org/docs/current/",
    "https://redis.io/docs/getting-started/",
    "https://www.mongodb.com/docs/manual/",
    "https://nginx.org/en/docs/",
    "https://www.apache.org/licenses/",
    "https://letsencrypt.org/getting-started/",
    "https://www.ietf.org/standards/rfcs/",
    "https://www.w3.org/TR/html52/",
    "https://www.openssl.org/docs/",
    "https://www.gnu.org/licenses/gpl-3.0.html",
    "https://news.bbc.co.uk/sport/football",
    "https://www.theguardian.com/technology",
    "https://www.bloomberg.com/markets",
    "https://www.economist.com/leaders",
    "https://www.nature.com/articles",
    "https://arxiv.org/list/cs.LG/recent",
    "https://scholar.google.com/scholar?q=phishing",
    "https://www.coursera.org/learn/machine-learning",
    "https://www.edx.org/learn/computer-science",
    "https://www.khanacademy.org/computing",
    "https://www.youtube.com/feed/trending",
    "https://music.apple.com/us/browse",
    "https://open.spotify.com/genre/discover",
    "https://www.netflix.com/browse",
    "https://www.amazon.com/Best-Sellers/zgbs",
    "https://www.ebay.com/deals",
    "https://www.etsy.com/featured/handmade",
    "https://shop.shopify.com/",
    "https://www.paypal.com/us/home",
    "https://stripe.com/docs/api",
    "https://www.salesforce.com/products/",
    "https://slack.com/intl/en-gb/features",
    "https://zoom.us/meetings",
    "https://www.figma.com/community",
    "https://www.notion.so/product",
    "https://www.atlassian.com/software/jira",
    "https://about.gitlab.com/features/",
    "https://bitbucket.org/product/features",
    "https://circleci.com/docs/",
    "https://www.jenkins.io/doc/",
    "https://prometheus.io/docs/introduction/overview/",
    "https://grafana.com/docs/grafana/latest/",
    "https://www.elastic.co/elasticsearch/",
    "https://www.terraform.io/docs",
    "https://helm.sh/docs/intro/quickstart/",
    "https://istio.io/latest/docs/concepts/",
    "https://www.rust-lang.org/learn",
    "https://golang.org/doc/effective_go",
    "https://kotlinlang.org/docs/home.html",
    "https://swift.org/documentation/",
    "https://www.scala-lang.org/documentation/",
    "https://elixir-lang.org/getting-started/introduction.html",
    "https://www.erlang.org/doc/getting_started/intro.html",
    "https://clojure.org/guides/getting_started",
    "https://www.haskell.org/documentation/",
    "https://www.lua.org/manual/5.4/",
    "https://www.ruby-lang.org/en/documentation/",
    "https://www.perl.org/learn.html",
    "https://www.tensorflow.org/learn",
    "https://pytorch.org/tutorials/",
    "https://scikit-learn.org/stable/user_guide.html",
    "https://numpy.org/doc/stable/",
    "https://pandas.pydata.org/docs/",
    "https://matplotlib.org/stable/users/index.html",
    "https://seaborn.pydata.org/tutorial.html",
    "https://plotly.com/python/",
    "https://jupyter.org/documentation",
    "https://www.anaconda.com/products/distribution",
    "https://docs.conda.io/en/latest/",
    "https://realpython.com/learning-paths/",
    "https://flask.palletsprojects.com/en/3.0.x/",
    "https://fastapi.tiangolo.com/tutorial/",
    "https://docs.djangoproject.com/en/5.0/topics/",
    "https://www.sqlalchemy.org/",
    "https://celery.dev/community/",
    "https://kafka.apache.org/documentation/",
    "https://hadoop.apache.org/docs/stable/",
    "https://spark.apache.org/docs/latest/",
    "https://www.influxdata.com/products/influxdb/",
]


PHISHING_PATTERNS: list[str] = [
    "http://{ip}/login.php?account=update",
    "http://secure-{brand}-login.{tld}/verify?id={rid}",
    "http://{brand}.com.{evil}.{tld}/account/confirm",
    "http://{brand}-support-{rid}.{tld}/login",
    "http://{evil}.{tld}/{brand}/secure/update.html",
    "http://login-{brand}-{rid}.{tld}//webscr?cmd=_login",
    "http://{brand}-{rid}.{tld}:8080/wallet/restore",
    "http://verify-{brand}.{tld}/auth/{rid}/confirm",
    "http://account.{brand}.security-{rid}.{tld}/signin",
    "http://{brand}-billing-update.{tld}/?token={rid}@malicious",
    "http://www.{brand}.{tld}/secure-update?email=user@{evil}.{tld}",
    "http://{brand}.com-{rid}.{tld}/login/index.html",
    "http://{ip}:{port}/{brand}/auth/verify",
    "http://urlz.{tld}/{rid}",
    "http://{brand}-confirm-{rid}.{tld}/index.php?cmd=login",
    "http://signin.{brand}.{evil}.{tld}/account/recover",
    "http://{brand}-rewards-{rid}.{tld}/free-gift",
    "http://{brand}.support.{tld}/wallet?id={rid}&user=admin",
    "http://{brand}-online-banking.{tld}//login",
    "http://{evil}-{brand}.{tld}/secure/account/login",
]

PHISH_BRANDS = ["paypal", "apple", "amazon", "microsoft", "google",
                "netflix", "facebook", "instagram", "chase", "wellsfargo",
                "ebay", "dropbox", "office365", "icloud"]
PHISH_EVIL = ["secure-update", "verify-now", "account-team", "support-desk",
              "id-check", "billing-portal", "alert-center"]
PHISH_TLDS = ["xyz", "top", "click", "link", "tk", "gq", "review", "zip", "country", "kim"]


def _random_id(n: int = 6) -> str:
    return "".join(random.choices(string.ascii_lowercase + string.digits, k=n))


def _random_ip() -> str:
    return ".".join(str(random.randint(1, 254)) for _ in range(4))


def synthesize_phishing(n: int) -> list[str]:
    rng = random.Random(RANDOM_STATE)
    out: list[str] = []
    for _ in range(n):
        pattern = rng.choice(PHISHING_PATTERNS)
        url = pattern.format(
            ip=_random_ip(),
            brand=rng.choice(PHISH_BRANDS),
            evil=rng.choice(PHISH_EVIL),
            tld=rng.choice(PHISH_TLDS),
            rid=_random_id(rng.randint(4, 10)),
            port=rng.choice([8080, 8443, 8888, 3128]),
        )
        out.append(url)
    return out


def build_dataset() -> pd.DataFrame:
    safe = list(SAFE_URLS)
    # Pad safe list with mild variations so classes stay balanced.
    rng = random.Random(RANDOM_STATE)
    extras = []
    for _ in range(120):
        u = rng.choice(SAFE_URLS)
        extras.append(u + f"/page/{rng.randint(1, 50)}")
    safe.extend(extras)

    phishing = synthesize_phishing(len(safe))

    rows = [{"url": u, "label": 0} for u in safe] + [{"url": u, "label": 1} for u in phishing]
    rng.shuffle(rows)
    return pd.DataFrame(rows)


def load_dataset(csv_path: str | None) -> pd.DataFrame:
    if csv_path:
        log.info("Loading dataset from %s", csv_path)
        df = pd.read_csv(csv_path)
        if "url" not in df or "label" not in df:
            raise ValueError("CSV must contain 'url' and 'label' columns")
        return df
    log.info("Using built-in synthetic dataset")
    return build_dataset()


def featurize(df: pd.DataFrame) -> tuple[np.ndarray, np.ndarray]:
    X = np.array(batch_extract(df["url"].tolist()), dtype=float)
    y = df["label"].astype(int).to_numpy()
    return X, y


def train_models(csv_path: str | None) -> dict:
    df = load_dataset(csv_path)
    X, y = featurize(df)
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, stratify=y, random_state=RANDOM_STATE
    )

    rf = RandomForestClassifier(
        n_estimators=200,
        max_depth=12,
        random_state=RANDOM_STATE,
        n_jobs=-1,
    )
    rf.fit(X_train, y_train)

    lr = Pipeline([
        ("scaler", StandardScaler()),
        ("clf", LogisticRegression(max_iter=1000, random_state=RANDOM_STATE)),
    ])
    lr.fit(X_train, y_train)

    metrics: dict[str, dict] = {}
    for name, model in [("random_forest", rf), ("logistic_regression", lr)]:
        preds = model.predict(X_test)
        metrics[name] = {
            "accuracy": float(accuracy_score(y_test, preds)),
            "f1": float(f1_score(y_test, preds)),
        }
        out = MODEL_DIR / f"{name}.pkl"
        joblib.dump(model, out)
        log.info("Saved %s (acc=%.3f, f1=%.3f)", out.name,
                 metrics[name]["accuracy"], metrics[name]["f1"])

    importances = dict(zip(FEATURE_NAMES, rf.feature_importances_.astype(float)))
    importances = dict(sorted(importances.items(), key=lambda kv: kv[1], reverse=True))

    metadata = {
        "feature_names": list(FEATURE_NAMES),
        "feature_importances": {k: round(v, 4) for k, v in importances.items()},
        "metrics": metrics,
        "samples": int(len(df)),
        "phishing_ratio": float(y.mean()),
        "default_model": "random_forest",
    }
    (MODEL_DIR / "metadata.json").write_text(json.dumps(metadata, indent=2))
    log.info("Wrote metadata.json")
    return metadata


def main() -> None:
    parser = argparse.ArgumentParser(description="Train SafeLink models")
    parser.add_argument("--csv", help="Optional CSV with 'url' and 'label' columns")
    args = parser.parse_args()
    train_models(args.csv)


if __name__ == "__main__":
    main()
