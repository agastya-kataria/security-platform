#!/usr/bin/env python3
"""
Real-time phishing detection API — backs the browser extension and can be called
directly for email metadata scoring.

Endpoints:
    POST /predict/url    {"url": "http://paypa1-secure.com/login"}
    POST /predict/email  {"sender_domain": "...", "num_urgency_words": 2, ...}
    GET  /health

Run:
    pip install flask joblib pandas scikit-learn --break-system-packages
    python3 api/app.py
"""
import sys
import os
sys.path.append(os.path.join(os.path.dirname(__file__), ".."))

import re
import joblib
import pandas as pd
from urllib.parse import urlparse
from flask import Flask, request, jsonify
from features import extract as extract_lexical

app = Flask(__name__)

BASE = os.path.join(os.path.dirname(__file__), "..", "model")
url_bundle = joblib.load(os.path.join(BASE, "url_model.joblib"))
email_bundle = joblib.load(os.path.join(BASE, "email_model.joblib"))

TINY_URL_SHORTENERS = ["bit.ly", "tinyurl", "goo.gl", "t.co", "ow.ly"]

def url_to_base_features(url: str) -> dict:
    """Derive the same 17 base signals the training data used, directly from a raw URL,
    so the API can score URLs it has never seen (not just domains already in the CSV)."""
    parsed = urlparse(url if "://" in url else "http://" + url)
    domain = parsed.netloc or parsed.path.split("/")[0]
    domain = domain.lower()
    if domain.startswith("www."):
        domain = domain[4:]   # training data's Domain column never includes a www. prefix
    path = parsed.path or ""
    return {
        "Have_IP": 1 if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", domain) else 0,
        "https_Domain": 1 if "https" in domain else 0,
        "TinyURL": 1 if any(s in domain for s in TINY_URL_SHORTENERS) else 0,
        "Prefix/Suffix": 1 if "-" in domain else 0,
    }, domain

@app.route("/health")
def health():
    return jsonify({"status": "ok"})

@app.route("/predict/url", methods=["POST"])
def predict_url():
    body = request.get_json(force=True)
    url = body.get("url", "")
    if not url:
        return jsonify({"error": "missing 'url'"}), 400

    base_feats, domain = url_to_base_features(url)
    lex_feats = extract_lexical(domain)
    row = {**base_feats, **lex_feats}
    X = pd.DataFrame([row])[url_bundle["features"]]

    proba = url_bundle["model"].predict_proba(X)[0][1]
    pred = int(proba >= 0.5)
    return jsonify({
        "url": url,
        "prediction": "phishing" if pred else "legitimate",
        "phishing_probability": round(float(proba), 4),
    })

@app.route("/predict/email", methods=["POST"])
def predict_email():
    body = request.get_json(force=True)
    row = pd.DataFrame([body])
    row = pd.get_dummies(row, columns=["sender_domain"])
    row = row.reindex(columns=email_bundle["features"], fill_value=0)

    proba = email_bundle["model"].predict_proba(row)[0][1]
    pred = int(proba >= 0.5)
    return jsonify({
        "prediction": "phishing" if pred else "legitimate",
        "phishing_probability": round(float(proba), 4),
    })

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5001, debug=True)
