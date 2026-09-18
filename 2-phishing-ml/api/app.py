"""Local prediction service; model artifacts must be built by this repository."""

import os
import sys
from pathlib import Path

import joblib
import pandas as pd
from flask import Flask, jsonify, request
from werkzeug.exceptions import HTTPException

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from features import canonical_url, email_features, url_features


def create_app(config=None):
    app = Flask(__name__)
    app.config.update(
        MODEL_DIR=os.environ.get(
            "MODEL_DIR", str(Path(__file__).resolve().parents[2] / "artifacts/models")
        ),
        MAX_CONTENT_LENGTH=1_100_000,
    )
    app.config.update(config or {})
    bundles = {}
    for kind in ("url", "email"):
        path = Path(app.config["MODEL_DIR"]) / f"{kind}_model.joblib"
        if path.exists():
            bundle = joblib.load(path)
            if bundle.get("schema_version") == 2 and bundle.get("kind") == kind:
                bundles[kind] = bundle
            else:
                app.logger.error("Incompatible %s model; retrain with this release", kind)
    app.extensions["models"] = bundles

    @app.errorhandler(HTTPException)
    def http_error(exc):
        return jsonify(error=exc.description), exc.code

    @app.get("/health")
    def health():
        ready = len(bundles) == 2
        return jsonify(
            status="ready" if ready else "models_missing",
            models={
                kind: {
                    "ready": kind in bundles,
                    "version": bundles.get(kind, {}).get("model_version"),
                }
                for kind in ("url", "email")
            },
        ), 200 if ready else 503

    def predict(kind, extractor):
        body = request.get_json()
        if not isinstance(body, dict):
            return jsonify(error="request must be a JSON object"), 400
        try:
            features = extractor(body)
        except (ValueError, TypeError, UnicodeError) as exc:
            return jsonify(error=str(exc)), 400
        if kind not in bundles:
            return jsonify(
                error=f"{kind} model unavailable; train models and restart the service"
            ), 503
        bundle = bundles[kind]
        x = pd.DataFrame([features], columns=bundle["features"])
        probability = float(
            bundle["model"].predict_proba(x)[0][list(bundle["model"].classes_).index(1)]
        )
        result = {
            "prediction": "phishing" if probability >= 0.5 else "legitimate",
            "phishing_probability": round(probability, 6),
            "model_version": bundle["model_version"],
        }
        if kind == "url":
            result["url"] = body["url"]
        return jsonify(result)

    @app.post("/predict/url")
    def predict_url():
        return predict("url", lambda body: url_features(canonical_url(body.get("url"))))

    @app.post("/predict/email")
    def predict_email():
        return predict("email", email_features)

    return app


if __name__ == "__main__":
    create_app().run(host="127.0.0.1", port=5001)
