import json

import joblib
import pandas as pd
import pytest
from conftest import load_module
from features import canonical_url, email_features, parse_url, url_features
from sklearn.dummy import DummyClassifier

api = load_module("phishing_api", "2-phishing-ml/api/app.py")
training = load_module("phishing_training", "2-phishing-ml/train_model.py")
EMAIL = {
    "sender": "Example <sender@example.test>",
    "recipients": ["reader@example.test"],
    "subject": "Review account",
    "body": "Please review https://other.test/login",
}


@pytest.fixture
def client(tmp_path):
    for kind, features in [
        ("url", url_features(canonical_url("https://example.test"))),
        ("email", email_features(EMAIL)),
    ]:
        x = pd.DataFrame([features, features])
        model = DummyClassifier(strategy="prior").fit(x, [0, 1])
        joblib.dump(
            {
                "kind": kind,
                "schema_version": 2,
                "model_version": "test",
                "model": model,
                "features": list(x.columns),
            },
            tmp_path / f"{kind}_model.joblib",
        )
    return api.create_app({"TESTING": True, "MODEL_DIR": str(tmp_path)}).test_client()


def test_api_shared_extraction_and_readiness(client, tmp_path):
    assert client.get("/health").status_code == 200
    for url in [
        "https://EXAMPLE.test:443/a?x=1",
        "http://user@127.0.0.1:80/",
        "https://bücher.example/",
    ]:
        response = client.post("/predict/url", json={"url": url})
        assert response.status_code == 200
        assert response.json["phishing_probability"] == 0.5
        assert (
            list(url_features(canonical_url(url)))
            == client.application.extensions["models"]["url"]["features"]
        )
    assert client.post("/predict/email", json=EMAIL).status_code == 200
    missing = api.create_app(
        {"TESTING": True, "MODEL_DIR": str(tmp_path / "missing")}
    ).test_client()
    assert missing.get("/health").status_code == 503
    assert missing.post("/predict/url", json={"url": "https://example.test"}).status_code == 503


@pytest.mark.parametrize(
    "payload",
    [
        [],
        None,
        {},
        {"url": 123},
        {"url": "javascript:alert(1)"},
        {"url": "file:///etc/passwd"},
        {"url": "https://example.test:wrong"},
        {"url": "bad url"},
    ],
)
def test_bad_urls_return_json_4xx(client, payload):
    response = client.post(
        "/predict/url", data=json.dumps(payload), content_type="application/json"
    )
    assert 400 <= response.status_code < 500
    assert "error" in response.json


def test_bad_email_and_body_limits(client):
    assert client.post("/predict/email", json={}).status_code == 400
    assert client.post("/predict/email", json={**EMAIL, "spf_pass": 1}).status_code == 400
    assert client.post("/predict/email", json={**EMAIL, "recipients": "someone"}).status_code == 400
    assert client.post("/predict/url", data="{", content_type="application/json").status_code == 400
    assert client.post("/predict/url", data="{}", content_type="text/plain").status_code == 415
    assert client.post("/predict/email", json={**EMAIL, "body": "x" * 1_100_001}).status_code == 413


def test_host_parsing_and_identity_free_features():
    assert parse_url("https://user:pass@sub.example.com:8443/")[1] == "sub.example.com"
    features = email_features(EMAIL)
    assert features["sender_link_mismatch"] == 1
    assert not any("example.test" in str(v) for v in features.values())
    assert "spf_pass" not in features and "dkim_pass" not in features


def test_grouped_splits_and_conflicting_duplicates():
    rows = [
        {"group": f"domain-{i // 2}.test", "label": i % 2, "fingerprint": str(i), "features": {}}
        for i in range(100)
    ]
    clean, counts = training.deduplicate([*rows, rows[0], {**rows[1], "label": 0}])
    assert counts == {"conflicting_rows_removed": 2, "duplicate_rows_removed": 1}
    splits = training.split_domains(clean)
    groups = [set(clean.iloc[idx].group) for idx in splits.values()]
    assert not groups[0] & groups[1] and not groups[0] & groups[2] and not groups[1] & groups[2]


def test_training_rejects_modified_corpus(tmp_path):
    import hashlib
    import zipfile

    csv_name = "PhiUSIIL_Phishing_URL_Dataset.csv"
    original = b"URL,label\nhttps://example.test,1\n"
    with zipfile.ZipFile(tmp_path / "phiusiil.zip", "w") as archive:
        archive.writestr(csv_name, original)
    lock = {
        "phiusiil.zip": {
            "sha256": hashlib.sha256((tmp_path / "phiusiil.zip").read_bytes()).hexdigest()
        }
    }
    (tmp_path / csv_name).write_bytes(original)
    training.verify_sources(tmp_path, lock)
    (tmp_path / csv_name).write_bytes(b"tampered")
    with pytest.raises(ValueError, match="differs"):
        training.verify_sources(tmp_path, lock)
