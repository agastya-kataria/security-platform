"""Train reproducible lexical classifiers with domain-disjoint evaluation."""

import argparse
import hashlib
import json
import re
import zipfile
from datetime import datetime, timezone
from email.utils import getaddresses, parseaddr
from pathlib import Path

import joblib
import pandas as pd
import sklearn
from features import (
    canonical_url,
    domain_group,
    email_features,
    parse_url,
    url_features,
    validate_email,
)
from sklearn.dummy import DummyClassifier
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import GroupShuffleSplit

ROOT = Path(__file__).resolve().parents[1]


def verify_sources(data, source_lock):
    for name, expected in source_lock.items():
        if hashlib.sha256((data / name).read_bytes()).hexdigest() != expected["sha256"]:
            raise ValueError(f"{name}: checksum mismatch")
    with zipfile.ZipFile(data / "phiusiil.zip") as archive:
        names = [
            name
            for name in archive.namelist()
            if name.endswith("PhiUSIIL_Phishing_URL_Dataset.csv")
        ]
        if len(names) != 1:
            raise ValueError("Unexpected UCI archive contents")
        original = archive.read(names[0])
    if (
        hashlib.sha256(original).digest()
        != hashlib.sha256((data / "PhiUSIIL_Phishing_URL_Dataset.csv").read_bytes()).digest()
    ):
        raise ValueError("Extracted URL corpus differs from the locked archive")


def deduplicate(rows):
    """Drop conflicting labels, then exact normalized duplicates before splitting."""
    frame = pd.DataFrame(rows)
    conflicts = frame.groupby("fingerprint").label.nunique()
    conflicted = set(conflicts[conflicts > 1].index)
    cleaned = frame[~frame.fingerprint.isin(conflicted)]
    before = len(cleaned)
    cleaned = cleaned.drop_duplicates("fingerprint").reset_index(drop=True)
    return cleaned, {
        "conflicting_rows_removed": len(frame) - before,
        "duplicate_rows_removed": before - len(cleaned),
    }


def url_rows(data):
    frame = pd.read_csv(data / "PhiUSIIL_Phishing_URL_Dataset.csv", keep_default_na=False)
    rows = []
    rejected = 0
    for item in frame[["URL", "label"]].to_dict("records"):
        try:
            canonical = canonical_url(item["URL"])
            rows.append(
                {
                    "label": 1 - int(item["label"]),
                    "group": domain_group(parse_url(canonical)[1]),
                    "fingerprint": hashlib.sha256(canonical.encode()).hexdigest(),
                    "features": url_features(canonical),
                }
            )
        except (ValueError, UnicodeError):
            rejected += 1
    clean, counts = deduplicate(rows)
    return clean, {"source_rows": len(frame), "invalid_rows_removed": rejected, **counts}


def email_rows(data):
    rows = []
    counts = {"source_rows": 0, "non_ham_spamassassin_rows_excluded": 0, "invalid_rows_removed": 0}
    for filename in ("Nazario.csv", "SpamAssasin.csv"):
        frame = pd.read_csv(data / filename, keep_default_na=False)
        counts["source_rows"] += len(frame)
        if filename == "SpamAssasin.csv":
            counts["non_ham_spamassassin_rows_excluded"] = int((frame.label != 0).sum())
            frame = frame[frame.label == 0]
        for item in frame.to_dict("records"):
            body = {
                "sender": item["sender"],
                "recipients": [a for _, a in getaddresses([item["receiver"]]) if a],
                "subject": item["subject"],
                "body": item["body"],
            }
            try:
                validate_email(body)
                if not body["body"].strip():
                    raise ValueError("empty body")
                address = parseaddr(body["sender"])[1]
                # Identity and source-file names never become model features.
                normalized = (
                    re.sub(r"\s+", " ", body["subject"] + "\n" + body["body"]).strip().lower()
                )
                rows.append(
                    {
                        "label": int(filename == "Nazario.csv"),
                        "group": domain_group(address.rsplit("@", 1)[1]),
                        "fingerprint": hashlib.sha256(normalized.encode()).hexdigest(),
                        "features": email_features(body),
                    }
                )
            except (ValueError, UnicodeError):
                counts["invalid_rows_removed"] += 1
    clean, removed = deduplicate(rows)
    return clean, {**counts, **removed}


def split_domains(frame):
    first = GroupShuffleSplit(n_splits=1, test_size=0.2, random_state=42)
    remaining, test = next(first.split(frame, frame.label, frame.group))
    second = GroupShuffleSplit(n_splits=1, test_size=0.25, random_state=43)
    train_rel, validation_rel = next(
        second.split(frame.iloc[remaining], groups=frame.iloc[remaining].group)
    )
    splits = {"train": remaining[train_rel], "validation": remaining[validation_rel], "test": test}
    sets = {name: set(frame.iloc[index].group) for name, index in splits.items()}
    if any(
        sets[a] & sets[b]
        for a, b in [("train", "validation"), ("train", "test"), ("validation", "test")]
    ):
        raise RuntimeError("domain leakage")
    for name, index in splits.items():
        if frame.iloc[index].label.nunique() != 2:
            raise ValueError(f"{name} split lacks both classes")
    return splits


def evaluate(model, x, y, threshold=0.5):
    probability = model.predict_proba(x)[:, list(model.classes_).index(1)]
    predicted = probability >= threshold
    return {
        "precision": round(float(precision_score(y, predicted, zero_division=0)), 6),
        "recall": round(float(recall_score(y, predicted, zero_division=0)), 6),
        "f1": round(float(f1_score(y, predicted, zero_division=0)), 6),
        "average_precision": round(float(average_precision_score(y, probability)), 6),
        "confusion_matrix": confusion_matrix(y, predicted, labels=[0, 1]).tolist(),
        "threshold": threshold,
    }


def train(kind, frame, counts, out, source_lock):
    splits = split_domains(frame)
    x = pd.DataFrame(frame.features.tolist())
    y = frame.label
    model = RandomForestClassifier(
        n_estimators=300,
        max_depth=20,
        min_samples_leaf=2,
        class_weight="balanced",
        random_state=42,
        n_jobs=2,
    )
    train_idx = splits["train"]
    model.fit(x.iloc[train_idx], y.iloc[train_idx])
    dummy = DummyClassifier(strategy="most_frequent").fit(x.iloc[train_idx], y.iloc[train_idx])
    metadata = {
        "kind": kind,
        "schema_version": 2,
        "sklearn_version": sklearn.__version__,
        "features": list(x.columns),
        "dataset_lock": source_lock,
        "filtering": {**counts, "retained_rows": len(frame)},
        "split_policy": "GroupShuffleSplit 60/20/20 by registrable domain, seeds 42/43",
        "splits": {
            name: {
                "rows": len(index),
                "domains": int(frame.iloc[index].group.nunique()),
                "phishing_rows": int(y.iloc[index].sum()),
            }
            for name, index in splits.items()
        },
        "domain_overlap": 0,
        "parameters": model.get_params(),
        "validation": evaluate(model, x.iloc[splits["validation"]], y.iloc[splits["validation"]]),
        "test": evaluate(model, x.iloc[splits["test"]], y.iloc[splits["test"]]),
        "test_warning_threshold": evaluate(
            model, x.iloc[splits["test"]], y.iloc[splits["test"]], 0.85
        ),
        "baseline_test": evaluate(dummy, x.iloc[splits["test"]], y.iloc[splits["test"]]),
    }
    split_manifest = pd.DataFrame(
        {
            "fingerprint": frame.fingerprint,
            "domain_hash": frame.group.map(
                lambda value: hashlib.sha256(value.encode()).hexdigest()
            ),
            "split": "",
        }
    )
    for name, index in splits.items():
        split_manifest.loc[index, "split"] = name
    split_bytes = split_manifest.to_csv(index=False).encode()
    metadata["split_manifest_sha256"] = hashlib.sha256(split_bytes).hexdigest()
    metadata["model_version"] = hashlib.sha256(
        json.dumps(metadata, sort_keys=True).encode()
    ).hexdigest()[:16]
    joblib.dump({**metadata, "model": model}, out / f"{kind}_model.joblib", compress=3)
    (out / f"{kind}_splits.csv").write_bytes(split_bytes)
    (out / f"{kind}_metrics.json").write_text(json.dumps(metadata, indent=2) + "\n")
    print(f"{kind}: {json.dumps(metadata['test'])}", flush=True)
    return metadata


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", type=Path, default=ROOT / "artifacts/data")
    parser.add_argument("--out", type=Path, default=ROOT / "artifacts/models")
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    source_lock = json.loads((ROOT / "datasets.lock.json").read_text())
    verify_sources(args.data, source_lock)
    results = {}
    for kind, prepare in [("url", url_rows), ("email", email_rows)]:
        print(f"Preparing {kind} features...", flush=True)
        frame, counts = prepare(args.data)
        results[kind] = train(kind, frame, counts, args.out, source_lock)
    (args.out / "metrics.json").write_text(
        json.dumps(
            {"evaluated_at": datetime.now(timezone.utc).isoformat(), "models": results}, indent=2
        )
        + "\n"
    )


if __name__ == "__main__":
    main()
