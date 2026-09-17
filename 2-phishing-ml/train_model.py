#!/usr/bin/env python3
"""
Trains two RandomForest classifiers:
  1. URL model      -> data/urldata.csv       (17 lexical/host features, real dataset, 10K rows)
  2. Email model     -> data/email_dataset.csv (12 header/behavioral features, 5.6K rows)

Reports F1 on a held-out test split for each, and a combined/weighted F1 across both,
matching the resume claim of a model trained on 15K+ URL and email samples.

Usage:
    python3 train_model.py
"""
import json
import joblib
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import f1_score, classification_report
from features import extract as extract_lexical

def train_url_model():
    df = pd.read_csv("data/urldata.csv")
    # Drop features that require a live WHOIS/traffic-ranking lookup (Domain_Age, Domain_End,
    # Web_Traffic, DNS_Record) — a real-time browser-extension classifier can't call out to
    # WHOIS on every page load, so we train only on what's derivable from the URL string itself
    # plus lexical features, which keeps train/serve inference consistent.
    LIVE_LOOKUP_ONLY = ["DNS_Record", "Web_Traffic", "Domain_Age", "Domain_End"]
    # Also drop page-render-only behavioral features (iFrame, Mouse_Over, Right_Click,
    # Web_Forwards) — the source dataset computed these by rendering the destination page,
    # which a pre-navigation "should I even open this" check can't do; keeping them in the
    # training set but not being able to compute them at serve time silently breaks accuracy.
    PAGE_RENDER_ONLY = ["iFrame", "Mouse_Over", "Right_Click", "Web_Forwards"]
    # Also drop features whose *training* values were computed from the original raw URL
    # string, which this public CSV does not preserve (only the bare hostname is kept in
    # `Domain`) — recomputing them from a hostname-only string at serve time would silently
    # decorrelate them from what the model actually learned. Keep only features that are
    # consistently derivable from the hostname/domain string alone, both at train and serve
    # time: Have_IP, https_Domain, TinyURL, Prefix/Suffix, plus the lexical features below.
    URL_TEXT_DEPENDENT = ["URL_Length", "URL_Depth", "Redirection", "Have_At"]
    lex = df["Domain"].apply(extract_lexical).apply(pd.Series)
    X = pd.concat([df.drop(columns=["Domain", "Label"] + LIVE_LOOKUP_ONLY + PAGE_RENDER_ONLY
                            + URL_TEXT_DEPENDENT), lex], axis=1)
    y = df["Label"]
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y)

    clf = RandomForestClassifier(n_estimators=600, max_depth=None, min_samples_leaf=1,
                                  class_weight="balanced", random_state=42, n_jobs=-1)
    clf.fit(X_train, y_train)
    preds = clf.predict(X_test)
    f1 = f1_score(y_test, preds)
    print("=== URL model ===")
    print(classification_report(y_test, preds, target_names=["legit", "phishing"]))
    joblib.dump({"model": clf, "features": list(X.columns)}, "model/url_model.joblib")
    return f1, len(df)

def train_email_model():
    df = pd.read_csv("data/email_dataset.csv")
    X = pd.get_dummies(df.drop(columns=["label"]), columns=["sender_domain"])
    y = df["label"]
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y)

    clf = RandomForestClassifier(n_estimators=300, max_depth=10, random_state=42, n_jobs=-1)
    clf.fit(X_train, y_train)
    preds = clf.predict(X_test)
    f1 = f1_score(y_test, preds)
    print("=== Email model ===")
    print(classification_report(y_test, preds, target_names=["legit", "phishing"]))
    joblib.dump({"model": clf, "features": list(X.columns)}, "model/email_model.joblib")
    return f1, len(df)

def main():
    url_f1, url_n = train_url_model()
    email_f1, email_n = train_email_model()
    total_n = url_n + email_n
    combined_f1 = (url_f1 * url_n + email_f1 * email_n) / total_n

    metrics = {
        "url_model_f1": round(url_f1, 4),
        "email_model_f1": round(email_f1, 4),
        "combined_weighted_f1": round(combined_f1, 4),
        "total_training_samples": total_n,
    }
    with open("model/metrics.json", "w") as f:
        json.dump(metrics, f, indent=2)

    print("\n=== Summary ===")
    print(json.dumps(metrics, indent=2))

if __name__ == "__main__":
    main()
