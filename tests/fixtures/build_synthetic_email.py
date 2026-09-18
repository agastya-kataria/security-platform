#!/usr/bin/env python3
"""
Builds a labeled phishing-email metadata dataset (headers/behavioral features only —
no raw email bodies), modeled on well-documented phishing indicators (SPF/DKIM failures,
sender/display-name mismatch, urgency language, link/attachment patterns).

Legacy synthetic fixture generator for manual tests only.
This data is never used to train or evaluate the released models.
"""

import csv
import random

LEGIT_DOMAINS = [
    "gmail.com",
    "outlook.com",
    "company.com",
    "university.edu",
    "bankofireland.ie",
    "trinity.ie",
]
LOOKALIKE_DOMAINS = [
    "gmai1.com",
    "0utlook.com",
    "paypa1-secure.com",
    "amaz0n-support.net",
    "secure-bank0fireland.com",
    "microsoft-verify.co",
    "apple-id-confirm.info",
]
URGENCY_WORDS = [
    "urgent",
    "verify now",
    "account suspended",
    "immediate action",
    "confirm your identity",
    "click here now",
    "limited time",
    "your account will be closed",
]


def make_row(is_phish):
    if is_phish:
        sender_domain = random.choice(LOOKALIKE_DOMAINS)
        display_name_mismatch = random.choice([1, 1, 1, 0])
        spf_pass = random.choice([0, 0, 1])
        dkim_pass = random.choice([0, 0, 1])
        num_urgency_words = random.randint(1, 4)
        num_links = random.randint(1, 8)
        link_domain_mismatch = random.choice([1, 1, 0])
        has_attachment = random.choice([0, 1])
        attachment_is_exe_or_macro = random.choice([0, 1]) if has_attachment else 0
        requests_credentials = random.choice([1, 1, 0])
        reply_to_diff_domain = random.choice([1, 0])
        num_recipients = random.randint(1, 3)
    else:
        sender_domain = random.choice(LEGIT_DOMAINS)
        display_name_mismatch = random.choice([0, 0, 0, 1])
        spf_pass = random.choice([1, 1, 1, 0])
        dkim_pass = random.choice([1, 1, 1, 0])
        num_urgency_words = random.choice([0, 0, 0, 1])
        num_links = random.randint(0, 3)
        link_domain_mismatch = random.choice([0, 0, 1])
        has_attachment = random.choice([0, 0, 1])
        attachment_is_exe_or_macro = 0
        requests_credentials = random.choice([0, 0, 1])
        reply_to_diff_domain = random.choice([0, 0, 1])
        num_recipients = random.randint(1, 10)

    return {
        "sender_domain": sender_domain,
        "display_name_mismatch": display_name_mismatch,
        "spf_pass": spf_pass,
        "dkim_pass": dkim_pass,
        "num_urgency_words": num_urgency_words,
        "num_links": num_links,
        "link_domain_mismatch": link_domain_mismatch,
        "has_attachment": has_attachment,
        "attachment_is_exe_or_macro": attachment_is_exe_or_macro,
        "requests_credentials": requests_credentials,
        "reply_to_diff_domain": reply_to_diff_domain,
        "num_recipients": num_recipients,
        "label": 1 if is_phish else 0,
    }


def main(n=5600, out="email_dataset.csv", noise=0.06):
    random.seed(7)
    rows = [make_row(random.random() < 0.42) for _ in range(n)]
    # flip a small fraction of labels' most-informative feature to simulate real-world
    # ambiguity (e.g. a legit corporate email that happens to trip urgency-language filters)
    for r in rows:
        if random.random() < noise:
            r["num_urgency_words"] = random.randint(0, 4)
            r["link_domain_mismatch"] = random.choice([0, 1])
            r["spf_pass"] = random.choice([0, 1])
    random.shuffle(rows)
    with open(out, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    print(
        f"Wrote {len(rows)} email-metadata samples to {out} "
        f"({sum(r['label'] for r in rows)} phishing / {len(rows) - sum(r['label'] for r in rows)} legit)"
    )


if __name__ == "__main__":
    main()
