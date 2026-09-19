# URL and email phishing detection

From the repository root, run `make setup train`, then `make up`. The API serves on
<http://localhost:5001>. Missing/incompatible models produce readiness status 503;
train locally and restart `phishing-api` after replacing model artifacts.

```sh
curl -s http://localhost:5001/health
curl -s http://localhost:5001/predict/url -H 'Content-Type: application/json' \
  -d '{"url":"https://example.com/account"}'
curl -s http://localhost:5001/predict/email -H 'Content-Type: application/json' \
  -d '{"sender":"Sender <sender@example.test>","recipients":["reader@example.test"],"subject":"Review account","body":"Please review https://example.test/account"}'
```

Successful responses include `prediction`, `phishing_probability`, and
`model_version`; URL responses also echo `url`. The probability field contains an
uncalibrated random-forest score. Classification uses 0.5. Invalid JSON/fields
return JSON errors with 400, unsupported content types 415, oversized requests 413,
and unavailable models 503. URLs are limited to HTTP(S) and 8,192 characters.
Email accepts only the four demonstrated fields; recipients must be a string array.
SPF/DKIM fields from the baseline API are no longer accepted because these corpora
do not supply verifiable authentication results.

Training and inference share the same features. No WHOIS, DNS lookup, destination
fetch, email sending, or HTML rendering is involved. Data sources, filtering,
domain-disjoint splits, and evaluation limits are in [DATASETS.md](../docs/DATASETS.md).
Detailed results are in [the model evaluation](../docs/evidence/model-evaluation.json).
Models and full split manifests remain under `artifacts/models`.

## Chromium extension

Open `chrome://extensions`, enable Developer mode, and load `browser-extension`
unpacked. Start the local API first. Each top-level HTTP(S) page requests a score
through the extension worker; warnings appear asynchronously after navigation.
History-based navigations are checked within one second. The popup configures a
warning threshold between 0.5 and 1; its default is 0.85.

A `?` badge means scoring is unavailable. A score below the threshold is not proof
of safety. This extension does not block navigation, scan downloads, or prevent
page scripts from running before the score arrives. `make browser` tests warning,
benign navigation, late-response races, and outages in actual Chromium using a
local stub scorer; full-stack checks separately exercise the trained model API.
