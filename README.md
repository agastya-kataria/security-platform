# Security Platform

[![Verification](https://github.com/agastya-kataria/security-platform/actions/workflows/ci.yml/badge.svg)](https://github.com/agastya-kataria/security-platform/actions/workflows/ci.yml)

Security monitoring, phishing detection, and awareness exercises in a reproducible
local lab. Built from sanitized work associated with my **CRIS — Centre for Railway
Information Systems — cybersecurity engineering internship, May–August 2026**.
The public edition adds subsequent integration fixes and verification; its release
results are dated separately. It contains no CRIS logs, infrastructure details,
or employee records and does not imply institutional endorsement.

## What runs

| Component | Implementation | Verification boundary |
|---|---|---|
| [SIEM](1-siem-elk) | Elasticsearch, Logstash, Filebeat/Winlogbeat adapters, ten Python rules, Kibana, incident reports | Live Linux SSH collection; Windows-format fixture replay |
| [Phishing detection](2-phishing-ml) | URL/email random forests, shared lexical features, Flask API, Chromium warnings | Real public corpora; domain-disjoint evaluation; browser behavior tested in Chromium |
| [PhishGuard](3-phishguard) | Campaign lifecycle, recipient selection, Mailpit delivery, unique interaction tracking, awareness reports | Actual local mailbox delivery and complete recipient/reporting flow |

The components share a local deployment and verification workflow. They are
separate services: PhishGuard does not silently send campaigns to real inboxes,
and the browser extension does not upload browsing data to an external service.

## Run the lab

Prerequisites: **Python 3.13**, [uv](https://docs.astral.sh/uv/), and running Docker
with Compose v2. Allow several GB for container images and at least 4 GB of Docker
memory. Host ports 5001, 5002, 5044, 5601, 8025, 9200, 1025, and 18081 must be free.

```sh
git clone https://github.com/agastya-kataria/security-platform.git
cd security-platform
make demo
```

This installs locked dependencies, verifies/downloads research data, trains both
models, starts the stack, seeds fictional participants, and replays Windows
fixtures. The Linux lab generates real authentication events through its own sshd.
The first run takes longer because it downloads images and datasets.

| Service | Address |
|---|---|
| PhishGuard | <http://localhost:5002> |
| Mailpit inbox | <http://localhost:8025> |
| Kibana dashboard | <http://localhost:5601/app/dashboards#/view/security-overview> |
| Model readiness | <http://localhost:5001/health> |

Load `2-phishing-ml/browser-extension` unpacked in `chrome://extensions` to enable
local URL warnings. Its default warning threshold is 0.85. Warnings are asynchronous
and do not block page loading or establish that a low-scoring page is safe.

Run `make down` to stop the stack. Data persists under `artifacts/` and Docker
volumes; stopping does not erase campaigns or collected events. If an existing lab
is already running, `make up seed` preserves its data without retraining.

## Measured model results

| Model | Training rows | Validation rows | Test rows | Test precision | Test recall | Test F1 |
|---|---:|---:|---:|---:|---:|---:|
| URL | 143,580 | 46,650 | 44,457 | 0.9768 | 0.9355 | **0.9557** |
| Email | 3,541 | 1,092 | 963 | 0.7623 | 0.9311 | **0.8383** |

These are separate retrospective evaluations at a 0.5 classification threshold.
Training/validation/test domains do not overlap. The email classes come from
different historical corpora, so source effects remain a limitation. The scores
are not production accuracy claims. See [data provenance](docs/DATASETS.md) and the
[complete evaluation output](docs/evidence/model-evaluation.json), including
confusion matrices, baselines, and the browser warning threshold results.

## Verification and evidence

```sh
make lint test       # static checks and application regression tests
make integration     # running ELK + Linux collector + Mailpit + trained API
make browser         # real Chromium with an isolated local scoring fixture
```

The [verification workflow](.github/workflows/ci.yml) runs application/browser
checks and independently trains models and exercises the Docker lab. Local
[evidence](docs/evidence) includes machine-readable results, actual screenshots,
and example reports. [Architecture](docs/ARCHITECTURE.md) explains event flow,
restart behavior, delivery ambiguity, and late-event handling.

![Kibana dashboard from the running lab](docs/evidence/kibana-overview.png)

![PhishGuard dashboard from the running lab](docs/evidence/phishguard-overview.png)

## Limits

This is a local engineering lab. All host ports bind to loopback; it is not a
hardened Internet-facing service. Live Windows collection remains unverified.
Detection signatures can match legitimate administration. Email delivery stays
inside Mailpit, and simulated submissions never request or transmit passwords.
Native Elastic Security Cases, Slack actions, browser navigation blocking, and
organization-wide identity management are not part of this release.

Code is [MIT licensed](LICENSE). Public research datasets retain their own
licenses and [attribution](docs/DATASETS.md). Generated logs, corpora, databases,
secrets, and model binaries are excluded from Git.
