# Contributing

Use Python 3.13, uv, and Docker Compose v2. Work on a branch and keep commits focused
on observable behavior. Run `make setup lint test` before submitting a change.
Changes to ingestion, detectors, delivery, or reports also need `make integration`;
extension changes need `make browser`. Use only fictional participants and isolated
lab hosts in tests.

Keep feature extraction shared between training and serving. Changes to features,
splits, labels, or data sources require new model artifacts and evaluation results.
Do not tune on the test set or include generated databases, raw corpora, credentials,
or model binaries in commits. Dataset changes must update checksums and attribution.

A useful pull request explains the bug or behavior change, relevant tradeoffs, and
which checks ran. Screenshots should show an actual running application, and
performance claims should link to reproducible evaluation output.
