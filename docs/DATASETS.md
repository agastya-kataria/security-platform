# Data provenance

Models use downloaded public research data. Raw corpora and trained binaries are
not committed. `datasets.lock.json` records immutable download locations, byte
sizes, SHA-256 hashes, and the published email-file MD5 checksums. `make data`
verifies them before training.

## URL model

[PhiUSIIL Phishing URL (Website), UCI dataset 967](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset),
Arvind Prasad and Shalini Chandra (2024), CC BY 4.0.
Related paper: <https://doi.org/10.1016/j.cose.2023.103545>.

Only the raw URL and label are consumed. The upstream convention is **1 = legitimate,
0 = phishing**; training converts it to **1 = phishing**. Page-content, popularity,
and reputation features supplied with the dataset are excluded. All features can
be recomputed offline from the submitted URL, without visiting the site.

## Email model

[Phishing Email Curated Datasets, Zenodo version 1](https://doi.org/10.5281/zenodo.8339691),
Arifa Islam Champa, Md Fazle Rabbi, and Minhaz Fahim Zibran, CC BY 4.0.
The record requests citation of:

- “Why Phishing Emails Escape Detection: A Closer Look at the Failure Points,”
  ISDFS 2024, pp. 1–6.
- “Curated Datasets and Feature Analysis for Phishing Email Detection with
  Machine Learning,” ICMI 2024, pp. 1–7.

Inputs are `Nazario.csv` (phishing positives) and only label-0 legitimate rows from
`SpamAssasin.csv`. General spam is excluded rather than relabeled as phishing.
The original files contain 1,565 Nazario messages and 5,809 SpamAssassin messages;
4,091 of the latter are legitimate, before filtering and deduplication.

Metadata and lexical features use sender structure, recipient count, subject/body
lengths, urgency/credential terms, and extracted links. Sender identities, corpus
names, timestamps, and unavailable authentication results are not features. Raw
email bodies are parsed as text and are never rendered or sent by PhishGuard.

## Evaluation limits

Canonical URL duplicates and normalized email-content duplicates are removed before
splitting. Conflicting labels for the same fingerprint are discarded. Train,
validation, and test groups have disjoint registrable domains, using the bundled
Public Suffix List (including private suffixes), with fixed split seeds.

Domain grouping prevents the specific domain leakage found in the baseline. It
does not eliminate template similarity, source artifacts, label noise, or time
shift. The email classes come from different historical corpora; source effects
can inflate results even without explicit source features. Scores are retrospective
corpus evaluations, not guarantees for present-day email or browsing. The random
forest output is an uncalibrated risk score, not a probability that a website is safe.

Each model publishes separate split sizes, filtering counts, precision, recall,
F1, average precision, confusion matrices, a majority-class baseline, and results
at the browser's 0.85 warning threshold. There is no combined URL/email F1.
