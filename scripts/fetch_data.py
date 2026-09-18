"""Download immutable research inputs, checking the committed dataset lock."""

import argparse
import hashlib
import json
import zipfile
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parents[1]
LOCK = ROOT / "datasets.lock.json"
SOURCES = {
    "phiusiil.zip": {
        "url": "https://archive.ics.uci.edu/static/public/967/phiusiil+phishing+url+dataset.zip",
        "source": "https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset",
        "license": "CC-BY-4.0",
    },
    "Nazario.csv": {
        "url": "https://zenodo.org/records/8339691/files/Nazario.csv?download=1",
        "source": "https://doi.org/10.5281/zenodo.8339691",
        "license": "CC-BY-4.0",
        "md5": "4022d055bb7cf8602f30f768f652e91e",
    },
    "SpamAssasin.csv": {
        "url": "https://zenodo.org/records/8339691/files/SpamAssasin.csv?download=1",
        "source": "https://doi.org/10.5281/zenodo.8339691",
        "license": "CC-BY-4.0",
        "md5": "d921e0b2333bfaa058bd38193e6b3fbd",
    },
}


def fetch(output, write_lock=False):
    output.mkdir(parents=True, exist_ok=True)
    expected = json.loads(LOCK.read_text()) if LOCK.exists() else {}
    if not expected and not write_lock:
        raise RuntimeError("Missing datasets.lock.json")
    recorded = {}
    for name, source in SOURCES.items():
        path = output / name
        if not path.exists():
            response = requests.get(source["url"], stream=True, timeout=(15, 120))
            response.raise_for_status()
            temporary = path.with_suffix(path.suffix + ".partial")
            with temporary.open("wb") as target:
                for chunk in response.iter_content(1024 * 1024):
                    target.write(chunk)
            temporary.replace(path)
        content = path.read_bytes()
        sha = hashlib.sha256(content).hexdigest()
        if source.get("md5") and hashlib.md5(content).hexdigest() != source["md5"]:
            raise RuntimeError(f"{name}: upstream checksum mismatch")
        if name in expected and sha != expected[name]["sha256"]:
            raise RuntimeError(f"{name}: SHA-256 mismatch; remove the local file and retry")
        recorded[name] = {**source, "sha256": sha, "bytes": len(content)}
        print(f"{name}: {len(content):,} bytes, sha256={sha}", flush=True)
    with zipfile.ZipFile(output / "phiusiil.zip") as archive:
        matches = [n for n in archive.namelist() if n.endswith("PhiUSIIL_Phishing_URL_Dataset.csv")]
        if len(matches) != 1:
            raise RuntimeError("Unexpected UCI archive contents")
        # Write the known basename, never an archive-supplied path.
        (output / "PhiUSIIL_Phishing_URL_Dataset.csv").write_bytes(archive.read(matches[0]))
    if write_lock:
        LOCK.write_text(json.dumps(recorded, indent=2) + "\n")
    (output / "provenance.json").write_text(json.dumps(recorded, indent=2) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=ROOT / "artifacts/data")
    parser.add_argument(
        "--write-lock", action="store_true", help="maintainer-only first acquisition"
    )
    args = parser.parse_args()
    fetch(args.out, args.write_lock)
