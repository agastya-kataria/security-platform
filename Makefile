.NOTPARALLEL:
UV ?= uv
PY = .venv/bin/python

.PHONY: setup data train demo up down seed test lint integration browser verify
setup:
	$(UV) sync --frozen

data:
	$(PY) scripts/fetch_data.py

train: data
	$(PY) 2-phishing-ml/train_model.py

demo: setup train up seed
	$(PY) scripts/wait_ready.py
	$(PY) scripts/replay_windows.py

up:
	mkdir -p artifacts/siem/ingest artifacts/models artifacts/phishguard
	docker compose --profile lab up -d --build

seed:
	docker compose exec -T phishguard python seed_data.py

down:
	docker compose --profile lab down

test:
	.venv/bin/pytest -q -m 'not integration and not browser'

lint:
	.venv/bin/ruff check .
	.venv/bin/ruff format --check .
	python3 -m json.tool 2-phishing-ml/browser-extension/manifest.json > /dev/null

integration:
	$(PY) scripts/verify_stack.py

browser:
	.venv/bin/playwright install chromium
	.venv/bin/pytest -q -m browser

verify: lint test integration browser
