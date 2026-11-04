PY ?= python

.PHONY: install sarif-schema check lint format typecheck test meta license-check facts

install:
	$(PY) -m pip install --upgrade "pip>=25.1"
	$(PY) -m pip install -e . -e ./probe --group dev --group probe-tests
	$(PY) scripts/fetch_sarif_schema.py

# SARIF 2.1.0 schema for tests/core/test_outputs.py (pinned commit + SHA-256, not vendored).
sarif-schema:
	$(PY) scripts/fetch_sarif_schema.py

check: lint typecheck test license-check

lint:
	$(PY) -m ruff check .
	$(PY) -m ruff format --check .

format:
	$(PY) -m ruff format .
	$(PY) -m ruff check --fix .

typecheck:
	$(PY) -m mypy

test:
	$(PY) -m pytest

# Security meta-tests (M1.9): each control is disabled in turn and its test must fail.
meta:
	$(PY) -m pytest tests/security probe/tests --meta

license-check:
	$(PY) -m pytest -q tests/test_layout.py -k licences

# M0.4 tool-fact checks: fresh throwaway venv in a temp dir (never this venv), pinned tools
# from scripts/facts/requirements.txt; results in docs/peakskill/facts/. Needs Python 3.11+,
# network to PyPI and GitHub; F1 uses `unshare -n` and strace; F6 needs a Docker daemon
# (otherwise its evidence comes from the facts-docker CI job).
facts:
	$(PY) scripts/facts/run.py
