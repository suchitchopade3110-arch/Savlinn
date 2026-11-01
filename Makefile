PY ?= python

.PHONY: install check lint format typecheck test license-check

install:
	$(PY) -m pip install --upgrade "pip>=25.1"
	$(PY) -m pip install -e . -e ./probe --group dev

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

license-check:
	$(PY) -m pytest -q tests/test_layout.py -k licences
