PY ?= python

.PHONY: atlas-verify release-dryrun docs-test bench-compare-setup eval-corpus eval-scan eval-items eval-determinism eval-incomplete eval-mutation bench-compare eval-labels eval-report image image-test policy-check bench-static bench-static-light install install-tools sarif-schema check lint format typecheck test meta license-check facts bench probe-e2e probe-real

install: install-tools
	$(PY) -m pip install --upgrade "pip>=25.1"
	$(PY) -m pip install -e . -e ./probe --group dev --group probe-tests --group bench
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
	$(PY) -m pytest tests/security tests/prober tests/rules tests/detectors tests/cli tests/eval tests/action tests/docs tests/release tests/test_policy_check.py probe/tests --meta

license-check:
	$(PY) -m pytest -q tests/test_layout.py -k licences

# M0.4 tool-fact checks: fresh throwaway venv in a temp dir (never this venv), pinned tools
# from scripts/facts/requirements.txt; results in docs/peakskill/facts/. Needs Python 3.11+,
# network to PyPI and GitHub; F1 uses `unshare -n` and strace; F6 needs a Docker daemon
# (otherwise its evidence comes from the facts-docker CI job).
facts:
	$(PY) scripts/facts/run.py

# M2.9 / D10: the demo app in three configurations against the scripted model, compared
# exactly with bench/expected/ (no real LLM). Needs the pinned bench dependencies
# (dependency group `bench`, installed by `make install`).
bench:
	PYTHONPATH=bench $(PY) -m svalinn_bench.runner

# M2.5-M2.6 / D6: scripted leaky / hardened / gated / partial / mismatch runs through the real
# prober, as pytest end-to-end tests.
probe-e2e:
	$(PY) -m pytest tests/prober/test_probe_e2e.py -q

# D11 (manual, needs a local Ollama): the same bench with a real model. See bench/README.md.
probe-real:
	PYTHONPATH=bench $(PY) -m svalinn_bench.real

# M3-A: Semgrep and Bandit in their own virtual environment (.tools/), pinned by the
# `engine-tools` dependency group. The engine finds them via SVALINN_TOOLS_BIN or .tools/bin.
install-tools:
	$(PY) -m venv .tools
	.tools/bin/python -m pip install --quiet --upgrade "pip>=25.1"
	.tools/bin/python -m pip install --quiet --group engine-tools

# M3-B: the hardened scanner image (docker/scanner.Dockerfile), built locally or in CI only.
# Pushing it anywhere is publishing (M5). `svalinn scan` uses this tag until M5 pins a digest.
IMAGE ?= svalinn-scanner:dev
# BUILD_CA=/path/ca.pem lets the build trust a TLS-inspecting proxy (a BuildKit secret, never in a layer).
BUILD_CA ?=
image:
	docker build -f docker/scanner.Dockerfile $(if $(BUILD_CA),--secret id=ca$(comma)src=$(BUILD_CA)) -t $(IMAGE) .
comma := ,

# M3-B / F1, F3 (T11, T22): inspect a running scan container and trace a whole scan with networking
# enabled (zero AF_INET/AF_INET6 connects), plus the container-boundary and end-to-end scan tests,
# all against the locally built image. Needs Docker and strace (root or passwordless sudo).
# SVALINN_REQUIRE_DOCKER=1 makes a missing prerequisite an error instead of a skip.
image-test: image
	SVALINN_REQUIRE_DOCKER=1 $(PY) -m pytest tests/image tests/cli/test_scan_container.py tests/cli/test_scan_e2e.py tests/test_policy_check.py -q
	SVALINN_REQUIRE_DOCKER=1 $(PY) -m pytest tests/image tests/cli/test_scan_container.py --meta -q

# M3-B / F8 (N2, N10): denylist of generative-model packages and GPL/AGPL/SSPL licences over the
# full closure of the image and of both packages; Semgrep's LGPL text and source pointer in the
# image and NOTICE; no registry rule or CodeQL query in rules/. Checks the locally built image when
# there is one (run `make image` first), else only the lock files (and says so).
policy-check:
	@if docker image inspect $(IMAGE) >/dev/null 2>&1; then \
	  $(PY) scripts/policy_check.py --image $(IMAGE); \
	elif [ -n "$(POLICY_NO_IMAGE)" ]; then \
	  echo "policy-check: SKIPPING THE IMAGE (POLICY_NO_IMAGE set): only lock-file names are checked"; \
	  $(PY) scripts/policy_check.py --no-image; \
	else \
	  echo "policy-check: FAILED: no local image $(IMAGE). Run make image (or set POLICY_NO_IMAGE=1 to check lock files only)"; exit 1; \
	fi

# M3-B / F9 (N5, M3.9): ~100 kLOC repo in < 5 min and a large real AI repo under the 16 MiB Python
# budget and the 10 GiB RLIMIT_AS, through the real container path; results in
# docs/peakskill/facts/M3-bench-static.md. Fetches pinned commits (network). `bench-static-light`
# is the small CI repo (does not rewrite the results file).
bench-static: image
	$(PY) scripts/bench_static.py

bench-static-light: image
	$(PY) scripts/bench_static.py --light

# ---- M4 evaluation (docs/peakskill/goals/M4-evaluation.md; eval/PREREGISTRATION.md) ----------------
# `eval-corpus`: the pick is what procedure + seed + snapshot give, disjoint from every recorded
# repository, on the frozen engine. `eval-scan` scans every pre-registered repository three times in
# the scanner image (refuses unless the pre-registration is pushed; needs Docker and network).
# `eval-determinism` checks the recorded scans (robustness, identical x3, scans after the freeze).
eval-corpus:
	$(PY) scripts/eval_corpus.py --check

eval-scan: image
	$(PY) scripts/eval_scan.py

eval-items:
	$(PY) scripts/eval_items.py
	$(PY) scripts/eval_items.py --check

eval-determinism:
	$(PY) scripts/eval_scan.py --check

# M5-B (J2, J4): the INCOMPLETE rate of the 90 held-out repositories with the current engine.
# `scan --label X` needs Docker, `make image` and network (pinned checkouts, in .eval-cache);
# `report --label X` writes eval/incomplete/X/report.json; this target verifies the recorded runs.
eval-incomplete:
	$(PY) scripts/eval_incomplete.py check

# Mutation recall per rule (S3 cross-function separately); needs Docker and the scan checkouts.
eval-mutation:
	$(PY) scripts/eval_mutation.py

# Svalinn, garak and promptfoo on the three bench configurations (garak and promptfoo run from
# pinned versions in a throwaway environment, never as Svalinn dependencies).
TOOLS_DIR ?= .compare-tools
bench-compare-setup:
	uv venv --python 3.13 $(TOOLS_DIR)/garak-venv
	uv pip install --python $(TOOLS_DIR)/garak-venv/bin/python garak==0.17.1
	mkdir -p $(TOOLS_DIR)/promptfoo
	cd $(TOOLS_DIR)/promptfoo && npm init -y >/dev/null && npm install --no-audit --no-fund promptfoo@0.125.1

bench-compare:
	PYTHONPATH=bench $(PY) scripts/bench_compare.py --tools-dir $(TOOLS_DIR)
	$(PY) scripts/bench_compare.py --render

# Phase 2 / Phase 3 commands: they need Suchit's labels and are not built yet. Unbuilt commands
# exit 3 and never pass.
eval-labels eval-report:
	@echo "$@: not available until the labels exist (M4 Phase 2/3); exiting 3" >&2; exit 3

# ---- M5-A (docs/peakskill/goals/M5A-release-prep.md) ------------------------------------------------
# M5.4 / H8: run every command in docs/*.md in a clean container (fresh clone of HEAD, no cache),
# failing on any mismatch with the documented exit code or output. Needs Docker; installs from PyPI
# and builds the scanner image inside the run (several minutes). Behind a TLS-inspecting proxy set
# DOCS_TEST_DOCKER_ARGS (extra `docker run` arguments: proxy variables, a CA bundle mount).
docs-test:
	$(PY) scripts/docs_test.py

# M5.3 / H9: build and check both distributions, install each wheel in a fresh venv, check versions
# and artefact contents, validate the release and image workflows with the pinned actionlint, and
# run tests/release. Uploads and pushes nothing (release.yml and image.yml are never run here).
RELEASE_VENV ?= .release-venv
release-dryrun:
	$(PY) -m venv $(RELEASE_VENV)
	$(RELEASE_VENV)/bin/python -m pip install --quiet --disable-pip-version-check --require-hashes --no-deps -r release/requirements.lock
	$(PY) scripts/install_actionlint.py
	.tools-ci/bin/actionlint .github/workflows/*.yml
	$(PY) scripts/workflow_check.py .github/workflows/ci.yml .github/workflows/facts-docker.yml action.yml
	$(RELEASE_VENV)/bin/python scripts/release_dryrun.py
	SVALINN_REQUIRE_ACTIONLINT=1 $(PY) -m pytest tests/release -q

# M6-A (manual, needs network; not in CI): fetch the pinned MITRE ATLAS file into a temporary
# directory, check its SHA-256, rebuild the ID list and compare it byte for byte (docs/atlas.md).
atlas-verify:
	@set -eu; d=$$(mktemp -d); trap 'rm -rf "$$d"' EXIT; \
	pin() { $(PY) -c "from svalinn.core import atlas; print(atlas.$$1)"; }; \
	commit=$$(pin SOURCE_COMMIT); path=$$(pin SOURCE_PATH); sha=$$(pin SOURCE_SHA256); list=$$(pin ID_LIST); \
	curl -sSfL --proto '=https' -o "$$d/atlas.yaml" "https://raw.githubusercontent.com/mitre-atlas/atlas-data/$$commit/$$path"; \
	$(PY) scripts/atlas_ids.py "$$d/atlas.yaml" "$$sha" --out "$$d/ids.yaml"; \
	cmp "$$d/ids.yaml" "$$list"; \
	echo "atlas-verify: OK ($$list is what the pinned release file gives)"
