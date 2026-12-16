# The Svalinn scanner image (M3-B, ARCHITECTURE §1). It runs the static engine on a read-only
# repository mount with no network. The CLI (`svalinn scan`) starts it with the flags the
# hardening tests check (docs/peakskill/ARCHITECTURE.md §1): --network none, --read-only,
# --cap-drop ALL, no-new-privileges, --pids-limit, --memory = --memory-swap, a size-limited
# tmpfs, the repo mounted :ro at /repo and only /out writable.
#
# Debian 13's distroless Python 3.13 runtime has no shell, package manager or coreutils
# (see the M6-C image pins in docs/peakskill/DECISIONS.md).
# The build stage matches the runtime's Debian and Python versions for wheel compatibility.
#
# Supply chain: both bases are pinned by digest; every Python package is installed with
# `pip --require-hashes` from the lock files in docker/ (hashes of every published file).
# Build locally or in CI only. Pushing the image to a registry is publishing (M5).

ARG BUILD_BASE=python:3.13-slim-trixie@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
ARG RUNTIME_BASE=gcr.io/distroless/python3-debian13@sha256:d8a7b1a5a8bacc87574b8e37fafaa834f87acfca20ee2cbeddda6f4c8fa4764d

FROM ${BUILD_BASE} AS build
ENV PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1 \
    PYTHONDONTWRITEBYTECODE=1
WORKDIR /src
COPY docker/requirements-build.lock docker/requirements-runtime.lock docker/requirements-tools.lock docker/
# Pinned, hash-checked installs. Semgrep and Bandit (the `engine-tools` group) go in their own
# directory so their pins can't conflict with Svalinn's own dependencies, as in `make install-tools`.
# An optional BuildKit secret `ca` (a PEM bundle) lets the build trust a TLS-inspecting proxy; it
# is never copied into a layer. Without it nothing changes and verification is the default.
RUN --mount=type=secret,id=ca,required=false \
    if [ -s /run/secrets/ca ]; then export PIP_CERT=/run/secrets/ca; fi \
 && pip install --require-hashes --no-deps --no-compile --target /opt/tools -r docker/requirements-tools.lock \
 && pip install --require-hashes --no-deps --no-compile --target /opt/svalinn -r docker/requirements-runtime.lock \
 && pip install --require-hashes --no-deps --no-compile -r docker/requirements-build.lock
COPY pyproject.toml README.md LICENSE NOTICE ./
COPY src src
RUN pip install --no-deps --no-build-isolation --no-compile --target /opt/svalinn .
COPY docker/make_launchers.py docker/collect_licences.py docker/
COPY docker/SEMGREP-SOURCE.txt docker/licences/LGPL-2.1.txt /out/licences/
# Launchers for the tools (there is no shell and no pip in the runtime image), licences of every
# installed package (Semgrep is LGPL-2.1: its licence text and a pointer to its source ship in
# the image), and byte-code compiled now because the runtime root file system is read-only.
RUN python docker/make_launchers.py /opt/tools semgrep pysemgrep bandit \
 && python docker/collect_licences.py /out/licences /opt/tools /opt/svalinn \
 && cp LICENSE NOTICE /out/licences/ \
 && python -m compileall -q /opt/tools /opt/svalinn

FROM ${RUNTIME_BASE}
COPY --from=build /opt/tools /opt/tools
COPY --from=build /opt/svalinn /opt/svalinn
COPY --from=build /out/licences /usr/share/doc/svalinn/licences
ENV PYTHONPATH=/opt/svalinn \
    SVALINN_TOOLS_BIN=/opt/tools/bin \
    PATH=/opt/tools/bin:/usr/local/bin:/usr/bin:/bin \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONNOUSERSITE=1 \
    HOME=/tmp
# A fixed non-root user: distroless's `nonroot` (uid/gid 65532). The CLI passes --user 65532:65532.
USER 65532:65532
WORKDIR /tmp
# The repository is mounted read-only at /repo; only /out is writable. Extra arguments the CLI
# appends (--commit, --image-digest) follow these.
ENTRYPOINT ["/usr/bin/python3.13", "-m", "svalinn.engine", "scan", "/repo", "--out", "/out/evidence.json"]
