# The clean container for `make docs-test` (M5.4): Python 3.11 with git and make, plus the Docker
# CLI (copied from the official CLI image) so the documented `svalinn scan` can start the scanner
# image on the host's daemon. Nothing from the host's checkout or caches is in it.
FROM docker:cli@sha256:2357639ad1ea7d0194134bf3292622fd4e562483966ed674e5d7c945b5f3b28d AS dockercli
FROM python:3.11-bookworm@sha256:a78ac56989e704fadc8e9be30b3fe78e7bf8a52572a726911e525c30468604f8
COPY --from=dockercli /usr/local/bin/docker /usr/local/bin/docker
# `make image` passes a BuildKit secret, which needs the buildx plugin
COPY --from=dockercli /usr/local/libexec/docker/cli-plugins/docker-buildx /usr/local/lib/docker/cli-plugins/docker-buildx
ENV PIP_DISABLE_PIP_VERSION_CHECK=1 PYTHONUNBUFFERED=1
