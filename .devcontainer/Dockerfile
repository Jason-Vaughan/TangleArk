FROM ghcr.io/astral-sh/uv:0.7.3-python3.12-bookworm-slim@sha256:bccff1a52988d078ce51ca71fa42c02bd321eaef7ed1c4d801dad9ac8552e3a5

RUN apt-get update \
    && apt-get install -y --no-install-recommends git tar ca-certificates gnupg bzip2 curl nodejs rsync restic \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home tester
USER tester
