# research-infra storage API (RI-3b). Built locally by `storage/bin/ri-storage api build`
# (context: the repository root, restricted by .dockerignore). linux/arm64.
#
# Base pinned by digest (python:3.12-slim, the image already on this host); dependencies
# pinned by version and SHA-256 (storage/requirements-api.lock), wheels only, no compiler.
# The image holds no configuration or secret: everything arrives at run time (compose.yaml).
FROM docker.io/library/python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONPATH=/app/storage

COPY storage/requirements-api.lock /tmp/requirements-api.lock
RUN pip install --no-cache-dir --require-hashes --only-binary=:all: --no-deps -r /tmp/requirements-api.lock \
 && rm /tmp/requirements-api.lock \
 && pip check

WORKDIR /app
COPY contracts/ contracts/
COPY scripts/validate_contracts.py scripts/validate_contracts.py
COPY storage/mongodb/collections.json storage/mongodb/collections.json
COPY storage/research_storage/ storage/research_storage/
RUN python -m compileall -q /app/storage/research_storage /app/scripts \
 && chmod -R a-w /app

# The service runs as the data uid given by compose (`user:`), never root; the image has no
# writable application directory (read_only root filesystem at run time).
USER 65534:65534
CMD ["python", "-m", "research_storage.server"]
