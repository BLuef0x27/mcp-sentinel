# syntax=docker/dockerfile:1
FROM python:3.12-slim AS base

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

# Install dependencies first for better layer caching.
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir .

# Bring in the demo servers so the container can run an end-to-end scan.
COPY examples ./examples

# Drop privileges.
RUN useradd --create-home --uid 10001 sentinel
USER sentinel

ENTRYPOINT ["mcp-sentinel"]
CMD ["--help"]
