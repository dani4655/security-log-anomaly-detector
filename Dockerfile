FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

RUN useradd --create-home --uid 10001 appuser

COPY pyproject.toml README.md alembic.ini ./
COPY src ./src
COPY alembic ./alembic

RUN pip install --no-cache-dir . \
    && mkdir -p /app/var \
    && chown -R appuser:appuser /app

COPY scripts ./scripts
RUN chmod +x /app/scripts/docker-entrypoint.sh && chown appuser:appuser /app/scripts/docker-entrypoint.sh

USER appuser
EXPOSE 8000
ENTRYPOINT ["/app/scripts/docker-entrypoint.sh"]
