FROM python:3.12.2-slim

COPY --from=ghcr.io/astral-sh/uv:0.9.5 /uv /uvx /bin/

WORKDIR /app

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    UV_LINK_MODE=copy \
    PATH="/app/.venv/bin:$PATH"

COPY pyproject.toml uv.lock ./

RUN uv sync --locked --no-dev --no-install-project

COPY sentinel ./sentinel
COPY main.py ./

RUN groupadd --system sentinel \
    && useradd --system \
       --gid sentinel \
       --create-home sentinel

USER sentinel

EXPOSE 8000

HEALTHCHECK --interval=30s \
    --timeout=5s \
    --start-period=10s \
    --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http' + '://' + '127.0.0.1:8000/health', timeout=3)"

CMD ["uvicorn", "sentinel.api:app", "--host", "0.0.0.0", "--port", "8000"]
