# Backend image. Production hardening and frontend delivery belong to B12.
FROM python:3.12.16-slim

COPY --from=ghcr.io/astral-sh/uv:0.14.0 /uv /usr/local/bin/uv

ENV UV_PYTHON_DOWNLOADS=never \
    UV_COMPILE_BYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app/backend

# Dependencies are installed first so source edits do not invalidate this layer.
COPY backend/pyproject.toml backend/uv.lock ./
RUN uv sync --locked --no-dev --no-install-project

COPY backend/src ./src
RUN uv sync --locked --no-dev

RUN useradd --system --uid 10001 --no-create-home sentinel
USER sentinel

ENV PATH="/app/backend/.venv/bin:$PATH"
EXPOSE 8081

CMD ["uvicorn", "--factory", "sentinel.main:create_app", "--host", "0.0.0.0", "--port", "8081"]
