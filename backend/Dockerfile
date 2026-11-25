FROM python:3.12-slim

WORKDIR /app

COPY backend/pyproject.toml /app/backend/pyproject.toml
COPY backend/app /app/backend/app
COPY configs /app/configs

RUN pip install --no-cache-dir -e /app/backend

ENV HITD_HOST=0.0.0.0 \
    HITD_PORT=8000 \
    HITD_DB_URL=sqlite+aiosqlite:////app/data/hitd.db \
    HITD_SANDBOX_ROOTS=/app/sandbox \
    HITD_CONFIG_DIR=/app/configs

RUN mkdir -p /app/data /app/sandbox

EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--app-dir", "/app/backend", "--host", "0.0.0.0", "--port", "8000"]
