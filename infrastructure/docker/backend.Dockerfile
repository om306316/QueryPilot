FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
RUN groupadd --system querypilot && useradd --system --gid querypilot querypilot
COPY pyproject.toml ./
COPY infrastructure/docker/requirements.lock ./requirements.lock
COPY backend ./backend
COPY ai_engine ./ai_engine
RUN pip install --no-cache-dir --require-hashes -r requirements.lock \
    && pip install --no-cache-dir --no-deps . \
    && pip check \
    && chown -R querypilot:querypilot /app
USER querypilot
EXPOSE 8000
CMD ["uvicorn", "backend.app.main:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000", "--no-access-log", "--no-proxy-headers"]
