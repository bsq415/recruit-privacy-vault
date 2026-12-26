FROM python:3.12-slim AS base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONIOENCODING=utf-8
WORKDIR /srv
RUN pip install --no-cache-dir --upgrade pip && useradd --create-home --uid 10001 app && mkdir /data && chown app:app /data
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app app
COPY pii_redact pii_redact
COPY scripts scripts

FROM base AS test
COPY requirements-dev.txt .
RUN pip install --no-cache-dir -r requirements-dev.txt
COPY docs docs
COPY tests tests
USER app
CMD ["python", "-m", "pytest", "-n", "4", "-p", "no:cacheprovider"]

FROM base AS run
USER app
ENV HOST=0.0.0.0 PORT=8000 KMS_FILE=/data/kek.json ANCHOR_FILE=/data/audit_anchor.jsonl SECRETS_FILE=/data/secrets.json
EXPOSE 8000
CMD ["python", "-m", "app"]
