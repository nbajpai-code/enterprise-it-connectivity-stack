FROM python:3.11-slim

WORKDIR /app
COPY pyproject.toml README.md ./
COPY triage ./triage
RUN pip install --no-cache-dir --no-deps .

EXPOSE 8090
CMD ["net-triage", "serve", "--host", "0.0.0.0", "--port", "8090", "--db", "/tmp/triage_ledger.db"]
