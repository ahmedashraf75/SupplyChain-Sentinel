FROM python:3.12-slim

# Install Node.js 20 and cdxgen so SBOM generation works inside the container
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates gnupg \
    && mkdir -p /etc/apt/keyrings \
    && curl -fsSL https://deb.nodesource.com/setup_20.x | bash - \
    && apt-get install -y --no-install-recommends nodejs \
    && npm install -g @cyclonedx/cdxgen \
    && apt-get clean && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY demo-app ./demo-app
RUN cd demo-app && npm ci --omit=dev

COPY config ./config
COPY platform ./platform
COPY sample-data ./sample-data
COPY pytest.ini .

ENV PYTHONPATH=/app/platform
ENV AUTO_SEED_ON_START=1
ENV PORT=5000

EXPOSE 5000

CMD ["sh", "-c", "gunicorn --chdir /app/platform --bind 0.0.0.0:${PORT:-5000} --workers 2 --timeout 120 backend.app:app"]
