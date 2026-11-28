FROM python:3.12-slim-bookworm

WORKDIR /srv/poc
COPY scripts/install-scanners.sh /srv/poc/scripts/install-scanners.sh
RUN chmod +x /srv/poc/scripts/install-scanners.sh && \
    /srv/poc/scripts/install-scanners.sh && \
    rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && \
    python3 -m spacy download en_core_web_sm

COPY . .

RUN useradd -m -u 10001 pocuser && \
    mkdir -p /srv/poc/data && \
    chown -R pocuser:pocuser /srv/poc

USER pocuser
EXPOSE 8080 8081
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8080"]
