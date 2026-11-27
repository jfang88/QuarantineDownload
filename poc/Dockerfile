FROM python:3.12-slim-bookworm

RUN apt-get update -qq && \
    apt-get install -y -qq --no-install-recommends \
      clamav \
      yara \
      file \
      curl \
      ca-certificates && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /srv/poc
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

RUN useradd -m -u 10001 pocuser && \
    mkdir -p /srv/poc/data && \
    chown -R pocuser:pocuser /srv/poc

USER pocuser
EXPOSE 8080 8081
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8080"]
