FROM python:3.10-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY . ./

RUN useradd --create-home --uid 10001 appuser \
    && mkdir -p /var/lib/cyberdefense \
    && chown -R appuser:appuser /app /var/lib/cyberdefense

USER appuser
EXPOSE 8080

CMD ["waitress-serve", "--listen=0.0.0.0:8080", "--threads=8", "app:app"]
