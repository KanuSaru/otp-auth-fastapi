# Image for the OTP Auth API.
#   docker build -t otp-auth-api .
#   docker run -p 8000:8000 -e SECRET_KEY=... otp-auth-api
# docker compose up does all of this with development settings.

FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

# Dependencies first, so code changes don't reinstall them.
COPY requirements.txt .
RUN pip install -r requirements.txt

COPY app ./app

# Run as a normal user. The SQLite database lives in /data (mount a volume there).
RUN useradd --create-home --uid 1000 appuser \
    && mkdir /data && chown appuser:appuser /data
USER appuser

ENV DATABASE_URL=sqlite:////data/auth.db \
    PORT=8000
VOLUME ["/data"]
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import os, urllib.request; urllib.request.urlopen(f'http://127.0.0.1:{os.environ[\"PORT\"]}/health', timeout=4)"

# PORT is set by hosts such as Railway or Render. Behind their proxy, set
# FORWARDED_ALLOW_IPS (read by Uvicorn) so the rate limit sees real client IPs.
CMD ["sh", "-c", "exec uvicorn app.main:app --host 0.0.0.0 --port \"$PORT\" --proxy-headers"]
