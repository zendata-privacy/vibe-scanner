FROM node:20-slim

# Python, fonts and the libraries Chrome needs, each pinned to its Debian 12
# upstream version (security revisions still install).
RUN apt-get update \
    && apt-get upgrade -y \
    && apt-get install -y --no-install-recommends \
        python3=3.11.2-1* python3-pip=23.0.1* python3-venv=3.11.2-1* \
        fonts-ipafont-gothic=00303-23* fonts-wqy-zenhei=0.9.45-8* fonts-thai-tlwg=1:0.7.3-1* \
        fonts-kacst=2.01* fonts-freefont-ttf=20120503-10* \
        ca-certificates=20250419* fonts-liberation=1:1.07.4-11* libasound2=1.2.8-1* libatk-bridge2.0-0=2.46.0-5* \
        libatk1.0-0=2.46.0-5* libatspi2.0-0=2.46.0-5* libcairo2=1.16.0-7* libcups2=2.4.2-3* \
        libcurl3-gnutls=7.88.1-10* libdbus-1-3=1.14.10-1* libexpat1=2.5.0-1* libgbm1=22.3.6-1* \
        libglib2.0-0=2.74.6-2* libgtk-3-0=3.24.38-2* libnspr4=2:4.35-1* libnss3=2:3.87.1-1* \
        libpango-1.0-0=1.50.12* libudev1=252.39-1* libvulkan1=1.3.239.0-1* libx11-6=2:1.8.4-2* \
        libxcb1=1.15-1* libxcomposite1=1:0.4.5-1* libxdamage1=1:1.1.6-1* libxext6=2:1.3.4-1* \
        libxfixes3=1:6.0.0-2* libxkbcommon0=1.5.0-1* libxrandr2=2:1.5.2-2* xdg-utils=1.1.3-4.1* \
        curl=7.88.1-10* unzip=6.0-28* \
    && rm -rf /var/lib/apt/lists/*

# Chrome for Testing at a fixed version, with its matching chromedriver.
# Google keeps every version downloadable, so the pin stays buildable (Debian's
# chromium and Google's apt repository drop old versions within weeks). Both
# archives are checked against their SHA-256 before anything is unpacked.
# To update: set the three ARGs from
# https://googlechromelabs.github.io/chrome-for-testing/ and rebuild.
ARG CHROME_VERSION=159.0.8154.59
ARG CHROME_SHA256=90a50ae501264dcba9ebacf3986475a8ca4fc42c455d06e431da85bea4cca423
ARG CHROMEDRIVER_SHA256=2c0b1f0fb3d0cbbdbb53616616c28826126e50edf83ef6f52f2688278f8c5c17
RUN set -eu; \
    base="https://storage.googleapis.com/chrome-for-testing-public/${CHROME_VERSION}/linux64"; \
    tmp="$(mktemp -d)"; \
    curl -fsSL -o "$tmp/chrome.zip" "$base/chrome-linux64.zip"; \
    curl -fsSL -o "$tmp/driver.zip" "$base/chromedriver-linux64.zip"; \
    echo "${CHROME_SHA256}  $tmp/chrome.zip" | sha256sum -c -; \
    echo "${CHROMEDRIVER_SHA256}  $tmp/driver.zip" | sha256sum -c -; \
    unzip -q "$tmp/chrome.zip" -d "$tmp"; unzip -q "$tmp/driver.zip" -d "$tmp"; \
    mv "$tmp/chrome-linux64" /opt/chrome; mv "$tmp/chromedriver-linux64" /opt/chromedriver; \
    rm -rf "$tmp"; \
    /opt/chrome/chrome --version; /opt/chromedriver/chromedriver --version

ENV BROWSER_PATH=/opt/chrome/chrome \
    CHROMEDRIVER_PATH=/opt/chromedriver/chromedriver \
    PORT=8080 \
    NODE_ENV=production \
    PYTHON_BIN=/usr/src/app/venv/bin/python \
    HF_HOME=/usr/src/app/hf \
    GLINER_REVISION=40ec419335d09393f298636f471328b722c6da9e

WORKDIR /usr/src/app

COPY requirements.txt ./
RUN python3 -m venv /usr/src/app/venv \
    && /usr/src/app/venv/bin/pip install --no-cache-dir -r requirements.txt

# The model is downloaded here, at the pinned revision, and never at scan time.
RUN /usr/src/app/venv/bin/python -c "import os; from gliner import GLiNER; GLiNER.from_pretrained('urchade/gliner_medium-v2.1', revision=os.environ['GLINER_REVISION'])"
ENV HF_HUB_OFFLINE=1 TRANSFORMERS_OFFLINE=1

COPY scans/ ./scans/
COPY utils/ ./utils/
COPY server/ ./server/

WORKDIR /usr/src/app/server
RUN npm ci --omit=dev \
    && chown -R node:node /usr/src/app/hf

USER node
EXPOSE 8080
# Liveness probe against the app's own route (401 behind basic auth still means alive).
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:8080/api/health').then(r => process.exit(r.status < 500 ? 0 : 1), () => process.exit(1))"
CMD ["npm", "start"]
