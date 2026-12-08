FROM node:20-slim

# Python, and Debian's Chromium + driver for the SPA-rendering probe
# (code review P2-48: signed distribution packages at the paths
# scans/_browser.py uses, no third-party apt repository).
RUN apt-get update \
    && apt-get upgrade -y \
    && apt-get install -y --no-install-recommends \
        python3 python3-pip python3-venv ca-certificates \
        chromium chromium-driver \
        fonts-ipafont-gothic fonts-wqy-zenhei fonts-thai-tlwg fonts-kacst fonts-freefont-ttf \
    && rm -rf /var/lib/apt/lists/*

ENV BROWSER_PATH=/usr/bin/chromium \
    CHROMEDRIVER_PATH=/usr/bin/chromedriver \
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
RUN npm install --omit=dev \
    && chown -R node:node /usr/src/app/hf

USER node
EXPOSE 8080
CMD ["npm", "start"]
