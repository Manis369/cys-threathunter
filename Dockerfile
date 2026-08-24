# CodeSentinel container image.
# Bundles the Python pipeline plus the pip-installable static-analysis
# tools (Semgrep, Bandit, pip-audit). Gitleaks (Go binary) is downloaded
# directly since it isn't distributed on PyPI. Node/npm is NOT included --
# add it in a derived image if you need npm-audit support for JS/TS repos.
FROM python:3.11-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
        git \
        curl \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Install gitleaks (secret scanning binary)
ARG GITLEAKS_VERSION=8.21.2
RUN curl -sSL "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" \
      -o /tmp/gitleaks.tar.gz \
    && tar -xzf /tmp/gitleaks.tar.gz -C /usr/local/bin gitleaks \
    && rm /tmp/gitleaks.tar.gz \
    && gitleaks version

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

ENTRYPOINT ["python", "main.py"]
CMD ["--check-keys"]
