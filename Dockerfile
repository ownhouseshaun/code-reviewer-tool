# code-reviewer with every scanner installed. Build on the server (it needs internet access once).
FROM python:3.14-slim

# "latest" looks up the newest official release; set a version to pin it, e.g. --build-arg TRIVY_VERSION=0.60.0
ARG GITLEAKS_VERSION=latest
ARG TRIVY_VERSION=latest

RUN set -eu; apt-get update && apt-get install -y --no-install-recommends git curl ca-certificates nodejs npm; \
    latest() { curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/$1/releases/latest" | sed 's#.*/tag/v##'; }; \
    GV="$GITLEAKS_VERSION"; [ "$GV" = latest ] && GV=$(latest gitleaks/gitleaks); \
    TV="$TRIVY_VERSION"; [ "$TV" = latest ] && TV=$(latest aquasecurity/trivy); \
    echo "gitleaks $GV, trivy $TV"; \
    curl -fsSL "https://github.com/gitleaks/gitleaks/releases/download/v${GV}/gitleaks_${GV}_linux_x64.tar.gz" | tar -xz -C /usr/local/bin gitleaks; \
    curl -fsSL "https://github.com/aquasecurity/trivy/releases/download/v${TV}/trivy_${TV}_Linux-64bit.tar.gz" | tar -xz -C /usr/local/bin trivy; \
    gitleaks version; trivy --version | head -1; npm --version; \
    apt-get purge -y curl && apt-get autoremove -y && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/code-reviewer
COPY pyproject.toml uv.lock README.md ./
COPY src ./src
COPY policies ./policies
# Install exactly the versions in uv.lock (the versions the review checks), with their file hashes, then the app.
# --no-deps: the lock is already the complete, resolved list. pip must not re-resolve it, because uv.lock
# deliberately overrides versions Semgrep pins (see [tool.uv] in pyproject.toml).
RUN pip install --no-cache-dir uv \
    && uv export --frozen --no-dev --extra app --no-emit-project -o /tmp/requirements.txt \
    && pip install --no-cache-dir --no-deps --require-hashes -r /tmp/requirements.txt \
    && pip install --no-cache-dir --no-deps . \
    && pip uninstall -y uv && rm /tmp/requirements.txt

# Works as the built-in "reviewer" user or as any host user (docker run --user "$(id -u):$(id -g)"),
# so reports written to a mounted folder belong to whoever ran the review.
ENV HOME=/tmp TRIVY_CACHE_DIR=/opt/trivy-cache
# Trivy's vulnerability database is fetched at build time, readable by every user, so reviews work offline.
RUN mkdir -p /opt/trivy-cache && trivy fs --download-db-only --quiet && chmod -R a+rX /opt/trivy-cache
RUN useradd --create-home reviewer && mkdir -p /data && chown reviewer /data
USER reviewer

ENV CODE_REVIEWER_POLICIES=/opt/code-reviewer/policies
WORKDIR /work
# Command:  docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/work" code-reviewer
# Web app:  docker run -d -p 8600:8600 -v cr-data:/data --entrypoint code-reviewer-web code-reviewer \
#               serve --host 0.0.0.0 --data /data          (create users first with: ... add-user NAME --admin)
ENV CODE_REVIEWER_DATA=/data
EXPOSE 8600
ENTRYPOINT ["code-reviewer"]
CMD ["."]
