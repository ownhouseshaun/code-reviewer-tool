# code-reviewer with every scanner installed. Build on the server (it needs internet access once).
FROM python:3.14-slim

# "latest" looks up the newest official release; set a version to pin it, e.g. --build-arg TRIVY_VERSION=0.60.0
ARG GITLEAKS_VERSION=latest
ARG TRIVY_VERSION=latest

RUN set -eu; apt-get update && apt-get install -y --no-install-recommends git curl ca-certificates; \
    latest() { curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/$1/releases/latest" | sed 's#.*/tag/v##'; }; \
    GV="$GITLEAKS_VERSION"; [ "$GV" = latest ] && GV=$(latest gitleaks/gitleaks); \
    TV="$TRIVY_VERSION"; [ "$TV" = latest ] && TV=$(latest aquasecurity/trivy); \
    echo "gitleaks $GV, trivy $TV"; \
    curl -fsSL "https://github.com/gitleaks/gitleaks/releases/download/v${GV}/gitleaks_${GV}_linux_x64.tar.gz" | tar -xz -C /usr/local/bin gitleaks; \
    curl -fsSL "https://github.com/aquasecurity/trivy/releases/download/v${TV}/trivy_${TV}_Linux-64bit.tar.gz" | tar -xz -C /usr/local/bin trivy; \
    gitleaks version; trivy --version | head -1; \
    apt-get purge -y curl && apt-get autoremove -y && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/code-reviewer
COPY pyproject.toml README.md ./
COPY src ./src
COPY policies ./policies
RUN pip install --no-cache-dir '.[app]'

RUN useradd --create-home reviewer && mkdir -p /data && chown reviewer /data
USER reviewer
# Fetch Trivy's vulnerability database at build time so reviews work offline.
RUN trivy fs --download-db-only --quiet || true

ENV CODE_REVIEWER_POLICIES=/opt/code-reviewer/policies
WORKDIR /work
# Command:  docker run --rm -v "$PWD:/work" code-reviewer
# Web app:  docker run -d -p 8600:8600 -v cr-data:/data --entrypoint code-reviewer-web code-reviewer \
#               serve --host 0.0.0.0 --data /data          (create users first with: ... add-user NAME --admin)
ENV CODE_REVIEWER_DATA=/data
EXPOSE 8600
ENTRYPOINT ["code-reviewer"]
CMD ["."]
