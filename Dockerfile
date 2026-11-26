# code-reviewer with every scanner installed. Build on the server (it needs internet access once).
FROM python:3.14-slim

ARG GITLEAKS_VERSION=8.28.0
ARG TRIVY_VERSION=0.67.2

RUN apt-get update && apt-get install -y --no-install-recommends git curl ca-certificates \
 && curl -fsSL "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" \
    | tar -xz -C /usr/local/bin gitleaks \
 && curl -fsSL "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz" \
    | tar -xz -C /usr/local/bin trivy \
 && apt-get purge -y curl && apt-get autoremove -y && rm -rf /var/lib/apt/lists/*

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
