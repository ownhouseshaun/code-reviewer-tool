# code-reviewer with every scanner installed. Build on the server (it needs internet access once).
#
# Everything comes from official images on Docker Hub, the same place as the Python base image: Trivy, gitleaks,
# Node.js, and git from Debian's own buildpack-deps image (the same Debian release and git package apt would install).
# Nothing is downloaded from GitHub or from Debian's package servers, which can be slow or unreachable from some
# networks, and Docker shows progress for every download and retries it.
# "latest" uses the newest release; pin one with e.g. --build-arg TRIVY_VERSION=0.77.0 --build-arg GITLEAKS_VERSION=v8.30.1
ARG TRIVY_VERSION=latest
ARG GITLEAKS_VERSION=latest
ARG NODE_VERSION=22

FROM aquasec/trivy:${TRIVY_VERSION} AS trivy
FROM zricethezav/gitleaks:${GITLEAKS_VERSION} AS gitleaks
FROM node:${NODE_VERSION}-slim AS node

# git and every library it uses (for https repository links), gathered under /staging at their own paths.
FROM buildpack-deps:trixie-scm AS git
RUN set -eu; mkdir -p /staging; \
    for f in /usr/bin/git /usr/lib/git-core/*; do \
      if [ -f "$f" ] && [ -x "$f" ]; then ldd "$f" 2>/dev/null | awk '/=> \//{print $3}'; fi; \
    done | sort -u > /tmp/libs; \
    cp -a --parents /usr/bin/git /usr/lib/git-core /usr/share/git-core /staging/; \
    while read -r lib; do \
      dir=$(dirname "$(readlink -f "$lib")"); mkdir -p "/staging$dir"; cp -L "$lib" "/staging$dir/"; \
    done < /tmp/libs

FROM python:3.14-slim
COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy
COPY --from=gitleaks /usr/bin/gitleaks /usr/local/bin/gitleaks
COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY --from=node /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/npm
COPY --from=git /staging/ /opt/git-staging/
# Libraries the base image already has are kept (--update=none); only the missing ones are added. Then every git
# program is checked: a library that is missing or too old for it stops the build here, with its name.
RUN set -eu; \
    cp -r --update=none /opt/git-staging/. /; rm -rf /opt/git-staging; ldconfig; \
    for f in /usr/bin/git /usr/lib/git-core/*; do \
      if [ -f "$f" ] && [ -x "$f" ] && ldd "$f" 2>&1 | grep "not found"; then echo "git can't run: $f" >&2; exit 1; fi; \
    done; \
    ln -s ../lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm; \
    ln -s ../lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx; \
    git --version; gitleaks version; trivy --version | head -1; echo "node $(node --version), npm $(npm --version)"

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
# Up to 3 tries of 10 minutes each: a stalled download fails the build with a message instead of hanging.
RUN set -eu; mkdir -p /opt/trivy-cache; \
    for try in 1 2 3; do \
      if timeout 600 trivy fs --download-db-only --quiet; then break; fi; \
      if [ "$try" = 3 ]; then echo "Could not download Trivy's vulnerability database (3 tries)." >&2; exit 1; fi; \
      echo "Trivy database download failed or stalled; trying again ($try of 3)" >&2; sleep 15; \
    done; \
    chmod -R a+rX /opt/trivy-cache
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
