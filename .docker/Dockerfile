# Builder Stage
FROM python:3.13.18-slim-trixie@sha256:608ead88b4be5e5f73e861b3fc7cc07076c9565a907051140a252e4d7be36534 as builder

WORKDIR /app

# Install dependencies required by pycairo (and xhtml2pdf)
RUN apt-get update && apt-get install -y \
    build-essential \
    pkg-config \
    libcairo2-dev \
    && rm -rf /var/lib/apt/lists/*

# Poetry (OSS-01 R-01). A base image that already has Poetry keeps its own: the script finds it and installs nothing. A
# base image that has none (the official Python image) gets the version that .docker/poetry-requirements.txt pins by
# hash, in /opt/poetry. Never into /usr/local: the final stage copies this stage's site-packages and /usr/local/bin, and
# Poetry is a build tool that it must not receive from here.
COPY .docker/install_poetry.sh .docker/poetry-requirements.txt /tmp/poetry/
RUN sh /tmp/poetry/install_poetry.sh

COPY pyproject.toml poetry.lock* ./

RUN poetry config virtualenvs.create false
RUN --mount=type=cache,target=/root/.cache/pypoetry \
    poetry install --only main --no-root --no-interaction --no-ansi

# User guide (DOCS-INFRA-01): the static site under /docs/, built in a stage of its own so the final image gets the
# HTML and the offline zip but none of the build tools (the `docs` dependency group stays here).
FROM python:3.13.18-slim-trixie@sha256:608ead88b4be5e5f73e861b3fc7cc07076c9565a907051140a252e4d7be36534 as userdocs

WORKDIR /app

# Poetry, as in the builder stage: the base image's own, or the pinned one in /opt/poetry.
COPY .docker/install_poetry.sh .docker/poetry-requirements.txt /tmp/poetry/
RUN sh /tmp/poetry/install_poetry.sh

COPY pyproject.toml poetry.lock* ./
RUN poetry config virtualenvs.create false
RUN --mount=type=cache,target=/root/.cache/pypoetry \
    poetry install --only docs --no-root --no-interaction --no-ansi

COPY userdocs/ ./userdocs/
# The generated reference parts (DOCS-INFRA-05: settings, release notes, glossary, roles) are written from these files
# before the build; they are read as files, nothing of the application is imported.
COPY CHANGELOG.md ./CHANGELOG.md
COPY services/whats_new.py ./services/whats_new.py
COPY docs/i18n-glossary.md ./docs/i18n-glossary.md
COPY translations/tr/LC_MESSAGES/messages.po ./translations/tr/LC_MESSAGES/messages.po
# Material prints a banner about MkDocs 2.0 on every build; the versions are pinned (pyproject.toml, docs group).
ENV NO_MKDOCS_2_WARNING=true
RUN python userdocs/tools/gen_reference.py \
    && python -m mkdocs build --strict -f userdocs/mkdocs.en.yml \
    && python -m mkdocs build --strict -f userdocs/mkdocs.tr.yml \
    && python userdocs/tools/pack_offline.py

# Keycloak login theme (COMPOSE-01 part K2): the JAR for an installation that brings its own Keycloak. The product's
# Keycloak image (.docker/keycloak.Dockerfile) builds the same JAR for itself. Built from keycloak-theme/, static/css/tokens.css, the IBM Plex files, the website's logo and the product name by
# scripts/build_keycloak_theme.sh (bash and python3, no Java); the final image takes the JAR and nothing else.
FROM builder as keycloak-theme

WORKDIR /theme
COPY scripts/build_keycloak_theme.sh ./scripts/build_keycloak_theme.sh
COPY keycloak-theme/ ./keycloak-theme/
COPY static/css/tokens.css ./static/css/tokens.css
COPY static/vendor/ibm-plex/ ./static/vendor/ibm-plex/
COPY site/landing/assets/logo.svg ./site/landing/assets/logo.svg
COPY third_party/manifest.json ./third_party/manifest.json
RUN bash scripts/build_keycloak_theme.sh /theme/out

# The application tree: the build context without the theme sources and their build script, which the build context
# carries only for the stage above, and without the two Poetry files, which it carries only for the builder and userdocs
# stages. Removed in a stage of its own, so no layer of the final image holds them. LICENSE and NOTICE, the product's
# licence text and its copyright notice, come with the tree when the build context has them (.dockerignore lets them
# in): the published source tree has both at its root, and they land in /app. No instruction names either file, so a
# tree without them builds the same image less those two files.
FROM builder as tree

WORKDIR /tree
COPY . .
RUN rm -rf keycloak-theme scripts/build_keycloak_theme.sh site .docker/install_poetry.sh .docker/poetry-requirements.txt

# Final Stage
FROM python:3.13.18-slim-trixie@sha256:608ead88b4be5e5f73e861b3fc7cc07076c9565a907051140a252e4d7be36534

WORKDIR /app

RUN apt-get update && apt-get install -y \
    libcairo2 \
    && rm -rf /var/lib/apt/lists/*

# Copy installed dependencies from the builder stage
COPY --from=builder /usr/local/lib/python3.13/site-packages /usr/local/lib/python3.13/site-packages
COPY --from=builder /usr/local/bin /usr/local/bin

# The application tree (the `tree` stage above: the build context less the Keycloak theme sources).
COPY --from=tree /tree/ ./
# The Keycloak login theme for an installation with its own Keycloak; nothing in the application reads it. Before
# the notices step: the JAR carries a modified Keycloak template, and the notices name it when the JAR is here.
COPY --from=keycloak-theme /theme/out/secops-keycloak-theme.jar ./deploy/compose/keycloak/login-theme.jar
# The built user guide (served by routes/userdocs.py); the sources copied above are not read at run time.
COPY --from=userdocs /app/userdocs/site /app/userdocs/site

COPY .docker/entrypoint.sh /app/entrypoint.sh
RUN chmod +x /app/entrypoint.sh

# PROD-02-F2-3: reportlab ships Type 1 fonts (*.pfb: Adobe and Monotype files of unclear licence, and callig15) and the
# DarkGarden font (GPL-2.0-or-later) that nothing in the application loads. The PDFs use the DejaVu TrueType files in
# static/fonts/, the standard font names (Helvetica, Courier ...) need no file, and the Type 1 lookups are reached only
# by an embedded Type 1 face, a Type 1 @font-face or an SVG with text drawn to a bitmap; the application has none of
# them. The files go before the notices are written, so the notices name nothing the image does not carry. The TrueType
# files (Vera*.ttf, hb-test.ttf) and bitstream-vera-license.txt stay. The step fails when the directory is missing, a
# file survives or Vera.ttf is gone, so a change in reportlab cannot pass unnoticed.
RUN set -eu; \
    fonts="$(python -c 'import os, reportlab; print(os.path.join(os.path.dirname(reportlab.__file__), "fonts"))')"; \
    test -d "$fonts"; \
    find "$fonts" -type f \( -name 'DarkGarden*' -o -name '*.pfb' \) -delete; \
    test -z "$(find "$fonts" -type f \( -name 'DarkGarden*' -o -name '*.pfb' \))"; \
    test -f "$fonts/Vera.ttf"

# PROD-02-F2-5: the image's site-packages must say what is on disk. Two things in it did not.
# 1. The builder's site-packages is laid over the base image's own. The builder replaced the older version of some
#    packages (certifi, requests, urllib3, cryptography ... came with the base for poetry) and removed their
#    *.dist-info; the base layer kept them. The files are the builder's, but a scanner (Trivy, Syft, Fortify) reports
#    both versions, one of them wrong. The script keeps, per package, the *.dist-info the builder has and removes the
#    rest, and stops the build when it cannot tell which that is.
# 2. setuptools and wheel come from the base image. The application does not import them (nor pkg_resources or
#    distutils; checked in the image, internal plan PROD-02, "PROD-02-F2-5"), and
#    setuptools vendors a dozen libraries of its own (autocommand, LGPL-3.0, among them) that no notice names. They
#    go, with the .pth file and the vendored dist-info. The check after the removal fails the build when any of it is
#    still there. pip stays (it carries its own licence files); the application has no run-time use for it either,
#    but it is the base image's tool, not this build's choice.
COPY .docker/prune_site_packages.py /tmp/prune_site_packages.py
RUN --mount=type=bind,from=builder,source=/usr/local/lib/python3.13/site-packages,target=/mnt/builder-site-packages \
    set -eu; \
    site=/usr/local/lib/python3.13/site-packages; \
    python /tmp/prune_site_packages.py dedupe "$site" --reference /mnt/builder-site-packages; \
    PIP_ROOT_USER_ACTION=ignore python -m pip uninstall --yes setuptools wheel; \
    python /tmp/prune_site_packages.py absent "$site" setuptools wheel; \
    rm -f /tmp/prune_site_packages.py

# PROD-02-F2: the third-party notices ship inside the image, written from what is installed here (the Python
# packages of poetry.lock's main group and everything else in this environment), the vendored assets and
# third_party/manifest.json. --strict stops the build when a main-group package is missing or has no licence text.
# OS_PACKAGES.txt names each operating system package with its source package, which the written offer refers to.
# NOTICE_CONTACT (a build argument) is the address the written offer names; empty means "the address in your
# licence agreement". The generator is not needed at run time and is removed; third_party/ (licence texts) stays.
ARG NOTICE_CONTACT=""
RUN python scripts/third_party_notices.py app --strict --include-other-installed --contact "$NOTICE_CONTACT" --output-dir /app \
 && dpkg-query -W -f='${binary:Package}\t${Version}\t${source:Package}\t${source:Version}\n' > /app/OS_PACKAGES.txt \
 && rm -rf /app/scripts

EXPOSE 5000
ENTRYPOINT ["./entrypoint.sh"]

# The licence of the product's own code in this image (the third-party parts are listed in THIRD_PARTY_NOTICES.txt), and
# where its source is. The address is a build argument and empty unless the build gives one:
#   docker build --build-arg IMAGE_SOURCE=<address of the source repository> -f .docker/Dockerfile .
ARG IMAGE_SOURCE=""
LABEL org.opencontainers.image.licenses="AGPL-3.0-only" \
      org.opencontainers.image.source="${IMAGE_SOURCE}"

# SEC-05: immutable root-owned application, a distinct fixed identity from scan-runner (65532).
# Python needs no writable __pycache__; PDF/font caches and temporary artifacts belong in /tmp.
RUN chown -R root:root /app \
 && chmod -R u=rwX,go=rX /app \
 && groupadd --system --gid 10001 dashboard \
 && useradd --system --uid 10001 --gid 10001 --home-dir /tmp --no-create-home --shell /usr/sbin/nologin dashboard
ENV PYTHONDONTWRITEBYTECODE=1 HOME=/tmp XDG_CACHE_HOME=/tmp/.cache
USER 10001:10001
