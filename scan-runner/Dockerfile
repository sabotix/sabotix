# Build context: repository-root/scan-runner
# SEC-02b: the base image is pinned by the digest of its multi-arch index, read on 2026-09-30 with `docker buildx imagetools
# inspect debian:bookworm-slim` (the registry's Docker-Content-Digest for the tag is the same). Docker pulls by digest and
# ignores the tag while one is present; the tag is there for the reader. To move the base image, see scan-runner/README.md,
# "Bumping the base image".
# There is deliberately no `# syntax=` directive: it would pull a BuildKit frontend from Docker Hub by tag at build time,
# and this file uses nothing the frontend built into BuildKit lacks (no heredocs, `RUN --mount`, `COPY --chmod`/`--link`/
# `--parents`). If a change ever needs one, pin it by digest (docker/dockerfile:<version>@sha256:...).
FROM debian:bookworm-slim@sha256:3783cc01769c7b2b1b83a5c5ad96c815348e28ed7da68e2e3687004faa906251

# SEC-02: each scanner version is followed by the SHA-256 of the exact file the build downloads for it. The build
# checks every download with `sha256sum --check` before it unpacks or installs it, and stops on a mismatch. The
# digests are those of the linux/amd64 files, and each tool but Dependency-Check has a second digest, `<TOOL>_SHA256_ARM64`, for
# the linux/arm64 file of the same version (RUNNER-ARM64-01: the Docker Compose installation runs on arm64 machines without
# emulation). Production builds and runs linux/amd64 only. The first RUN below picks the file name and the digest by the
# build's architecture (`dpkg --print-architecture`) and stops on any other. Both digests of a tool come from the same
# publisher file for the same version, read on 2026-12-21 (the commands are in scan-runner/README.md).
# To bump a scanner, change its version and both of its digests together, in one commit. Take the digest from the release's
# own checksum material after verifying that material's signature (the commands per tool are in scan-runner/README.md,
# "Bumping a scanner version"). Never take it from the file you are about to check, and never fetch a checksums file
# during the build: a checksum that comes from the same place as the file only moves the trust.
# tests/test_sec_02_scan_runner_checksums.py fails on a version without a digest and on a download without a check.
# Trivy: trivy_<version>_Linux-64bit.tar.gz (amd64) and trivy_<version>_Linux-ARM64.tar.gz (arm64), from
# trivy_<version>_checksums.txt (cosign bundle .sigstore.json; the amd64 line of 0.77.0 verified 2026-12-10 with cosign 2.4.1,
# see scan-runner/README.md; the arm64 line is of the same checksums file, whose signature was not checked again for it).
ARG TRIVY_VERSION=0.77.0
ARG TRIVY_SHA256=c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6
ARG TRIVY_SHA256_ARM64=fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595
# Semgrep: the manylinux_2_34 wheel pip picks here, x86_64 (amd64) or aarch64 (arm64), from PyPI's sha256 for that file (PEP 740
# provenance). The arm64 digest is the one PyPI's JSON API lists for the aarch64 wheel of this version on 2026-12-21.
ARG SEMGREP_VERSION=1.177.0
ARG SEMGREP_SHA256=32d92d0cd2e18a1495b32abfef926be0ed3c972d8cd169bffe6cbb8418e3bb5e
ARG SEMGREP_SHA256_ARM64=f27725632d468fb1a0d740ce5a98e406376a88de91fc6f902fb9fb3b1d6ed4d9
# OSV-Scanner: osv-scanner_linux_amd64 and osv-scanner_linux_arm64, from osv-scanner_SHA256SUMS (SLSA provenance
# multiple.intoto.jsonl; not checked again for the arm64 line).
ARG OSV_SCANNER_VERSION=2.6.0
ARG OSV_SCANNER_SHA256=ca69b3d3cd08f889a49dc0a383122f71cc528b83803671df5fd874d97485b108
ARG OSV_SCANNER_SHA256_ARM64=2c71403eb443d05891c4f268c3ad771cf4f16e5443463fd7851ef8f454d3c7e4
# Syft: syft_<version>_linux_amd64.tar.gz and syft_<version>_linux_arm64.tar.gz, from syft_<version>_checksums.txt (cosign
# .sig and .pem; not checked again for the arm64 line).
ARG SYFT_VERSION=1.52.0
ARG SYFT_SHA256=caeedb81fb0491615f1ebd1761e4145d41ee86dd2cc7bf80669f9f5ad9d6133d
ARG SYFT_SHA256_ARM64=c46d5e4c28e12aa4c5becfaa343ef1c7f89045b6b895f2c21d471c62db09c706
# Dependency-Check: dependency-check-<version>-release.zip, a Java archive for every architecture (one digest; the JRE is
# the Debian package openjdk-17-jre-headless of the build's architecture). No checksum file upstream: the digest of the file
# whose GPG signature (.asc) verified against key 259A55407DD6C00299E6607EFFDE55BE73A2D1ED.
ARG DEPENDENCY_CHECK_VERSION=12.2.2
ARG DEPENDENCY_CHECK_SHA256=bf07fefd81af3094c5f6850423b014df44db62ce2dbad0f79079a90df675e44a
# Gitleaks (SCANCFG-01 phase 3): gitleaks_<version>_linux_x64.tar.gz (amd64) and gitleaks_<version>_linux_arm64.tar.gz (arm64),
# from gitleaks_<version>_checksums.txt (no signature of that file was checked: each digest is the line of the file for its
# archive, read over TLS from the release on 2026-10-23 (amd64) and 2026-12-21 (arm64), so it moves the trust to the release
# page; v8.30.1 is the version the CI templates run).
ARG GITLEAKS_VERSION=8.30.1
ARG GITLEAKS_SHA256=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb
ARG GITLEAKS_SHA256_ARM64=e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080
# Grype (MS-GRYPE-01): grype_<version>_linux_amd64.tar.gz and grype_<version>_linux_arm64.tar.gz, from
# grype_<version>_checksums.txt (cosign bundle .sigstore.json, the Trivy style; the amd64 line of 0.122.1 verified 2026-12-11
# with cosign 2.4.1, see scan-runner/README.md; the arm64 line is of the same checksums file, not verified again for it).
ARG GRYPE_VERSION=0.122.1
ARG GRYPE_SHA256=f1ba7e2917ee1395618de20a98da0aa7c0fb1788927797651047c50502a37538
ARG GRYPE_SHA256_ARM64=819e5be3d9516432fedb7b6b56df7306c3a16607606dfc05826eefbb00e471da

ENV HOME=/tmp \
    PATH=/opt/scan-runner/bin:/opt/tools:$PATH \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    TRIVY_VERSION=${TRIVY_VERSION} \
    SEMGREP_VERSION=${SEMGREP_VERSION} \
    OSV_SCANNER_VERSION=${OSV_SCANNER_VERSION} \
    SYFT_VERSION=${SYFT_VERSION} \
    DEPENDENCY_CHECK_VERSION=${DEPENDENCY_CHECK_VERSION} \
    GITLEAKS_VERSION=${GITLEAKS_VERSION} \
    GRYPE_VERSION=${GRYPE_VERSION}

# Every download lands in /tmp/downloads and is checked against its digest before it is unpacked or installed. Semgrep
# comes from PyPI: `pip download` fetches the one wheel, which is checked like the others and installed from that file.
# SEC-02b: its Python dependencies install from semgrep-requirements.txt, the hash lock that
# scan-runner/update-semgrep-requirements.sh writes for this SEMGREP_VERSION. --require-hashes makes pip refuse any file
# the lock does not name by SHA-256; --no-deps keeps it from resolving anything else, including for the Semgrep wheel;
# --only-binary=:all: keeps it from building a source archive, which would fetch build requirements nothing checks.
# `pip check` then fails the build when the wheel needs something the lock lacks (a Semgrep bump without a new lock).
COPY semgrep-requirements.txt /tmp/semgrep-requirements.txt
# RUNNER-ARM64-01: the architecture decides the file names and the digests. `case` stops the build on any architecture but
# amd64 and arm64, and on arm64 it replaces each X_SHA256 of this shell with the pinned X_SHA256_ARM64, so every check
# below reads ${X_SHA256} whichever architecture it is. The Semgrep wheel is chosen by pip for the platform it runs on.
RUN arch="$(dpkg --print-architecture)" \
 && case "$arch" in \
      amd64) \
        trivy_file=Linux-64bit; gitleaks_file=linux_x64 ;; \
      arm64) \
        trivy_file=Linux-ARM64; gitleaks_file=linux_arm64; \
        TRIVY_SHA256="$TRIVY_SHA256_ARM64"; SEMGREP_SHA256="$SEMGREP_SHA256_ARM64"; \
        OSV_SCANNER_SHA256="$OSV_SCANNER_SHA256_ARM64"; SYFT_SHA256="$SYFT_SHA256_ARM64"; \
        GITLEAKS_SHA256="$GITLEAKS_SHA256_ARM64"; GRYPE_SHA256="$GRYPE_SHA256_ARM64" ;; \
      *) \
        echo "scan-runner: the pinned digests are for linux/amd64 and linux/arm64 files; build with --platform linux/amd64 or linux/arm64 (not $arch)" >&2; \
        exit 1 ;; \
    esac \
 && apt-get update \
 && apt-get install --no-install-recommends -y \
      ca-certificates curl git jq openjdk-17-jre-headless python3 python3-pip unzip \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /opt/scan-runner/bin /opt/tools /tmp/trivy-cache /workspace /reports /tmp/downloads \
 && curl -fsSL -o /tmp/downloads/trivy.tar.gz \
      "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_${trivy_file}.tar.gz" \
 && echo "${TRIVY_SHA256}  /tmp/downloads/trivy.tar.gz" | sha256sum --strict --check - \
 && tar -xzf /tmp/downloads/trivy.tar.gz -C /opt/tools trivy \
 && curl -fsSL -o /tmp/downloads/osv-scanner \
      "https://github.com/google/osv-scanner/releases/download/v${OSV_SCANNER_VERSION}/osv-scanner_linux_${arch}" \
 && echo "${OSV_SCANNER_SHA256}  /tmp/downloads/osv-scanner" | sha256sum --strict --check - \
 && mv /tmp/downloads/osv-scanner /opt/tools/osv-scanner \
 && curl -fsSL -o /tmp/downloads/syft.tar.gz \
      "https://github.com/anchore/syft/releases/download/v${SYFT_VERSION}/syft_${SYFT_VERSION}_linux_${arch}.tar.gz" \
 && echo "${SYFT_SHA256}  /tmp/downloads/syft.tar.gz" | sha256sum --strict --check - \
 && tar -xzf /tmp/downloads/syft.tar.gz -C /opt/tools syft \
 && curl -fsSL -o /tmp/downloads/gitleaks.tar.gz \
      "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_${gitleaks_file}.tar.gz" \
 && echo "${GITLEAKS_SHA256}  /tmp/downloads/gitleaks.tar.gz" | sha256sum --strict --check - \
 && tar -xzf /tmp/downloads/gitleaks.tar.gz -C /opt/tools gitleaks \
 && curl -fsSL -o /tmp/downloads/grype.tar.gz \
      "https://github.com/anchore/grype/releases/download/v${GRYPE_VERSION}/grype_${GRYPE_VERSION}_linux_${arch}.tar.gz" \
 && echo "${GRYPE_SHA256}  /tmp/downloads/grype.tar.gz" | sha256sum --strict --check - \
 && tar -xzf /tmp/downloads/grype.tar.gz -C /opt/tools grype \
 && curl -fsSL -o /tmp/downloads/dependency-check.zip \
      "https://github.com/dependency-check/DependencyCheck/releases/download/v${DEPENDENCY_CHECK_VERSION}/dependency-check-${DEPENDENCY_CHECK_VERSION}-release.zip" \
 && echo "${DEPENDENCY_CHECK_SHA256}  /tmp/downloads/dependency-check.zip" | sha256sum --strict --check - \
 && unzip -q /tmp/downloads/dependency-check.zip -d /opt/tools \
 && python3 -m pip download --no-cache-dir --no-deps --only-binary=:all: --disable-pip-version-check \
      --dest /tmp/downloads/semgrep "semgrep==${SEMGREP_VERSION}" \
 && echo "${SEMGREP_SHA256}  $(ls /tmp/downloads/semgrep/semgrep-${SEMGREP_VERSION}-*.whl)" | sha256sum --strict --check - \
 && python3 -m pip install --no-cache-dir --break-system-packages --disable-pip-version-check \
      --require-hashes --no-deps --only-binary=:all: -r /tmp/semgrep-requirements.txt \
 && python3 -m pip install --no-cache-dir --break-system-packages --disable-pip-version-check --no-deps \
      /tmp/downloads/semgrep/semgrep-${SEMGREP_VERSION}-*.whl \
 && python3 -m pip check \
 && rm -rf /tmp/downloads /tmp/semgrep-requirements.txt \
 && chmod 0755 /opt/tools/trivy /opt/tools/osv-scanner /opt/tools/syft /opt/tools/gitleaks /opt/tools/grype

# AIR-08: open-licensed (MIT) Semgrep rules, each set with its LICENSE and SOURCE (scan-runner/rules/bundled/NOTICE,
# docs/semgrep-rules.md). Refreshed only by scan-runner/update-bundled-rules.py, pinned to upstream commits; the build
# itself downloads nothing. The licensed sets (GitLab rules/lgpl, Trail of Bits, the Semgrep Registry) are not here.
COPY rules/bundled/ /opt/scan-runner/rules/bundled/
COPY rules/bundled-rules.json /opt/scan-runner/rules/bundled-rules.json
# Every bundled rule must load: a strict scan of an empty directory fails the build on a rule Semgrep cannot parse.
# Not `semgrep --validate`: it downloads p/semgrep-rule-lints from semgrep.dev (measured 2026-09-30).
RUN mkdir -p /tmp/semgrep-empty \
 && semgrep scan --metrics off --disable-version-check --strict --quiet \
      --config /opt/scan-runner/rules/bundled /tmp/semgrep-empty \
 && rm -rf /tmp/semgrep-empty /tmp/.semgrep

# PROD-02-F2: third-party notices and the written offer, generated by scripts/third_party_notices.py runner from this
# file, semgrep-requirements.txt and third_party/manifest.json (checked in under notices/; tests/test_prod_02_f2_third_party_notices.py
# fails when they are stale). The build adds what only the finished image knows: every operating system package with its
# source package, the Dependency-Check jar names, and the licence files of Semgrep's Python packages.
# The whole directory is copied: in the published source tree it also holds LICENSE and NOTICE, the product's licence
# text and its copyright notice (copies of the two files at the root of that tree, which is outside this build context),
# and they land beside the notices. A tree whose notices/ has only the two generated files builds as before.
COPY notices/ /opt/scan-runner/
RUN mkdir -p /opt/scan-runner/licenses \
 && dpkg-query -W -f='${binary:Package}\t${Version}\t${source:Package}\t${source:Version}\n' > /opt/scan-runner/OS_PACKAGES.txt \
 && ls /opt/tools/dependency-check/lib | sort > /opt/scan-runner/licenses/dependency-check-jars.txt \
 && find /usr/local/lib -type f -path '*.dist-info/*' \( -iname 'LICENSE*' -o -iname 'COPYING*' -o -iname 'NOTICE*' \) | sort \
      | while read -r licence_file; do printf '==== %s ====\n' "$licence_file"; cat "$licence_file"; printf '\n'; done \
      > /opt/scan-runner/licenses/semgrep-python-licences.txt

COPY bin/ /opt/scan-runner/
COPY runner.py /opt/scan-runner/runner.py
# RUNNER-01 part 2.3: the pull runner's agent, the package behind `runner.py register|run|reset-token` (standard library
# only, so nothing is installed for it). runner.py puts its own directory on sys.path and imports `runner_agent` only for
# those three commands: a scan Job never loads it. It is copied before the chown/chmod step below like every other file here.
COPY runner_agent/ /opt/scan-runner/runner_agent/
# K8S-1 A1: `runner.py scanner-data-update` (scanner_data_update.py) runs the intel feed's export tool and verifies the
# feed's manifests with its `sign` module. They are copied unchanged from the feed producer package `intel_feed` into vendor/ by
# scan-runner/update-vendored-intel-feed.py (this build context is scan-runner/ alone; a test fails on a stale copy).
# `cryptography`, which `sign` needs, is already installed from the Semgrep hash lock; the import below fails the build
# if a Semgrep bump ever drops it.
COPY scanner_data_update.py /opt/scan-runner/scanner_data_update.py
COPY vendor/ /opt/scan-runner/vendor/
RUN chmod 0755 /opt/scan-runner/checkout /opt/scan-runner/run-scanner /opt/scan-runner/upload-report /opt/scan-runner/update-depcheck /opt/scan-runner/runner.py \
 && python3 -I -B -c "import sys; sys.path.append('/opt/scan-runner/vendor'); from scripts.intel_feed import export_scanner_db, sign" \
 && groupadd --gid 65532 scanrunner \
 && useradd --uid 65532 --gid scanrunner --no-create-home --shell /usr/sbin/nologin scanrunner \
 && chown -R 65532:65532 /opt/scan-runner /opt/tools /workspace /reports /tmp \
 && chmod -R a=rX /opt/scan-runner/rules /opt/scan-runner/vendor /opt/scan-runner/scanner_data_update.py

# RUNNER-01 part 2.3: what the agent reports to the dashboard (`info.version`, `info.revision`; the agent says "unknown" for
# a value that is empty). Not pinned versions of a download, so deliberately not `*_VERSION` ARGs (the SEC-02 check wants a
# digest beside each of those): the release and the source revision of the build,
#   docker build --platform linux/amd64 --build-arg IMAGE_RELEASE=<application version> --build-arg IMAGE_REVISION=<commit> scan-runner/
# They come last so that a new revision rebuilds this one layer and none of the downloads above.
ARG IMAGE_RELEASE=unknown
ARG IMAGE_REVISION=unknown
ENV SCAN_RUNNER_VERSION=${IMAGE_RELEASE} \
    SCAN_RUNNER_REVISION=${IMAGE_REVISION}

# The licence of the product's own code in this image (the third-party parts are listed in THIRD_PARTY_NOTICES.txt), and
# where its source is. The address is a build argument and empty unless the build gives one (--build-arg IMAGE_SOURCE=...).
ARG IMAGE_SOURCE=""
LABEL org.opencontainers.image.licenses="AGPL-3.0-only" \
      org.opencontainers.image.source="${IMAGE_SOURCE}"

# The default user and entrypoint are what the Kubernetes scan Jobs run, and they are unchanged by RUNNER-01. Only the
# `run` subcommand needs root (it switches each scan step to 65532); the Compose fragment gives it `user: "0"` and a
# short list of capabilities (deploy/compose/runner.compose.yml). 65532 (scanrunner) is the user the steps run as.
USER 65532:65532
WORKDIR /workspace

ENTRYPOINT ["/opt/scan-runner/runner.py"]
