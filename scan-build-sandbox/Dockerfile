# Build context: repository-root/scan-build-sandbox
# The manual scan build sandbox (plan manual-scan-07-build-image.md, part 07-1): the image of the `build-sandbox` init
# container that resolves a Maven or Gradle project's dependencies so Dependency-Check can scan the jars, and (MS-07N) restores
# a .NET project with `dotnet restore` so Trivy can read the lock file it writes. It is a separate
# image from scan-runner (decision S1): the scanner pods do not grow a JDK and two build tools, and a Maven bump does not
# wait for a Semgrep bump. It runs repository code (a Gradle build script is code, a Maven extension is code); what bounds
# it is the pod around it, see scan-build-sandbox/README.md, "What cannot be prevented" (and its .NET section: MSBuild
# evaluation and restore-hooked targets are code too).
#
# SEC-02b: the base image is the same one scan-runner uses, pinned by the digest of its multi-arch index (read from
# scan-runner/Dockerfile, which read it on 2026-09-30 with `docker buildx imagetools inspect debian:bookworm-slim`). Docker
# pulls by digest and ignores the tag while one is present; the tag is there for the reader. To move the base image, see
# scan-build-sandbox/README.md, "Bumping the base image". There is deliberately no `# syntax=` directive, and nothing here
# needs one (no heredocs, `RUN --mount`, `COPY --chmod`/`--link`/`--parents`).
FROM debian:bookworm-slim@sha256:3783cc01769c7b2b1b83a5c5ad96c815348e28ed7da68e2e3687004faa906251

# SEC-02: each tool version is followed by the SHA-256 of the exact file the build downloads for it. The build checks every
# download with `sha256sum --check` before it unpacks it, and stops on a mismatch. The digests are those of the linux/amd64
# files, the only platform this image is built for. To bump a tool, change its version and its digest together, in one
# commit (the commands per tool are in scan-build-sandbox/README.md, "Bumping a tool version"). Never take a digest from
# the file you are about to check, and never fetch a checksums file during the build.
# tests/test_sec_02_scan_runner_checksums.py reads this file with the same rules as scan-runner/Dockerfile.
# Temurin JDK 17: OpenJDK17U-jdk_x64_linux_hotspot_<version>_<build>.tar.gz. The digest is the one Adoptium publishes next
# to the file (`<file>.sha256.txt`), read on 2026-10-10 and equal to the SHA-256 of the file downloaded for it. The detached
# GPG signature (`<file>.sig`, key 3B04D753C9050D9A5D343F39843C48A565F8F04B) could not be verified on that day (no key
# server); it was verified on 2026-10-16 (MS-07-F1-F2). The README says how to verify it before the next bump.
ARG TEMURIN_BUILD=1
ARG TEMURIN_VERSION=17.0.20.1
ARG TEMURIN_SHA256=3808d1d15e3ec6bd5b84057fb5d84c33d8a1536a258146bcea2e603fc726e08e
# Maven: apache-maven-<version>-bin.tar.gz. Apache publishes a SHA-512; the digest here is the SHA-256 of the file whose
# SHA-512 matched and whose GPG signature (.asc) verified against the Apache Maven KEYS file (signer fingerprint
# 84789D24DF77A32433CE1F079EB80E92EB2135B1), read on 2026-10-10.
ARG MAVEN_VERSION=3.9.16
ARG MAVEN_SHA256=80ffca22aed9e8b9713a232f3394fd81d7f20322df75efdb2b047dbd3e3a23bb
# Gradle: gradle-<version>-bin.zip. The digest is the one Gradle publishes (services.gradle.org/versions/all and the
# `.sha256` file next to the distribution, which agree), equal to the SHA-256 of the file downloaded for it on 2026-10-10.
ARG GRADLE_VERSION=8.14.6
ARG GRADLE_SHA256=7988ed071b2a07900e2ec715fca15c6ab72bce6db433af301fa7fa7e9407bd24
# .NET SDKs 8, 9 and 10 (MS-07N, owner decision K2; one image, the comparison is in internal plan MS-07N
# section 4): dotnet-sdk-<version>-linux-x64.tar.gz, the latest SDK of each channel (Microsoft's `latest-sdk`, the feature
# band its own container images ship). Microsoft publishes a SHA-512 per file in the channel's releases.json
# (builds.dotnet.microsoft.com/dotnet/release-metadata/<channel>/releases.json); the digest here is the SHA-256 of the file
# whose SHA-512 matched it, read on 2026-10-22 (all three released 2026-10-13). The three unpack into one DOTNET_ROOT,
# oldest first, so the `dotnet` host that stays is the newest one; it picks the SDK a global.json asks for.
ARG DOTNET_SDK_8_VERSION=8.0.426
ARG DOTNET_SDK_8_SHA256=bb691c98abc8797eedbd48d3a766bc734214aed746e52e2691d8bbb268c60764
ARG DOTNET_SDK_9_VERSION=9.0.319
ARG DOTNET_SDK_9_SHA256=13da1dc8296dd1fc12067923a3e3e333dd928a87fbfe72846c65546a5416508b
ARG DOTNET_SDK_10_VERSION=10.0.402
ARG DOTNET_SDK_10_SHA256=a131496fe7dac21dceea13354e50a3636126fac05d6e5ccf5fb250829c6e9b6a

# The DOTNET_* variables keep the SDK from doing anything on first use (telemetry, the first-run text, a development
# certificate, global tools on PATH, the workload update check, which is a network request) and run it without ICU
# (no libicu in the image). NuGet's certificate revocation check is offline: the sandbox's network reaches only the
# package feeds, so an online check could only wait for its timeout (plan V10). resolve-deps sets them again in the
# environment it builds for `dotnet`; they are here too so a `dotnet` started by hand in the image behaves the same.
ENV HOME=/tmp \
    JAVA_HOME=/opt/java/openjdk \
    MAVEN_HOME=/opt/maven \
    GRADLE_HOME=/opt/gradle \
    DOTNET_ROOT=/opt/dotnet \
    DOTNET_CLI_TELEMETRY_OPTOUT=1 \
    DOTNET_NOLOGO=1 \
    DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1 \
    DOTNET_GENERATE_ASPNET_CERTIFICATE=0 \
    DOTNET_ADD_GLOBAL_TOOLS_TO_PATH=0 \
    DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE=1 \
    DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=1 \
    NUGET_CERT_REVOCATION_MODE=offline \
    PATH=/opt/scan-sandbox:/opt/java/openjdk/bin:/opt/maven/bin:/opt/gradle/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    TEMURIN_VERSION=${TEMURIN_VERSION} \
    TEMURIN_BUILD=${TEMURIN_BUILD} \
    MAVEN_VERSION=${MAVEN_VERSION} \
    GRADLE_VERSION=${GRADLE_VERSION} \
    DOTNET_SDK_8_VERSION=${DOTNET_SDK_8_VERSION} \
    DOTNET_SDK_9_VERSION=${DOTNET_SDK_9_VERSION} \
    DOTNET_SDK_10_VERSION=${DOTNET_SDK_10_VERSION}

# Every download lands in /tmp/downloads and is checked against its digest before it is unpacked. curl and unzip are only
# needed for this step and are removed in it; Python (standard library only) stays, it runs resolve-deps. libssl3,
# libstdc++6, libgcc-s1, zlib1g and libgssapi-krb5-2 are what the .NET runtime needs (no libicu: globalization invariant).
RUN arch="$(dpkg --print-architecture)" \
 && if [ "$arch" != amd64 ]; then \
      echo "scan-build-sandbox: the pinned digests are for linux/amd64 files; build with --platform linux/amd64 (not $arch)" >&2; \
      exit 1; \
    fi \
 && apt-get update \
 && apt-get install --no-install-recommends -y ca-certificates curl python3 unzip \
      libssl3 libstdc++6 libgcc-s1 zlib1g libgssapi-krb5-2 \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /opt/java/openjdk /opt/maven /opt/dotnet /opt/scan-sandbox /tmp/downloads \
 && curl -fsSL -o /tmp/downloads/temurin.tar.gz \
      "https://github.com/adoptium/temurin17-binaries/releases/download/jdk-${TEMURIN_VERSION}%2B${TEMURIN_BUILD}/OpenJDK17U-jdk_x64_linux_hotspot_${TEMURIN_VERSION}_${TEMURIN_BUILD}.tar.gz" \
 && echo "${TEMURIN_SHA256}  /tmp/downloads/temurin.tar.gz" | sha256sum --strict --check - \
 && tar -xzf /tmp/downloads/temurin.tar.gz -C /opt/java/openjdk --strip-components=1 \
 && curl -fsSL -o /tmp/downloads/maven.tar.gz \
      "https://archive.apache.org/dist/maven/maven-3/${MAVEN_VERSION}/binaries/apache-maven-${MAVEN_VERSION}-bin.tar.gz" \
 && echo "${MAVEN_SHA256}  /tmp/downloads/maven.tar.gz" | sha256sum --strict --check - \
 && tar -xzf /tmp/downloads/maven.tar.gz -C /opt/maven --strip-components=1 \
 && curl -fsSL -o /tmp/downloads/gradle.zip \
      "https://services.gradle.org/distributions/gradle-${GRADLE_VERSION}-bin.zip" \
 && echo "${GRADLE_SHA256}  /tmp/downloads/gradle.zip" | sha256sum --strict --check - \
 && unzip -q /tmp/downloads/gradle.zip -d /opt \
 && mv "/opt/gradle-${GRADLE_VERSION}" /opt/gradle \
 && curl -fsSL -o /tmp/downloads/dotnet-sdk-8.tar.gz \
      "https://builds.dotnet.microsoft.com/dotnet/Sdk/${DOTNET_SDK_8_VERSION}/dotnet-sdk-${DOTNET_SDK_8_VERSION}-linux-x64.tar.gz" \
 && echo "${DOTNET_SDK_8_SHA256}  /tmp/downloads/dotnet-sdk-8.tar.gz" | sha256sum --strict --check - \
 && tar -xzf /tmp/downloads/dotnet-sdk-8.tar.gz -C /opt/dotnet \
 && rm -f /tmp/downloads/dotnet-sdk-8.tar.gz \
 && curl -fsSL -o /tmp/downloads/dotnet-sdk-9.tar.gz \
      "https://builds.dotnet.microsoft.com/dotnet/Sdk/${DOTNET_SDK_9_VERSION}/dotnet-sdk-${DOTNET_SDK_9_VERSION}-linux-x64.tar.gz" \
 && echo "${DOTNET_SDK_9_SHA256}  /tmp/downloads/dotnet-sdk-9.tar.gz" | sha256sum --strict --check - \
 && tar -xzf /tmp/downloads/dotnet-sdk-9.tar.gz -C /opt/dotnet \
 && rm -f /tmp/downloads/dotnet-sdk-9.tar.gz \
 && curl -fsSL -o /tmp/downloads/dotnet-sdk-10.tar.gz \
      "https://builds.dotnet.microsoft.com/dotnet/Sdk/${DOTNET_SDK_10_VERSION}/dotnet-sdk-${DOTNET_SDK_10_VERSION}-linux-x64.tar.gz" \
 && echo "${DOTNET_SDK_10_SHA256}  /tmp/downloads/dotnet-sdk-10.tar.gz" | sha256sum --strict --check - \
 && tar -xzf /tmp/downloads/dotnet-sdk-10.tar.gz -C /opt/dotnet \
 && ln -s /opt/dotnet/dotnet /usr/local/bin/dotnet \
 && rm -rf /tmp/downloads \
 && apt-get purge -y --auto-remove curl unzip \
 && java -version \
 && mvn --version \
 && gradle --version --no-daemon \
 && dotnet --list-sdks \
 && dotnet --info \
 && rm -rf /tmp/.gradle /tmp/.java /tmp/hsperfdata_root /tmp/.dotnet /tmp/.nuget /tmp/.local

# PROD-02-F2-5: the third-party notices and the written offer, generated by scripts/third_party_notices.py sandbox from this
# file, third_party/sandbox_jars.json and third_party/manifest.json (checked in under notices/, which is inside this build
# context; tests/test_prod_02_f2_third_party_notices.py fails when they are stale). The build adds what only the finished
# image knows: every operating system package with its source package. Placed after the download step so a notice change
# does not repeat the downloads.
# The whole directory is copied: in the published source tree it also holds LICENSE and NOTICE, the product's licence
# text and its copyright notice (copies of the two files at the root of that tree, which is outside this build context),
# and they land beside the notices. A tree whose notices/ has only the two generated files builds as before.
COPY notices/ /opt/scan-sandbox/
RUN dpkg-query -W -f='${binary:Package}\t${Version}\t${source:Package}\t${source:Version}\n' > /opt/scan-sandbox/OS_PACKAGES.txt

COPY sandbox.py /opt/scan-sandbox/sandbox.py
COPY bin/resolve-deps /opt/scan-sandbox/resolve-deps
RUN chmod 0755 /opt/scan-sandbox/sandbox.py /opt/scan-sandbox/resolve-deps \
 && groupadd --gid 65532 scansandbox \
 && useradd --uid 65532 --gid scansandbox --no-create-home --shell /usr/sbin/nologin scansandbox \
 && chown -R 65532:65532 /tmp \
 && chmod 1777 /tmp

# The licence of the product's own code in this image (the third-party parts are listed in THIRD_PARTY_NOTICES.txt), and
# where its source is. The address is a build argument and empty unless the build gives one (--build-arg IMAGE_SOURCE=...).
ARG IMAGE_SOURCE=""
LABEL org.opencontainers.image.licenses="AGPL-3.0-only" \
      org.opencontainers.image.source="${IMAGE_SOURCE}"

USER 65532:65532
WORKDIR /tmp

# The Job passes resolve-deps its arguments (plan section 1.5); there is no shell and no other command in the entry point.
ENTRYPOINT ["/opt/scan-sandbox/resolve-deps"]
