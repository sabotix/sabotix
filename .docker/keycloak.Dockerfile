# The product's Keycloak image: the stock server with the sign-in theme inside, already built for PostgreSQL, so that it
# starts with `--optimized`. The Docker Compose installation (deploy/compose/) and charts/dashboard-deps run it.
#
#   docker build -f .docker/keycloak.Dockerfile .          # from the repository root, linux/amd64 or linux/arm64
#
# It holds no realm, no host name and no secret: those come from the installation. A new Keycloak version: change the tag
# and the digest here (the digest of the multi-architecture index: `docker buildx imagetools inspect <image>:<tag>`), then
# follow docs/keycloak-theme.md, "A new Keycloak version".

FROM quay.io/keycloak/keycloak:26.8.4@sha256:2fb894a2f22d48cecaf538fa7c552e6cbd8958dbd4f39f5c2718fbdf37778b17 AS keycloak

# The theme JAR and the notices. The same Python image as the published application image; nothing of it is kept.
FROM --platform=$BUILDPLATFORM python:3.13.18-slim-trixie@sha256:608ead88b4be5e5f73e861b3fc7cc07076c9565a907051140a252e4d7be36534 AS parts
WORKDIR /src
COPY . .
# A whole second as the JAR's time: `kc.sh build` records it to the millisecond and a layer may not keep the fraction, and
# then the server would find a changed provider at every start.
RUN bash scripts/build_keycloak_theme.sh /theme && touch -d @1767225600 /theme/secops-keycloak-theme.jar
# THIRD_PARTY_NOTICES.txt, WRITTEN_OFFER.txt, JAVA_ARCHIVES.txt and OS_PACKAGES.txt, read from the server image itself.
# NOTICE_CONTACT is the address the written offer names, as in .docker/Dockerfile. LICENSE and NOTICE are the product's
# own; the published source tree has both at its root, and a tree without them builds the same image less those files.
ARG NOTICE_CONTACT=""
RUN --mount=type=bind,from=keycloak,source=/,target=/image \
    set -eu; \
    python scripts/third_party_notices.py keycloak --image-root /image --contact "$NOTICE_CONTACT" --output-dir /licenses; \
    for f in LICENSE NOTICE; do if [ -f "$f" ]; then install -m 0644 "$f" /licenses/; fi; done

FROM keycloak
COPY --from=parts /licenses/ /licenses/
COPY deploy/compose/keycloak/admin-scope.sh /opt/keycloak/bin/dashboard-admin-scope.sh
COPY --from=parts /theme/secops-keycloak-theme.jar /opt/keycloak/providers/
# The options that are fixed when the server is built. `start --optimized` ignores another value for them.
ENV KC_DB=postgres \
    KC_HEALTH_ENABLED=true
RUN /opt/keycloak/bin/kc.sh build
CMD ["start", "--optimized"]

# Replaces the labels of the stock image, which would name this one as the Keycloak project's own.
ARG IMAGE_RELEASE=unknown
ARG IMAGE_REVISION=unknown
ARG IMAGE_SOURCE=""
LABEL name="keycloak" \
      summary="Keycloak with the dashboard's sign-in theme" \
      description="Keycloak with the dashboard's sign-in theme" \
      io.k8s.display-name="Keycloak with the dashboard's sign-in theme" \
      io.k8s.description="Keycloak with the dashboard's sign-in theme" \
      maintainer="" \
      vendor="" \
      url="${IMAGE_SOURCE}" \
      version="${IMAGE_RELEASE}" \
      org.opencontainers.image.created="" \
      org.opencontainers.image.title="keycloak" \
      org.opencontainers.image.description="Keycloak with the dashboard's sign-in theme" \
      org.opencontainers.image.documentation="" \
      org.opencontainers.image.licenses="AGPL-3.0-only AND Apache-2.0" \
      org.opencontainers.image.source="${IMAGE_SOURCE}" \
      org.opencontainers.image.url="${IMAGE_SOURCE}" \
      org.opencontainers.image.version="${IMAGE_RELEASE}" \
      org.opencontainers.image.revision="${IMAGE_REVISION}" \
      org.opencontainers.image.base.name="quay.io/keycloak/keycloak:26.8.4"
