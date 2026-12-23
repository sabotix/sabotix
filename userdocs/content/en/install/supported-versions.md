---
title: Supported versions
type: reference
audience: [admin]
public: false
verified: 0.9.15
updated: 2026-12-23
endpoints: []
settings:
  - VALKEY_URL
  - CACHE_REDIS_URL
  - REDIS_URL
enabled_by:
---

# Supported versions

Which versions of PostgreSQL, Keycloak and the other parts the dashboard is tested with, and how an upgrade works.

## What the dashboard is tested with {#tested-with}

| Part | Version | Notes |
|---|---|---|
| PostgreSQL | 18 | The only supported backend. The dashboard refuses to start with another one. Its tests run on PostgreSQL 18. The Docker Compose installation and the Helm charts run 18.7, pinned by image digest. |
| Keycloak | 26.5.3, 26.5.7 and 26.8.4 | The versions the sign-in was checked against. The Docker Compose installation and the Helm charts run 26.8.4, in an image of the product's own with the sign-in theme inside; sign-in, account creation and group reading were walked with it on Compose, on `linux/arm64`. No range is claimed. |
| Valkey or Redis | Valkey 7.2.14 and 8.1.10, Redis 7.4.11 | Optional. The dashboard reads the address from `VALKEY_URL`, then `CACHE_REDIS_URL`, then `REDIS_URL`. The tests in which two workers share one counter on a real server pass on each of the three; Valkey 9 and Redis 8 were not tried. The Docker Compose installation and the Helm charts run Valkey 8.1.13, pinned by image digest. |
| Docker and Compose | Docker 29.1.3 and Compose 2.40.3 | The versions the [Docker Compose installation](try-with-docker-compose.md) ran on: Ubuntu 24.04, on x86_64 and aarch64. No range is claimed. Docker Desktop on macOS and Windows was not tried. |
| Kubernetes and Helm | Kubernetes 1.30 or later, Helm 3 | What the [Helm charts](installation-guide.md) require. They were installed on k3s with a stand-in for the application image. Scan jobs under NetworkPolicy were tested on v1.37.0 (single-node kind cluster, Calico v3.33.0). |

The dashboard image and the scan runner image are published for `linux/amd64` and `linux/arm64`. The Helm charts were not tried on `linux/arm64`.

## Which dashboard versions get fixes {#supported-releases}

Security fixes are made for the last two minor versions. A minor version is the `x.y` of a release `x.y.z`. `SECURITY.md` in the source says how to report a vulnerability.

## Upgrading {#upgrading}

Deploy the new image. The dashboard applies its own database changes when it starts, and `/ready` answers 503 until it has finished, or for three minutes at most. Each change keeps the previous version working, so a rolling update can run old and new pods side by side.

The dashboard applies every change between the installed version and the new one, in order, so as far as the database goes a version may be skipped.

## See also {#see-also}

- [Install on Kubernetes](installation-guide.md)
- [Release notes](../help/release-notes.md)
