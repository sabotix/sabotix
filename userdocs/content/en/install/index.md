---
title: Install
type: concept
audience: [admin]
verified: 0.9.15
updated: 2026-12-23
endpoints: []
settings: []
enabled_by:
---

# Install

Three ways in: try the dashboard on one machine, run it for a team, or add a machine that runs scans.

## Which way {#which-way}

| You want to | Use |
|---|---|
| Try it on one machine | [Docker Compose](try-with-docker-compose.md): one command, plain http, reachable from that machine only. |
| Run it for a team | [Kubernetes with the Helm charts](installation-guide.md): https, a nightly database dump, one server per service. |
| Add a machine that runs scans | [A scan runner](../administration/install-scan-runner.md). |

## What each needs {#requirements}

| Way | Machine | Memory and disk | Network |
|---|---|---|---|
| Docker Compose | x86_64 or aarch64 with Docker and Compose | About 2.3 GiB idle, more during a scan. About 10 GB of disk, about 1.4 GB more with threat intelligence downloads. | Downloads the images and the scanner data. |
| Kubernetes | Kubernetes 1.30 or later with a network plugin that enforces NetworkPolicy, and Helm 3 | With the default values: 3.7 GiB of memory and 1.6 CPUs requested, 26 GiB of volumes. | Two host names with TLS. |
| Scan runner | x86_64 or aarch64 with Docker, or a cluster | Up to 4 GiB of memory while it scans, and a few GiB for the image and the scanner data. | https to the dashboard, and out to your repositories and the scanners' data sources. |

The Docker Compose installation has its own scan runner. The Helm charts install none.

## See also {#see-also}

- [Supported versions](supported-versions.md)
- [First setup](../start/first-setup.md)
