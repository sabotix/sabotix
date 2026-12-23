---
title: Hierarchy and concepts
type: concept
audience: [everyone]
verified: 0.9.9
updated: 2026-11-21
endpoints: []
settings: []
enabled_by:
---

# Hierarchy and concepts

Understand the structural hierarchy, scan stream lifecycles, and finding states across the dashboard.

## Structural hierarchy

The dashboard organises security information in five levels:

- **Product**: The top-level grouping representing a software portfolio, business product, or application family. A product defines shared risk context, default SLAs, and product-wide access permissions for its member projects.
- **Project**: A specific software component, codebase, or application module within a product. A project aggregates environments, import histories, and vulnerability findings.
- **Environment**: A logical deployment stage or target within a project (such as production, staging, development, or a specific branch). An environment maintains repository addresses and isolates scan stream lifecycles.
- **Scan**: An individual security tool execution or assessment report imported into an environment.
- **Finding**: A specific vulnerability, misconfiguration, or defect discovered by a scan.

## Scan streams and services

A scan stream defines the automated lifecycle boundary for vulnerability tracking, reimport comparison, and automatic closure.

- **Stream identity**: A logical scan stream is uniquely identified by four parameters: environment, scan tool, test title, and service.
- **Service isolation**: The service parameter distinguishes sibling workloads scanned with the same tool in the same environment. For example, container scans for a frontend service and an api service run as separate streams under the same environment.
- **Stream boundaries**: Scans only evaluate and close older findings within their own stream. Changing any of the four stream parameters initiates a new stream rather than replacing the existing one.

## Active findings

An active finding represents an open, unresolved security risk that counts towards project risk scores and backlog metrics.

A finding counts as open risk when it is active and is not mitigated, a false positive, a duplicate, out of scope or risk accepted:

- **Active findings**: A finding remains active as long as code scans continue to detect it.
- **Mitigated findings**: A finding closes when a later upload to the same stream no longer reports it and that upload closes old findings (the generated CI jobs do, and so does a successful manual scan of the whole repository, see [Manual scans](../scans/manual-scans.md#scan-behavior); a platform DAST run of a saved target closes what it did not see again, see [Following a scan](../scans/following-scans.md#dast-scan)), or when a person marks it as mitigated.
- **False positives**: A finding marked as a false positive is removed from active risk counts while preserving audit records.
- **Risk accepted**: A finding covered by an approved risk acceptance is temporarily removed from active counts until its acceptance period expires.

## Naming conventions

Projects follow a recommended naming convention based on their parent product: `<product>-<name>`.

For example, a product named `payment` groups component projects named `payment-gateway`, `payment-api`, and `payment-worker`. This convention makes projects easily identifiable across global navigation, search palettes, and automated notifications.

## See also

- [Welcome](../index.md)
