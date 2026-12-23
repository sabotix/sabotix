---
title: Glossary
type: reference
audience:
  - everyone
verified: 0.9.13
updated: 2026-12-22
endpoints: []
settings: []
enabled_by:
---

# Glossary

Definitions of the terms this guide uses, and the English and Turkish terms of the application side by side.

## Core concepts {#core-concepts}

Each entry gives the Turkish term of the application in brackets.

- Finding (`bulgu`): one issue reported on an Environment by a scan, or entered by hand.
- Vulnerability (`zafiyet`): a weakness in code or in a dependency, often named by a CVE id.
- Severity (`önem derecesi`): the rating the scanner or publisher gives: Critical, High, Medium, Low or Info.
- Priority (`öncelik`): the dashboard's own score from 0 to 1000 for a finding, weighted from nine factors such as severity, exploitability and the Project's business context.
- Risk level (`risk seviyesi`): Urgent, Needs Action, Medium or Low (`Acil`, `Aksiyon gerekli`, `Orta`, `Düşük`), taken from the priority score and the thresholds of the Project's prioritization engine. A CISA KEV listing makes a finding Urgent, and so does a malicious package.
- Risk acceptance (`risk kabulü`): a request to knowingly leave a finding open. A second person approves it; nobody can approve their own request.
- False positive (`yanlış pozitif`): a finding judged not to be a real problem. It leaves the open counts.
- Scan stream (`tarama akışı`): the series of imports that belong together: the same Environment, scan tool, test title and service.
- Product, Project, Environment (`ürün`, `proje`, `ortam`): the hierarchy. A Product is the top-level portfolio, a Project is a component inside it, and an Environment is a deployment target of a Project, such as production.
- SLA (`SLA`): the time limit for fixing a finding, set by severity. A finding past its limit is breached (`İhlal edildi`).
- EPSS (`EPSS`): FIRST.org's estimate of the probability that a vulnerability is exploited in the next 30 days.
- KEV (`KEV`): the CISA Known Exploited Vulnerabilities catalogue.
- Security advisory (`güvenlik duyurusu`): a published notice that names affected packages and versions. The dashboard keeps its own advisory data and compares it with what the scanner reported.
- GHSA (`GHSA`): the `GHSA-…` id of a GitHub security advisory. When a scanner reports a GHSA id, the dashboard looks up the CVE in its advisory data and shows **Resolved from GHSA-…**.
- CPE (`CPE`): the NIST naming scheme for products and versions. The CPE check only observes: it never closes or reopens a finding.
- Review case (`inceleme vakası`): a record in the **Review queue** for something a person has to look at, for example **AI could not decide**, **AI review failed** or **Risk acceptance needs revalidation**.
- Issue tracker binding (`bağlama`): a Project's own target for new issues: a saved connection plus one target. A Project without one can inherit a default ([Where an issue goes](../integrations/issues-and-tracker-sync.md#issue-target-layers)).
- Issue rule (`issue kuralı`): a rule that opens tracker issues for every finding that matches it ([Open issues by rule](../integrations/issue-rules.md)).
- Scan runner (`tarama runner'ı`): a program you install that takes queued scans from the dashboard and runs them ([Manage scan runners](../administration/scan-runners.md)).
- Connection (`bağlantı`): a saved link to an external system such as a source host or an issue tracker, set up under **Integrations** › **Connections** by an `admin`. Its credential is write-only.
- Token scope (`token kapsamı`): what an API token may do. The scope names are `read`, `import`, `gate`, `scan` and `scan_logs`.

## English and Turkish term reference {#english-and-turkish-term-reference}

The following table lists terms and their Turkish equivalents used across the application and documentation:

--8<-- "_generated/glossary-table.md"

## See also {#see-also}

- [Hierarchy and concepts](../projects/concepts.md)
- [Findings workbench](../findings/workbench.md)
- [Priority score and risk levels](../findings/priority-and-risk-level.md)
- [Threat intelligence sources](../threat-intel/sources-and-feed.md)
