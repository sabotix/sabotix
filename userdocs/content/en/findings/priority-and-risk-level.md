---
title: Priority score and risk levels
type: concept
audience: [everyone]
verified: 0.9.9
updated: 2026-11-21
endpoints:
  - projects.finding_details
settings: []
enabled_by:
---

# Priority score and risk levels

Understand the 0–1000 priority scoring model, risk tier thresholds, and contributing factors.

## How it works

The dashboard scores each finding from the scanner's severity, the business context set on its Project, and threat intelligence.

### Why priority score matters {#why-priority-score-matters}

Traditional vulnerability triage relies solely on scanner severity (CVSS). However, technical severity in isolation does not reflect operational risk:

- A Critical vulnerability on an isolated internal development system presents minimal immediate exposure.
- A High vulnerability on an internet-facing production service with confirmed active exploitation (CISA KEV) requires urgent intervention.
- The 0–1000 priority score combines asset criticality, data classification, network exposure, compliance scope, and threat intelligence into one number.

### The 0–1000 scoring scale {#the-scoring-scale}

The priority score is calculated on a 0–1000 scale:

- Each of the 9 scoring factors produces a raw score from 0 to 100.
- Each factor has an assigned percentage weight in the active prioritization engine (weights must sum to 100%).
- Each factor contribution is computed as `(raw score × weight / 100) × 10`.
- The sum of all contributions produces the final priority score, capped at 1000.

### Key scoring factors {#scoring-factors}

The prioritization engine evaluates 9 factors:

![The Threat Analysis card of a finding with the priority score breakdown](../img/findings/priority-card.png#only-light)
![The Threat Analysis card of a finding with the priority score breakdown](../img/findings/priority-card-dark.png#only-dark)

1. **Severity** (default weight 25%): Measures technical flaw impact. If the scanner supplies a numeric CVSS v3 score (0.0–10.0), it is scaled directly (0–100). If no CVSS score is provided, the engine falls back to categorical severity. When the official score of the finding's CVE rates higher than the scanner's severity, this factor takes the higher score (the finding page then shows a warning, and the SLA policy is read for the higher severity); a lower or equal official score changes nothing:
    - **Critical**: 100
    - **High**: 60
    - **Medium**: 30
    - **Low**: 10
    - **Info**: 0
2. **Exploitability** (default weight 20%): Evaluates weaponization and threat intel. Based on the EPSS probability percentage (0–100%). If the vulnerability is listed in the CISA KEV catalog, an additional +50 point bonus is applied (capped at 100).
3. **Business Criticality** (default weight 12%): The business value of the project:
    - **Very high**: 100
    - **High**: 80
    - **Medium**: 50
    - **Low**: 20
    - **Very low**: 10
    - **None**: 0
4. **Data Classification** (default weight 10%): Sensitivity of data processed by the project:
    - **Secret**: 100
    - **Confidential**: 60
    - **Internal**: 25
    - **Public**: 0
5. **Compliance Scope** (default weight 8%): Evaluates regulatory exposure across the frameworks a Project can be tagged with (PCI-DSS, HIPAA, GDPR, SOX, ISO 27001, FedRAMP, NIST): 20 points per framework, capped at 100.
6. **Environment Tier** (default weight 2%): Reads the names of the Project's Environments and takes the highest tier any name matches (production 100, staging/UAT 60, QA/test 30, development 10); no match scores 50.
7. **Handles Auth** (default weight 5%): Whether the project processes authentication credentials or user sessions (100 if true, 0 if false).
8. **External Audience** (default weight 3%): Whether the project serves external customers or partners (100 if true, 0 if false).
9. **Internet Accessible** (default weight 15%): Whether the project is directly reachable from the public internet (100 if true, 0 if false).

### Risk level tiers and thresholds {#risk-level-tiers}

Every scored finding gets a risk level from its priority score and the thresholds of its prioritization engine (the defaults are shown):

- **Urgent** (default threshold 700): Scores 700–1000. Any vulnerability listed in the CISA KEV catalog is unconditionally classified as **Urgent**, regardless of its numeric score or project context. A finding for a malicious package (a `MAL-…` advisory) is **Urgent** in the same way.
- **Needs Action** (default threshold 450): Scores 450–699.
- **Medium** (default threshold 200): Scores 200–449.
- **Low**: Scores 0–199.

License findings are not scored; the workbench counts them under **No score**.

### Engine inheritance and recalculation {#engine-inheritance}

Prioritization engines can be customized by administrators:

1. The engine assigned directly to the Project is evaluated first.
2. If no direct assignment exists, the engine assigned to the parent Product (portfolio) is used.
3. If neither is defined, the system falls back to the global default engine.

Whenever project risk context attributes, asset exposure flags, or engine weights change, all affected findings are automatically rescored.

## What it means for you

- The findings workbench sorts by priority score by default.
- The SLA window still comes from the severity policy; a higher risk level can only shorten it, never extend it.
- The business context on the Project (criticality, data classification, compliance, exposure) feeds the score. When it changes, the Project's findings are rescored.

## See also {#see-also}

- [Finding page](finding-page.md)
- [Findings workbench](workbench.md)
- [Triage and My queue](triage-and-my-queue.md)
