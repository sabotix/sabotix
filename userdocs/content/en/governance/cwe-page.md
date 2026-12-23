---
title: CWE pages
type: how-to
audience: [everyone]
verified: 0.9.9
updated: 2026-11-21
endpoints: [cwe.cwe_detail]
settings: []
enabled_by:
---

# CWE pages

Look up what a weakness number such as CWE-89 means and see which of your open code findings carry it, without leaving the dashboard.

## Before you start

- Any signed-in user can open a CWE page.
- The definition is the same for everyone. The counts, Projects, findings and CVEs on the page cover only the Projects you can access. Administrators, security administrators and managers see every Project; everyone else sees the Projects they have access to. If you can access no Project, the counts are zero and the page shows no finding.
- The page sends no request to an outside service. The definition comes from the catalogue that is bundled with the dashboard, and the one link to a public source opens outside the dashboard.
- The page only reads. It changes no finding and writes nothing.

## Open a CWE page {#opening}

A CWE number on a finding, a CVE page or a standards page links to `/cwe/<number>`, for example `/cwe/89`.

1. Open a finding and select the CWE in its taxonomy line, or open a CVE page and select a CWE in **Weaknesses**, or open an OWASP category guide and select a CWE in **Related CWE Definitions**.
2. To go there directly, type the address yourself. `/cwe/89`, `/cwe/CWE-89`, `/cwe/cwe-89` and `/cwe/0089` all work: the last three redirect to `/cwe/89`.

A number that is zero, negative, has a decimal point or has more than six digits answers "not found", and so does a number that the bundled catalogue does not have when no open finding you can see carries it.

## What the page shows {#what-it-shows}

- **The header**: the CWE id, its short name and its official name, with chips for its kind (such as Weakness), its abstraction level (such as Base) and its status. When the weakness is on the CWE Top 25, a chip names its rank and year. **View N open findings** opens the findings list for this CWE. An `admin` or `sec_admin` also sees **Create issue rule**, which opens the issue rule form with this CWE filled in.
- **Definition**: the description from the catalogue. It is shown as published, in English, in both interface languages.
- **OWASP Top 10 2025**: every category that the official CWE mapping puts this weakness in, with its name and summary. The category name opens the guide in the dashboard; the count opens the findings. When there is no mapping, the page says that this CWE is not in the OWASP Top 10 2025 mapping.
- **Open findings**: the six open code findings with the highest priority, each with its severity, title, Project and Environment, scanner, age and, when it has one, its CVE. The title opens the finding page. **Open in Findings** opens the whole list.
- **In our environment**: how many open findings, Projects and Environments carry the CWE, the age of the oldest, the split by severity and the five Projects with the most findings. A Project opens the findings list filtered to this CWE and that Project. A note says **Counts cover only the projects you can access** when you do not see the whole portfolio.
- **Related CVEs**: up to six CVE ids found on those open findings, each with the number of findings that carry it. The id opens the [CVE page](standards-and-cve-pages.md#cve-page); the number opens the findings with this CWE and that CVE. The card is not shown when no finding has a CVE. The catalogue holds no link between a CWE and a CVE, so only your own findings are used.
- **Issue rules that name this CWE** (`admin` and `sec_admin`): up to five rules, with their scope and mode. See [Open issues by rule](../integrations/issue-rules.md#write-a-rule).
- **Sources**: the version and date of the bundled catalogue, the CWE Terms of Use notice, and a link to the MITRE definition. That link opens outside the dashboard, in a new tab.

## Which findings are counted {#which-findings}

The page counts the findings that **Open in Findings** lists: open code findings whose CWE is exactly this number. An open finding is one that is active, not mitigated, not a false positive, not a duplicate, not out of scope and not risk accepted. Findings on third-party components (library and operating system package findings) are not counted, even when they carry a CWE.

Because the page and the findings list use the same rule, the number in the header, the **Open in Findings** list and the Project and CVE links agree.

## When the page is not complete {#states}

- **A CWE number that the catalogue does not have** but that carries an open finding you can see: the page says the number is not in the bundled catalogue, shows no definition and still lists the findings. The dashboard does not guess a definition.
- **A CWE with no open finding**: the page shows the definition and the OWASP mapping, with zero counts.
- **Counts that cannot be loaded**: the definition is shown and the counts say they could not be loaded. Reload the page; if it stays, ask an administrator to look at the logs.

## See also

- [Security standards and CVE pages](standards-and-cve-pages.md)
- [Findings workbench](../findings/workbench.md)
- [Finding page](../findings/finding-page.md)
