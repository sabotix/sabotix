---
title: Finding page
type: concept
audience: [everyone]
verified: 0.9.12
updated: 2026-11-21
endpoints:
  - projects.finding_details
settings:
  - CPE_CHECK_ENABLED
  - AI_REVIEW_ENABLED
  - EPSS_THRESHOLD
enabled_by:
---

# Finding page

Inspect vulnerability details, priority and risk scores, threat intelligence, code locations, and activity history for a specific finding.

## How it works

The finding page shows what a scan reported about one finding, the Project context used to score it, threat intelligence, and the decisions and notes recorded against it.

![The finding page with vulnerability details, severity chips, risk scores, and remediation advice](../img/findings/finding-page.png#only-light)
![The finding page with vulnerability details, severity chips, risk scores, and remediation advice](../img/findings/finding-page-dark.png#only-dark)

### Header badges and status {#badges-and-status}

The top of the page displays the finding status and key risk indicators:

![The finding header with the severity chip, the risk score and the KEV badge](../img/findings/finding-header.png#only-light)
![The finding header with the severity chip, the risk score and the KEV badge](../img/findings/finding-header-dark.png#only-dark)

- **Severity chip**: Indicates the scanner technical severity (**Critical**, **High**, **Medium**, **Low**, or **Info**).
- **Risk level and priority score**: Displays the calculated risk level (**Urgent**, **Needs Action**, **Medium**, or **Low**) alongside the 0–1000 priority score.
- **Threat intelligence badges**:
    - **EPSS** shows the exploit probability as a percentage. The threshold (**Settings › Vuln intelligence › Feeds and the high-EPSS threshold › High EPSS threshold**, `EPSS_THRESHOLD`, default 0.1) is used by the workbench's **KEV / High EPSS** preset, not by this badge.
    - **KEV**: Displayed when the vulnerability is listed in the CISA Known Exploited Vulnerabilities catalog. Any finding with a KEV-listed CVE is unconditionally classified as **Urgent**.
- **OWASP Standards** card: one card per OWASP Top 10 2025 category the finding maps to; **Security Guide** opens the dashboard's own guide page, not owasp.org.

### Description and technical context {#description-and-technical-context}

The central section provides actionable vulnerability context:

- **Description**: Technical background detailing how the vulnerability functions and potential security impacts.
- **Technical Context**: Identifies the affected component, installed package version, file path, and line numbers. When available, the recommended fix version appears directly beside the installed version. A DAST finding shows the target URL, the **HTTP Method**, the **Parameter** and, when the scanner gave one, its own **Confidence** word.
- **Attack** and **Evidence**: on a DAST finding, what the scanner sent and what it saw. **Request / Response** (closed until you open it) holds the exchange that Burp, Nuclei or GitLab DAST recorded; secrets in it are masked and its size is bounded.
- **Mitigation**: the scanner's own fix advice.
- **How to Resolve This Vulnerability**: the three steps the dashboard expects: fix, run the CI/CD scan on the Environment, and the scan closes the finding.
- **References**: External advisories, vendor bulletins, and security research links.

### Licence policy verdict {#licence-policy-verdict}

On a licence finding, a **Policy** badge sits next to the licence category badge in the right-hand column. It reads Policy: Deny, Policy: Review or Policy: Allow, with the verdict your installation gave that licence. When the licence has no row in the policy, it reads Policy: not listed. Hover over the badge to read the reason written for the row. The badge does not appear when no licence policy is defined, and it changes nothing on the finding. See [Open-source licence policy](../governance/licence-policy.md#on-a-finding).

### Source code link {#source-code-link}

A finding whose file path is a path in the repository gets an **Open in GitLab**, **Open in GitHub**, **Open in Azure DevOps**, or **Open in Bitbucket** link. Findings of the DAST and OS package classes never get one.

- The link opens the file and line at the commit the scan recorded; if the scan recorded only a branch, it opens that branch as it is now and the page says so.
- The link is built from the repository connection's web address without a request to the provider.
- If the Project has no matching repository connection, or the file path contains relative path references, no link is displayed.

### Last scan of the stream {#stream-last-scan}

Some scanners never close an old finding on their own when a later import no longer reports it, for example Burp, Nuclei and Trufflehog, and custom parsers. For an open finding from such a scanner a band says what the stream's latest import did with it: **Last scan of this stream: <date>. This finding was reported again.** or **Last scan of this stream: <date>. This finding was not reported in it.** The second band adds that the scanner never closes findings by itself and that, if the evidence shows the problem is gone, a person closes the finding. Scanners that close findings themselves show no band.

### Priority score breakdown {#priority-score-card}

The prioritisation breakdown shows how the 0–1000 score is computed from 9 weighted factors:

- Factor contributions reflect scanner severity, threat exploitability (EPSS and KEV), business criticality, data classification, compliance frameworks, environment tier, authentication handling, external audience, and internet accessibility.
- Select **Full breakdown and thresholds** to open the **Understanding Priority & Risk Score** window with each factor's score, weight and contribution. For the formula, see [Priority score and risk levels](priority-and-risk-level.md).

### Decision card {#decision-card}

When the package identity check, the CPE check or the AI review suggests that an open finding is a false positive, the
**Decision** card at the top of the right column takes the decision for all of them:

- One line per check with its verdict (**False positive**, **Likely false positive**, **Valid**, **Needs a person**) and
  one sentence of evidence. **Details** opens that check's full evidence.
- A summary says whether the checks agree ("All 3 checks point to a false positive") or disagree.
- **Reason** is required and prefilled from the checks; edit it freely, **Reset** restores it.
- **Scope**: **This finding only** (the default) or, for a Dependency-Check artifact, **This artifact**: every open
  finding of the package in this test with the same CPE result. The card lists the CVEs it includes and the ones that
  need their own decision.
- **Mark false positive** asks for confirmation in the card and closes the findings in scope. **Valid — keep open**
  records that the checks were wrong and changes nothing on the finding.
- When this finding is the CVE's only record in the test (the advisory's own package is here and not shown to be
  patched), the card does not offer **Mark false positive** and says why; **Valid — keep open** then records your
  agreement and keeps the finding open.
- To disagree with one check only, open its **Details** and choose **This check is wrong — record it without changing
  the finding**.
- A KEV or urgent finding is never closed automatically; the card says so, and a person can still decide.
- Deciding needs developer access on the project. Other users see the checks without the actions.

![The Decision card: one line per check, the summary, the prefilled Reason and the Mark false positive and Valid — keep open buttons](../img/findings/decision-card.png#only-light)
![The Decision card: one line per check, the summary, the prefilled Reason and the Mark false positive and Valid — keep open buttons](../img/findings/decision-card-dark.png#only-dark)

### Advisory package identity {#threat-intel-and-advisory}

When this install holds advisory data for the finding, the **Advisory Package Identity** card shows whether that data names the package the scanner reported:

- **Package Mismatch** means the advisory names a different package.
- **No Local Advisory** means no local advisory names it.
- **Mismatch candidate** means the advisories name the package only in another ecosystem. The card lists each distinct package once with its advisory chips; the candidate's explanation sits under **Why?**. A person decides; nothing closes by itself.

### Why this finding exists {#why-this-finding}

A finding that the dashboard opened itself, and not a scanner, carries a badge under its title (for example **Derived · package relocation**, **Inventory Watch** or **CNA signal**) and a **Why this finding exists** card. The card names the rule and gives one sentence of reason, then shows **Opened by**, the **Source findings** it came from, the **Advisory**, the **Version source** and **What will close it**, and the **Latest lifecycle decision** when there is one. A chip says when the version was inferred and not verified, or when the finding is withdrawn. **Show this derived finding in Relocated risk** opens the same finding on that page; an `admin` also sees **Withdraw** here. The lifecycle of these findings is on [Relocated risk](../governance/relocated-risk.md#why-this-finding).

### CPE check card {#cpe-check-card}

When the CPE check is on (**Settings › Advisory › CPE check › Check NVD CPE matches**, `CPE_CHECK_ENABLED`, default off):

- Findings identified by Dependency-Check without local advisories display the CPE check card.
- Displays the verdict chip and the lead reason, with other reasons and evidence lines in a closed **Details** section.
- Evaluates NVD Common Platform Enumeration matches to differentiate legitimate software library vulnerabilities from unrelated platform components.
- Its answer is part of the [Decision card](#decision-card); the card's **Details** shows this evidence.
- The check only observes: nothing closes or reopens a finding because of it.

### AI review section {#ai-review-section}

When AI review is on (**Settings › AI review › General › Global AI Review Enabled (1 for True, 0 for False)**, `AI_REVIEW_ENABLED`, default off), the **AI Assessment** card shows the state of the review: **Not applicable** (license findings are not AI-reviewed, and neither is a finding with no source location and no package metadata, such as a DAST result), **In Progress**, **Needs Review**, **Failed**, or **Not yet reviewed**. A completed review shows its verdict, reasoning and an **AI confidence** meter.

- If the review suggests a false positive, the [Decision card](#decision-card) offers it to a person; nothing is dismissed without a decision.
- A decision the AI could not confirm stays in force and waits for a person in the **Review queue**.
- The AI Review Bot's notes in **Notes & Activity** carry its verdict badges.
- Only on an installation that was set up to require a licence: when the installation's licence limit on the included AI service is used up, the card shows **The included AI service has reached its review limit for this period** instead of the **Retry** button; with one of your own providers working it shows neither. With a monthly limit it adds the day the count starts again ("A new review of this finding waits until the count starts again on …"), with a limit for the whole licence that the review waits until the licence allows it again. See [AI review settings](../administration/ai-review-settings.md#before-you-start).

### Tracker issue section {#issue-tracker}

Shows the state of the issue linked to the finding in an external tracker:

- Supports GitLab, GitHub, Jira, and Azure DevOps.
- Shows the tracker's current issue state and when it was last read. **Check now** reads it again.
- The finding never changes because of the tracker: if the issue is closed or reopened by hand, the page says so and a person decides.
- In the **Create issue** window the **Issue target** is not typed. It shows where the issue will be opened and where that target came from: **Bound target** (set for the Project), **From the repository address**, **From Product default** or **From installation default**. An administrator, the security team or the Project owner can choose another target in the Project's settings. See [Creating an issue from a finding](../integrations/issues-and-tracker-sync.md#single-issue-creation).

### Notes and scan observations {#activity-and-notes}

**Notes & Activity** holds the notes on the finding: yours, your team's, and the AI Review Bot's with its verdict. Anyone who can open the finding can add a note; only the note's author or an `admin` can edit or delete it.

![The Notes and Activity card of a finding](../img/findings/timeline.png#only-light)
![The Notes and Activity card of a finding](../img/findings/timeline-dark.png#only-dark)

**Scan Observations** lists what each scan did with the finding: new, reactivated, closed, updated, unchanged, moved.

## What it means for you

The page shows why a finding has its risk level and what to do next: the scanner's advice and the steps to close it on the left, the status actions and the AI Assessment on the right. Use the source link to reach the code and the priority breakdown to see what drives the score.

## See also {#see-also}

- [Priority score and risk levels](priority-and-risk-level.md)
- [Findings workbench](workbench.md)
- [Triage and My queue](triage-and-my-queue.md)
