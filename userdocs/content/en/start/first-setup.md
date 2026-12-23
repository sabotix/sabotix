---
title: First setup
type: how-to
audience: [admin]
verified: 0.9.13
updated: 2026-12-23
endpoints:
  - setup.index
settings:
  - DASHBOARD_URL
  - APP_MODE
  - MANUAL_SCAN_ENABLED
  - VULN_INTEL_AUTO_FETCH_ENABLED
  - VULN_INTEL_ADVISORY_AUTO_FETCH_ENABLED
  - ISSUE_RULES_ENABLED
  - AI_REVIEW_ENABLED
enabled_by:
---

# First setup

A new installation starts empty and works with its defaults. This page lists what to set after the first sign-in, in the order to do it: what each item is for, what happens if you leave it, and where it is. Inside the dashboard, **Administration › Setup checklist** reads the installation's current state for these items without storing progress or running connection tests; no step is forced or blocks another. While any of the first three steps is still **To do**, **Inventory › Projects** also shows `admin` and `sec_admin` a card with **Open the setup checklist** and **Do not show this card** (which **Show the card on the Projects page again** on **Administration › Setup checklist** restores).

## Before you start {#before-you-start}

- You are signed in as an `admin`. Several of the pages below are closed to other roles; a security administrator (`sec_admin`) can open some of them.
- Paths are written as they appear in the sidebar: **Settings › Application** is the item **Application** in the **Settings** group.
- Nothing on this page needs a paid service. Items 1 to 3 are needed before the dashboard shows anything useful, items 4 to 9 are recommended, and items 10 to 14 are optional.

## Required {#required}

1. Dashboard address (`DASHBOARD_URL`). It is the address people use to open the dashboard; the links in e-mails and in issues are built from it. If it is not set, the dashboard takes the address from its environment, or a built-in local address, and the links point to the wrong place. Where: **Settings › Application**.
2. The first Product and Project. A Product groups Projects, and a Project is one repository or application; the **Add a Project step by step** wizard creates both and goes on to scan definitions and a token. The wizard needs a source code connection (item 5), except for a public repository on github.com or gitlab.com, which it can read without one while **Scan public repositories without a token** is on. While no Project exists, **Inventory › Projects** shows **No Projects yet** (without "Synced recently"), **Inventory › Products** shows **No Products yet**, and **Work › Findings** shows **No findings yet**. Where: **Add the first Project** on **Inventory › Projects**, **Inventory › Products** or **Administration › Setup checklist**, or **Inventory › Project management**, then **Add a Project step by step** ([Add a Project step by step](../projects/customer-onboarding.md)).
3. The first scan result. A report uploaded from your CI, or a scan started from the dashboard, gives the dashboard its findings. If there is none, there are no findings. Where: **Scans › CI integration** for the upload and **Scans › Run scan** for a scan from the dashboard ([Getting scans in](../scans/getting-scans-in.md)).

## Recommended {#recommended}

4. People and roles. The Keycloak groups `admin`, `sec_admin` and the group of the Manager role decide who gets which role at sign-in, and teams give a group of people access to Projects together. If you set nothing, one account works, and the approval flows have no second person to approve. Where: **Administration › User management**, **Administration › Team management** and **Administration › Authentication** ([Users and authentication](../administration/users-and-authentication.md)).
5. A source code connection (GitLab, GitHub, Azure DevOps or Bitbucket). It lets the dashboard read your repositories. Without it a private repository cannot be scanned from the dashboard, repository discovery and opening issues do not work, and a finding cannot show its source line. Where: **Integrations › Connections** ([Integrations overview](../integrations/overview.md)).
6. Run scan and the runner (`MANUAL_SCAN_ENABLED`). The switch lets people start a scan from the dashboard, and a scan runner runs it. If you leave them, uploads from CI still work; only starting a scan from the dashboard is not possible. Where: **Settings › Scans** for the switch and **Settings › Runners** for the runners ([Manual scans](../scans/manual-scans.md), [Manage scan runners](../administration/scan-runners.md)).
7. Threat intelligence (`VULN_INTEL_AUTO_FETCH_ENABLED`, `VULN_INTEL_ADVISORY_AUTO_FETCH_ENABLED`). It adds the EPSS score and the KEV mark to findings and downloads advisory data. Both downloads are off on a new installation, and the card **Threat intelligence downloads** asks an `admin` or `sec_admin` about them. **Turn on and download now** switches both on and downloads at once, without waiting for the night; **Keep off** downloads nothing. Until the card is answered, the dashboard downloads none of this data by itself. While the downloads are off, the EPSS score and the KEV mark stay empty. The files are public and come whole from three hosts, and nothing about your projects, packages or findings is sent; check that the machine may reach them. Without internet access, select **Keep off** and upload the files. Where: the card on **Inventory › Projects**, **Administration › Setup checklist** or **Settings › Vuln intelligence**; later, **Settings › Vuln intelligence** and **Settings › Advisory** ([Threat intelligence sources](../threat-intel/sources-and-feed.md#first-run-question)).
8. E-mail and the application mode (`APP_MODE`). A mail server lets the dashboard send e-mail, and the mode decides whether it does. Without a server no e-mail is sent. With a server, in `development` mode the e-mails and the Slack and Teams messages are still not sent; only `production` sends them. Where: **Integrations › Mail** and **Settings › Application** ([Mail server, SIEM forwarding, and application mode](../administration/mail-siem-and-mode.md)).
9. API tokens and the CI upload path. A token lets a pipeline upload a report or start a scan without a person. Without a token, CI cannot upload a report (item 3). Where: **Integrations › API tokens**, and **Scans › Import API** for the upload interface ([API tokens](../administration/api-tokens.md)).

## Optional {#optional}

10. SLA and priority rules. Ready-made rules apply; change them when your deadlines or your weighting of risk differ. If you change nothing, nothing breaks. Where: **Governance › Prioritization** and **Governance › SLA overrides** ([SLA](../notifications/sla.md)).
11. Issue tracking (GitLab or GitHub issues, Jira, Azure Boards). Findings can open issues in your tracker, one by one or by rule (`ISSUE_RULES_ENABLED`, off at first). If it is not connected, findings are assigned and followed inside the dashboard. Where: **Integrations › Connections** for the connection, **Integrations › Issue rules** for the rules and **Integrations › Connected features** for the switch ([Open issues by rule](../integrations/issue-rules.md)).
12. Chat notifications (Slack, Teams) and a SIEM. Chat messages go to a webhook you give for a Project, and the SIEM receives audit and finding events. If you set neither, notifications are shown in the dashboard only. Where: **Inventory › Project management**, in the Project's row the bell button (**Notification Settings**), and **Integrations › SIEM** ([Notifications](../notifications/notifications.md), [Mail server, SIEM forwarding, and application mode](../administration/mail-siem-and-mode.md)).
13. AI review (`AI_REVIEW_ENABLED`). A model you connect reviews new findings and checks human decisions. It is off at first, and the rest of the dashboard does not depend on it. If you leave it off, nothing is sent to any model; see [Without AI review](#without-ai-review). Where: **Settings › AI review** ([AI review settings](../administration/ai-review-settings.md)).
14. Name and logo. The dashboard shows a ready-made name and logo; replace them with your organisation's. If you do not, nothing breaks. Where: **Administration › Instance branding** ([Branding and language](../administration/branding-and-language.md)).

## Without AI review {#without-ai-review}

AI review is optional. You connect a model with your own key, or one you run yourself, under **Settings › AI review**; none of the three ways is required (see [AI review settings](../administration/ai-review-settings.md#providers)). Every part of the dashboard that could ask a model first checks one condition: the switch **AI review** is on and at least one provider is usable. When it is not, the part is skipped without a message, nothing is marked failed, and nothing leaves the installation.

What is skipped:

- The automatic review of new findings after an import. The import itself runs as usual.
- The AI check of a false positive or risk acceptance decision. The decision stays as a person made it.
- The AI pre-check of a risk acceptance request. A person approves, as always.
- Automatic false positives, which are off at first anyway.
- Asking again about findings that got new advisories in the nightly threat intelligence run.
- The two scheduled AI review jobs run, find nothing to do and record that they were idle.

What keeps working: imports, triage, status changes, risk acceptance approvals, scan reports (PDF and e-mail), e-mails, the weekly brief, the parser builder and every setting. Reports and e-mails carry no AI content, with or without AI review. In the parser builder, the **AI proposal** card shows **off** with the reason, and the **Ask AI for a proposal** button is not shown.

What the pages say:

- On a finding with no AI review yet, the Assessment summary shows **AI: Off** and the **AI Assessment** card shows **Off** with "AI review is off on this installation. People triage this finding." When the switch is on with no provider connected, it shows **Off** with "AI review is on, but no provider is connected, so nothing is sent to a model." In both cases, `admin` and `sec_admin` also see a link to **Settings › AI review**.
- The **Change Status** box on a finding does not show the administrator notice about AI disagreeing while AI review is off or no provider is connected.
- A pending risk acceptance request with no pre-check does not show the AI pre-check notices while AI review is off or no provider is connected: on the finding page it reads "Awaiting approval from a maintainer or Security Admin.", and on **Governance › Risk acceptances** the **AI pre-check · advisory only** block is omitted.
- When AI review is off or no provider is connected and there are no AI reviews from the last 90 days, **Work › Weekly brief** omits **AI Oversight**, the AI trust metrics card and the flagged reviews table, and shows "AI review is off on this installation, so there is nothing to report here." The **AI review** card on **Analytics › Operations metrics** shows the same line, and both link `admin` and `sec_admin` to **Settings › AI review**. If reviews from the last 90 days exist, those cards stay visible.
- **Settings › AI review** shows a status band at the top when AI review is off ("AI review is off. Nothing is sent to a model, and every other part of the dashboard works without it. To use it, connect a provider below, then turn it on.") or on with no provider connected ("AI review is on, but no provider is connected, so nothing is sent. Add a key under a provider tab, then select Test Connection."), and under **General** a **What is sent** card explains what a review sends. On **Administration › Setup checklist**, **AI review** is listed under **Optional** as **Not set up** when off, or **Needs attention** when on without a usable provider.
- **Inventory › Project management** and a Project's **Environment Management** page show the note "AI review is off for the whole installation, so the per-Project values below have no effect yet." above the table while AI review is off or no provider is connected. The forms of a Product, Project and Environment still offer **Global Default** (or **Use Global Setting**), **Enabled** and **Disabled**; they narrow the scope only, and the global switch still decides.
- The retry button for a failed review is not shown, because there is no review to retry. If it is used anyway, the answer is "AI Review is currently disabled for this finding."
- The hint about AI review and the AI review item under **You might have missed** in **What's new** are not shown while `AI_REVIEW_ENABLED` is off. Release entries in **What's new** that mention AI review stay in the release history.
- **Integrations › Connected features** lists the AI paths as **Off** or **Not configured**.

## See also {#see-also}

- [AI review settings](../administration/ai-review-settings.md)
- [AI review](../findings/ai-review.md)
- [Sign in and first look](sign-in-and-first-look.md)
- [Roles and access](roles-and-access.md)
