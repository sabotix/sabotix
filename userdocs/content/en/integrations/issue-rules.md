---
title: Open issues by rule
type: how-to
audience: [admin, sec_admin, owner]
verified: 0.9.13
updated: 2026-12-22
endpoints: [issue_rules.list_rules, issue_rules.new_rule, issue_rules.edit_rule, issue_rules.preview_rule, issue_rules.rule_detail, issue_rules.set_mode, issue_rules.reset_decisions, issue_rules.delete_rule, issue_rules.project_section, issue_rules.exclude_finding, issue_rules.allow_finding]
settings: [ISSUE_RULES_ENABLED]
enabled_by: ISSUE_RULES_ENABLED
---

# Open issues by rule {#issue-rules}

Write a rule once and the dashboard opens tracker issues for every finding that matches it, so nobody has to open them one by one.

## Before you start {#before-you-start}

- Each project that a rule should reach needs an enabled issue tracker target. See [Issues and tracker sync](issues-and-tracker-sync.md#binding-an-issue-tracker-target-to-a-project). A project without one is skipped, and the rule says so.
- Rules for a project: `admin`, `sec_admin`, or an owner of the project. Rules for a whole product or for all projects: `admin` or `sec_admin`. Other people with access to the project can read its rules but not change them.
- **Integrations › Issue rules** lists the rules; only `admin` and `sec_admin` see that menu entry. A project's owner finds the same rules under **Project Settings › Automatic issues**.
- An administrator turns the feature on under **Integrations › Connected features**, in the **Automatic issues** switch **Open issues by rule** (`ISSUE_RULES_ENABLED`). Until then no rule runs. You can still write rules and use **Preview**.

A project without a target of its own can get one from its repository address. When an administrator turns on "Derive the issue target from the repository address" (Integrations › Connected features, Automatic issues), a project whose environment names a repository on a host with a saved GitLab connection that has Issues on uses that GitLab project. A target set on the project always wins, then a default set for its Product, then a default set for the whole installation, then the repository's target. Administrators and security administrators set the Product default in the Product's Settings window and the installation default in Integrations › Connected features, Automatic issues; the project's Issue tracker section then says "From Product default" or "From installation default". The project's Issue tracker section shows where its issues go and has a Check button that reads the project from GitLab and saves nothing. Issues already opened stay where they are. Only GitLab works this way for now.

A project's owner who is not an administrator picks the project's issue target from a list instead of entering one. In Project Settings › Issue tracker the list offers "Use the default for this project", "This project's repository" and each target an administrator or security administrator approved in Integrations › Connected features, Automatic issues, on the Approved targets card (Approve validates the target first; Remove takes it off the list). Any other target is refused, also when the request does not come from the page. A project already bound to a target that is not on the list keeps working and is marked "Not on the approved list"; removing an approved target changes no project and moves no issue. Administrators and security administrators keep the full form.

## How a rule works {#how-a-rule-works}

- A scan import tells the rules which project changed, and so does a finding that comes back to open. About a minute later the rules look at that project, so a matching finding gets its issue within a couple of minutes of the scan, in the issue tracker target of its own project. Every 20 minutes the dashboard also checks every rule, which catches findings that reach a rule's minimum age in days and anything a hint missed.
- A new rule starts in **Dry run**. It records which findings it would open and opens nothing. Open issues only after you have read that list and made the rule **Live**.
- A finding must match every box you fill in. An empty box narrows nothing.
- A finding that is closed, has an accepted risk, or is marked false positive, duplicate or out of scope never matches. A finding that already has an issue never gets a second one. A finding with a risk acceptance request waiting for approval is left alone until the request is decided.
- Of the findings the dashboard derives itself, only those of Inventory Watch match: no scanner finding stands behind them. A scanner finding that confirmed an Inventory Watch finding gets no second issue while that finding's issue is open.
- A rule decides about a finding once. If you want a rule to look at its findings again, use **Evaluate again** (below).
- Issues opened by a rule carry the label `secops-auto` when the tracker supports labels, so you can filter them there.

## Write a rule {#write-a-rule}

1. Open **Integrations › Issue rules** and select **Add rule**. In a project, open the project page, select **Settings**, go to **Automatic issues** and select **New rule**.

    ![The Issue rules list with three rules, their criteria, mode and last run](../img/integrations/issue-rules-list.png#only-light)
    ![The Issue rules list with three rules, their criteria, mode and last run](../img/integrations/issue-rules-list-dark.png#only-dark)

    ![The form for a new issue rule](../img/integrations/issue-rule-form.png#only-light)
    ![The form for a new issue rule](../img/integrations/issue-rule-form-dark.png#only-dark)
2. Enter a **Name**. It appears on the finding page and in the audit log.
3. Choose the **Scope**: a **Project**, a **Product** or **All projects**. A product rule covers every project in the product that has an issue tracker target, including projects added later; a rule for all projects does the same for every product, a company policy. If a project rule and a rule for all projects match one finding, the first issue wins and the finding gets no second one. The scope of a saved rule cannot change.
4. Fill in the boxes under **Which findings**:
    - **Severity** and **Risk level**. **Unscored** matches findings that have no risk level yet.
    - **Only vulnerabilities on the KEV list**. The dashboard reads the live threat intel, not a value stored on the finding.
    - **EPSS at least**, a percentage from 0 to 100, as EPSS is shown elsewhere; decimals are fine. A finding without an EPSS score never matches.
    - **Kind of finding**, **Scanners**, **CWE**, **CVE** and **Component name pattern**. **CVE** takes up to 100 ids, separated by commas or new lines, in any case; a finding matches when its CVE is one of them. In the pattern a percent sign stands for any text.
    - **Environments**, on a project rule. Save the rule first, then edit it to choose them.
    - **Minimum age in days**. The default is 1. No rule acts on a finding younger than one minute, whatever you enter.
5. Choose **Grouping** under **How issues are opened**: **One issue per finding** or **One issue per component version** (see [Group a component's findings](#grouping)).
6. Set the **Daily limit**: the most issues the rule opens in one UTC day. The default is 20. A group counts as one issue.
7. Select **Preview**. It reads the findings and your saved issue tracker targets and changes nothing. It shows how many findings match now, which of them would open an issue, which are skipped and why. It lists the first 50 of each.
8. Select **Save rule**. Leave **Rule is enabled** ticked.

The form refuses a value it cannot read (an unknown scanner, something that is not a CWE number or a CVE id) and names the box. A saved rule that stops passing its own checks is skipped at every run and opens nothing.

Administrators and security administrators can also select **Create issue rule** on a CVE or CWE page. The form opens with that identifier and name filled in and **All projects** selected; saving still creates a dry-run rule. The page lists up to five existing rules naming that identifier, with their scope, mode and an **Off** mark for disabled rules, and says how many more there are. A CVE not yet known to the dashboard also offers the button; an unknown CWE page and GHSA or OSV advisory pages do not.

## Go live {#go-live}

1. Open the rule from the list (**Open rule**). A rule in **Dry run** shows what it **Would open**.
2. Select **Go live…** and confirm. The dashboard writes this to the audit log.
3. The rule's dry-run decisions are cleared. At the next check it looks at every matching finding again and opens each one once, up to the daily limit. What the limit holds back opens on the following days.

**Back to dry run** stops a live rule from opening more issues. Issues it already opened stay open. Changing the criteria or the daily limit of a live rule asks you to confirm the change.

## Read a rule's page {#rule-page}

The rule's page shows the last runs and, for each finding, what the rule decided. The counts at the top are **Last run**, **Opened**, **Fixed**, **Still open** and **Failed** for a **Live** rule, and **Last run**, **Matched**, **Would open**, **Skipped** and **Failed** in dry run. A finding that is closed shows its state (such as Fixed) instead of the decision, and the issue's chip says when the issue is closed. The decisions are:

- **Opened**: the rule opened the issue.
- **Would open**: a dry run found a match.
- **Skipped**: the rule did not open an issue. The page gives the reason in a sentence.
- **Failed**: the tracker did not take the issue after repeated tries. The reason is in **Job Health**. **Evaluate again** tries once more.

The reasons you will meet most:

| Reason | What to do |
|---|---|
| The project has no issue tracker target, or the target is switched off | Bind or enable a target in **Project Settings**. The rule checks again at the next run. |
| The tracker connection is paused after an error | Fix the connection under **Integrations › Connections**. The rule tries again at the next run. |
| The finding already has an issue | Nothing. A finding never gets a second issue. |
| Inventory Watch found this risk first and its finding already has an issue | Nothing. Once that issue is closed, a rule may open one for this finding. |
| A risk acceptance request is waiting | Nothing. The rule checks again after the decision. |
| The rule reached its daily limit | Nothing, or raise the **Daily limit**. The rule checks again tomorrow. |
| Younger than the minimum age | Nothing. The sentence gives the day the finding becomes eligible. |
| Someone turned off automatic issues for the finding | An administrator, security administrator or the project's owner selects **Allow automatic issues** on the finding page. |

**Evaluate again…** clears the rule's dry-run and skipped decisions so it decides about those findings afresh at the next check. Findings it already queued or opened keep their issue and still count against today's limit. **Delete rule…** deletes the rule and its decisions; the issues it opened stay in the tracker.

## Group a component's findings {#grouping}

With **One issue per component version**, the package and OS findings of one component and version in a project share one issue, whatever their environment. Use it for a library with many vulnerabilities, where one issue per finding would flood the tracker.

- The title reads like `log4j-core 2.14.1: 7 vulnerabilities (Critical 2, High 5)`. The body lists each finding with its severity and environment and links back to the dashboard, and names the version that fixes them when the advisory data knows it.
- The option is offered only while **Kind of finding** is limited to **Packages** and **OS packages**. A finding without a version gets an issue of its own.
- A finding that joins an open group later is added with one comment on the issue.
- The issue closes when every finding in the group is closed, and opens again when one of them comes back. A closed group takes no new findings: the next finding of that component and version opens a new issue that names the previous one.
- If someone closes the group's issue in the tracker, the findings stay as they are. The dashboard shows the difference, as it does for any issue ([Issues and tracker sync](issues-and-tracker-sync.md#core-rule-findings-never-change-from-tracker-polling)).

## On the finding page {#finding-page}

The **Automatic issues** card on a finding tells you what rules did with it: a rule will open an issue, a rule in dry run would open one, an issue is queued, a rule opened it, a rule skipped it and why, or the finding is covered by its component's issue. **Open rule** goes to the rule. With no rule, **Add a rule for this project** starts one.

To keep rules away from one finding, select **Don't open issues automatically**. An issue that exists stays as it is. **Allow automatic issues** turns it back on. The dashboard records both in the audit log. Only an administrator, a security administrator or the project's owner sees these buttons; a developer sees the card and who turned automatic issues off, but cannot change it.

You can still open an issue by hand with **Create issue**. A finding in a group is the exception: its component's issue already tracks it.

## What happens next {#what-happens-next}

The dashboard opens the issues at its normal tracker pace and keeps them in sync like any other issue. A GitLab, GitHub or Jira issue is assigned to the project's Developer when the tracker knows that e-mail address. A rule queues at most 50 issues per connection per run, so a large first run spreads over several runs. **Job Health** shows the `issue_rules` job while the feature is on and a rule is enabled.

## See also {#see-also}

- [Issues and tracker sync](issues-and-tracker-sync.md)
- [Integrations overview](overview.md)
- [Automatic risk rules](../governance/automatic-risk-rules.md)
