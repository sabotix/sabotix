# Issue rules: opening tracker issues by rule (INTG-12)

For operators and developers. The users' page is `userdocs/content/en/integrations/issue-rules.md`; the tracker side is
[tracker-sync.md](tracker-sync.md). Code: `services/issue_rule_service.py` (the engine), `services/issue_group_service.py`
(groups), `services/issue_rule_view_service.py` (pages and reason sentences), `routes/issue_rules.py`.

## What it does

A rule (`n_issue_rule`) selects open findings of one Project, one Product or every Project (ISSUE-RULES-02) by
severity, risk level, live KEV, EPSS, scanner, kind, CWE, CVE, component pattern, environment and age. The `issue_rules` job finds the matches and writes the same
`issue_create` debt the single form and the bulk action write; the issue delivery queue opens the issues with
`create_issue_for_finding`, under the same claim and pacing. The engine never calls a tracker. It writes to the Project's
issue tracker **binding** only: a Project without an enabled binding is skipped, and the old mapping bridge is not used.

## Scopes, EPSS and the CVE list (ISSUE-RULES-02, migration 258)

- Scope is `project`, `portfolio` (Product) or `installation` (All projects, a company policy). An installation rule is
  stored with `scope_id` NULL (a CHECK ties the two columns: `installation` if and only if NULL), covers every Project
  there is, added later ones included (`project_ids_of`), and is written, edited, deleted and evaluated by admin and
  `sec_admin` only (`PORTFOLIO_ROLES`), with the same `_NOT_HERE` answer as an unknown id. It is read where Product
  rules are read: staff only. Which Projects have a destination is the binding's, as for a Product rule. Rules that
  overlap open one issue per finding: a finding with an `issue_link` is not a candidate, and a finding another rule
  staged in the same run is `already_linked`.
- `epss_min` stays a fraction from 0 to 1. The form's box is a percentage: `values_from` hands it to `clean_rule` as
  `epss_percent` (0 to 100, decimals, wins over `epss_min` when the key is present) and `epss_percent_text` shows a stored
  value back (0.5 is `50`). There is no rule API, so no other unit changed.
- `cves` is a JSONB list like `cwes`: `CVE-YYYY-NNNN` ids, any case in, at most 100, anything else refused at the
  field. `candidate_query` matches `advisory_identity.effective_cve_in` (the finding's CVE, else the one its advisory id
  resolved to), the one matcher of the preview, the dry run, a run and the finding page. A GHSA id in the list is
  refused: list the CVE.

## Where an issue goes (ISSUE-AUTOBIND-01 part A)

`issue_target_service.resolve_targets` is the one answer, read by `destinations_for`, `creation_decision`,
`check_target`, `default_target`, `form_targets` and the Project's Issue tracker section. First match wins: the
Project's own binding row (a disabled row stops the resolution: `binding_disabled`), then its Product's default, then
the installation default (part C, below; a disabled default stops the resolution too: `default_disabled`), then, only
while `ISSUE_AUTO_TARGET_ENABLED` is on (Connected features › Automatic issues, `admin`, **off** by default), the automatic
target: the GitLab project the repository address of one of the Project's environments names, on a **saved** GitLab
connection with Issues on (the legacy virtual connection is never a source; GitHub and Azure DevOps come later). It is
computed on every read and never stored, so an address change moves the next issue only; issues already opened name
their connection and stay. Without a target the rule skips the Project with a computed reason: `no_binding` (switch off,
as before), `no_repository_address`, `host_without_connection`, `connection_disabled`, `connection_issues_off`,
`provider_not_automatic`, `address_not_a_target` or `ambiguous_addresses` (environments naming different repositories).
Delivery still goes through `creation_decision` with `binding_only`: a resolved target (any layer) is accepted, the
legacy bridge is refused. The project page shows the computed target while the switch is off, and its **Check** button
reads the project from GitLab (`validate_target`) without storing anything.

### Product and installation defaults (ISSUE-AUTOBIND-01 part C, migration 260)

A default is a row of `n_issue_tracker_binding` with `scope_type` `product` (one per Product) or `installation` (one),
so it carries the connection, the target and the provider fields of a Project's binding. Only `admin` and `sec_admin`
write it (a Project's owner gets 403), through `issue_binding_service.save_binding(..., scope=)`: validated first, a
definite refusal blocks, the rest saves with a warning, audited in the same transaction. The cards: the Product page's
Settings window (**Default issue target for this Product**) and Settings › Connected features › Automatic issues
(**Installation default issue target**), posted to `/config/issue-target-default/product/<id>` and `/installation`
(Validate, Save, Remove). A Project row wins over a Product default, which wins over the installation default, which wins
over the repository's target; a row that is disabled, or whose connection is disabled or has Issues off, stops the
resolution at its layer. The Project's Issue tracker section shows `From Product default` or `From installation default`
and the inherited sentence, with the way to change it for those who may; its own form stays folded under "Choose a
different target for this project". A default has no Workflow block, so a Jira default closes and reopens by status
category; `jira_policy_for` still reads a default row's policy (Project row, Product default, installation default, by
connection and key) if one exists. The Projects that inherit a default open their next issue there; issues already
opened name their connection and never move.

### Approved targets and the owner's picker (ISSUE-AUTOBIND-01 part D, migration 261)

`n_issue_target_approval` is the list of targets (a saved connection that takes issues plus a target on it) a Project's
owner may choose. `admin` and `sec_admin` write it, on Settings › Connected features › Automatic issues (card **Approved
targets**, posted to `/config/issue-target-approvals`): **Approve** validates first (a definite refusal writes nothing),
**Validate** reads the tracker and stores nothing, **Remove** deletes the entry; each write is audited in its own
transaction (`issue_target_approval_create` / `_delete`). A Project's owner who is neither `admin` nor `sec_admin` sees
one select in Project Settings › Issue tracker instead of the connection and target fields: *Use the default for this
project* (removes the Project's row; the sentence under it says what then answers), *This project's repository* (always
offered while its address resolves; saves a row equal to the automatic target) and one option per approved target. The
server decides: `owner_pick` takes the target from its own rows and a value the select does not offer is a 403; `save`,
`validate` and `check-workflow` refuse an owner's target that is neither the repository nor approved (403) before any
tracker is asked, and an owner's save ignores labels and provider fields. The list never gates a working binding:
`creation_decision` does not read it. A Project row off the list (set by an admin, or approved once and removed since)
is marked **Not on the approved list** on the Project page and **Chosen here (target not approved)** on the rollout
preview, and the owner can keep it (the select's last option) or choose again. Removing an approval changes no binding
and no issue link.

### Issue targets preview (ISSUE-AUTOBIND-01 part B)

`/config/issue-targets` (admin and sec_admin; a 404 for every other role) lists every Project with its Product,
repository addresses, the resolved target, the layer (`Chosen here`, `From Product default`, `From installation
default`, `Automatic`, `No target`) and the problem code, with the count of each layer on top and filters by layer,
problem and text. It calls `resolve_targets(preview=True)` once, so it shows the automatic targets while the switch is
off. **Check targets** (a POST that changes nothing) runs `validate_target` once for each distinct `(connection,
target)` pair of the rows shown, in order, at most 150 pairs and 80 seconds in one request (what is left is marked
"Not checked"; filter and check again). Failures show the fixed reason of `REASON_TEXT`, a crash a reference. Nothing is
stored or audited. It is linked from the switch's row and from a Project's "switched off" note.

## Switch and rollout

- `ISSUE_RULES_ENABLED` (Integrations › Connected features › Integration switches › Automatic issues, `admin`, confirmed, **off** by default). Off: the
  job does not run, no decision is written, a queued creation is settled without an issue. Rules can still be saved
  and previewed.
- A new rule is born in `dry_run`: it writes `would_create` decisions and no debt. `live` is a separate, confirmed,
  audited step (`issue_rule_mode_change`). Going live clears the dry-run decisions, so each match is decided afresh and
  opened once.
- Turn the switch on only when every pod runs the release that has migrations 228 and 229. The live acceptance
  checklist is kept with the INTG-12 review evidence.

## Limits (code constants, no settings)

| Limit | Value | Where |
|---|---|---|
| Sweep schedule | minutes 14, 34, 54 of the hour: the safety net, and the path rules with `min_age_days` of 1 or more age findings in by | `TIMETABLE`, `claim_time_window('issue_rules', 1200)` |
| Hint schedule | every minute: the Projects a scan import (or a reopen) hinted, one minute after the latest import of that minute | `issue_rule_hints_job`, `claim_time_window('issue_rule_hints', 60)` |
| Hints | one `n_lifecycle_outbox` row per Project and UTC minute (destination `issue_rules`), written in the import's transaction; at most `HINT_BATCH` = 20 a run, `HINT_RUN_BUDGET_SECONDS` = 45 | `queue_hints`, `run_issue_rule_hints` |
| Debt written per connection per run | `RUN_STAGE_CAP` = 50 (an issue or a comment) | engine |
| Issues per rule per UTC day | rule field `daily_cap`, default 20, at most 500; a group counts as one | decisions table |
| Candidates read per rule per run | `RULE_CANDIDATE_LIMIT` = 500 | query `LIMIT` |
| Run budget | `RULES_RUN_BUDGET_SECONDS` = 60; the rest waits for the next run | engine |
| Finding age floor | `MIN_AGE_SECONDS` = 60, plus the rule's `min_age_days` (default 1) | engine |
| Preview rows | 50 per list | view service |
| Delivery pacing | today's `WRITES_PER_MINUTE` / `WRITES_PER_HOUR`; a `paused` connection is skipped | delivery |

## Decisions and reasons

`n_issue_rule_decision` holds one row per rule and finding: `would_create`, `staged`, `created` or `skipped:<reason>`
(a delivery that gave up settles a `staged` row as `skipped:creation_failed`). A rule decides about a finding once; "Evaluate again" deletes the `would_create` and `skipped` rows
(`staged` and `created` stay, and still count against the day's limit). Reasons that are stored: `already_linked`,
`person_excluded`, `orphaned`, `covered_by_group`, and the ones the delivery writes when it settles a queued creation
without an issue (`switched_off`, `rule_disabled`, `rule_dry_run`, `target_changed`, `creation_failed`). Reasons that
are only computed, because the engine looks again at the next run: `pending_risk_acceptance`, `in_progress`,
`no_binding`, `binding_disabled`, the automatic-target reasons above, `connection_paused`, `too_young`, `daily_cap`,
`run_cap`, `inventory_issue`. Sentences are in
`issue_rule_view_service.reason_sentence`; no tracker text ever reaches a decision or an audit row.

A finding is never opened by a rule when it is not robust-active, is derived by relocation (`advisory_relocation`,
`advisory_absent_package`: the scanner finding on the wrong package carries the issue), has a pending risk acceptance
request, has any `issue_link` row, is a member of an open group, or has a `n_issue_rule_exclusion` row (the finding
page's "Don't open issues automatically"). An Inventory Watch finding (`inventory_match`) is not derived in this sense:
it is the only record of its risk, so rules open issues for it. When the scanner later reports the same package version,
Inventory Watch closes its finding as the scanner finding's duplicate; while that finding's issue is open, no second
issue is opened for the scanner finding (`inventory_issue`, computed like `covered_by_group`). The issue sync closes
the old issue once its finding is a duplicate (`IssueLink.status` `closed`), and from then on a rule may open a fresh
issue for the scanner finding, whose risk is still open.

## Groups (`grouping = component_version`)

Package and OS findings of one component and version in one Project become one `n_issue_group`, whose issue is an
`issue_link` row with `group_id` set and `finding_id` NULL (CHECK: exactly one of the two). The key uses the same package
name reading as the No-Fix auto-RA; every environment of the Project shares the group. The issue body carries the
marker `secops-group:<group_id>` (the finding marker is `secops-finding:<id>`); recovery of a crashed claim searches for
it. A member that joins later gets one comment. The group closes when no member is robust-active (close reason as
`close_reason_of`) and reopens when one comes back; a closed group takes no new member, so the next finding of that
component and version opens a new group whose body names the previous issue. A tracker-side close changes no finding
(decision K8 a); the finding card shows the difference. Deleting a finding removes its group membership, and a group with
no member closes at the next `issue_group_sync`.

## Audit

`issue_rule_create`, `_update`, `_delete`, `_enable`, `_disable`, `_mode_change`, `issue_rule_decision_reset`,
`issue_rule_exclusion_add` / `_remove` (a person); `issue_rule_run` when a run wrote debt or failed (actor "Issue rules");
`issue_create` rows carry ` (rule #<id>)`; `issue_group_created`, `_member_added`, `_closed`, `_reopened`. Rule names go
into the label and the audit, never into an issue body.

## Troubleshooting

| Symptom | Look at |
|---|---|
| Nothing opens | Switch on? Rule enabled and live? The Project's binding enabled? The rule page's "Skipped" counts name the reason; the `issue_rules` row in Job Health shows the last run. |
| A finding was skipped and should open | The finding page's "Automatic issues" card and the rule page's decisions; "Evaluate again" after the cause is fixed. |
| Too many issues on the first run | Lower the rule's daily limit; going live opens at most `daily_cap` per day per rule and 50 per connection per run. |
| A rule shows "no longer passes its own checks" | Edit and save it; the form names the box. |
