---
title: Automatic risk rules and awaiting-fix acceptance
type: how-to
audience:
  - sec_admin
  - admin
  - maintainer
  - owner
verified: 0.9.9
updated: 2026-11-21
endpoints:
  - config.config_rules
  - config.no_fix_auto_ra_dashboard
  - config.package_registries
settings:
  - NO_FIX_AUTO_RA_ENABLED
  - NO_FIX_RECHECK_INTERVAL_DAYS
  - NO_FIX_EVIDENCE_MAX_AGE_DAYS
  - NO_FIX_TARGET_BRANCH_POLICY
  - NO_FIX_TRUST_LOCAL_ADVISORY_RANGES
enabled_by:
---

# Automatic risk rules and awaiting-fix acceptance

Configure rule-based pre-approvals for targeted vulnerabilities and the automatic risk acceptance of dependency findings that have no fix yet.

## Before you start {#before-you-start}

- Any signed-in user can open **Auto risk rules**; the **Awaiting-fix acceptances** page and **Package registries** are for `admin` and `sec_admin`.
- Global automatic risk rules need the `admin` or `sec_admin` role.
- To create or edit product-scoped or project-scoped rules, you need `maintainer` or `owner` access to every targeted product or project.

## Creating and managing automatic risk rules {#auto-rules}

A rule checks open findings against its criteria; a matching finding gets a pre-approved risk acceptance and moves to **Risk accepted**.

![The Auto Risk Acceptance Rules page with the policy guide and the rules table](../img/governance/auto-rules.png#only-light)
![The Auto Risk Acceptance Rules page with the policy guide and the rules table](../img/governance/auto-rules-dark.png#only-dark)

### Adding a rule {#adding-a-rule}

1. Open **Governance › Auto risk rules**.
2. Select **Add Rule**.
3. In the **Add Auto Risk Rule** window, enter a required **Rule Name**.
4. Choose the **Scope**:
    - **Global (All Projects)**: Applies across all products and projects (`admin` or `sec_admin` only).
    - **Per-Product Scope**: Limits evaluation to selected products (`maintainer` access required for each selected product).
    - **Per-Project Scope**: Limits evaluation to selected projects (`maintainer` access required for each selected project).
5. Specify the matching criteria. A rule needs a **CVE**, a **Component Name**, or both; the form refuses a rule with neither, and a rule stored without either never runs:
    - **CVE**: An exact CVE identifier.
    - **Component Name**: Substring matching the package or component name (for example, `log4j-core`).
    - **Max Severity**: Upper severity limit (`No Restriction`, `Critical & Below`, `High & Below`, `Medium & Below` [default], `Low & Below`, or `Info Only`).
    - **Max Risk Level**: Upper calculated risk level (`No Restriction`, `Needs Action & Below`, `Medium & Below`, or `Low Only`).
6. Before you save, read the count in the rule window: it shows how many open findings the rule would accept, with a sample of them. If the rule would be refused, the window says why.
7. Select **Create Rule** (when editing, **Save Changes**).

### Guardrails and execution {#guardrails-and-execution}

Rules cannot override these guardrails:

- **Secret and licence findings blocked**: A rule never accepts a secret finding (a leaked credential needs rotating, not accepting) or a licence finding, even when its CVE or component matches.
- **Urgent findings blocked**: an `urgent` finding, or one whose CVE is in the CISA KEV catalog, is never accepted automatically.
- **Unscored and stale scores blocked**: a finding without a risk score, or scored before the latest threat intelligence update, waits until it is rescored.
- **Active findings only**: never a finding that is mitigated, accepted, a duplicate, a false positive or out of scope.
- **Traceable pre-approval**: When findings match, the dashboard creates an approved risk acceptance named `Auto-Rule: <rule name>` in the Risk acceptances list, moves the findings to **Risk accepted**, and writes an audit entry that names the rule.
- **Schedule**: Rules run every night at 05:15 (Turkey time), after the night's threat intelligence update.

## Awaiting-fix acceptance {#no-fix}

Awaiting-fix acceptance runs only when **Vuln intelligence › Awaiting-fix acceptance: rules and limits › Awaiting-fix acceptance** (`NO_FIX_AUTO_RA_ENABLED`, default off) is on. Only an `admin` can change it. Before release 0.8.26 it was called No-Fix automatic risk acceptance; settings keys, page address and audit action names did not change.

With the switch on, the dashboard accepts the risk of a dependency finding on its own, with no approver, **while there is nothing to upgrade to**, and ends the acceptance when there is. A finding in this state carries the badge **Awaiting fix** on the finding page and on the project page.

### The rule that decides {#the-rule}

The dashboard accepts a finding only when all of these hold at the time of a check:

1. **An advisory covers the installed version and names no patched version.** The advisory must come from the advisory data the dashboard keeps (or the intel feed), must have been synced in the last 7 days, must match the package and its ecosystem, and its version ranges must be readable and include the installed version. An internal advisory (from Inventory Watch) never counts either way.
2. **The package registry has no newer release.** The registry (PyPI, npm, Maven Central or NuGet, or your own registry profile or mirror) lists no newer non-prerelease version than the installed one. When the intel feed is on, its version lists are used instead, and they must be at most 7 days old.
3. **The finding is eligible** (see below).

A registry with no newer release is not enough on its own: without an advisory that names the package and covers the installed version, the check cannot decide and **nothing is accepted**. If the only evidence is a locally synced advisory, **Trust local advisory ranges** (`NO_FIX_TRUST_LOCAL_ADVISORY_RANGES`, default off, admin only) must also be on.

A check that cannot decide (the advisory had not arrived, its ranges could not be read, the package is not in the feed, or a newer release exists that the advisory does not call a fix) accepts nothing and ends nothing. The finding stays open and under its SLA, is listed under **Awaiting a decision**, and is checked again after 7, 14 and 28 days, then every 30 days with the defaults. When a newer release exists and it is still undecided at the longest wait, it goes to the review queue as one case (**Awaiting-fix check could not decide**).

### Eligibility criteria {#eligibility-criteria}

A finding qualifies only when all of these hold:

1. **SCA classification**: The finding must carry an `sca`, `dependency-check`, or `cyclonedx` tag, or be classified as a package finding. Operating-system packages and application-derived findings are excluded.
2. **Supported ecosystem**: PyPI (`pypi`), npm (`npm`), Maven Central (`maven`) or NuGet (`nuget`).
3. **Empty or template mitigation**: The mitigation field must be blank or hold only generic scanner boilerplate; any mitigation text on a Snyk finding disqualifies it.
4. **Present component version**: The finding must have a non-empty `component_version` recorded.
5. **Threat-intel policy gate**: The CVE must not be in the CISA KEV catalog, the risk level must not be `urgent`, and the finding needs an up-to-date risk score.

### When an acceptance ends {#when-it-ends}

- **A fix is published.** The advisory names a non-prerelease patched version newer than the installed one, and the registry proves it is published (within the **Fix target policy**). On the next nightly check the dashboard reopens the finding (unless another approved risk acceptance or a closed state still covers it), rejects the acceptance with the reason, adds a note, e-mails the project's contacts and posts to its chat channels when they are on.
- **A newer release alone does not reopen the finding**: a registry knows nothing about the CVE. A check that can no longer decide leaves an acceptance in force.
- **The evidence goes stale.** If an accepted finding's checks keep failing and the last confirming check is older than **Evidence maximum age (days)**, the acceptance stays in force and a review case **Awaiting-fix evidence is stale** is opened. The page counts these under **Stale Evidence**.
- **The finding stops being eligible.** A finding that enters the CISA KEV catalog or becomes `urgent` reopens the same night, whatever its next check date.
- **A person ends it.** If a person expires or revokes the acceptance, or takes the finding out of it, the dashboard leaves the acceptance as the person left it, shows the finding as ineligible with the reason and does not accept it again while the package and version are unchanged; a different version is decided afresh. When the dashboard itself ended it (a published fix, or the threat-intel step), it accepts the finding again once the checks pass.

In the **Risk acceptances** list an acceptance the dashboard ended shows as rejected, with the reason. A person who needs the risk held on purpose requests a risk acceptance of their own: it stays in force when the automatic one ends.

### The evidence behind an acceptance {#the-evidence}

The **finding page** (under the **Awaiting fix** line) and the details of an acceptance in the **Risk acceptances** list show what the last check established:

- **Last verified**: the date of the last check that established evidence, or **Not verified yet**.
- **Advisory** and **Matched range**: the advisory ids and the version range that covers the installed version.
- **Registry asked**: the registry or profile that answered (**Intel feed**, or **Public default**).
- **Outcome**: what the check established, with its reason.

![The evidence block on a finding page](../img/governance/no-fix-evidence.png#only-light)
![The evidence block on a finding page](../img/governance/no-fix-evidence-dark.png#only-dark)

In the list, `admin` and `sec_admin` also get an **Open the tracking row** link to its row on the **Awaiting-fix acceptances** page.

**Accepted without evidence.** An acceptance made before the checks recorded evidence can be in force with no check ever verifying it: its outcome is **Could not decide** and the block says **No evidence yet**. It stays in force; nothing is revoked and no review case is opened. The page counts these under **Accepted without evidence** and lists them, oldest first, with the reason.

### Nightly sweep {#nightly-sweep-and-rechecks}

- **Nightly run**: The sweep runs every night at 05:15 (Turkey time), after the night's threat intelligence update and before the automatic risk rules. A scan's new findings are not checked at the upload: they join the queue, and the next night checks them first.
- **Each night's limits**: Up to an hour of checks and 200 new acceptances; the rest stays due for the next night. Reopens have no limit. A failed read is retried the next night.
- **The acceptance record**: Qualifying findings are placed into a risk acceptance named `Awaiting-fix acceptance (<package>)` in the **Risk acceptances** list; it shows **Last verified** with the date (or **Not verified yet**) where a person's acceptance shows an expiry. Earlier acceptances keep `Auto: No Fix Available (<package>)`; the list finds them by origin, not by name. The audit log names the actor **Awaiting-fix acceptance**; earlier entries say **No-fix auto RA**.
- **Switch off**: Turning the switch off stops new acceptances only; the acceptances already made are still rechecked every night and end when a fix is published.

These settings are under **Vuln intelligence › Awaiting-fix acceptance: rules and limits**, and `admin` and `sec_admin` can change them:

- **Recheck interval (days)** (`NO_FIX_RECHECK_INTERVAL_DAYS`, default 1): days between upstream rechecks of an accepted finding.
- **Evidence maximum age (days)** (`NO_FIX_EVIDENCE_MAX_AGE_DAYS`, default 14): how long an acceptance may go without a confirming check, while its checks keep failing, before it goes to the review queue.
- **Fix target policy** (`NO_FIX_TARGET_BRANCH_POLICY`, default **Any release line the advisory covers**): which upstream releases count as the fix for an installed version. The other choices are **Same major.minor line only** and **Never decide automatically**.

### Monitoring on the Awaiting-fix acceptances page {#monitoring-dashboard}

Open **Governance › Awaiting-fix acceptances** for operational health:

![The Awaiting-fix acceptances page with its counters](../img/governance/no-fix-dashboard.png#only-light)
![The Awaiting-fix acceptances page with its counters](../img/governance/no-fix-dashboard-dark.png#only-dark)

- **Summary cards**:
    - **Awaiting fix**: Findings under an awaiting-fix acceptance.
    - **Pending / Skipped**: Findings queued, under verification, or where a fix is already available.
    - **Accepted without evidence**: Acceptances in force that no check has verified, and the date of the oldest ([the evidence](#the-evidence)). A list below the cards shows each, with its reason and an **Evidence** link.
    - **Awaiting a decision**: Findings the check could not decide and that hold no acceptance (see above).
    - **Check Failed**: Registry query failures (network issues or invalid package coordinates).
    - **Ecosystem Unknown**: Package names that could not be matched against PyPI, npm, Maven or NuGet.
    - **Reopened**: Findings reopened after a fix was published.
- **Queue Health**: **Due Backlog**, **Oldest Due** check, **Stale Evidence** (accepted findings not confirmed for longer than the maximum age while checks keep failing) and **Untracked Active** findings awaiting processing.
- **Run sweep now** (`admin` and `sec_admin` only): Starts a background sweep now if the switch is on and today's sweep has not run.

## Configuring package registries {#registries}

By default the dashboard queries the public registries (PyPI, npm, Maven Central). For internal repositories (Nexus, Artifactory, GitLab Package Registry, private mirrors), add registry profiles and routing rules.

### Adding a registry profile {#adding-registry-profile}

1. Open **Integrations › Package registries**.
2. Under **Add Registry Profile**, fill in the profile details:
    - **Name**: A descriptive label for the repository.
    - **Ecosystem**: `PyPI`, `npm`, `Maven`, `NuGet`, or **Container image registry (OCI)**, a login for [image scans](../scans/manual-scans.md#private-registry) that also names the Projects that may use it.
    - **Protocol**: `PyPI Simple (PEP 503)`, `npm Registry`, `Maven Layout`, or `NuGet v3`.
    - **Base URL**: The root endpoint URL of the private registry.
    - **Authentication**: `None`, `Bearer token`, `Basic auth`, or `Custom header`, with **Username** (Basic auth), **Header name** (Custom header) and **Credential**. The credential is stored as a write-only secret setting and is never shown again.
    - **Timeout**, **Corporate CA (PEM)** and **Enabled**.
3. Select **Add Profile** (**Save Profile** when editing).

A NuGet profile serves version checks, and awaiting-fix acceptance covers PyPI, npm, Maven and NuGet findings. A package of any other ecosystem is not accepted automatically, even when a registry route names its ecosystem.

#### Corporate CA and TLS {#registry-ca}

A registry whose certificate an internal certificate authority signed, such as a Nexus, Artifactory or internal GitLab server, needs that authority's certificate in its profile. Paste it into **Corporate CA (PEM)**: the root and any intermediate certificate, or the server certificate itself when it is self-signed. Leave the field empty for a registry with a public certificate.

- The save accepts only certificates in PEM text. It refuses text that holds a private key, a certificate that has expired or is not valid yet, and a certificate that is not a certificate authority. Each refusal gives a fixed reason.
- The list of profiles shows each CA's subject, its expiry date and a SHA-256 fingerprint. Fewer than 30 days before expiry, the expiry is shown as a warning.
- The dashboard's own requests to the registry, such as the **Test** button and the awaiting-fix checks, use the CA now. Manual scans use it once the next scan runner image is installed.
- TLS verification cannot be turned off: every save verifies the server's certificate. A profile saved earlier with verification off shows **TLS verification off (legacy)** until it is saved again.

### Setting up routing rules {#setting-up-routing-rules}

Routing rules direct specific packages or projects to your private registries:

1. Under **Add Routing Rule**, define the rule configuration:
    - **Name**: A descriptive label for the routing rule.
    - **Registry**: The target registry profile.
    - **Match type**: Choose `Exact`, `Prefix`, or `Default`.
    - **Pattern**: Component name pattern (for example, `@northwind/` or `internal-`).
    - **Project scope**: Restrict the rule to a specific project, or select `Global`.
    - **Priority**: Integer priority evaluated from highest to lowest.
    - **If package is missing**: Set to `Stop — authoritative` (default) so missing packages fail closed rather than falling back to public sources, or `Try next matching route/public`.
2. Select **Add Rule** (**Save Rule** when editing).

A rule scoped to a project wins over a global one.

## See also {#see-also}

- [Risk acceptance](risk-acceptance.md)
- [Threat intelligence sources and feeds](../threat-intel/sources-and-feed.md)
