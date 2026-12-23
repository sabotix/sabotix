---
title: DAST routing
type: how-to
audience: [admin, sec_admin, maintainer, owner]
verified: 0.9.13
updated: 2026-12-22
endpoints:
  - dast_routing.index
  - dast_routing.new_rule
  - dast_routing.edit_rule
  - dast_routing.undo_move
  - dast_routing.scan_move
  - dast_routing.scan_move_submit
  - dast_routing.scan_moves
  - dast_routing.undo_scan_move
  - dast_routing.dismiss_suggestion
  - dast_routing.restore_suggestion
  - dast_routing.load_source
  - dast_routing.fetch_source
  - dast_routing.add_host
  - dast_routing.remove_host
  - dast_routing.toggle_host
  - dast_routing.add_login
  - dast_routing.replace_login_secret
  - dast_routing.toggle_login
  - dast_routing.remove_login
settings: []
enabled_by:
---

# DAST routing

DAST routing decides which Project each DAST finding of a Product belongs to, by the URL of the finding. A rule names a host, an optional path prefix and a Project, and applies to every DAST upload of the Product.

The same page holds the Product's list of web [hosts](#hosts) that Sabotix may scan itself. The list is the permission for [DAST scan definitions](../scans/scan-definitions.md#dast-definitions).

## Before you start

- Anyone who is signed in can open a Product's DAST routing page and see its unrouted findings and its rules. The counts cover only the Projects the person can see.
- Writing, changing or deleting rules, moving findings, and the **Suggestions** tab need the `admin` or `sec_admin` role, or the maintainer or owner level on the Product. For anyone else the page shows no **New rule** button and no **Suggestions** tab.
- Anyone who can open the page can read the **Hosts** tab. Writing the Product's host list needs the owner level on the Product, or the `admin` or `sec_admin` role; a Project maintainer cannot. Only an `admin` writes the installation-wide list.

## Viewing unrouted findings {#viewing-unrouted-findings}

An import marks a finding as unrouted only while the Product has an enabled rule. A Product that has no rule yet has nothing to show here; the **Suggestions** tab also lists those first uploads.

1. Open the Product page and select **DAST routing**. The button shows how many open DAST findings no rule routes.
2. The **Unrouted findings** tab opens with four counts: **Unrouted, open**, **No URL**, **Target excluded** and **Last routed upload**.
3. The table groups the findings by host, then by path. A path's count includes the paths below it. For each path it shows **Open** findings, **Closed** findings, **Severity**, **Now in** (where the findings are now) and **Last seen**.
4. **Findings** opens the findings list filtered to that host and path. **Open in Findings** opens it for all the unrouted findings of the Product.
5. **Closed** counts the findings under that path that are no longer open (fixed, false positive, duplicate, out of scope or risk-accepted) and that no rule routes. A rule moves them together with the open ones, so the number tells you what the move preview will list before you create the rule.

Findings without a URL stay in the Project the scan was uploaded to. Nessus and OpenVAS report a host, so only a rule with an empty path takes them; they show as **Whole host**, and **Create rule** there fills it in.

On the **Rules** tab, a Product with no enabled rule (none yet, or every rule disabled) shows that every DAST finding stays in the Project it is uploaded to, and that unmatched URLs are marked unrouted once the first rule exists.

## Creating a rule {#rules}

1. Open the **Rules** tab and select **New rule**. From the **Unrouted findings** tab, **Create rule** on a row opens the same form with that host and path filled in.

    ![The Rules tab of DAST routing with three rules, the Project each one sends findings to and its status](../img/integrations/dast-routing.png#only-light)
    ![The Rules tab of DAST routing with three rules, the Project each one sends findings to and its status](../img/integrations/dast-routing-dark.png#only-dark)

    ![The New rule window of DAST routing](../img/integrations/dast-rule-form.png#only-light)
    ![The New rule window of DAST routing](../img/integrations/dast-rule-form-dark.png#only-dark)
2. Fill in the form:
    - **Host**: with a port when it is not 80 or 443, for example `admin.example.com:8443`.
    - **Path prefix**: covers the prefix and everything below it. `/api/payments` takes `/api/payments/7`, not `/api/paymentsx`. Empty means the whole host.
    - **Send to Project**: a Project of the same Product. Findings land in its environment of the same name.
    - **Enabled: route the next uploads**: a disabled rule routes nothing.
    - The move box, **Move the N findings this rule covers now**. On a new rule it starts ticked when something would move.
3. The **Preview: nothing is written yet** card lists the findings the rule covers now: where each comes from, why it is there, and how many are open and closed.
4. Select **Create rule**, or **Create rule and move N findings** when the move box is ticked.

Moved findings keep their notes, triage, risk acceptance, issue links and dates. With the box unticked, only later uploads are routed, and the findings already uploaded stay where they are until a scan closes them there.

How a rule matches:

- The longest matching prefix wins. A rule with no prefix takes the rest of its host.
- A prefix covers its own subtree only.
- Host case, the default port, the query and the fragment do not matter.

If the target Project is excluded from scans, nothing can be moved into it. The rule can still be saved, and its findings stay unrouted until the exclusion is lifted. If a finding is already open in the target Project, both copies move in; the next scan keeps one and closes the other.

## Changing and deleting rules {#managing-rules}

The **Rules** tab lists each rule with its **Host**, **Path prefix**, **Project**, **Status**, **Routed, open**, **Last matched** and **Created by**. Select **Edit** to change a rule, or **Disable** and **Enable** to switch it.

Disabling the last enabled rule of the Product clears the routing marks of its findings, so the page asks first. **Delete rule**, on the edit form, deletes a rule; the findings it routed stay where they are.

## Undoing a move {#undoing-finding-moves}

1. Open the rule with **Edit**. The **Moves by this rule** card lists each move.
2. Select **Undo move** and confirm.

The findings go back where they were, and the rule is disabled. A move can be undone until the next scan of its target Project; after that the button is replaced by the reason.

## Moving a scan {#moving-a-scan}

When a whole scan was uploaded to the wrong Project, move it without writing a rule. This works for every scanner, not only DAST, and only between Projects of the same Product.

1. Open the Project and its **Detailed Import History**. On the scan's row, select **Move**.
2. Choose the Project, and optionally its Environment. Without a choice the Environment of the same name is used, and created if it is missing. Select **Preview**.
3. The preview counts the findings (open and closed), the uploads of the scan and the findings already open in the target. Select **Move**.

Every finding of the scan moves with its notes, decisions, risk acceptances and issue links. You need the maintainer or owner level, or the `admin` or `sec_admin` role, on both Projects.

The next upload of the scan lands in the old Project again, unless the pipeline's target changes. For a DAST scan with URLs, a routing rule is the better fix, because it also catches the next upload; the preview links to the rule form with the host filled in.

**Scan moves** lists the Product's recent moves. **Undo** returns the findings until the next scan of either Project.

## Suggestions {#suggestions}

The **Suggestions** tab groups the open DAST findings no rule covers by host and path prefix, and says which Project each probably belongs to. A suggestion never writes a rule.

- **Accept** opens the rule form prefilled with the host, the prefix and the Project, when the Project is preselected. The rule is created only when you save it, and the audit log notes that it came from a suggestion.
- **Create rule** does the same when the Project is left to you.
- **Dismiss** hides the host and prefix until you restore it, with an optional note. The findings stay where they are and are still counted as unrouted.
- The **Dismissed suggestions** card lists what you hid; **Restore** brings one back.

The **How a target is matched** card explains the levels. A match is high when the document comes from the Project's own repository or a service name equals the Project name, medium when the normalized names are equal, and low when the names share a word and there is one candidate. With no match, or several, the Project is yours to choose.

## Sources {#sources}

Sources tell the dashboard which service answers a host and path, so a suggestion gets a Project and evidence. Without a source, suggestions come from the findings alone. The **Sources** card on the **Suggestions** tab offers two ways to add one.

- **Load an Ingress or HTTPRoute list, or an OpenAPI document**, then **Load**. The file is JSON or YAML, up to 2 MiB: Kubernetes Ingress (API version v1), Gateway API HTTPRoute, OpenAPI 3.x or Swagger 2.0. Only the fields needed for routing are read. Secrets, ConfigMaps, annotations and security schemes are skipped unread, and the file itself is not kept.
- **Read from a Project's repository**: choose the Project, a **Branch or tag**, and select **Read**. The dashboard reads `openapi` and `swagger` files and manifests named `*ingress*` or `*httproute*` at the repository root and under `docs/`, `api/`, `k8s/`, `deploy/` and `manifests/`, at most 20 files from one commit. Helm templates are skipped unread. The read goes through the repository's connection and only when you select **Read**. A Project whose repository cannot be read is greyed out.

The card lists each source with its **Kind**, **Label**, **Rows**, **Loaded** and **Status**: Current, Superseded or Removed. A new load of the same kind and name replaces the previous one. **Remove** closes a source and drops its suggestions; the rules already created stay. A replaced or removed source is kept with its date for 90 days, then deleted.

A pipeline can send the same files too: `POST /api/v3/dast-route-sources/` with the file and the Product's name, using an API token with the `import` scope that covers the Product. The source then shows **CI** as where it came from, and the file's name is its label. Sending a file writes no rule.

## Hosts {#hosts}

Sabotix scans a web address itself only when its host is on a list. A Project maintainer can save a [DAST scan definition](../scans/scan-definitions.md#dast-definitions) only for a host that is on the Product's list or on the installation-wide list, so a maintainer cannot point a scan at a host the Product's owners did not list. The same check runs again when a scan is queued and when it starts.

Open the Product page, select **DAST routing**, then the **Hosts** tab. It shows two lists: the Product's own, and **Installation-wide hosts**. Each row shows the **Host**, its **Port**, its **Schemes**, whether **Active scans** are allowed, its **Status**, and **Added by**.

### Who writes which list {#host-writers}

- **The Product's list:** an owner of the Product (directly or through a team), an `admin` or a `sec_admin`. A Project maintainer, and a person who is owner of a Project only, can read it and cannot change it.
- **The installation-wide list:** an `admin` only. It applies to every Product.

### Listing a host {#listing-a-host}

1. On the **Hosts** tab, fill in the form under the list you may change:
    - **Host**: the DNS name only, for example `app.example.com`. Do not write a scheme, a path or a port. It is saved in lower case.
    - **Port**: blank means ports 80 and 443 only. A number means that port only, so `https://app.example.com:8443/` needs a row with port `8443`. One host can have several rows with different ports.
    - **Note**: free text, up to 500 characters.
    - **Allow plain http as well as https**: unticked, only `https` addresses are allowed.
    - **Allow active scans (they change data on the target)**: unticked, the host is **Passive only**. An active scan submits forms and sends attack requests, so it needs this permission and the confirmation on the definition.
2. Select **List host**.

When a rule of this Product's routing already names a host, the tab offers it as a button. Selecting it lists the host; a routing rule never lists a host by itself.

Every change is written to the audit log with the person who made it.

### Exact names and suffixes {#host-suffix}

A row in a Product's list is an exact name: `app.example.com` does not cover `www.app.example.com`. An `admin` can also write a suffix row on the installation-wide list, `*.example.com`. It covers the names below `example.com`, not `example.com` itself, and needs at least two labels: a whole top-level domain such as `*.com` is refused. When more than one row fits, the Product's exact row is used first, then the installation's exact row, then the longest suffix.

### Turning off and removing a host {#host-status}

**Turn off** keeps the row and stops it from allowing anything; **Turn on** brings it back. **Remove** deletes it. A definition that relied on the host is not deleted: it is refused at its next save, and a scan that was queued before the change does not start. It fails with "The DAST host list no longer allows app.example.com for this scan, so it was not started.", and you run it again after the host is listed.

### What is refused {#host-refusals}

The same rules apply to the host rows and to every web address of a DAST scan:

- An IP address, in any spelling: dotted, a single number, hexadecimal, octal or bracketed IPv6. Name the host by its DNS name.
- The name of the local machine and the names below it.
- A user name or password in the address (`https://user@app.example.com/`).
- A query string or a fragment (`?a=1`, `#top`).
- Any scheme except `http://` and `https://`, and a port outside 1 to 65535.

Sabotix never looks a host name up. The list says who may be scanned; what the scan runner can reach is decided by the network of the installation. A host the runner cannot reach, for example one on a private network address, fails when the scan starts with the message "the target did not answer from the scan runner"; ask an administrator.

## Scan logins {#scan-logins}

A scan login lets a [DAST scan](../scans/scan-definitions.md#dast-login) see what a signed-in user sees: Sabotix sends a token from your identity provider to one host. A Product owner, an `admin` or a `sec_admin` [adds logins](#host-writers) on the **Hosts** tab, which shows each one's name, host, kind and client id.

Pick the **Kind**: **Scan client (client credentials)**, or **Scan user (password grant, public client)**, which also needs a **User name (scan user only)**. Fill in **Name**, **Host**, **Token endpoint**, **Client id**, **Secret** (the client secret or the user's password) and **Scope (optional)**, then select **Add login**. The host must be [listed](#listing-a-host); the token goes to it alone. The token endpoint is https, on a listed host or this installation's Keycloak.

The secret is never shown again. **Replace** it, **Turn off** the login, or **Remove** it. A definition that kept a login that is off or removed is refused at its next save.

## See also

- [Integrations overview](overview.md)
- [Getting scans in](../scans/getting-scans-in.md)
- [Project management](../projects/project-management.md)
