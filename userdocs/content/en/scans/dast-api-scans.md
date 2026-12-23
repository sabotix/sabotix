---
title: Scanning an API from an OpenAPI document
type: how-to
audience: [maintainer, owner, sec_admin, admin]
verified: 0.9.13
updated: 2026-12-22
endpoints:
  - scan_definitions.new_definition
  - scan_definitions.edit_definition
  - manual_scans.run_dast_form
  - manual_scans.job_detail
settings: []
enabled_by:
---

# Scanning an API from an OpenAPI document {#dast-api-scans}

A DAST scan can take its requests from an API's OpenAPI document instead of following links. This page covers the two document sources, what is checked, what the scan sends, how the scan login applies and what a refusal looks like. The scan is saved as a [DAST scan definition](scan-definitions.md#dast-definitions) and run like any [DAST scan](dast-scans.md#dast-run).

An API has no pages to follow links through. A definition can instead give ZAP the API's OpenAPI document (OpenAPI 3.x or Swagger 2.0). ZAP then requests each operation of the document once with generated values and runs its passive rules on the answers; in [active mode](scan-definitions.md#dast-modes) it also runs its active rules for APIs. There is no spider, which is why **Spider time** does not apply. An API scan waits up to 15 minutes for ZAP and its passive scan, which must fit the installation's scan time limit, or the run is refused.

Choose the source under **API document**:

- **None: follow links from the web address.** The default: an ordinary web scan, with none of the API fields.
- **An address on the target.** Fill in **Document address**, for example `https://api.example.com/openapi.json`. It must have the same scheme, host and port as the web address to scan. The scan runner fetches it when the scan starts, with one request that follows no redirect.
- **A file in the project's repository.** Fill in **Document path in the repository**, a relative path to a `.json`, `.yaml` or `.yml` file such as `docs/openapi.yaml`, and **Branch or tag**, such as `main`. The file is read when a run is queued, through the connection of the repository host, and the scan page shows the commit it came from. Saving the definition reads nothing; it only needs a repository the dashboard can read.

Switching back to **None** drops the other API fields. The document belongs to the saved host: a run cannot be pointed at another host (see [Scanning another address once](dast-scans.md#dast-override)).

## What is checked in the document {#dast-api-checks}

The document is checked before ZAP sees it: by the dashboard when it queues a run for a repository file, by the scan runner for a document at an address. It is refused when:

- it is not UTF-8 JSON or YAML, is not an OpenAPI 3.x or Swagger 2.0 document, or is a YAML file with more than one document (a YAML alias or custom tag counts as unreadable);
- it is larger than 768 KiB or has too many entries to scan;
- it holds a `$ref` that points outside the document: only references that start with `#` are accepted, because ZAP would otherwise fetch the other file;
- a server address in it (at the top, on a path or on an operation; for Swagger, `host` and `schemes`) is not on the target's scheme, host and port. A server that is only a path, such as `/v1`, is fine;
- it has no operation to scan;
- a file from the repository is a template with `{{ … }}` placeholders.

## Reads only unless you allow writes {#dast-api-writes}

ZAP requests every operation of the document, whatever the mode, so by default the scan removes the ones that change data first. **A scan that does not allow writes sends only GET, HEAD and OPTIONS operations.** Before ZAP imports the document, the scan runner takes out every operation with another method (POST, PUT, PATCH, DELETE and the rest), and a path left with no operation goes too. The document you saved is not changed, and the routing source kept from the scan still lists every path. Once ZAP has run, the scan page says **Only the read operations (GET, HEAD, OPTIONS) were sent: the others were removed from the document before ZAP imported it.** Nothing about a method is refused when you save.

To send every operation, tick **Send operations that change data**. Like [active mode](scan-definitions.md#dast-modes), it needs both of these, and changing the host or ticking it later asks for the confirmation again:

- the host's row on the **Hosts** tab has **Allow active scans (they change data on the target)** ticked, and
- your confirmation on the form.

An active-mode API scan sends every operation as well and needs the same two things. A passive scan without the tick needs neither, even when its document has POST and DELETE operations. With the permission the document goes to ZAP whole, and once ZAP has run the scan page shows, in red, **Operations that change data were allowed: ZAP sent every operation of the document once.**

A document whose operations all change data has nothing left to send when writes are not allowed. A file from the repository is refused when the run is queued, and no scan is made. A document at an address is refused at the **API document** step of the scan. Both say that every operation changes data and ask you to allow writes in the definition or to use a document with read operations.

## The document and the scan login {#dast-api-login}

The scan login of [Signing in](scan-definitions.md#dast-login) also covers the document. When the definition has a login, the scan runner fetches the **Document address** with the login's token, so a document behind the login can be read. It sends the token only to an address on the target and does not keep it. Without a login the address is fetched with no credentials, and a document behind a login is refused. A file from the repository is read by the dashboard and never needs a token.

## Running an API scan {#dast-run-api}

A definition that scans an API from an OpenAPI document starts the same way as any DAST scan. Its run page adds an **API document** row with the source, either **An address on the target** with the address or **A file in the project's repository** with the path and the branch or tag. Under it the page says that ZAP requests every operation of the document once with generated values, and then one of two things:

- **Only the read operations (GET, HEAD, OPTIONS) are sent**: the others are removed from the document before ZAP imports it. This is the case unless the definition allows operations that change data, and it needs no active-scan permission.
- **Operations that change data are allowed for this definition**, in red. The host's row on the **Hosts** tab must allow active scans, and the **DAST hosts** row of **Scan readiness** says when it does not.

For a repository file, **Run scan** reads the file and checks it; a document that fails a check, or has only operations that change data while writes are not allowed, is refused there and no scan is queued. For a document at an address the checks happen in the scan runner, and a refusal shows on the scan page at the **API document** step. The scan page shows the document, the commit of a repository file and whether writes were allowed. A refusal, and which ones are retried, is in [When the document is refused](#dast-api-refused).

## When the document is refused {#dast-api-refused}

The scan page shows the steps **Reachability**, **Login** (when there is a login), **API document**, **API requests and passive scan** (**API requests and active scan** in active mode) and **Report**. A refused document stops the scan at **API document** with exit code 79: ZAP is not started, nothing is scanned or imported, and the page shows the sentence that says why. Those sentences are the checks above, the one about a document with only write operations, and one more: **The API document address did not answer with the document.**

- **Refused and not retried.** The same document would be refused again: a document that fails a check, a document with nothing to scan, and an address that answers 401, 403 or a redirect (which is not followed). The scan is closed as **Dead letter** at once and its page says that it was not retried. Correct the document or the definition, then run the scan again or select **Retry scan**; see [Following a scan](following-scans.md#job-detail).
- **Tried once more.** An address that did not answer, such as a timeout or a 5xx, may be a passing fault, so the scan is tried one more time before it is closed.

## The scanned document is kept {#dast-api-routing}

After an API scan completes, the document ZAP scanned is kept as a routing source of the Product, shown as **DAST API scan** on the **Sources** card (see [Sources](../integrations/dast-routing.md#sources)), so the DAST routing suggestions can use its paths. It is the document as it was fetched or read, so it lists the operations that were removed from the scan too. The same document again is not stored twice, and a scan that fails or is refused stores nothing.

## See also {#see-also}

- [Scan definitions](scan-definitions.md)
- [Manual scans](manual-scans.md)
- [Calling a saved DAST scan from CI](dast-from-ci.md)
- [DAST routing](../integrations/dast-routing.md)
