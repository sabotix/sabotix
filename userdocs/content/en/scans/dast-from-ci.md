---
title: Calling a saved DAST scan from CI
type: how-to
audience: [developer, maintainer, owner, sec_admin, admin]
verified: 0.9.13
updated: 2026-12-22
endpoints:
  - manual_scans.api_guide
  - integration.wizard
settings: []
enabled_by:
---

# Calling a saved DAST scan from CI {#dast-from-ci}

A pipeline can ask Sabotix to run a saved [DAST scan definition](scan-definitions.md#dast-definitions) by its name, instead of running ZAP in the CI runner. ZAP runs in Sabotix's scan runner against the definition's web address, so the pipeline holds no web address and no login.

## Before you start {#before-you-start}

- The DAST scan definition exists and is turned on, and its host is on the Product's [host list](../integrations/dast-routing.md#hosts).
- An administrator has set up ZAP for the installation, and the other conditions of [Running a DAST scan](dast-scans.md#dast-before-you-start) hold. With **Scan dispatch** set to **Direct (Kubernetes Job)**, that is the **ZAP image** under **Settings › Scans › Runner**. With **Scan runners**, a runner with the `dast` tag must have ZAP; see [Scan runners](../administration/scan-runners.md).
- You have an API token with the `scan` scope for the Product or Project, made by someone who may start a DAST scan: see [Who the token acts for](#token).

## Call it from a pipeline {#pipeline}

In a pipeline that includes the shared templates, put the call after the job that deploys the application:

```sh
secops_scan_trigger "product_name=$DD_PRODUCT_TYPE" "project_name=$PRODUCT_NAME" "environment=Development" "definition=dast-dev"
```

The scan runs in the Environment the call names, with the web address, mode and spider time saved in the definition. A definition that scans an API from an OpenAPI document (see [API scans](dast-api-scans.md)) is called the same way: the call names no document, and the scan uses the document source saved in the definition.

The shared GitLab template accepts this call from a later template release. Until that release is out, send the request yourself, as below.

## Call the API {#api}

```sh
printf 'Authorization: Token %s\n' "$SECOPS_API_TOKEN" | curl --fail-with-body -sS -H @- \
  -H 'Content-Type: application/json' \
  --data '{"environment_id": 42, "definition": "dast-dev"}' \
  "${SECOPS_URL%/}/api/v3/scans/"
```

- **Send no `ref`.** A DAST scan has no branch. Leave `ref` out, or send an empty string. A `ref` with a value is refused with HTTP 400, so a pipeline never believes it scanned a branch.
- **Send nothing else about the target.** The scan cannot change the web address or the mode. `scanner`, `scope`, `image_ref` and the other repository fields are refused beside a `definition`.
- **The answer names the host.** The 201 has `"target": "shop.example.com"`: the host only, never the scheme, port or path. The status call shows the same value.

The [Import API](app:/help/api/v3) lists every field and answer.

## Who the token acts for {#token}

A token an administrator made acts for staff. A token a person made for themselves (self-service) acts as that person on every call. So a token made by a `developer` is refused with HTTP 403 and the message "This API token cannot start a DAST scan", and so is a token whose maker has since lost the maintainer or owner level. Make the token as a maintainer, an owner or an administrator; see [Manage API tokens](../administration/api-tokens.md#generate-an-api-token).

## Refusals {#refusals}

- **HTTP 422:** the host is not on the Product's host list, or the list does not allow its scheme, its port or an active scan.
- **HTTP 422, for an API definition:** the document is refused when the scan is queued. That happens for a file in the repository that fails a check, or that has only operations that change data while the definition does not allow them. The answer holds the same sentence as the run page. A document at an address is checked in the scan runner instead, so the call succeeds and a refusal shows on the scan page; see [When the document is refused](dast-api-scans.md#dast-api-refused).
- **HTTP 409:** another scan of the same host, or of the Environment, is queued or running, or ZAP is not set up.
- **HTTP 403:** the token acts for someone who may not start a DAST scan, or scans are turned off for the installation.

The scan is checked against the host list again when it starts. If the host was removed in between, the scan fails and says so on its page; see [Following a scan](following-scans.md#job-detail).

## Use the CI wizard {#wizard}

On GitLab, step 3 of the CI wizard's ZAP Scan recipe offers **Ask Sabotix to run the saved definition**. It lists the Environment's saved ZAP definitions and writes the one-line call above from their names.

To run ZAP in the CI runner and upload its report instead, which suits a web address the scan runner cannot reach, choose the other option; see [Getting scans in](getting-scans-in.md#ci).

## See also {#see-also}

- [Scan definitions](scan-definitions.md)
- [Manual scans](manual-scans.md)
- [Getting scans in](getting-scans-in.md)
