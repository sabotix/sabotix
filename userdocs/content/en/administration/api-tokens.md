---
title: Manage API tokens
type: how-to
audience: [admin, sec_admin, po, user]
verified: 0.9.10
updated: 2026-12-10
endpoints:
  - config.api_tokens
  - config.create_api_token_route
  - config.revoke_api_token_route
  - my_tokens.create
  - my_tokens.revoke
settings:
  - API_KEY
  - SELF_SERVICE_TOKENS_ENABLED
enabled_by:
---

# Manage API tokens

Create a token for each CI pipeline or client that calls the dashboard's API, choose what it may do and on which projects, and revoke it when it is no longer needed.

## Before you start {#before-you-start}

- The `admin` and `sec_admin` roles can open **Integrations › API tokens**, generate tokens and revoke them.
- Other roles cannot open the page.

## Generate an API token {#generate-an-api-token}

1. Open **Integrations › API tokens**.

    ![The API token management page with the list of tokens](../img/administration/api-tokens.png#only-light)
    ![The API token management page with the list of tokens](../img/administration/api-tokens-dark.png#only-dark)
2. Select **Generate New Token**. The **Generate API Token** window opens.
3. Fill in the window:
    - **Token Name / Client Label**: a label for the pipeline or service that will use the token.
    - **Permitted Scopes**: `read` (query products and findings), `import` (upload scan reports), `gate` (CI/CD policy gate check), `scan` (start a scan) and `scan_logs` (runner terminal output). `read`, `import` and `gate` are ticked at first. If you tick none, the token gets `read`.
    - **Projects the token acts on**: tick **All projects**, or pick **Products**, **Projects** or both. A product covers every project in it, including projects created in it later. **All projects** covers `read`, `import` and `gate` only: `scan` and `scan_logs` always need at least one product or project picked.
    - **Expires after (days)**: optional. Empty means the token never expires. The creator gets an e-mail 14 days and 1 day before the token expires.
4. Select **Generate Token**.

The dashboard refuses a token that has no projects, and a token with `scan` or `scan_logs` and no product or project. A created token is written to the audit log.

**A token for the SAST step.** The Go and .NET pipeline flows start their Semgrep scan with a token that has the `scan` scope. Create it as described above, clear the scopes that are ticked at first unless this token must also upload reports, tick `scan` under **Permitted Scopes**, pick the Products or Projects the pipeline may scan (the scope needs at least one), and copy the raw token into your CI/CD secret store as the GitLab variable SECOPS_SCAN_TOKEN.

## Store the raw token safely {#store-the-token-safely}

After the token is created, a message at the top of the page shows its full value:

- It is shown once. The dashboard keeps only a SHA-256 hash, so it cannot show the token again.
- Copy it at once into your CI/CD secret store.
- A lost token cannot be recovered: revoke it and generate a new one.

## Use the token in API requests {#use-the-token-in-api-requests}

Send the token in either header:

- `X-API-Key: <token>`
- `Authorization: Bearer <token>`

### Scope and project enforcement {#scope-and-project-enforcement}

- **Scopes**: a request that needs a scope the token lacks is refused with HTTP 403, with a message that starts "Token missing required scope".
- **Projects**: a token acts only on its projects. An import into a project outside them is refused with HTTP 403, and lists and responses leave out projects outside the token, so their names are not revealed.
- Unknown or revoked tokens: HTTP 401. Repeated failed authentications from one address are limited, and further attempts get HTTP 429.
- Rate limits: imports, import preflights and scan starts are limited per token and get HTTP 429 over the limit.

### Tracking token usage {#tracking-token-usage}

The **Active & Historical API Tokens** table lists every token:

- **Token Name**.
- **Prefix**: the first characters of the token, to tell tokens apart without showing the secret.
- **Scopes**.
- **Projects**: **All projects**, the products (marked "(product)") and the projects. **No project** appears when none is set, and a token with `scan` or `scan_logs` and no project shows the warning "Scanning needs projects; none assigned."
- **Created By**, **Created At**: active tokens whose creator has been deactivated display a **Creator deactivated** badge.
- **Last Used**: the time of the last authenticated request, updated at most once a minute. **Never** when the token has not been used.
- **Expires**: the expiry time, or **No expiry** when the token does not expire.
- **Status**: **Active**, **Expired** or **Revoked**.

## Self-service tokens {#self-service-tokens}

An administrator can let people outside the security team create their own tokens. The switch **Self-service API tokens** (`SELF_SERVICE_TOKENS_ENABLED`) is in the **Self-service tokens** section of this page. It is off at first, and only the `admin` role changes it.

While it is on:

- A `po` creates tokens for the Products it holds a grant on. Such a token covers every project of the Product.
- A person with developer, maintainer or owner access on a Project creates tokens for that Project only.
- People create them under **My API tokens** on their profile page, or with **Create token** in the CI integration wizard.
- A self-service token carries only `read`, `import`, `gate` and `scan`. It always expires, after at most 365 days. A person holds at most 5 active ones.
- The token stops working at once when its creator is deactivated or loses the role or the access it was made with.

The table marks these tokens **Self-service** under **Created By**. When you turn the switch off, nobody but an administrator creates tokens; tokens made earlier keep working until they expire or are revoked.

## Revoke a token {#revoke-a-token}

Revoke a token when its pipeline is retired or the secret may have leaked:

1. Open **Integrations › API tokens**.
2. In the table, find the token and select **Revoke**.
3. Confirm the prompt.

Active tokens whose creator has been deactivated can also be revoked from the card on the user management page (**Administration › User management**), individually or with **Revoke all (n)**.

The token becomes **Revoked** at once, and requests with it get HTTP 401. A revoked token cannot be reactivated. An expired token is refused the same way and shows **Expired**.

## Deprecated shared API key {#deprecated-shared-api-key}

The setting **API key** (`API_KEY`), labelled **Legacy shared API key** and **Deprecated**, is under **Settings › Application**, in the **General** section.

- The shared key is deprecated and will be removed.
- It allows only `read`, `import` and `gate`, on every project. It cannot start scans or read scan logs; those requests get HTTP 403 and a message to create a scoped token.
- Every request the shared key authenticates is recorded, so you can see whether a client still sends it before you empty the setting. The dashboard logs a deprecation warning for each such request. It also writes an audit log entry with the action `legacy_api_key_used`, which the **Action** filter lists as "Legacy Api Key Used". The entry is at most once an hour for each application process, so more than one can appear in an hour. Its detail says how many requests the key authenticated in that process since the last entry and which path the latest one called. The actor is the token `legacy-api_key`, and the target type is `api_key`. Neither the key nor a request header is written.
- Leave it empty and give each client its own token.

## See also {#see-also}

- [Manage users and authentication](users-and-authentication.md)
- [Settings reference](settings.md)
- [Getting scans in](../scans/getting-scans-in.md)
