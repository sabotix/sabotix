---
title: Settings reference
type: reference
audience: [admin, sec_admin]
verified: 0.9.13
updated: 2026-12-21
endpoints: [config.settings, config.update_settings, config.reveal_setting, config.test_smtp, config.save_registry_settings, config.config_vuln_intel]
settings: [MAIL_PASSWORD, KEYCLOAK_CLIENT_SECRET, INTEGRATION_WEBHOOKS_ENABLED, SELF_SERVICE_TOKENS_ENABLED, MANUAL_SCAN_PUBLIC_CLONE_ENABLED]
enabled_by:
---

# Settings reference

Reference for system configuration categories, editable scopes, resolution precedence, and secret handling across the dashboard.

## Categories and navigation {#categories-and-navigation}

System settings are organized into categories. The sidebar spreads them over three groups: **Settings**, **Integrations** and **Administration**. Each category below names its place:

- **Authentication** (**Administration › Authentication**, `/config/settings/authentication`): Keycloak integration, single sign-on settings, and login behavior.
- **SCM integration** was a category until 0.8.27 and is gone; `/config/settings/scm-integration` opens **Integrations › Connected features** (`/config/connected-features`). Its three switches (Dependency updates, Inbound webhooks, Automatic issues) are under **Integration switches** there, and the old GitLab, GitHub, Jira and Azure DevOps credentials that still hold a value are listed under **Legacy settings** on **Integrations › Connections** (administrators only).
- **Mail** (**Integrations › Mail**, `/config/settings/mail`): SMTP server credentials, weekly executive summary reports, and automated report scheduling. Includes a **Test Connection** button (`/config/test/smtp`, administrators only) to verify mail delivery.
- **Application** (**Settings › Application**, `/config/settings/application`): General instance behavior, scoring rules, default locale, and interface hints.
- **Scans** (**Settings › Scans**, `/config/settings/scans`): Scanner selections, manual scan runner parameters and resources, import and stream identity, coverage policy, late stream thresholds, upload health monitoring, and CI recipes. **Runner** holds **Scan public repositories without a token** (`MANUAL_SCAN_PUBLIC_CLONE_ENABLED`): off at first, `admin` only, applies from the next scan. When it is on, a repository on github.com or gitlab.com whose host has no connection is read and cloned without a credential, and the dashboard asks that host's public API for the branch and the file list. It is a path that leaves the installation, so **Integrations › Connected features** lists it; see [Scanning a public repository without a token](../scans/manual-scans.md#public-repository).
- **AI review** (**Settings › AI review**, `/config/settings/ai-review`): AI review engine providers (OpenRouter, Google AI Studio, custom OpenAI-compatible endpoints), execution limits, and false-positive automation.
- **Advisory** (**Settings › Advisory**, `/config/settings/advisory`): Vulnerability advisories, package matching, content verification, CPE checks, and false-positive dismissal policies.
- SIEM (**Integrations › SIEM**, `/config/settings/siem`): SIEM forwarding settings, message format, and outbox delivery parameters.
- **API tokens** (**Integrations › API tokens**, `/config/api-tokens`): The **Self-service tokens** section holds one switch, **Self-service API tokens** (`SELF_SERVICE_TOKENS_ENABLED`, off at first, `admin` only, with a confirmation). The tokens themselves are made and revoked on the same page; see [API tokens](api-tokens.md).
- **Instance branding** (**Administration › Instance branding**, `/config/settings/branding`): Site name, broadcast banners (header and footer text), and logo and favicon.
- **Vuln intelligence** (**Settings › Vuln intelligence**, `/config/vuln-intel`): Threat intelligence data feeds, EPSS/KEV thresholds, and the rules and limits of awaiting-fix acceptance.

## Permissions and editability {#permissions-and-editability}

Settings pages enforce strict role-based access controls:

- System Administrator (`admin`): Possesses full read and write access across all setting categories and configuration keys.
- Security Administrator (`sec_admin`): Can open every category except Instance branding, and can change settings in AI review, SIEM, Scans and Advisory (and the Dependency updates switch on Connected features), except the ones the table below marks **Admin** under **Who can edit**. Authentication, Mail and Application are read-only, and changes from `sec_admin` are rejected.
- Manager (`manager`): Can open the category pages that the sidebar offers it (Authentication, Mail, Application, Scans, AI review, Advisory and SIEM, and Connected features; not Instance branding or Vuln intelligence), each marked **Read only**: every field is shown without edit controls and secrets stay masked. Every save request from a manager is refused.

## Value resolution precedence {#value-resolution-precedence}

When evaluating configuration keys at runtime, the dashboard applies the following resolution order:

1. Saved value: A value saved on the settings pages wins over the environment variable.
2. Environment variable: If no value is saved, the dashboard reads the matching environment variable.
3. Default value: If neither a saved value nor an environment variable is present, the dashboard applies the built-in default.

A saved value applies without a restart. A setting that controls a scheduled job applies from that job's next run; the public URL and branding values apply within five minutes.

## Secret settings and reveal {#secret-settings-and-reveal}

Sensitive values such as passwords, API tokens, and client secrets follow strict confidentiality controls:

- Write-only secrets: Some settings are write-only (on these pages, for example the NVD API key and the **Time stamp server password**). Once saved, they are never sent back to the browser. Connection credentials and webhook secrets are write-only too, but they are set on **Integrations › Connections**, not here. Audit log entries record these operations with masked values (`***`). A secret field shows whether it is set. Leave it blank to keep the value. **Clear**, when ticked, removes the stored value.
- Masked secrets and reveal control: Standard secret keys (such as `MAIL_PASSWORD` or `KEYCLOAK_CLIENT_SECRET`) are displayed as masked values in the interface. Users with write permissions on that category can select the reveal button (eye icon) to view the cleartext value. Revealing a secret value triggers a logged audit action (`secret_reveal`).

## All settings {#all-settings}

The tables below describe every configuration key available in the dashboard, grouped by category and section.

--8<-- "_generated/settings-table.md"
