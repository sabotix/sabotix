---
title: Mail server, SIEM forwarding, and application mode
type: how-to
audience: [admin, sec_admin]
verified: 0.9.13
updated: 2026-12-22
endpoints:
  - config.settings
  - config.test_smtp
settings:
  - MAIL_SERVER
  - MAIL_PORT
  - MAIL_USERNAME
  - MAIL_PASSWORD
  - MAIL_USE_TLS
  - APP_MODE
  - DASHBOARD_URL
  - SIEM_ENABLED
  - SIEM_HOST
  - SIEM_PORT
  - SIEM_PROTOCOL
  - SIEM_FORMAT
  - SIEM_MIN_SEVERITY
  - SIEM_OUTBOX_RETENTION_HOURS
enabled_by:
---

# Mail server, SIEM forwarding, and application mode

Connect the dashboard to an SMTP server, forward audit and finding events to a SIEM, and decide whether the instance sends e-mail and chat messages.

## Before you start {#before-you-start}

- Only an `admin` can change the mail settings and the application settings (`APP_MODE`, `DASHBOARD_URL`) and run the SMTP test. A `sec_admin` can open those pages but not change them.
- A security administrator (`sec_admin`) can open and change the SIEM settings, like an `admin`.
- A saved value applies without a restart, with one exception: the SIEM connection is made when the dashboard starts (see below).
- The **Save changes** bar appears once you change a field.

## Set up the mail server {#mail}

1. Open **Integrations** › **Mail**.

    ![The mail server settings with the server, port and user name fields numbered](../img/administration/settings-mail.png#only-light)
    ![The mail server settings with the server, port and user name fields numbered](../img/administration/settings-mail-dark.png#only-dark)
2. Under **Server Settings**, fill in **SMTP server** (`MAIL_SERVER`), **SMTP port** (`MAIL_PORT`), **SMTP username** (`MAIL_USERNAME`) and **SMTP password** (`MAIL_PASSWORD`). The password is write-only: it is masked on the page.
3. Set **TLS** (`MAIL_USE_TLS`, default on) to match your server.
4. Select **Test Connection**. The dashboard connects with the values in the form, even before you save them, and sends a test message to the e-mail address of your own account. The result appears on the page, and the test is written to the audit log.
5. Select **Save changes**.

## Choose the application mode {#application-mode}

1. Open **Settings** › **Application**.
2. Under **General**, set **Application mode** (`APP_MODE`) to `production` or `development`.
3. Under **General**, set **Dashboard URL** (`DASHBOARD_URL`) to the address people use to open the dashboard, for example `https://dashboard.example.com`. It is the address used for the links in the e-mails the dashboard sends.
4. Select **Save changes**.

What the mode does:

- **E-mail and chat:** only `production` sends them. In `development` the e-mails and the Slack and Teams messages are suppressed, and the dashboard only writes a log line saying what it would have sent.
- **Which value counts:** the value saved on the settings page decides first; if none is saved, the `APP_MODE` environment value of the deployment decides, and without either the mode is `development`.
- **Security settings:** whether the session cookie is marked secure, whether HSTS is sent and whether a secret key is required are decided once, when the dashboard starts. They are strict when either the deployment or the saved setting says `production`. Saving `development` on the page never relaxes them.

## Forward events to a SIEM {#siem}

1. Open **Integrations** › **SIEM**.

    ![The SIEM forwarding settings with the Connection tab](../img/administration/siem.png#only-light)
    ![The SIEM forwarding settings with the Connection tab](../img/administration/siem-dark.png#only-dark)
2. Under **Connection**, set **SIEM forwarding** (`SIEM_ENABLED`, default off), **Syslog host** (`SIEM_HOST`), **Syslog port** (`SIEM_PORT`, 514 when empty) and **Transport protocol** (`SIEM_PROTOCOL`, `udp` when empty, or `tcp`).
3. Under **Format**, set **Message format** (`SIEM_FORMAT`) to `leef`, `cef` or `json`; `leef` is used when it is empty. Set **Minimum severity** (`SIEM_MIN_SEVERITY`) to `Critical`, `High`, `Medium` or `Low` (typed in English) to forward only finding events of that severity and above; empty forwards all. It does not filter audit entries.
4. Under **Outbox**, set **Outbox retention (hours)** (`SIEM_OUTBOX_RETENTION_HOURS`, 72 when empty).
5. Select **Save changes**.
6. Restart the dashboard. The SIEM connection (host, port, protocol, format and minimum severity) is read once when the dashboard starts; forwarding also starts only when **SIEM forwarding** is on and a host is set.

Each audit entry is queued in an outbox in the same transaction that writes it and is delivered at least once: a retry can send it again, so deduplicate on its `eventKey`. With `udp`, nothing confirms that the SIEM received it. Finding events do not go through the outbox; one that cannot be sent is lost. Delivered entries are deleted after the retention time. While forwarding is off, entries not yet delivered are retired, so turning it on again replays at most the retention window.

## See also {#see-also}

- [Settings reference](settings.md)
- [Manage users and authentication](users-and-authentication.md)
