---
title: Notifications and activity tracking
type: how-to
audience: [maintainer, owner, sec_admin, admin]
verified: 0.9.20
updated: 2026-12-24
endpoints: [config.config_product_notifications]
settings: []
enabled_by:
---

# Notifications and activity tracking

Choose what a project's scan e-mails list, add chat webhooks, and see what else the dashboard sends and shows.

## Before you start

- You need maintainer or owner access on the project, or the `admin` or `sec_admin` role.
- E-mail and chat messages go out only while **Application mode** is production. In any other mode they are written to the log and not sent.
- E-mail also needs the SMTP server set up under **Integrations › Mail**, which an `admin` does.
- For chat messages, create an incoming webhook in Slack or Microsoft Teams first.

## How a scan e-mail is sent {#notification-pipeline}

When a scan is imported (a CI upload or a manual scan):

- Batching: the import waits 15 seconds in a pending queue. Imports of the same project that arrive in that window, for example several scanners finishing together, go out as one message.
- Who gets it: the project's product manager and technical contact, everyone who holds access on the project (directly, through a team or through its product), and the **Extra Email Recipients (Optional)** you add. A person who turned scan e-mails off is left out; see [Your own preferences](#user-preferences). Extra recipients are always written to.
- Language: each recipient gets the e-mail in the language of their account. An address with no account, or an account with no language chosen, gets the installation's default language.
- Projects out of development: a project marked out of development gets no scan e-mail.

## Configuring a project's notifications {#project-settings}

1. Open **Inventory › Project management**. The **Project management** item appears for the `admin`, `sec_admin` and `po` roles.
2. In the project's row, select the bell button (**Notification Settings**).
3. Adjust the form:
    - **Enable Scan Notifications**: on by default. Sends the scan e-mail described above.
    - **Enable Stale Warnings**: on by default. Sends a warning when the project's last scan is more than 14 days old (see below).
    - **Minimum Severity Gate**: the lowest severity the scan e-mail lists under new and closed findings. The choices are **Informational & Higher** (the default), **Low & Higher**, **Medium & Higher**, **High & Critical only** and **Critical only**. It does not stop the e-mail itself.
    - **Extra Email Recipients (Optional)**: comma-separated e-mail addresses, at most 50.
    - **Enable Chat Notifications (Slack / Teams)**: off by default. Switches the two webhooks below on.
    - **Slack Webhook URL** and **Microsoft Teams Webhook URL**: a public `https://` address. The dashboard refuses other schemes, the local machine and addresses on private networks.

    ![The notification settings form of a project](../img/notifications/product-notifications.png#only-light)
    ![The notification settings form of a project](../img/notifications/product-notifications-dark.png#only-dark)
4. Select **Save Changes**.

The save is written to the audit log.

## What the dashboard sends on a schedule {#scheduled-digests}

These messages go to the project's contacts: the product manager, the technical contact, and people with developer access or higher, except those who turned the e-mail off for themselves. When chat is enabled for the project, the stale and SLA messages also go to its webhooks.

- Stale scan warning: checked once an hour from 08:04 to 17:04 Turkey time (UTC+3). It warns when a project's last scan is more than 14 days old. A project that has never been scanned is not warned, and each project is warned at most once a day. It follows **Enable Stale Warnings**.
- SLA breach digest: sent every day at 09:00 Turkey time, one message per project that has breached findings. See [SLA policies and breaches](sla.md).
- Awaiting-fix acceptance ended message: sent when the nightly check finds that a fix the advisory names is published for a package and reopens a finding that was accepted while awaiting that fix. Its subject is **Fix published for <package> (<version>): awaiting-fix acceptance ended**. The project's contacts also get a daily digest of what was newly accepted and what was reopened. It exists only while **Awaiting-fix acceptance** is on. See [Automatic risk rules](../governance/automatic-risk-rules.md#no-fix).

The weekly PDF reports are described in [Weekly reports](weekly-reports.md), and the e-mails of scheduled scan reports in [Scan reports](scan-reports.md).

## Activity Center {#activity-center}

1. Select the bell button in the top bar (**Activity & Notification Center**).

    ![The Activity Center drawer with the Breaches, Approvals and Scans tabs](../img/notifications/activity-center.png#only-light)
    ![The Activity Center drawer with the Breaches, Approvals and Scans tabs](../img/notifications/activity-center-dark.png#only-dark)
2. The **Activity Center** drawer has three tabs. They list only the projects you have been granted access to:
    - **Breaches**: findings past their SLA deadline, the first eight, earliest deadline first.
    - **Approvals**: risk acceptance requests waiting for a decision, the newest eight.
    - **Scans**: the six latest scan imports, with the scanner, the project, the number of new findings and the time.

The number on the bell counts the breaches listed plus the approvals you are eligible to decide.

## Your own preferences {#user-preferences}

- Each person chooses their own e-mails under **Profile › E-mail notifications**: all, only some kinds, or none, with an own setting for any project. The bell button on a project page (**My e-mail notifications**) and the link at the end of each project e-mail open it. See [E-mail notifications](../you/my-preferences.md#email-notifications).
- The choice follows the person: it also counts when they are the project's product manager or technical contact, if the address there is the one of their account. It does not count for an address under **Extra Email Recipients (Optional)**.
- Nobody can change another person's choice. A project's own switches (**Enable Scan Notifications**, **Enable Stale Warnings**) turn an e-mail off for everybody.
- The globe button next to it sets your interface language. It is also the language of the e-mails you receive.

## See also

- [SLA policies and breaches](sla.md)
- [Weekly reports](weekly-reports.md)
- [Scan reports](scan-reports.md)
