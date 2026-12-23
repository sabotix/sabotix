---
title: Sign in and first look
type: tutorial
audience: [everyone]
verified: 0.9.12
updated: 2026-11-21
endpoints: [auth.login, auth.start, auth.logout, dashboard.developer_home, dashboard.index]
settings: [DEFAULT_LOCALE, KEYCLOAK_IDP_HINT]
enabled_by:
---

# Sign in and first look

Learn how to sign in to the dashboard, navigate the interface, and understand your initial workspace.

## Before you start

- You need an account provisioned by your organisation.
- You need the web address of your dashboard installation.

## Steps

1. Open the dashboard address in your browser. The sign-in page does not ask for a password; select **Continue** to authenticate with your organisation account through Keycloak. If your installation has set an identity provider hint (`KEYCLOAK_IDP_HINT`, defaults to empty), **Continue** sends you directly to that provider. To access the sign-in service page directly instead, select **Other sign-in options**. If your account is deactivated, the page shows a notice with **Sign in with a different account**; if the sign-in service is unreachable, select **Try again**.

    ![The sign-in page with the Continue button](../img/start/login.png#only-light)
    ![The sign-in page with the Continue button](../img/start/login-dark.png#only-dark)
2. Once signed in, check your landing page. If you have never chosen an interface language, a **Choose your language** dialog appears first (you can also change it later with **Language** in the sidebar footer). If you have the `user` role, you land on **My Security**, which displays your assigned products, findings summary, and resolution metrics. If you have the `admin`, `sec_admin`, `po`, or `manager` role, you land on **Projects**, which gives an organisation-wide overview of projects and risk levels. If new features have been released since your last visit, a **What's new** dialog appears with release highlights.
3. Review the top bar controls. The breadcrumb shows your current page. Use the search input for **Global search** (or press Ctrl+K) to find projects, developers, and findings. On supported finding and triage views (**Findings**, **Triage queue**, **My queue**, and the project details page), use the month selector to filter by discovery date, or select **All Time**; other pages do not display this filter. Select the bell icon to open the drawer for **Activity Center** to see alerts, approvals, and scans. Select **Switch to dark theme** or **Switch to light theme** to change colour schemes; your theme choice is saved locally in your browser.
4. Review the navigation sidebar sections. In **Work**, open **My queue**, **Findings**, and your role-specific views such as **My Security**, **Weekly brief**, **Triage queue**, or **Review queue**. In **Inventory**, open **Products**, **Projects**, **Components**, and **Dependency updates**. In **Scans**, access **Scan history**, **Run scan**, **Schedules**, **API integration**, **Import API**, and **CI integration**. In **Operations**, open **CI upload health**. In **Analytics**, access **Security posture**, **Security flow**, **Team leaderboard**, **Issue tracking**, **Scan reports**, and **Report schedules**, plus **Operations metrics** and **Developer profiles** for the roles that see them. In **Governance**, open **Risk acceptances**, **False positives**, and **Security standards**. Administrators and security administrators also see **Settings**, **Integrations** and **Administration** (including **Licence** while a licence is installed or required); a manager sees the settings pages it can open in the same three sections, each marked **Read only**. In the sidebar footer, open **Language** to switch your interface language or choose **Default** to follow the system setting (`DEFAULT_LOCALE`), select **Profile**, open **Data sources**, view **What's new**, or select **Logout**.

    ![The sidebar and top bar controls, numbered in the order the steps describe them](../img/start/shell-tour.png#only-light)
    ![The sidebar and top bar controls, numbered in the order the steps describe them](../img/start/shell-tour-dark.png#only-dark)
5. To sign out, select **Logout** in the sidebar footer. The dashboard clears your session and ends your sign-in service session, returning you to the sign-in page with a confirmation notice.

## What you have now

You have signed in to the dashboard, located interface controls across the top bar and sidebar, and identified your landing workspace.

## See also

- [Welcome](../index.md)
