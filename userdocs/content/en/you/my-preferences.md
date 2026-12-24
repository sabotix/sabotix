---
title: Profile and What's new
type: how-to
audience: [everyone]
verified: 0.9.19
updated: 2026-12-24
endpoints:
  - profile.index
  - preferences.index
  - whats_new.page
settings:
  - HINTS_ENABLED
  - DEFAULT_LOCALE
enabled_by:
---

# Profile and What's new

Open your Profile to see your account and access, find your account console, choose your language and theme, decide which page hints and e-mails you get, and read what changed in each release.

## Before you start {#before-you-start}

- Personal preferences apply exclusively to your signed-in user account. They do not alter instance-wide defaults or affect other users.
- An `admin` can turn hints off for everyone under **Settings › Application › Page hints** (`HINTS_ENABLED`, default on), and sets the language for people who have not chosen one under **Settings › Application › Default language** (`DEFAULT_LOCALE`, default English). While hints are off for everyone, your own hint choices stay saved but have no effect.

## Your Profile {#profile}

Select **Profile** (the person button) at the bottom of the sidebar. On the left, an identity card shows your name, e-mail address and role, when you first signed in and last signed in, your teams, how many Products and Projects you can reach, and a **Security scorecard** link. On the right, five tabs hold the rest: **Overview**, **Scorecard**, **Preferences**, **API tokens** (only if you may create tokens) and **Security**. A link such as `/profile/#hints` opens the tab that holds that section.

### Overview {#overview}

The **Overview** tab is a picture of your own work:

- **Open work** counts the open findings in the Projects you are assigned to by severity, how many are past their SLA, the risk acceptances waiting for your decision and the review cases assigned to you. Each number links to the list behind it.
- **My contributions** counts what you did in the last 30 days (large number) and the last 90 days (small number): triage decisions, false positives, risk acceptances requested and approved, notes, issues opened and scans started.
- **Activity** is a calendar of your actions per day over the last 12 months. Every day is a cell with its own text, so a screen reader reads the calendar as a table. Signing in and changing your own preferences are not counted.
- **Recent actions** lists your last 20 actions, newest first, each linked to its finding, risk acceptance, scan or Project when you have access to it. A target you cannot open shows as plain words.
- **Account** shows the Products and Projects you hold access on with your level, and your teams with your role in each. It is read-only: your name and e-mail come from your sign-in, and an administrator sets your role and access. Long lists show the first entries and **and N more**.

### Scorecard {#scorecard}

The **Scorecard** tab is the security scorecard that used to be a page of its own (**Developer profiles**). It covers the Projects where you have developer access or higher, directly, through a team or through a Product:

- The **Security Grade**, the number of Projects, the counts of Critical, High and active findings, **SLA Breaches**, **Compliance** and **Mitigation Rate**.
- The chart **Vulnerability Trend (12 Weeks)** with the Critical, High and active lines.
- The table **Assigned Projects**, with each Project's grade, counts, rate, trend and last scan, and a **View** button.

Projects marked as out of development are listed in the table but not counted in the numbers at the top. The **Security scorecard** link on the identity card opens this tab, and an old `/developer/<id>` link, from a name on the leaderboard for example, opens it too.

### Preferences, API tokens and Security {#tabs}

- **Preferences** holds **Language**, **E-mail notifications** and **Hints**, described below. They used to be on a separate My preferences page; the old address now opens your Profile.
- **API tokens** is where you create and revoke your own tokens, when an administrator allows it.
- **Security** has one button, **Change password, two-step verification and sessions**, which opens your account console in a new tab. The dashboard has no password or e-mail field of its own. If you sign in through another provider, such as your organisation's directory or a single sign-on service, your password is managed there.

### Opening another person's profile (admin and sec_admin) {#admin-view}

An `admin` or a `sec_admin` can open anyone's Profile: select a person's name on the **User management** page, or **View Profile** on the **Developer profiles** page. The page shows the identity card, the **Overview** and the **Scorecard** (a section under the Overview, since there are no tabs), under a band that says whose profile it is. **Preferences**, **API tokens** and **Security** belong to the person and are not shown, and there is no account console link. The feed's links follow your own access, and the numbers that open your own lists (My queue, approvals) are shown without links.

Opening another person's profile is recorded in the audit log as `profile_viewed`, with you as the actor and the person as the target, and it goes to SIEM like other audit rows. Opening your own profile this way takes you to your Profile and records nothing. Everyone else, a `manager` included, gets a "not found" page, the same one an unknown person gets.

## Interface language {#interface-language}

A user who has never chosen an interface language sees a **Choose your language** dialog on first sign-in, with their browser's language preselected. Selecting **Not now** saves nothing and prompts again at the next sign-in. Choosing **Default** from the menu also restores the dialog on your next sign-in.

To change your dashboard language at any time, use the **Language** section of your Profile, or:

1. Select the **Language** button next to your name at the bottom of the sidebar.
2. Select your desired language:
    - **Default (English)**: follows the default language the administrator set (`DEFAULT_LOCALE`). The name in brackets is that language.
    - English: Displays all pages, notifications, and menus in English.
    - Türkçe: Displays all dashboard interfaces in Turkish.

Your language selection is saved permanently to your user profile and persists across different browsers and devices.

## Theme mode {#theme-mode}

Switch between light and dark display modes:

1. In the top bar, select **Switch to dark theme**.
2. To go back, select **Switch to light theme**.

The theme selection is stored in your local browser storage and applies immediately across all pages without requiring a reload.

## Page hints {#page-hints}

A hint is a small card on the page you are on. It describes a use case, an edge case or a solution:

1. Select **Profile** at the bottom of the sidebar.
2. In the **Hints** section:
    - Use the **Show hints** switch to turn hint cards on or off.
    - Under **How often**, choose **Default (…)** (the administrator's choice), **At most once a day**, **At most once a week** or **Once per sign-in**.
    - Under **Kinds**, choose which of **Use case**, **Edge case** and **Solution** you want to see.
3. Select **Save** to apply your changes.

If you previously viewed hints and want them to appear again, select **Reset hints I have seen**. Hints you hid with **Don't show this again** on a hint card stay hidden even after a reset.

## E-mail notifications {#email-notifications}

Choose which e-mails about your projects you get. Everything is on until you change it.

![The E-mail notifications section of the Profile page](../img/you/preferences.png#only-light)
![The E-mail notifications section of the Profile page](../img/you/preferences-dark.png#only-dark)

1. Select **Profile** at the bottom of the sidebar and open the **Preferences** tab. The link **Manage your e-mail notifications** at the end of a project e-mail opens the same place.
2. Under **General setting**, choose one:
    - **All**: every e-mail about your projects.
    - **Custom**: only the kinds you tick.
    - **Off**: no e-mail about projects.
3. Select **Save**.

With **Custom** you choose between these kinds:

| Kind | E-mails |
|---|---|
| **Scan results** | The e-mail after a scan of the project is imported |
| **Late scans** | The warning that a project has not been scanned for a while |
| **SLA breaches** | The daily list of findings past their deadline |
| **Reports** | Scheduled scan reports, the weekly developer report and the weekly manager report |

Messages about awaiting-fix acceptances, malicious packages, AI review results and upload problems have no kind of their own: you get them with **Custom** too, and only **Off** stops them.

### A project with its own setting {#project-notifications}

A project can have its own setting, which applies instead of the general one:

1. On the project page, select the bell button (**My e-mail notifications**), or choose the project under **Add a project** in the same section of your Profile.
2. Choose **All**, **Custom** or **Off** for this project. **Same as my general setting** removes the project's own setting.
3. Select **Save for this project**.

**Projects with their own setting** lists them, with **Change** and **Remove**. For example, set the general setting to **Off** and one project to **All** to hear about that project only. You can choose the projects you have been granted access to.

### Reports {#scheduled-report-emails}

- Scheduled scan reports go to people with **Owner** access on the project and to the person who set the schedule up. The setting for that project decides.
- The weekly developer report leaves out the projects whose setting refuses reports. When none is left, you get no report.
- The weekly manager report follows the general setting. An account with the `manager` role gets only this e-mail, so its Profile shows **Reports** as the only kind.

### What is always sent {#always-sent}

This setting does not stop:

- e-mails that ask you for a decision or answer you: approval requests and decisions, the AI review of a decision you made, a report you asked for, the expiry of your own API token;
- the e-mails to administrators, and the malicious package alert to security administrators.

If a maintainer entered your address under **Extra Email Recipients (Optional)** in the project's notification settings, scan e-mails still reach you. Ask them to remove the address.

## What's new window and page {#whats-new}

See what changed in each release that you can use:

![The What's new page](../img/you/whats-new.png#only-light)
![The What's new page](../img/you/whats-new-dark.png#only-dark)

- The window: after a release that has entries for your role, **What's new** opens on the first full page you load, once per sign-in, until you select **Don't show again**. It shows up to three recent versions and one **Did you know?** card. A new account counts the release that is running when it is created as already seen, so the window does not show it that release or older ones.
- The page: select **What's new** at the bottom of the sidebar (or **All what's new** in the window) for every change you can see, by release. Entries meant for other roles are not shown.
- **You might have missed**: lists existing features for your role, and the window shows one of them as **Did you know?**.

## See also {#see-also}

- [Sign-in and first look](../start/sign-in-and-first-look.md)
