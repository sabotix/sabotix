---
title: Dependency updates
type: how-to
audience: [everyone]
verified: 0.9.13
updated: 2026-12-22
endpoints:
  - renovate.renovate_dashboard
settings:
  - RENOVATE_REFRESH_ENABLED
enabled_by: RENOVATE_REFRESH_ENABLED
---

# Dependency updates

See the open pull and merge requests that Renovate and Dependabot have raised in your repositories, oldest first, so a stale update does not sit unnoticed.

## Before you start

- Any signed-in user can open the page. It lists only the updates of Projects you can see: `admin` and `sec_admin` see everything, including updates whose repository belongs to no Project. Everyone else sees the Projects they have been given access to. If you have none, the page says **No Projects to show**.
- Tracking is off by default. While it is off, the page shows **Renovate tracking is off** and no update. An `admin` or `sec_admin` turns it on under **Integrations › Connected features**, in the **Dependency updates** switch (`RENOVATE_REFRESH_ENABLED`); for these two roles the empty state has a button that opens the switch.

## See the open updates {#view}

1. Open **Dependency updates** from the sidebar (**Inventory** section). The entry is there only while tracking is on.

    ![The Dependency updates page with the four cards and the table of open Renovate merge requests](../img/scans/dependency-updates.png#only-light)
    ![The Dependency updates page with the four cards and the table of open Renovate merge requests](../img/scans/dependency-updates-dark.png#only-dark)
2. The cards at the top count the updates you can see: **Total Open**, **Fresh (&lt;7d)**, **Stale (14-30d)** and **Critical (&gt;30d)**. Updates between 7 and 14 days old are counted in the total only.
3. The table lists each update with:
    - **Age**, for example Today or 3 weeks, coloured by how old the update is;
    - **Title**, a link that opens the pull or merge request on the hosting platform;
    - **Repository**, with the provider's icon;
    - **Bot**: Renovate, Dependabot or Other;
    - **Labels**;
    - **Created**, the date it was opened;
    - **Link**, a button that opens the same request.
4. **Projects by stale updates** below the table lists each repository with its **Count** of open updates and the **Max Age** of the oldest.

## Narrow the list {#filter}

- Choose a repository in the **Project:** list (**All Projects** shows everything). The list names repositories by their path with the slashes replaced by dashes.
- Type in **Search updates…** to keep only the rows that contain the text.
- Select a repository name in the table, or a row of **Projects by stale updates**, to filter by that repository.

The choice stays in the page address (`?project=`), so you can share it.

## How the list is built {#refresh}

The list is refreshed every 10 minutes from each GitLab, GitHub, Azure DevOps and Bitbucket connection. The note under the table says which pull or merge requests count as dependency updates for each provider, for example a GitHub pull request counts when Dependabot or Renovate opened it, when it has the "dependencies" label, or when its title starts with "chore(deps):" or "fix(deps):".

If GitHub asks for a pause or its rate limit runs low, the page says that some GitHub repositories were not read in the last refresh. Those repositories show their previous list until a later refresh reaches them.

## See also

- [Getting scans in](getting-scans-in.md)
- [Integrations overview](../integrations/overview.md)
- [Settings reference](../administration/settings.md)
