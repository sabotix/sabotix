---
title: Teams and leaderboard
type: how-to
audience: [everyone]
verified: 0.9.13
updated: 2026-12-22
endpoints:
  - teams.list_teams
  - performance.leaderboard_page
  - developer.developer_profile
  - developer.developer_list
settings: []
enabled_by:
---

# Teams and leaderboard

Teams give a group of people the same access to Projects and Products. The leaderboard ranks people by how well they handle the findings of their Projects, and a developer profile shows one person's numbers.

## Before you start {#before-you-start}

- Everyone who is signed in can open **Team leaderboard**.
- Only an `admin` or `sec_admin` can open the team list and create a team.
- A team's membership and access grants are managed by an `admin`, a `sec_admin`, or a member who has the team role **Owner / Team Lead**.
- **Developer profiles**, the list of everyone, is for an `admin` or `sec_admin`. Anyone else can open only their own profile; another person's profile answers 404.

## Manage teams and members {#managing-teams-and-memberships}

1. Open **Administration › Team management**.

    ![A team page with its members and the Projects and Products it can access](../img/analytics/team-detail.png#only-light)
    ![A team page with its members and the Projects and Products it can access](../img/analytics/team-detail-dark.png#only-dark)
2. To create a team, select **Create Team**, enter the **Team Name** (required) and a description, and select **Create Team** again. A name that already exists is refused.
3. To open a team, select **Manage** on its row. A team page can be opened by an `admin`, a `sec_admin`, or members of that team; anyone else receives "You do not have permission to view this team." **Team Members** lists the members with their **Role**.
4. To add members, select **Add Member**. In the **Add Team Member(s)** window select one or more users (deactivated accounts are not listed and cannot be added: the dashboard refuses with "<name> is deactivated and cannot be given access." (with the person's name)), choose the **Role in Team** (**Member** or **Owner / Team Lead**) and select **Add Member(s)**. Adding someone who is already a member changes their role.
5. To remove a member, select the **Remove Member** button on their row and confirm.

A team **Owner / Team Lead** can manage the team's members and access. The other members cannot. A team owner who is not an `admin` or `sec_admin` can grant, change or remove access only on Projects and Products where they are an owner themselves, at most at their own level. A team owner who is not an `admin` or `sec_admin` can add members or change roles only while all Project and Product grants held by the team are access they could grant themselves; otherwise the window explains this and an administrator must add them. Removing or demoting the last owner of a team is refused unless performed by an `admin` or `sec_admin`.

## Give a team access to Projects and Products {#linking-projects-and-portfolios}

On the team's page, **Assigned Projects** and **Assigned Top-Level Products** list what the team can reach. Everyone on the team gets the access level of the grant.

1. To grant a Project, select **Assign Project**. In the **Assign Project Access** window pick the Project and the **Access Level**: **Viewer (Read-Only)**, **Developer (Remediation Workflows)**, **Maintainer (Full Access)** or **Owner**. Select **Grant Access**.
2. To grant a whole Product, select **Assign Product**, pick the Product and the **Access Level**, and select **Grant Access**. The team gets that level on every Project of the Product.
3. To change the level of a grant that exists, grant the same Project or Product again with the new level, or use the level badge in the table. To take a grant away, use the **Unassign Project** or **Unassign Product** button on its row.

## The leaderboard {#leaderboard}

Select **Team leaderboard** under **Analytics** in the sidebar. The page, titled **Performance Leaderboard**, ranks people, not teams. It lists the 10 best scores under **Top 10 Champions** and the 10 lowest under **Needs Improving**. The page has no date filter: it always uses the current state of the Projects. The tooltip on a name shows the Projects the person owns and the Projects they work on, and the name opens their developer profile. Projects marked as out of development, and Products excluded in the settings, are left out.

![The leaderboard with the top champions and the people who need improving](../img/analytics/leaderboard.png#only-light)
![The leaderboard with the top champions and the people who need improving](../img/analytics/leaderboard-dark.png#only-dark)

Who is on the board follows access. A person is scored for each Project where they have developer or maintainer access, directly, through a team or through a Product. A person who owns a Project (owner level) gets no efficiency or compliance numbers from it, only the volume bonus. A deactivated user is skipped.

The score is Average(Efficiency, Compliance) + Bonus - Penalty, shown as a whole number:

- Efficiency: findings fixed out of all findings of the person's Projects, as a percentage.
- Compliance: 100% minus the share of active findings that are in SLA breach. A person with Projects and no active findings has 100%.
- Volume bonus: 1 point for each Project the person works on or owns, at most 20.
- Oldest finding penalty: when the oldest finding of the person's Projects is older than 90 days, 1 point for every 10 days beyond the 90.

The tooltip on the score shows the penalty.

## Developer profiles {#developer-profiles}

A developer profile shows one person's numbers over the Projects where they have developer access or higher.

1. An `admin` or `sec_admin` selects **Developer profiles** under **Analytics** in the sidebar to see everyone who has such access, and **View Profile** on a card to open a profile. A name on the leaderboard opens the profile as well.
2. Anyone else can open only their own profile, for example from their name on the leaderboard.
3. The profile is the **Scorecard** of a person's Profile (an old `/developer/<id>` link opens it there). It shows the **Security Grade**, the number of Projects, the counts of Critical, High and active findings, **SLA Breaches**, **Compliance** and **Mitigation Rate**, the chart **Vulnerability Trend (12 Weeks)**, and the table **Assigned Projects** with a **View** button for each. Projects marked as out of development are listed but not counted in the numbers at the top.

## See also {#see-also}

- [Metrics](metrics.md)
- [Roles and access](../start/roles-and-access.md)
- [Home pages](../start/home-pages.md)
