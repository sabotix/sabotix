---
title: Manage users and authentication
type: how-to
audience: [admin, sec_admin]
verified: 0.9.9
updated: 2026-11-21
endpoints:
  - config.users
  - config.settings
settings:
  - KEYCLOAK_URL
  - KEYCLOAK_REALM
  - KEYCLOAK_CLIENT_ID
  - KEYCLOAK_CLIENT_SECRET
  - KEYCLOAK_IDP_HINT
  - KEYCLOAK_MANAGER_GROUP
enabled_by:
---

# Manage users and authentication

Manage user accounts, assign application roles, set up the Keycloak connection, and choose where the sign-in button leads.

## Before you start {#before-you-start}

- Administrators and security administrators (`admin`, `sec_admin`) can open **User management** and **Authentication**. Only an `admin` can add a user, reset a password, change a role, deactivate an account, save the Keycloak settings or run **Test Connection**.
- Keycloak must be accessible to the dashboard. The client service account configured for the dashboard requires the `manage-users` role from the `realm-management` client in Keycloak to create accounts and reset passwords through the administrative API.

## User management {#user-management}

Open **Administration › User management** from the navigation sidebar.

![The user management page with the list of users, their roles and status](../img/administration/users.png#only-light)
![The user management page with the list of users, their roles and status](../img/administration/users-dark.png#only-dark)

The user table lists every registered user with their name, e-mail address, application role (**Admin**, **Sec Admin**, **Product Owner**, **Manager** or **User**) and **Last Login**. Selecting a person's name opens their profile overview (identity card, access, recent activity and scorecard); see [Profile and What's new](../you/my-preferences.md#admin-view).

The dashboard runs a background synchronization job every 15 minutes to pull updated user details and group assignments from Keycloak.

## Creating a user {#creating-a-user}

Create a new account in Keycloak and give it access to the dashboard:

1. In **Administration › User management**, select **Add user**.
2. Enter the **Email** address and full **Name** of the person.
3. Select the initial **Role**: **User**, **Product Owner**, **Manager**, **Security Admin**, or **Admin**.
4. To require multi-factor authentication upon initial access, select **OTP setup required**.
5. Select **Create user**.

The dashboard invokes the Keycloak administrative API to provision the account:

- A cryptographically random **Temporary password** (20 characters mixing uppercase, lowercase, numbers, and symbols) is generated.
- The temporary password is displayed once in a confirmation alert card. Copy this password and provide it to the user over a trusted communication channel. The password is never stored in the database, cached in browser sessions, or written to logs; once you navigate away or refresh the page, it cannot be viewed again.
- If an account with this email address already exists in Keycloak, that account is linked directly to the dashboard with the selected role, leaving its existing password unchanged.
- The checks of a role change apply here too. If the existing account is also in a role group the dashboard does not manage, or the role group name is ambiguous, nothing is created or changed and the page says why. If a new account's Keycloak groups give a different role than the one you chose (for example through a realm default group), the account is deleted again and nothing is created here. The audit entries of Add user name you as the actor.

## Resetting a password {#resetting-a-password}

Issue a new temporary password for an existing account:

1. Locate the user row in **Administration › User management** and select **Reset password**.
2. A confirmation modal opens. Optionally select **OTP setup required** if the user must configure a one-time password authenticator app upon their next sign-in.
3. Select **Reset password** to confirm.

Keycloak invalidates the user's current password immediately:

- A new **Temporary password** is generated and displayed once on the screen. Provide it to the user over a secure channel.
- Keycloak prompts the user to choose a permanent password at their next sign-in.
- An audit log event records the administrator who performed the password reset.

## Updating roles and deactivating accounts {#updating-roles-and-deactivating-accounts}

Change application roles or revoke access from the user table:

- To change an active user's role, choose **User**, **PO**, **Manager**, **Sec Admin** or **Admin** in the user row, then select **Apply**. Making someone **Admin** asks for confirmation on the page. The dashboard first moves the account to the role's group in Keycloak, then stores the role; if Keycloak refuses, the role is not changed.
- The role groups may sit below another group (such as `/Dashboard/admin`). A role change reads the person's Keycloak groups first and changes only the dashboard's own role groups: the groups its sign-in reads for `admin`, `sec-admin`, `security-admin`, `product-owner` and the manager group. If the person is also in another group whose last path segment is such a name (such as `/GitLab/admin`), nothing is written to Keycloak and the role is not changed. The page shows those group paths, and the audit log records a `role_change_unverified` entry. Remove the person from that group in Keycloak, or rename it, and change the role again.
- After the change the dashboard reads the person's Keycloak groups again. The role is stored here only when the sign-in's rule gives the role you chose from those groups. Otherwise the page says which role the groups give, the role here is not changed, and a `role_change_unverified` entry records the person, the role asked for, the role the groups give and the role-group paths.
- If a role group name exists more than once below other groups (for example `/A/admin` and `/B/admin`) and there is no top-level group of that name, the dashboard cannot tell which one to use. The change is refused and the page names the group and up to three of its paths. Keep one of them, or create the group at the top level, and try again.
- After a role change that went to Keycloak, the page adds a note: the Keycloak sync every 15 minutes sets the roles here from the Keycloak groups.
- To revoke access, select **Deactivate** on the user row. It asks for its own confirmation and is separate from changing the role.

When an account is deactivated:

- The user role changes to deactivated in the local database.
- The person's current Keycloak session is not ended by this step. Their next sign-in is refused, and that sign-in's Keycloak session is ended at once.
- Future sign-in attempts by that account are refused at the authentication callback, preventing access without creating an application session. The audit log records a blocked sign-in attempt.
- The person's active API tokens continue to work, except self-service tokens (see [API tokens](api-tokens.md#self-service-tokens)): such a token is accepted only while its creator holds the access it was made with, so it stops working when the account is deactivated. The page warns of their count and an "API tokens created by deactivated users still work" card offers to **Revoke** individual tokens or **Revoke all (n)** at once.
- A deactivated account cannot be added to a team and cannot be granted access to Projects or Products.
- A deactivated account can be restored at any time by choosing one of the active roles (**User**, **PO**, **Manager**, **Sec Admin**, or **Admin**) and selecting **Apply**.

## Keycloak group mapping {#keycloak-group-mapping}

Application roles map automatically from Keycloak group memberships based on the last path segment (leaf name) of each group:

- Group `admin` (such as `/admin` or `/Dashboard/admin`) grants the `admin` role.
- Group `sec-admin` or `security-admin` grants the `sec_admin` role.
- Group `product-owner` grants the `po` role.
- The group named in **Manager group** (`KEYCLOAK_MANAGER_GROUP`, default `manager`) grants the read-only `manager` role.
- Any other group, or users with no group memberships, default to the `user` role.

When a user belongs to multiple groups, roles resolve according to strict precedence: `admin` takes precedence over `sec_admin`, which takes precedence over `manager`, which takes precedence over `po`, which takes precedence over `user`. Group mappings are evaluated both during token exchange at sign-in and during the 15-minute background sync job.

## Account lifecycle and email verification {#account-lifecycle-and-email-verification}

The dashboard keeps one account per person and never renumbers it:

- The person's identity is tied to their normalized email address.
- When an account is re-created in Keycloak or its Keycloak subject changes, and the token carries a verified e-mail address (`email_verified` true), the dashboard links the account to the new subject at sign-in or in the background sync and records an audit entry.
- If the e-mail address matches an existing account that is linked to a different Keycloak subject, and the address is not verified (`email_verified` false or absent), the dashboard refuses the sign-in to prevent account takeover and ends the Keycloak session at once.
- To resolve an unverified email refusal, verify the email address within Keycloak; subsequent sign-in will successfully update the account link.
- Verifying an address is your decision that the Keycloak identity with it is that person. At that identity's next sign-in or the next background sync the dashboard account is handed to it: its role follows the identity's groups, and at sign-in it takes the identity's name too.

## Authentication settings {#authentication-settings}

Configure single sign-on parameters and Keycloak realm connectivity:

![The Authentication and SSO settings with the Keycloak fields](../img/administration/auth-settings.png#only-light)
![The Authentication and SSO settings with the Keycloak fields](../img/administration/auth-settings-dark.png#only-dark)

1. Open **Administration › Authentication** from the navigation sidebar.
2. In the **Keycloak** section, set the connection (`admin` only):
    - **Keycloak Server URL** (`KEYCLOAK_URL`): the base URL of the Keycloak server.
    - **Keycloak Realm Name** (`KEYCLOAK_REALM`): the realm that holds the dashboard's users.
    - **Keycloak Client ID** (`KEYCLOAK_CLIENT_ID`): the OpenID Connect client created for the dashboard.
    - **Keycloak Client Secret** (`KEYCLOAK_CLIENT_SECRET`): the client secret generated by Keycloak.

## Testing Keycloak connection {#testing-keycloak-connection}

Verify that the dashboard backend can establish communication with Keycloak:

1. In **Administration › Authentication**, go to the **Keycloak** section.
2. Select **Test Connection** (`admin` only).

The dashboard makes a backend request to the realm OpenID Connect discovery endpoint (`/.well-known/openid-configuration`). A success response confirms that the server URL and realm name are valid and reachable. A failed test names the status Keycloak returned; a private or internal address is refused before any request.

## Identity provider redirect {#identity-provider-redirect}

Send people straight to your organisation's identity provider:

1. In **Administration › Authentication**, go to the **Sign-in page** section.
2. Set **Identity provider for Continue** (`KEYCLOAK_IDP_HINT`, default empty, `admin` only) to the alias of the identity provider as Keycloak names it.

When this alias is set, selecting **Continue** on the sign-in page passes the alias as `kc_idp_hint`, redirecting users straight to the corporate identity provider without showing the Keycloak login screen. Users requiring local credentials or administrative break-glass access can select **Other sign-in options** on the sign-in page to access the realm login form directly.

## The manager group {#the-manager-group}

The read-only **Manager** role comes from a Keycloak group whose name you choose:

1. In **Administration › Authentication**, go to the **Sign-in page** section.
2. Set **Manager group** (`KEYCLOAK_MANAGER_GROUP`, default `manager`, `admin` only) to the name of the group as Keycloak names it, one name without a path. Letters, digits, `.`, `_` and `-` are accepted, and the name of another role's group (`admin`, `sec-admin`, `security-admin`, `product-owner`) is refused.

Create the group in Keycloak first. If you rename it here but not in Keycloak, its members become **User** at their next sign-in or within 15 minutes. A manager sees every project and changes nothing; see [Roles and access](../start/roles-and-access.md). A manager can open the settings pages to read them; every field is shown without edit controls.

## See also {#see-also}

- [Sign-in and first look](../start/sign-in-and-first-look.md)
