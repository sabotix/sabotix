# Keycloak login theme (`secops`)

LOGIN-01. The Keycloak sign-in screens (sign-in, one-time code, authenticator set-up, password reset and update,
e-mail verification, error, info, sign-out confirmation) look like the project's website: its logo in a bar on the brand
colour, one card in the application's tokens and fonts, light and dark. Nothing is loaded from outside the Keycloak server, so air-gapped installs work.

This is a preparation document. Installing the theme on a Keycloak server, and changing a realm, is the operator's
change; nothing in this repository touches a Keycloak.

## What it is

- One JAR, `secops-keycloak-theme.jar`, holding a login theme with the id `secops`. It is built from
  `keycloak-theme/` by `scripts/build_keycloak_theme.sh`; the output (`build/`) is not committed.
- The parent theme is Keycloak's default `keycloak.v2` (PatternFly 5). Only the frame (`template.ftl`: header bar, title,
  favicon, no language drop-down) is ours; every page comes from `keycloak.v2`, so Keycloak's own flows (passkeys,
  recovery codes, password policy messages, identity providers) keep working and follow upgrades.
- `css/login.css` is generated on every build from `static/css/tokens.css`, `keycloak-theme/src/brand.tokens.css` (the
  website's brand colour, the page's ground in both themes) and `keycloak-theme/src/login.base.css`; never edit it.
- The logo and the favicon are one file, `site/landing/assets/logo.svg`, copied by the build. The name beside the logo is
  `product.name` of `third_party/manifest.json`.
- The realm's **Display name** stands above the page title when the operator set one of their own. It is left out when it is
  empty, equal to the product name, or `Dashboard`, the value in the realm files we ship (`defaultInstanceName` in
  `theme.properties`; a test compares them). The browser tab shows the same name, else the product name.
  `displayNameHtml` is not used.
- The addresses of the style sheet and the logo carry a hash of their content, so a browser that saw the old theme does not
  draw the new page with the old style sheet.
- The language follows the browser (`Accept-Language`); the theme draws no language drop-down (en and tr).
- Tested against Keycloak **26.5.3** (the production version), 26.5.7 and **26.8.4** (the product's own image, below).

## The product's Keycloak image

`.docker/keycloak.Dockerfile` puts the theme into the stock Keycloak image and builds the server for PostgreSQL, so it starts
with `--optimized`. The Docker Compose installation and `charts/dashboard-deps` run it; the realm file sets the theme. The
rest of this page is for a Keycloak of your own.

### A new Keycloak version

1. Compare `keycloak.v2`'s `template.ftl` of the two versions (in `org.keycloak.keycloak-themes-<version>.jar` under
   `/opt/keycloak/lib/lib/main/`) with `keycloak-theme/theme/secops/login/template.ftl` and carry over what matters. The file
   must keep working on production's version too.
2. Read the upgrading guide between the two versions, change tag, digest and `base.name` in `.docker/keycloak.Dockerfile`.
3. On a VM: a start from zero, then an upgrade of an installation that has a user, each with sign-in, account creation and
   the group read.

## Build

```bash
scripts/build_keycloak_theme.sh            # → build/keycloak-theme/secops-keycloak-theme.jar
```

Needs bash and python3 (standard library only); no Java. The same sources always give byte-identical JARs, and the
script prints the JAR's SHA-256. `tests/test_login_01_keycloak_theme.py` builds it and checks the contents.

## Install

1. Put the JAR in `/opt/keycloak/providers/`: mount it (a volume, or a ConfigMap `binaryData` key mounted with
   `subPath`; the JAR is about 300 KB, under the 1 MiB ConfigMap limit), or bake it into a derived image:

   ```dockerfile
   FROM quay.io/keycloak/keycloak:26.5.3
   COPY secops-keycloak-theme.jar /opt/keycloak/providers/
   RUN /opt/keycloak/bin/kc.sh build     # only for images started with --optimized
   ```

   A server started with `--optimized` must run `kc.sh build` after the JAR is added, or the theme is not found.
   A plain `start` picks it up at the next start.
2. Restart Keycloak.

   **On Kubernetes, steps 1 and 2 are one script** (LOGIN-01b), for a Keycloak that runs as a Deployment and starts
   without `--optimized`:

   ```bash
   scripts/install_keycloak_theme.sh --context <kube context> [--namespace keycloak] [--deployment keycloak]
   scripts/install_keycloak_theme.sh --context <kube context> --apply
   ```

   It builds the JAR from this checkout and, without `--apply`, only prints what it would do and has the API server
   validate it (`--dry-run=server`). With `--apply` it writes the ConfigMap `secops-keycloak-theme` (server-side
   apply: a client-side apply would put the whole JAR in an annotation, over the 256 KiB limit), mounts the JAR
   read-only at `/opt/keycloak/providers/` (a strategic merge patch, so a second run adds nothing), stamps the pod
   template with the JAR's SHA-256 (`secops-dashboard/keycloak-theme-sha256`: a new JAR restarts Keycloak, the same
   JAR does not) and waits for the rollout. A rolling update with a readiness probe keeps the old pod serving until
   the new one is ready. It refuses an `--optimized` server, a missing container, and a mount path in use. Until
   step 3 sets the Login theme, the realm keeps its current pages.
3. In the realm the application uses: **Realm settings → Themes → Login theme = `secops`**.
4. **Realm settings → General → Display name** = the instance name, if the installation has one of its own; else leave it as it is.
5. **Realm settings → Localization → Internationalization = On**, supported locales **en** and **tr**, default as the
   install prefers.
6. Open the application, sign out, and check the sign-in page in a light and a dark browser.

### Install checklist, same maintenance window (LOGIN-03)

The `secops-dash` client still allows `*` for redirect URIs, post-logout redirect URIs and web origins. Narrow them in
the same window:

- Valid redirect URIs: `https://<app host>/auth/callback`
- Valid post logout redirect URIs: `https://<app host>/auth/login`
- Web origins: `https://<app host>`

### Roll back

Set **Login theme** back to empty (or `keycloak.v2`), remove the JAR from `/opt/keycloak/providers/` (and rebuild an
`--optimized` image), restart. The realm's other settings are untouched by the theme.

After the script: set **Login theme** back first, then `kubectl rollout undo deployment/keycloak` (the revision
before the mount) and `kubectl delete configmap secops-keycloak-theme`.

## The application side (LOGIN-02)

The user meets the application's own page first: `/auth/login` shows the instance name and logo and **Continue**;
only **Continue** (a POST) sends the browser to Keycloak. What the application sends and expects:

- **`kc_idp_hint`** (0.8.3, LOGIN-04): **Continue** sends the alias of one identity provider, so Keycloak skips its
  own page and redirects to that provider (GitLab in production). The alias is the setting `KEYCLOAK_IDP_HINT`
  (Administration › Authentication › Sign-in page, admin only): an alias, or **empty** for no hint, in which case
  Keycloak shows its own page or its Identity Provider Redirector decides (below). There is no lookup through the
  admin API and no extra realm-management role. **Other sign-in options**, a small link under **Continue** that is
  drawn only when an alias is set, and **Sign in with a different account** (the deactivated page) start the same
  flow with an **empty** `kc_idp_hint=`: Keycloak's Identity Provider Redirector reads an empty hint as "skip me" and
  shows the realm's own page, with its form and its provider buttons, even when the Redirector has a default provider.
  A realm without a Redirector shows the same page as before.
- **`login_hint`**: no longer sent; the optional e-mail field of 0.8.2 was removed in 0.8.3.
- **A refused person is signed out of Keycloak at once** (LOGIN-04): an account that is deactivated in the
  application, or a token without an e-mail address, is not signed in; the callback sends the browser to the realm's
  `end_session_endpoint` with the id_token of that very sign-in and `post_logout_redirect_uri=/auth/login`, so the
  Keycloak session ends and Continue does not bring the same identity straight back through SSO. The page then says
  what happened and that the organisation's own sign-in provider (GitLab, an LDAP SSO, Kerberos) may still remember
  the person: Keycloak's logout does not reach it. `prompt=login` is not sent any more (on 26.5 it showed a
  re-authentication form with the username fixed, which a brokered user has no password to pass).
- **A known e-mail with a new Keycloak subject** (LOGIN-06, LOGIN-08 step 2): the person is their e-mail, so an
  account deleted and re-created in Keycloak (or an identity provider link that changed) signs in to the same local
  account, which is then linked to the new subject. Since LOGIN-08 step 2 that link needs an address Keycloak marks as
  verified (`email_verified` in the token, *Email verified* on the user, `emailVerified` in the admin API). With the
  address not verified (false or missing) and a subject that is not the account's own, the sign-in is refused like a
  deactivated account: signed out of Keycloak, nothing on the account changes, the page says "E-mail address not
  verified" with **Sign in with a different account**, and a `login_blocked` audit row names both subjects. The
  15-minute sync leaves such an account alone too (a WARNING with the ids). **An administrator's way out** for an
  account that was really re-created: tick *Email verified* on the user in the Keycloak admin console (or turn on
  *Trust Email* on the identity provider or the LDAP federation that created it); the next sign-in or sync links the
  account. Ticking *Email verified* for an address is the moment the account passes to that identity at the next
  sign-in or sync: its name and role follow the linked identity. A sign-in with the account's own subject is not
  affected, verified or not.
- **Not sent**: `ui_locales` (the Keycloak pages follow the browser language, LOGIN-01), `login_hint`, `prompt`.
- **Errors**: a user who is disabled or locked in Keycloak never comes back to the application; Keycloak shows that
  on its own form, in this theme ("Account is disabled, contact your administrator."; with a live Keycloak session
  26.5.3 simply asks for the sign-in again). What comes back is shown on our page, without Keycloak's text:
  `access_denied` (the user cancelled, for example declined the terms), an expired attempt, or an unreachable
  service (with a `LOGIN-…` reference that is in the application log).
- **Logout** goes to the realm's `end_session_endpoint` with `post_logout_redirect_uri` exactly
  `https://<app host>/auth/login` (the value in the checklist above, no query string), and the page then says
  "You are signed out" and that a separate sign-in provider may still remember the person. The client settings above
  are all the application needs; nothing else changes in the realm.
- **Roles** come from the `groups` claim (a Group Membership mapper on the client, full group path on or off: the
  application reads the last path segment) and are re-read every 15 minutes from the admin API by the same rule
  (`utils/role_mapping.py`): `admin`, `sec-admin` or `security-admin`, `product-owner`; everything else is `user`.

## Sign-in shapes (LOGIN-04)

What the page does in each deployment shape, and the right value of `KEYCLOAK_IDP_HINT`. "Keycloak page" is the
realm's login theme (this one, once installed).

| Shape | `KEYCLOAK_IDP_HINT` | Continue | Other sign-in options | Deactivated or no e-mail |
|---|---|---|---|---|
| One brokered provider (production: GitLab) | its alias | straight to the provider; with a live Keycloak session straight in | Keycloak page (form and the provider button) | signed out of Keycloak, page says the provider may still remember you |
| LDAP, Active Directory or Kerberos only | empty | Keycloak page (Kerberos negotiates first) | not drawn | the same |
| Several providers | empty, or the alias most people use | Keycloak page with every button, or straight to that one | Keycloak page | the same |
| Federation plus a provider | empty when the form is the main way in; the alias only when the provider is | as configured | Keycloak page | the same |
| Local Keycloak accounts (the break-glass admin, KC-01 users) | any | as configured | Keycloak page: username and password | the same |
| Alias renamed, disabled or made link-only in Keycloak | fix the setting | Keycloak falls back to its own page silently (a WARN in Keycloak's server log, nothing in the application's) | Keycloak page | the same |
| A Redirector with a default provider on the Keycloak side | the same alias | straight to the provider (the hint and the Redirector agree) | Keycloak page, because of the empty hint | the same |

**A known e-mail with a new subject and an unverified address (LOGIN-08 step 2)** is refused the same way in every
shape; what differs is whether the address arrives verified. One brokered provider: verified when the identity
provider has *Trust Email* on (production's `gitlab`, 2026-10-07), otherwise not. LDAP, Active Directory or Kerberos:
verified when the user federation has *Trust Email* on; off by default. Several providers, or federation plus a
provider: per provider, as above. Local Keycloak accounts: verified when *Email verified* is ticked on the user (KC-01
creates its users verified). Alias drift and a Redirector change nothing here. In each shape Continue, Other and the
sign-out stay as in the table; the refused page offers **Sign in with a different account** (empty hint, Keycloak's
own page), exactly like the deactivated page.

**The Keycloak-side alternative.** The realm knows its providers, so the choice can also live there: Authentication →
the browser flow → *Identity Provider Redirector* → **Default Identity Provider** = the alias; to keep the chooser for
other clients of the realm, copy the browser flow, set the default on the copy and bind it to the `secops-dash` client
only (Clients → the client → Advanced → *Authentication flow overrides* → Browser Flow). **Set `KEYCLOAK_IDP_HINT` to
the same alias all the same**: the page draws "Other sign-in options" only when it knows Continue goes to a provider,
and that button's empty hint is the one way past the Redirector to the realm's own form (the break-glass account).
With the setting empty and a Redirector default, Continue still goes to the provider but the page offers no other way
in. Both set-ups were walked on a Keycloak 26.5 brokering a second realm (LOGIN-04 review).

## Sign-in smoke check (LOGIN-05)

Keycloak answers an alias it does not know (renamed, disabled, a different case) with its own form, HTTP 200 and no
message: **Continue** then shows the Keycloak page instead of going to the identity provider, and nothing in the
application notices. Two checks watch for it, with the same assertions (`services/login_probe.py`):

- **The `login_probe` job**, every 15 minutes while `KEYCLOAK_CLIENT_ID` is set. Its last result is on Job Health
  (`/config/job-health`), in the **Sign-in** card, with the reason when it failed; a failed probe is also the
  `login_probe` row's error. The card shows the sign-ins of the last 24 hours, refused deactivated accounts, callback
  failures by class and the alias **Continue** sends.
- **`scripts/login_smoke_check.py`**, after a deploy, from a laptop or CI with network access to the dashboard and
  Keycloak (only `requests`; no kubectl, no database, no credentials):

  ```sh
  python scripts/login_smoke_check.py https://<app host> --alias <idp alias> --press-continue
  python scripts/login_smoke_check.py https://<app host> --alias <idp alias> \
      --issuer https://<keycloak host>/<path>/realms/<realm> --client-id <client id>
  ```

  It checks `/auth/login` (200, `Cache-Control: no-store`, a CSRF field, no e-mail, username or password field), then
  OIDC discovery, the alias's redirect to `/broker/<alias>/login` and the broker's hand-over to another host (not
  followed), the provider button on the Keycloak page (a warning when missing) and that an empty `kc_idp_hint=` shows
  the page. `--press-continue` also posts **Continue** and **Other sign-in options** without credentials and checks
  where they redirect (the expected alias, the callback, no `login_hint`; "Other" sends no alias); it reads the issuer
  and client id from that redirect. Without `--press-continue` give `--issuer` and `--client-id`. Without `--alias`
  the broker steps are skipped. Exit 0 ok, 1 failed (one `FAIL` line per assertion), 2 usage.

Each run opens one Keycloak authentication session that is never completed; Keycloak expires it by itself.

## Sign-in options (Giriş seçenekleri)

The theme draws whatever the realm is configured for; it adds no options of its own.

- **Identity providers** (GitLab, generic OpenID Connect, SAML, Microsoft, Google, …): each enabled provider gets a
  "Sign in with …" button under the form, with Keycloak's built-in icon for known providers and a generic one for the
  rest (embedded in the page, no CDN). The list is one column at every count.
- **Identity providers only** (the realm has no password credential): the card shows only the provider buttons.
  `keycloak.v2` itself draws nothing in this case (an empty card); `template.ftl` draws the buttons for the sign-in
  and username pages only when the realm has no password credential.
- **Send users straight to one provider**: add `kc_idp_hint=<provider alias>` to the authorization request (the
  application does this from `KEYCLOAK_IDP_HINT`), or set a default provider on the browser flow's *Identity Provider
  Redirector*. Then no Keycloak page is shown at all; an empty `kc_idp_hint=` brings it back for one request.
- **LDAP / Active Directory** (User federation): the page stays a username and password form. The label is
  "Username" when *Login with email* is off (typical for AD) and "Username or email" otherwise. With a **read-only**
  provider (the usual AD set-up) "Forgot password?" still appears if the realm allows it, but the directory refuses the
  new password; turn *Forgot password* off in the realm, or point users at the directory's own reset. In **writable**
  mode the "Update password" page writes the new password to the directory. Tested with OpenLDAP; AD-specific errors
  (for example an AD password-policy rejection) could not be reproduced locally and are shown with Keycloak's own
  message.
- **Kerberos / SPNEGO**: a browser negotiation before any page is drawn; nothing theme-specific. When it fails the
  usual form is shown.
