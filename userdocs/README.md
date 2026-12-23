# User guide sources (`userdocs/`)

The dashboard's user guide: Markdown in two languages, built with MkDocs 1.6.1 and Material for MkDocs 9.7.7 (pinned in
the poetry `docs` group), served by the dashboard under `/docs/<lang>/` behind sign-in, and downloadable as a zip that
opens without a server. Plans: DOCS-00 (approach and style guide) and the internal
user-docs board. This is documentation only; product marketing has its own page.

Not to be confused with `docs/`, which holds developer and operator documents.

## Layout

| Path | What it is |
|---|---|
| `mkdocs.base.yml` | Theme, Markdown extensions, plugins, hooks, shared by every build. Never built on its own. |
| `mkdocs.en.yml`, `mkdocs.tr.yml` | The in-app profile, one per language: `docs_dir`, `site_dir`, search language, `nav`. |
| `mkdocs.public.en.yml`, `mkdocs.public.tr.yml` | The public profile (DOCS-INFRA-07): only what differs from the in-app file. |
| `content/en/`, `content/tr/` | The pages. Both languages use the **same paths**. |
| `content/<lang>/_snippets/` | Text included into pages (`--8<-- "name.md"`); never built as pages. `enabled-by.md` and `verified.md` are filled by the hook ("Generated parts", below). |
| `content/<lang>/_generated/` | The settings table, release notes, glossary table and roles table, written by `tools/gen_reference.py`. **Not committed**; never edit. |
| `templates/` | Page templates: `tutorial`, `how-to`, `reference`, `concept`, each `.en.md` and `.tr.md`. Copy, then fill in. |
| `assets/extra.css` | The only stylesheet the site adds: the dashboard's colours (copied from `static/css/tokens.css`), the severity chip, the "verified" line, diagrams. |
| `assets/mermaid-init.js` | Draws ```` ```mermaid ```` blocks with the local Mermaid copy. |
| `assets/vendor/` | Mermaid and Material's offline worker shim, with checksums (`assets/vendor/README.md`). |
| `tools/hooks.py` | MkDocs hooks: shared assets, build profiles, `app:` links, and the `enabled_by` notice and "Verified against" line every page gets (below). |
| `tools/gen_reference.py` | Writes the `_generated/` files from the inventory, `services/whats_new.py`, `CHANGELOG.md`, the glossary and the Turkish catalogue ("Generated parts", below). |
| `tools/pack_offline.py` | Packs `site/en` and `site/tr` into `site/offline.zip`. |
| `tools/build_public.py` | The public site in one command: builds both public languages, adds `public-root/`, runs `check_public.py`. Uploads nothing. |
| `tools/check_public.py` | Checks a built public site: nothing internal, left-out pages stay out, one version, robots/sitemap/hreflang, allowed outside links. |
| `tools/hooks_public.py`, `tools/public_common.py` | MkDocs hook of the public profile only (product name, version badge, hreflang) and the helpers the three public tools share. |
| `tools/agent_file.py`, `tools/llms_txt.py` | The generic agent instructions file (CIGEN-04 part 3, "The generic agent file" below) and the public site's `llms.txt`. |
| `agent-file/secops-agent.generic.md` | A tested copy of `render_generic()` with two tokens (version, time); the hook turns it into the page's code block and the plain file. Never edit it by hand. |
| `tools/forbidden-public.txt`, `tools/public-link-allow.txt`, `tools/public-vendor-allow.txt` | Patterns the public site may not contain on top of `forbidden.txt`, the hosts a public page may link to, and the reviewed third-party files (by SHA-256) that may hold a refused string such as a licence-header e-mail address. The organizer maintains them. |
| `public-card/` | The demo card and header button of the public site, added only by `build_public.py --demo-card <project site>` (used when the demo form of the project site is on). Never in the in-app guide. |
| `public-root/` | The top of the public site: language chooser `index.html`, `404.html`, `robots.txt`, `_headers`, `_redirects`. Tokens `@DOCS_...@` are filled in by `build_public.py`. |
| `shots.yml` | The screenshots a page asks for, one entry each (below, "Screenshots"). |
| `tools/shoot.py` | Takes them: Playwright, WebKit, from the fictional seed `tests/userdocs/seed.py`, in both languages and themes. |
| `content/<lang>/img/` | The captured PNGs, committed (`name.png` light, `name-dark.png` dark). Never edited by hand. |
| `inventory.json` | What the dashboard has (endpoints, settings, roles, sidebar, ...), generated on the test VM; the lint checks pages against it. Never edit it by hand. |
| `tools/docs_lint.py` | The honesty lint (below). Reads files only. |
| `tools/forbidden.txt` | Patterns no page may contain (lint code `FORB-01`). The organizer maintains it. An owner's own names go in `forbidden-private.txt` (same format, optional, not part of a public checkout): the loader reads it next to `forbidden.txt` when it exists. |
| `tools/labels_allow.txt`, `tools/keys_allow.txt` | The few bold texts that are not UI labels, and `CODE` names that are not settings, the lint accepts. The organizer maintains them. |
| `tools/operator_pages.txt` | The installation pages, and the few forbidden patterns (the commands `docker` and `kubectl`, the local addresses) that are allowed on them alone, in the lint and in the public check. |
| `tools/check_site.py` | Checks a built site: nothing from another host, offline search, the Help link targets. |
| `tools/build_inventory.py` | Builds `inventory.json` from the application (inside pytest, on the VM); `--from-log` writes it from a VM run log. |
| `site/`, `site-public/` | Build output, not tracked. |


## Commands

From the repository root. Material prints a banner about MkDocs 2.0 on every run; `NO_MKDOCS_2_WARNING=true` hides it.

```bash
poetry install --with docs                                       # once; the docs group is the build tools only
poetry run python userdocs/tools/gen_reference.py                # before every serve or build: the _generated/ files

poetry run mkdocs serve -f userdocs/mkdocs.en.yml -a 127.0.0.1:8001   # preview, English
poetry run mkdocs serve -f userdocs/mkdocs.tr.yml -a 127.0.0.1:8002   # preview, Turkish

poetry run mkdocs build --strict -f userdocs/mkdocs.en.yml       # -> userdocs/site/en
poetry run mkdocs build --strict -f userdocs/mkdocs.tr.yml       # -> userdocs/site/tr
poetry run python userdocs/tools/pack_offline.py                 # -> userdocs/site/offline.zip
```

`mkdocs serve` does not watch `_generated/` (the files are excluded from the site): after changing a source of
`gen_reference.py` (the glossary, `whats_new.py`, the inventory, the catalogue), run it again and reload.

With `userdocs/site/` built, `flask run` serves it at `/docs/`. Without it, `/docs/` says the guide is not built.

The image builds the guide in its own stage (`.docker/Dockerfile`, stage `userdocs`: `poetry install --only docs`,
`gen_reference.py`, the two strict builds, `pack_offline.py`) and copies only `userdocs/site/` into the final image, which installs the `main`
group alone.

## The public site (DOCS-INFRA-07)

The same sources, built with the `public` profile, are the public user guide on Cloudflare Pages: no offline zip, no
links into the dashboard, the default product name, only the latest release. It is published by CI from a release tag
(`fortify-x.y.z`) and by nothing else; nothing in this directory uploads anything.

```bash
# One command, the same in CI and locally. DOCS_PUBLIC_URL is required (https, host only); no host is written in a file.
DOCS_PUBLIC_URL=https://docs.example.com poetry run python userdocs/tools/build_public.py   # -> userdocs/site-public/

# What it runs, in order (the build stops at the first failure):
#   tools/gen_reference.py                     (when it exists: DOCS-INFRA-05)
#   MKDOCS_PROFILE=public mkdocs build --strict -f userdocs/mkdocs.public.en.yml    # -> site-public/en
#   MKDOCS_PROFILE=public mkdocs build --strict -f userdocs/mkdocs.public.tr.yml    # -> site-public/tr
#   public-root/* copied to site-public/       (chooser, 404.html, robots.txt, _headers, _redirects)
#   tools/check_public.py site-public          (exit 1: nothing may be uploaded)

poetry run python userdocs/tools/build_public.py --tag fortify-0.8.7 --verified-line require   # a release build
poetry run python userdocs/tools/check_public.py userdocs/site-public --url https://docs.example.com   # the check alone
```

- **Only the latest release.** The version is the first released heading of `CHANGELOG.md` (`get_app_version()`); it is
  shown in the header (`v0.8.7`) and in `<meta name="docs-version">`. `--tag fortify-x.y.z` (CI passes the tag) must
  name that version, or the build stops: release the CHANGELOG and `pyproject.toml` before tagging.
- **`--verified-line`.** `require` (default, and what a release tag uses) insists that every page prints the
  `doc-verified` line DOCS-INFRA-05's hook writes; `if-present` (CI on branches) only checks the pages that print it.
  Once that hook is in, CI switches the branch build to `require` too.
- **What `check_public.py` refuses**, besides `check_site.py`'s outside-asset scan: any pattern of `forbidden.txt` or
  `forbidden-public.txt` (loopback and local addresses, the offline zip, an unresolved `app:` link, links into the
  dashboard, deployment words, a leftover `in-app-only` marker, the organizer's internal host patterns) in **every file**
  of the site except PNG, JPEG, WebP, ICO and woff2 (their signature is checked; an unknown binary type and a symbolic
  link are problems); a `public: false` page that was built, listed or searched, and a `public` that is not a boolean; a `verified` newer than the release; a missing
  `robots.txt`, sitemap or `hreflang`; a sitemap address that does not start with `DOCS_PUBLIC_URL`; a link to a host
  that is not on `public-link-allow.txt`, or any link with a backslash; anything unexpected at the site root. A fixture-based test
  (`tests/test_userdocs_public.py`, marker `docs_build`) shows each of them failing.
- **Indexing is open.** `robots.txt` allows everything and names both sitemaps; closing it is a one-line change there
  plus a `noindex` header in `_headers`. The `*.pages.dev` addresses answer with `X-Robots-Tag: noindex`.
- **CI** (`.gitlab-ci.yml`): `docs-public-build` runs the lint and `build_public.py` on every change to what the guide is
  built from (the artifact is only a check); `docs-public-deploy` uploads that artifact with `wrangler pages deploy` and
  exists on a `fortify-x.y.z` tag only. It fails, never skips, when `CLOUDFLARE_API_TOKEN`, `CLOUDFLARE_ACCOUNT_ID`,
  `DOCS_PAGES_PROJECT` or `DOCS_PUBLIC_URL` is not set. The token is a masked, protected CI/CD variable owned by the
  Cloudflare account owner and is written nowhere in the repository; the `fortify-*` tags must be protected, or a
  protected variable never reaches the job. `docs-public-preview` (manual, protected branches, only when the variable
  `DOCS_PUBLIC_PREVIEW` is `true`) deploys to a `preview-<sha>` Pages branch for review.
- **Not checked here:** the published domain, the Pages project and DNS exist outside the repository. After the first
  release deploy, look at the live site: page, search, language switch, `robots.txt`, `sitemap.xml`.

## The generic agent file and `llms.txt` (CIGEN-04 part 3)

`content/<lang>/agents/secops-agent.md` shows the generic instructions file for a coding agent: the page text is written
by hand, the file is not. The marker line `<!-- agent-file -->` is replaced by the file in a code block (Material adds the
copy button), and the raw HTML link `<a href="@AGENT_FILE_HREF@" download>` by the address of the same file as plain
Markdown, `agents/secops-agent-generic.md`, which `hooks.py` writes next to the page in every build. The text comes from
`agent-file/secops-agent.generic.md`, because the docs build cannot import the application; that copy is
`services.agent_instructions.generic_template()` and `tests/test_cigen_04_agent_page.py` fails when they differ. After a
change to the generator (`services/agent_instructions.py`, `ci_generator.py`, the recipes), rewrite the copy on a machine
with the application: `CIGEN_UPDATE_GOLDEN=1` and that test, then read the diff. The version and the build time are
filled when the site is built, so a release changes nothing here.

`build_public.py` also writes `llms.txt` at the public root (never in the in-app guide): the generic file and its page under
"Agents", the English pages under "Docs", the Turkish pages under "Optional", all from the built search indexes.
`check_public.py` checks it and the agent file (null ids, no foreign host, no token, the same text in both languages).

## Writing a page

In a command that names a release, write `@APP_VERSION@`: every build fills in the running version.

A page does not write its own "Verified against" line or the notice for a switched-off feature: the hook prints both
(next section). Put `enabled_by` and `verified`/`updated` in the front matter and leave the text out.

1. Copy `templates/<type>.en.md` to `content/en/<section>/<page>.md` and `templates/<type>.tr.md` to the same path
   under `content/tr/`. Fill in the front matter (the style guide, §3) and the text.
2. Add the page to `nav` in **both** `mkdocs.en.yml` and `mkdocs.tr.yml`, inside your section's commented block, with
   the same path. A page that does not exist yet is not listed: the strict build fails on it.
3. Run the lint, then build both languages with `--strict` (next section). Both must be clean before you commit.

Turkish headings carry the English heading's id: `## Adımlar {#steps}`.

## Generated parts (DOCS-INFRA-05)

What changes with the code is written from the code, never typed. `tools/gen_reference.py` reads files only (no
application, no database, nothing imported from `services/`) and writes four files per language into
`content/<lang>/_generated/`. They are not committed (`.gitignore`); the image's `userdocs` stage and CI's `docs-check`
run the generator before the build, and a page that includes a file that was never generated stops the strict build.

| File | From | What it holds |
|---|---|---|
| `settings-table.md` | `inventory.json`, the Turkish catalogue | Every setting, grouped by the page it is on (the sidebar's order and label) and its section: label, key, type, default, who can change it, description. A secret says "Written, never shown". The keys that stay in the environment come last, as a list of keys. |
| `release-notes.md` | `services/whats_new.py` (read with `ast`), `CHANGELOG.md`, the catalogue | The What's new entries of every released version, newest first, with the release date, who they are for and the switch they need. Entries of a version the CHANGELOG has not released (`[Unreleased]`) are left out: an installation never shows a version it does not have. |
| `glossary-table.md` | `docs/i18n-glossary.md` | Every row of every glossary table in one alphabetical table, then the "Kept in English" terms in a table of their own. The Turkish file is sorted by the Turkish term and lists Turkish first. A note that talks about how a translation was decided (a ticket id, "user decision", "organizer") is not printed. |
| `roles-table.md` | `inventory.json` | The application roles (label, key, Keycloak group, how many settings the role can change) and the project access levels in rank order. |

A page includes one with `--8<-- "_generated/settings-table.md"` on a line of its own, under a heading of its own. The
files have no level-1 heading; their headings start at level 2 (`## Page`, `### Section`) and carry ids in both languages
(`{#settings-mail}`), so write the prose around them. Do not copy the contents into a page.

Text without Turkish is written in English and the generator says so: `GEN-01` (a text marked for translation that the
catalogue lacks: add it with `scripts/i18n.sh`), `GEN-02` (a setting type the generator has no name for), `GEN-03` (a
label, default or description that breaks a rule of the guide, for example one that names API v1/v2 or a CDN host; the
field is withheld as an em dash and the row stays). They are warnings; `--strict-translations` makes `GEN-01` stop the
run. A generated line that matches `forbidden.txt` anywhere else stops the run (exit 1) and nothing is written.

`tools/hooks.py` decorates every page with the help of the same module (`decorate_page`):

- a page whose front matter has `enabled_by` gets the notice of `_snippets/enabled-by.md` under its `# Title`: the
  setting's label, the page it is on and its default come from the inventory (Turkish: from the catalogue). The key must
  be a `bool` setting that has a page, or the build stops;
- a page with `verified` and `updated` ends with the line of `_snippets/verified.md`
  (`<p class="doc-verified">Verified against 0.8.7 · updated 2026-10-10</p>`, Turkish: `0.8.7 sürümüne göre doğrulandı ·
  güncelleme 2026-10-10`). `check_site.py --require-verified-line` (CI) fails a built page without it.

## Checking a page: the lint and the strict build

No database, no application, no pytest: these read files only and take seconds.

```bash
poetry run python userdocs/tools/gen_reference.py                # first: the pages may include its files
poetry run python userdocs/tools/docs_lint.py                    # every page, both languages
poetry run python userdocs/tools/docs_lint.py --page userdocs/content/en/findings/finding-page.md   # one page + twin
poetry run python userdocs/tools/docs_lint.py --list-codes       # every check: what it means, how to fix it
NO_MKDOCS_2_WARNING=true poetry run mkdocs build --strict -f userdocs/mkdocs.en.yml
NO_MKDOCS_2_WARNING=true poetry run mkdocs build --strict -f userdocs/mkdocs.tr.yml
poetry run python userdocs/tools/check_site.py --require-verified-line   # the built site: nothing from another host, every page verified
```

(Without poetry, any Python 3.11+ with `pyyaml` and `markdown` runs the lint: `python userdocs/tools/docs_lint.py`.)

Each problem is one line, `<file>:<line>: <CODE> <what is wrong>. Fix: <what to do>.`; the exit code is 1 when there
is an error. CI runs it with `--warnings-as-errors`, so treat warnings as errors too; `TR-01` (the glossary check) and
`AGE-01` (staleness) are the advisory warnings that never fail. What it checks, against what:

| Codes | Checked against | What you do |
|---|---|---|
| `FM-01`..`FM-07` | the style guide's front matter | Fill every field; `verified` is the first released version in `CHANGELOG.md`; `public` is `true` or `false` without quotes (or absent). |
| `REF-01`, `REF-02`, `REF-04`, `REF-05` | `inventory.json` `endpoints` and `settings` | Copy endpoint names and setting keys from the inventory; `enabled_by` is a `bool` setting. |
| `REF-03` | `inventory.json` `settings` | Every `SETTING_KEY` you write in code style is in the page's `settings:` and is a real setting. |
| `LBL-01`, `LBL-02` | `translations/tr/LC_MESSAGES/messages.po` | Bold is for UI labels only, copied exactly: the msgid on an English page, its msgstr on a Turkish page. Menu paths (`**A › B › C**`) are checked part by part. |
| `FORB-01` | `tools/forbidden.txt` | Remove the string. Examples use `user@example.com` and `https://secops.example.com`. |
| `PAR-01`..`PAR-04` | the twin page | Same path, same heading tree, Turkish headings with the English `{#id}`, same front matter. |
| `IMG-01`, `IMG-02` | the tree and `shots.yml` | An image is in the tree or defined in `shots.yml`; light and dark come in pairs. |
| `NAV-01`, `NAV-02` | `mkdocs.en.yml`, `mkdocs.tr.yml` | The page is in both navs, with the same path. |
| `LNK-01`, `LNK-02` | `inventory.json` endpoint rules | No absolute links; dashboard pages through `app:/path`, and the path must exist. |
| `AGE-01`, `LEN-01`, `LEN-02`, `ADM-01`, `TR-01` | the running version, the page, `docs/i18n-glossary.md` | Re-verify a page when more than 8 releases (`## [x.y.z]` headings of `CHANGELOG.md`, `[Unreleased]` not counted) are newer than its `verified` (`AGE-01`, advisory: the release cut lists it); split long ones; no line over 2,000 characters (`LEN-02` is an error: the other checks do not read such a line); at most three admonitions; use the glossary's Turkish terms. |

Never edit `inventory.json`, `forbidden.txt` or the allow lists to make a page pass. If the lint is wrong about your
page (a label that really is on screen, a real name that is not a setting), say so in your task file's "Doğrulanamadı"
section; the organizer decides.

### When the inventory is stale

`tests/test_userdocs_inventory.py` (run on the test VM, it needs the application and a database) fails when the code
has changed and `inventory.json` has not. Whoever changed the code regenerates it:

```bash
~/projects/sand/ddvm/vm_pytest.sh <worktree> <label> tests/test_userdocs_inventory.py --userdocs-write -s -q
python userdocs/tools/build_inventory.py --from-log ~/projects/sand/ddvm/runs/<label>.log
```

`-s` and no `-n`: the fresh inventory is printed between two marker lines into the run log, and `--from-log` writes it
to `userdocs/inventory.json`. Commit it with the change that moved it, then rerun the lint: a page that named a removed
endpoint or setting now fails.

### Links

- Within the guide: relative links to the Markdown file, `[Finding page](../findings/finding-page.md#status)`.
- To a page of the dashboard itself: the `app:` scheme, `[Import API](app:/help/api/v3)`. In-app it becomes the link
  `/help/api/v3`; on the public site the link is removed and the text is kept, followed by "(in the dashboard)" /
  "(panelde)". The target is an absolute path of the dashboard; anything else (a host, `..`) stops the build. Never
  write a plain `/help/...` link.
- A paragraph that only makes sense inside the dashboard goes between `<!-- in-app-only -->` and
  `<!-- /in-app-only -->`, each on its own line; the public site leaves it out. Both builds stop on a marker that has no
  partner, on two blocks inside each other, and on a marker that is not alone on its line (inside a `>` quote, a list
  item or a sentence): such a block would reach the public site with its text.
- A page that must not appear on the public site has `public: false` in its front matter; it is built in-app only and
  dropped from the public `nav`. The value is the boolean `true` or `false`: `"false"` (quoted), `[false]` and the like stop the build
  and fail the lint (`FM-07`), and a front matter that is not valid YAML stops the public build.

### Diagrams

A ```` ```mermaid ```` block is drawn in the browser by the local Mermaid copy. Without JavaScript the reader sees
the diagram's source. Keep diagrams few and small.

## Screenshots

Every image in the guide is taken by one tool, from invented data only, in four variants (English and Turkish, light
and dark). A content page never carries a hand-made image.

**Asking for one (a content agent).** Add an entry to `shots.yml` (its header lists every field) and write the pair of
lines in the page, with the same name; the lint (`IMG-01`, `IMG-02`) wants both and the entry. The path is relative to
the page, and a page lives one folder below `content/<lang>/`, so it starts with `../img/` (inside a numbered step or a
tab, indent the two lines to the step's text):

```markdown
![The findings filter bar](../img/findings/workbench-filters.png#only-light)
![The findings filter bar](../img/findings/workbench-filters-dark.png#only-dark)
```

```yaml
  - name: findings/workbench-filters      # -> content/<lang>/img/findings/workbench-filters[-dark].png
    url: /findings?severity=Critical
    role: sec_admin                       # admin | sec_admin | po | user_maintainer | user_viewer | anon (signed out)
    clip: "#results"                      # optional: one selector, or 1-4 selectors whose union is clipped
    highlight: ["#findingSearch", ".input-group:has(> select[name=severity])"]   # numbered badges 1, 2, ... in this order
    wait_for: ".table tbody tr"
    before: [{click: ".advanced-filters summary"}]            # click, hover, fill, select, wait
```

You do not edit templates. A selector the page does not offer is asked for in the task file's "Doğrulanamadı" section;
the organizer may add a `data-doc` attribute to the template for it (it changes nothing else).

**The seed** (`tests/userdocs/seed.py`) is a made-up portfolio: Products Atlas and Orion, four Projects
(`atlas-web`, `atlas-api`, `orion-mobile`, `orion-batch`), six Environments, ten scan streams (Trivy and Semgrep), 80
findings in every state, five threat intel rows (one in KEV), eight risk acceptances (a manual one in force, one pending, and six awaiting-fix ones: five in force, one rejected), three false
positives, one team, five people (`admin`, `sec_admin`, `po`, `user_maintainer`, `user_viewer`: historical names,
`@example.com` addresses), one finished manual scan, one scan report whose file was removed, two issue links
(`https://git.example.com/...`), one API token (never printed), and what keeps the pages of the retaken shots from being
empty (DOCS-SHOT wire 2): a validated issue tracker target for `atlas-web`, three issue rules, seven review cases, three
DAST routing rules of Atlas, one completed AI assessment, and three made-up advisories (`GHSA-` ids with a `0` or `1`
in them, which GitHub's alphabet never has): one gives finding 1 a local package-mismatch verdict and two describe CVEs
a scanner put on the wrong package. It also has twelve awaiting-fix tracking rows (NOFIX-REV-01 re-shoot), one per state the monitoring page counts: three
acceptances in force with evidence, two without, pending, fix published, two undecided, check failed, no ecosystem match
and reopened, with the switch on. It also has eleven open Renovate merge requests (in the application's cache, where
the page reads them), one successful CPE check sweep with a skipped-registry-read note, and the switches Scans (with its
callback address and a made-up runner digest), Dependency updates tracking and Issue rules turned on. For the
Components pages every Trivy stream lists its vulnerable packages plus five clean ones, and for the Scan definitions
list `atlas-web` has two definitions (`sca-main` on Trivy at version 2, `sast-services` on Semgrep) and the Atlas product
one template (`weekly-sca`). The one finished manual scan also carries what its live page draws (0.8.27 re-shoot):
the stage timeline a pod leaves, the runner log kept per container and one delivered Trivy report; image scans are on
with one login for a private image registry (`Atlas image registry`, open to every Project); and a legacy GitLab address
and token sit beside the saved connection, so Connections shows its Legacy settings card. The Run scan form's Scope
check is answered from a made-up file list of `atlas-web` (`seed.install_scope_preview()`, undone when the capture
ends), because the capture has no GitLab to ask. CVE numbers are
`CVE-2026-9xxxx`, which no real advisory uses. Ids are fixed (finding 1 is the Critical lodash finding of `atlas-web`,
in KEV, with an issue link;
Projects 1 to 4, Environments 1 to 6), so a shot can say `/finding/1`. The what's-new window and the page hints are off,
the brand is the default one. It reads no real database, `dumps/`, `.env` or cluster, and refuses to run anywhere but
the disposable test database. Dates are relative to the day of the capture, so an age or an SLA clock moves between
runs.

**Taking the pictures.** The capture is a pytest test that is left out of every normal run (marker `docs_shots`, it is
deselected unless `-m docs_shots` is given). It resets a test schema, seeds it, starts the application on a free
`127.0.0.1` port, runs `tools/shoot.py` and stops the application. Playwright is not a project dependency; the machine
needs it and WebKit once:

```bash
poetry run pip install playwright                        # into the project environment, not pyproject
poetry run playwright install --with-deps webkit         # the reference browser

export TEST_DATABASE_URL=postgresql://lifecycle_test:<local-throwaway>@127.0.0.1:<port>/lifecycle_release_test
poetry run python -m pytest tests/userdocs/test_shots.py -m docs_shots -s -q -p no:cacheprovider
poetry run python -m pytest tests/userdocs/test_shots.py -m docs_shots -s -q -p no:cacheprovider \
    --shots-only findings/workbench-filters           # one shot; --shots-out DIR writes elsewhere
```

On the test VM (its image, `ddvm/image/Dockerfile`, carries the pinned Playwright and WebKit, installed under `/ms-playwright`):
`~/projects/sand/ddvm/vm_pytest.sh <worktree> docs-shots tests/userdocs/test_shots.py -m docs_shots -s`, then copy
`userdocs/content/en/img` and `userdocs/content/tr/img` back with `rsync` (or `scp -r`) from the VM's worktree into
yours, and commit them. The run prints `capture: <n> file(s), <MB> MB`.

**Finding aged images.** `--shots-check` retakes everything into a temporary folder and fails, naming the images, when
one differs from the committed file by more than 2 % of its pixels (or is missing or has another size). It never
writes into the tree:

```bash
poetry run python -m pytest tests/userdocs/test_shots.py -m docs_shots -s -q -p no:cacheprovider --shots-check
```

Retake the named shots with `--shots-only`, look at them, commit them. `tools/shoot.py --validate` checks `shots.yml`
alone (no browser, no database); `--list` prints the files a run would write.

**Safety.** `shoot.py --base` accepts only `http://127.0.0.1:<port>`; any other address is refused before a browser
starts. The browser aborts every request to another host. It signs in through `/auth/dev_login?as=<role>`, which only
the capture test's app answers (it wraps that view on its own app object; the product's `dev_login` signs in one fixed
"Dev User" and stays as it is), and it refuses an app whose answer does not name the role asked for. An error page or a
redirect is never taken as a picture. Every PNG is written with a 256-colour palette and records the browser that drew
it (text chunk `shoot-browser`); the
reference is WebKit, and `--shots-browser chromium` exists only for a machine where WebKit cannot be installed.

**The machine's environment stays out of the pictures.** A settings page shows the database value of a setting and,
failing that, the process environment's (`GITLAB_URL`, `KEYCLOAK_URL`, `SIEM_HOST`, ...); a PNG cannot be searched by
`check_public.py`. So the whole capture (build the app, seed, serve, photograph) runs inside
`seed.capture_environment()`: `os.environ` is reduced to `seed.CAPTURE_ENV_KEEP` (what Python, the browser and the
disposable database need; no setting of the dashboard) plus `seed.CAPTURE_ENV_PINS` (no dotenv, no scheduler,
development mode for the sign-in wrapper, English), and the machine's environment comes back afterwards.
`tests/test_review_userdocs_capture.py` sets a canary for every setting of `inventory.json` and fails when one appears
on any settings page or shot page. A new variable the capture needs goes into one of those two lists, not into the machine.

The three sample shots in `shots.yml` were first drawn with Chromium for that reason; the first WebKit capture on the VM
replaces them (and `--shots-check` will name them until then).

Tests: `tests/userdocs/test_seed.py` (the seed's numbers, that nothing in it is real, its guards, the sign-in) and
`tests/userdocs/test_shoot_guard.py` (the host guard, the `shots.yml` schema, the pixel comparison). Neither needs a
browser.

## Rules

- Plain Markdown and the pymdown extensions in `mkdocs.base.yml`: no Insiders feature, no theme override
  (`overrides/`), no third-party MkDocs plugin, so a later move to Zensical stays a configuration change.
- Nothing from another host: no web font (`font: false`), no CDN script. Material would fetch its offline worker
  shim and Mermaid from unpkg.com; both come from `assets/vendor/` instead. `tools/check_site.py` scans the built HTML and CSS
  (CI's `docs-check` job and `tests/test_userdocs_build.py`).
- No product name in the site's title or the page titles: installations rename the dashboard. The start page names
  the product once.
- The site the dashboard serves gets a Content-Security-Policy that allows nothing from another host; a page's own
  inline scripts are allowed by hash (`routes/userdocs.py`). A page needs no inline script of its own.
