# CIGEN-01 golden files

One file per recipe, target and mode: `<scanner-slug>.<target>.<mode>.txt`, written by
`services/ci_generator.generate()` with fixed inputs (`tests/test_cigen_01_generator.py`: dashboard
`https://secops.example.com`, site name `Example Site`, Product `contoso`, Project `contoso-anomaly-engine`,
Environment `Tag Release`, test title `<scanner> CI`, service `anomaly-engine`, no image overrides).

`curl` files are upload only (one command for an existing report); `shell` files have `upload` and, where the recipe
runs its scanner, `full`. Since CIGEN-02 the `shell` files are POSIX sh (`#!/bin/sh`, no bash, no jq) and the tests
run them under dash. `sarif` is the generic `scan_type=SARIF` upload and `acme-scanner` an admin-added
scanner without a built-in recipe.

A change to the generator or a recipe changes these files on purpose. Regenerate them with
`CIGEN_UPDATE_GOLDEN=1` and read the diff before committing it: the test also checks that no file carries a token and
that every file passes `bash -n`.

First round reviewed by hand (2026-09-29), in the order production uses the scanners (last 90 days): Trivy,
Dependency-Check, Fortify, Semgrep, then the rest.

## CI targets (CIGEN-02)

`<scanner-slug>.gitlab.<mode>.txt` (GitLab CI jobs), `<scanner-slug>.github.<mode>.txt` (GitHub Actions
workflows), `<scanner-slug>.azure.<mode>.txt` (Azure DevOps pipelines), `<scanner-slug>.jenkins.<mode>.txt`
(Jenkins declarative pipelines) and, since INTG-11, `<scanner-slug>.bitbucket.<mode>.txt` (Bitbucket Pipelines files,
`tests/test_intg_11_bitbucket_pipelines.py`), for the four scanners production uses only (Trivy, Dependency-Check, Fortify, Semgrep; organizer decision
D7). Every other recipe is checked structurally and by running its scripts in `tests/test_cigen_02_pipelines.py` and
`tests/test_cigen_02_github.py` and `tests/test_cigen_02_azure_jenkins.py`, without a golden. Jenkins has no schema:
with CIGEN_DOCKER=1, real Groovy (image `groovy:4.0-jdk17`) parses every Jenkinsfile and must read each `sh` body
back exactly.

## `schemas/`

Copies, so the tests validate without network access. Replace a copy deliberately and note it here.

| File | Source | Version | License |
|---|---|---|---|
| `github-workflow.json` | SchemaStore, `src/schemas/json/github-workflow.json`, served at `https://www.schemastore.org/github-workflow.json` | commit `8b994c014937a9332f2fb53d993eb1a30705677c` (2026-09-15), fetched 2026-09-30, sha256 `d10c9f4656e1bd5bc6727e9b35080e017dc167154726fca93da33c7a6bd1c4f3` | Apache-2.0 (SchemaStore repository) |
| `gitlab-ci.json` | GitLab's own CI schema, `gitlab-org/gitlab-foss`, `app/assets/javascripts/editor/schema/ci.json` (the file the SchemaStore catalog points to for `gitlab-ci`) | commit `73ccf5925fde054f2645a9f1df50f0a28ae6ea44` (2026-09-28), fetched 2026-09-30, sha256 `ca545816e585b0b2e17cb89a8782d1e93260d215c28c8ebd1427fb19e8fcea8b` | MIT (Expat): the repository's `LICENSE` puts everything outside `doc/`, `ee/` and `jh/` under it |

## `image-probe.json`

What each CI image holds, measured with Docker by the maintainers' image probe script (CIGEN-02 D8; not part of this repository):
the shell a job can start, whether the recipe's scanner resolves, curl/sed/tr/bash/jq, the image's user. Re-run the
probe whenever a recipe image, a CI image or the upload image changes; `tests/test_cigen_02_images.py` fails until
the file matches the recipes again.

