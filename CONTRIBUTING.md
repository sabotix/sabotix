# Contributing to Sabotix

Thank you for wanting to help. This page says what we accept now, what we do not accept yet, and what you need to do before you start.

> [!IMPORTANT]
> For now the project takes **issues only**: bug reports, questions and ideas. The [Contributor Licence Agreement](CLA.md) is still a draft, and no pull request is merged until it is final. If you have a fix ready, describe it in an issue.

## What we will accept first

When the agreement is final, we accept outside pull requests in three areas only:

1. **Scanner report parsers**: a new built-in parser for a scanner's report format, or a fix to an existing one.
2. **Translations**: improving the Turkish translation of the interface and of the user guide.
3. **Documentation**: fixes and additions to the user guide in `userdocs/` and to the documents in `docs/`.

### Why the scope is narrow

The project is new as a public project, and the maintainers are few. The core code (findings, scoring, access control, imports, scheduling, migrations) has many rules that are not obvious from the code, and a change there needs a careful review. Parsers, translations and documentation are self-contained and are easier to review. We will widen the scope when we are able to review more.

## Anything else: open an issue first

For any other change, a bug fix or a feature, **open an issue first** and describe the problem. Do not send a pull request outside the three areas above: it will be closed without a review, however good it is. We will say in the issue if and how it can be done.

A bug report or a feature request is always welcome, and you do not need to sign the CLA to write one.

## Language

Please write in English when you can, so that everyone can follow. Turkish is welcome too: you get an answer in Turkish, and a maintainer adds a short English summary to the title.

For a vulnerability, do not open an issue. See [SECURITY.md](SECURITY.md).

## Contributor Licence Agreement

Every contribution needs a signed Contributor Licence Agreement ([CLA.md](CLA.md)), from the first one. The project is published under AGPL-3.0-only, and the CLA also lets the project owner license your contribution under other terms. Read it before you start. The pull request template asks you to confirm it, and we cannot merge a contribution without it.

You can only sign for what you wrote and have the right to contribute. If your employer has rights in your work, get their agreement first.

An accepted change is applied in the maintainers' working repository and comes out with the next release, with your name in the commit message (`Co-authored-by`); the pull request is then closed with a note that names the release.

A pull request without a contributor agreement record is not merged. The record is your confirmation of the CLA with your account, or a signed copy sent to the project owner (see [CLA.md](CLA.md)).

If a tool generated a substantial part of your contribution, say so in the pull request and name the tool. You remain responsible for what you submit: check that it contains no code copied from somewhere else.

## Releases

A new version is published here about once a month. It collects the work of the maintainers' working repository since the last one, as one commit. A security fix does not wait for that date.

## Code of Conduct

By taking part you agree to the [Code of Conduct](CODE_OF_CONDUCT.md).

## Development setup

This is only what the repository supports today. There is no one-command setup.

- **Python 3.13 and Poetry.** `pyproject.toml` declares `^3.12`. Install the dependencies with `poetry install`.
- **PostgreSQL only.** There is no SQLite or in-memory fallback, for the application or for the tests. The application refuses to start with another database. Use PostgreSQL 18 to match the tests.
- **The application needs Keycloak for sign-in.** You do not need one to work on parsers, translations or documentation.
- Write PostgreSQL directly; do not add code that branches on the database dialect.

### Running tests

Every test needs PostgreSQL. A test never skips because the database is missing; it fails.

1. Start your own disposable PostgreSQL on localhost. The test harness accepts only the host `localhost` or `127.0.0.1`, the database `lifecycle_release_test` and the role `lifecycle_test`. For example:

   ```bash
   docker run -d --name secops-test-pg -p 127.0.0.1:55432:5432 \
     -e POSTGRES_USER=lifecycle_test -e POSTGRES_PASSWORD=choose-a-throwaway-password \
     -e POSTGRES_DB=lifecycle_release_test postgres:18
   export TEST_DATABASE_URL='postgresql://lifecycle_test:choose-a-throwaway-password@127.0.0.1:55432/lifecycle_release_test'
   ```

2. Run the test files that cover your change, for example `poetry run pytest tests/test_parser_contract.py -q`. With several files you can add `-n 4 --dist loadfile` (pytest-xdist is a dev dependency).

Rules that matter:
- Set `TEST_DATABASE_URL`, not `DATABASE_URL`. The suite deliberately ignores `DATABASE_URL` and does not read a `.env` file, so it never reaches a real database.
- A test run resets the schemas it uses. Never point it at a database that holds data you want, and never start two runs against the same database at once; they reset each other's schemas.
- Run the tests that cover your change. The full suite is large, and the maintainers run it for a release.

### Adding a parser

A parser turns one scanner's report into findings. Read an existing one in `services/parsers/` that is close to yours before you write it.

1. Write `services/parsers/<name>.py`: a subclass of `BaseScanParser` (`services/parsers/base.py`) with a `parse(file_obj, filename)` method that returns `ParsedFinding` objects.
2. Register it in `_predefined_parsers()` in `services/parsers/__init__.py`, under the `scan_type` name the scanner is imported with, and add its row to `DEFAULT_SCANNERS` in `services/scanner_catalog_service.py` (name, parser key, category, aliases).
3. Add sample reports under `tests/fixtures/parsers/<scan type>/`, and tests for your parser. `tests/test_parser_contract.py` checks every registered parser; see `tests/parser_fixtures.py` for the fixture naming. In short: one directory per scanner, named as the parser key, with at least one `empty*` report (a clean run with no findings) and one or more other reports. Use reports that you have the right to publish: no real secrets, hosts or customer data.

Rules your parser has to follow:
- Read XML only through `services/parsers/xml_stream.iter_xml`, never through `ElementTree.parse`, `fromstring` or lxml directly. It rejects entity declarations and external entities.
- Report malformed input as the project's `ParseError`, not as an unhandled exception.
- A value that is missing, of the wrong type or unreadable is absent. Record it through the parser's diagnostic helpers (`note_diagnostic`) and do not drop a finding silently. A report that was only partly read must not be allowed to close other findings.
- **A finding's identity must stay stable.** `tests/parser_identity_lock.py` pins what every parser calls the same finding. Changing the identity of an existing parser's finding makes the findings of every installation reopen or duplicate, so do not do it. A new parser adds new fixtures. Regenerate the golden file with `python -m tests.parser_identity_lock --write` only when the diff shows nothing but your new fixtures.
- `tests/parser_fuzz.py` has a smoke tier that runs in the suite; a fixture under `tests/fixtures/parsers/` brings your parser into it.

If a format cannot be read by a code parser in a reasonable way, say so in an issue first.

### Adding or improving a translation

The interface has two languages, English and Turkish. The translation catalogue is `translations/tr/LC_MESSAGES/messages.po`.

- Marked text in templates and Python code is extracted into the catalogue. Do not edit the `.po` file's structure by hand and do not run `pybabel extract` yourself: `scripts/i18n.sh` passes options that a hand-typed command misses.
- The workflow is: `scripts/i18n.sh extract`, then `scripts/i18n.sh update`, translate the empty entries in `messages.po`, then `scripts/i18n.sh compile`. The script needs `pybabel` (Babel) and `python` on your `PATH`.
- Commit the `.po` and the `.mo` files together. `tests/test_i18n_catalog.py` fails on an untranslated entry, a fuzzy entry, a placeholder such as `%(name)s` that was dropped or renamed, or a `.mo` older than the `.po`.
- Use the terms in `docs/i18n-glossary.md` and the style notes in `docs/i18n-style-tr.md`. `docs/i18n.md` explains how text is marked.
- A change that adds user-facing text needs its Turkish in the same change. This applies to any code you write in the accepted areas.
- A third language is not a translation task: the supported languages are fixed in code (`services/locale_service.py`). Open an issue first.

The user guide has the same pages in `userdocs/content/en/` and `userdocs/content/tr/`, with the same paths.

### Documentation

- The user guide is Markdown in `userdocs/content/en/` and `userdocs/content/tr/`. `userdocs/README.md` describes the layout, the page templates in `userdocs/templates/` and the checks.
- Some pages under `_generated/` are written by a tool and are not committed. Do not edit them.
- Describe what the product does, not what you expect it to do. A page states which version it was checked against.
- Developer documents are in `docs/`.

## Commits and pull requests

- One topic per pull request. Keep it small enough to review.
- Describe what changes and why, and say how you tested it: which test files you ran, and on which PostgreSQL version.
- Add a line under `[Unreleased]` in `CHANGELOG.md`.
- Do not mix formatting changes with other changes.
- Do not add a new dependency without asking in an issue first.
- Do not include secrets, tokens, customer data or real hostnames in code, fixtures, screenshots or documents.
- Fill in the pull request template, including the CLA confirmation.
- A maintainer may ask for changes. Review is best effort and has no time promise (see [SUPPORT.md](SUPPORT.md)).
