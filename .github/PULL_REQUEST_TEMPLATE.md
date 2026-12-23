<!-- No pull request is merged until the Contributor Licence Agreement is final (see CONTRIBUTING.md). Until then, please
     open an issue instead. After that, pull requests are accepted for scanner report parsers, translations and
     documentation; for anything else, open an issue first. -->

## What this changes

<!-- What changes, and why. Link the issue if there is one. -->

## Contribution area

- [ ] Scanner report parser
- [ ] Translation
- [ ] Documentation
- [ ] Other: I opened an issue and a maintainer agreed to this change (link it here):

## Contributor Licence Agreement

- [ ] I have read and accepted the [CLA](https://github.com/sabotix/sabotix/blob/HEAD/CLA.md) for this contribution, and I have the right to submit it.
- [ ] If a tool generated a substantial part of this contribution, I say so here and name the tool, and I checked that it contains no code copied from somewhere else.

<!-- A pull request without a contributor agreement record is not merged. -->

## Tests

<!-- Which test files did you run, and on which PostgreSQL version? Tests need PostgreSQL (see CONTRIBUTING.md). -->

- [ ] I ran the tests that cover this change, and they pass.
- [ ] For a parser: I added fixtures (including an `empty` report) and tests, and I did not change the identity of an existing parser's findings. If `tests/fixtures/parser_identity_lock.json` changed, the diff shows only new fixtures.
- [ ] Not applicable (documentation only).

## Translations

- [ ] Any new user-facing text has its Turkish in this pull request (`scripts/i18n.sh extract`, `update`, `compile`; the `.po` and `.mo` committed together).
- [ ] Not applicable.

## Other

- [ ] I added a line under `[Unreleased]` in `CHANGELOG.md`.
- [ ] The change contains no secrets, tokens, customer data or real hostnames.
