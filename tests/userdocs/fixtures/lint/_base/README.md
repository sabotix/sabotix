# Lint fixtures (DOCS-INFRA-02)

`_base/` is a small, clean user guide tree: its own inventory, catalogue, glossary, CHANGELOG, nav and two page pairs.
`tests/test_userdocs_lint_rules.py` copies it to a temporary directory (with the real `userdocs/tools/forbidden.txt`),
lays one case directory over it, runs `userdocs/tools/docs_lint.py` and compares the codes it reports with the case's
`expected.txt`. A case directory holds only the files it changes, at the same relative paths; `expected.txt` lists the
codes the lint must report, one per line, and nothing else may appear.

Every code in `docs_lint.CODES` has a case here, named after the code (`FM-01/`, ...). The texts are fictional:
`example.com` addresses, `acme.test` for the one address the e-mail rule must catch.
