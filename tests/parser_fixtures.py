"""Where the built-in parsers' report fixtures live, and how tests read them.

Shared by the parser contract test (`tests/test_parser_contract.py`) and the
per-parser tests (PARSE-01/02/03). Pure Python: no database, no app.

Layout
------
One directory per scanner under ``tests/fixtures/parsers/``, named exactly as
the parser key the scanner's catalog entry uses (`DEFAULT_SCANNERS` name). An
alias has no directory of its own: it reads its scanner's fixtures, since it is
the same parser::

    tests/fixtures/parsers/
        Trivy Scan/            <- "Trivy Scan"
            findings.json
            empty.json
        Semgrep/               <- "Semgrep", "Semgrep Scan", "Semgrep SARIF"
            ...
        SARIF/                 <- the generic SARIF key, which has no catalog row

File names carry the one rule the contract test reads:

* ``empty*`` is the tool's own output for a clean run: well-formed, zero
  findings. Every scanner has at least one.
* every other report file (``findings.json``, ``findings-xml.xml``, ...) must
  produce at least one finding. Every scanner has at least one.
* ``*.md`` files are notes, not reports, and are ignored; so is
  ``<report>.expected.json``, the golden summary of a real sample.
* ``real-<source>-<name>.<ext>`` is real tool output from a third party
  (PARSE-04), recorded in ``THIRD_PARTY.md``; ``empty-real-<source>.<ext>`` is a
  real clean run.
* ``run-<tool>-<version>-<what>.<ext>`` is the tool's own output from a real run
  on a few lines of source written for the purpose (PARSE-08, part 2: no public
  sample holds a suppressed result), with the command and the source recorded in
  ``THIRD_PARTY.md``. It is not a third-party report, so the ``real-`` rules (a
  golden summary, a DefectDojo comparison) do not apply to it.

Two sibling directories hold what is not a parser fixture, so neither the contract test nor the identity lock reads
them: ``tests/fixtures/parsers-unsupported/<catalog name>/`` keeps a real report the parser must refuse with a
reason (``trivy k8s`` output, CycloneDX 1.2/1.3 XML), and ``tests/fixtures/parsers-twins/<catalog name>/`` keeps the
other rendering of a report, for a test that reads both and asserts they give the same findings (PARSE-11: CycloneDX
XML and its JSON twin). Both are recorded in ``THIRD_PARTY.md`` like a real sample.

Fixtures are synthetic, built by hand from the tool's documented output format.
Never customer data, production dumps or ``.examples/``. A file taken from
DefectDojo's unit-test samples (BSD-3-Clause) is recorded with its source in
``tests/fixtures/parsers/THIRD_PARTY.md``.

Every report file here is also locked by ``tests/fixtures/parser_identity_lock.json`` (PARSE-10): each finding's
tool id, hash and the fields a reimport stores. A new report file needs
``python -m tests.parser_identity_lock --write`` (the diff must show only its new entries). A parser change that
moves an existing finding's identity is a production data event, not a fixture update: see
``tests/parser_identity_lock.py``.
"""
import io
import os

FIXTURE_ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'fixtures', 'parsers')

#: The generic SARIF key reads the scanner from the file, so it has no catalog
#: row of its own (`scanner_catalog_service.GENERIC_SARIF`). Its fixtures live
#: under this name.
GENERIC_SARIF_KEY = 'SARIF'

#: The five severities a parser may produce (`ParsedFinding.severity`).
SEVERITIES = frozenset({'Critical', 'High', 'Medium', 'Low', 'Info'})


def catalog_name(key: str) -> str:
    """The catalog name a parser key belongs to: its own, or the one it is an alias of.

    A key with no catalog entry yet reads its own name, so a new parser's
    fixtures can be written before its catalog row; the contract test reports
    the missing entry separately.
    """
    if key == GENERIC_SARIF_KEY:
        return GENERIC_SARIF_KEY
    from services.scanner_catalog_service import DEFAULT_SCANNERS
    for name, _parser_key, _category, aliases, _drivers in DEFAULT_SCANNERS:
        if key == name or key in aliases:
            return name
    return key


def fixture_dir(key: str) -> str:
    return os.path.join(FIXTURE_ROOT, catalog_name(key))


#: File endings in a fixture directory that are not reports: notes, and the
#: golden summary of a real sample (PARSE-04, `<report>.expected.json`).
EXPECTED_SUFFIX = '.expected.json'
NOT_REPORTS = ('.md', EXPECTED_SUFFIX)

#: Real tool output taken from a third party (PARSE-04): `real-<source>-<name>.<ext>`,
#: each recorded in THIRD_PARTY.md and pinned by a golden summary.
REAL_PREFIX = 'real-'


def is_real_sample(filename: str) -> bool:
    return filename.startswith(REAL_PREFIX) or filename.startswith('empty-' + REAL_PREFIX)


def expected_path(key: str, filename: str) -> str:
    """Where the golden summary of a real sample lives."""
    return os.path.join(fixture_dir(key), filename + EXPECTED_SUFFIX)


def fixture_files(key: str) -> list[str]:
    """Every report fixture for this parser key, sorted by name."""
    directory = fixture_dir(key)
    if not os.path.isdir(directory):
        return []
    return sorted(
        name for name in os.listdir(directory)
        if not name.startswith('.') and not name.endswith(NOT_REPORTS)
        and os.path.isfile(os.path.join(directory, name)))


def is_empty_fixture(filename: str) -> bool:
    return filename.startswith('empty')


def read_fixture(key: str, filename: str) -> bytes:
    with open(os.path.join(fixture_dir(key), filename), 'rb') as fh:
        return fh.read()


def open_fixture(key: str, filename: str) -> io.BytesIO:
    """A fresh file object over one fixture, as an upload would arrive."""
    return io.BytesIO(read_fixture(key, filename))


def parse_fixture(key: str, filename: str, parser=None):
    """`parse_report()` over one fixture; returns the ScanParseResult.

    A fresh parser instance each call unless one is passed, so no state leaks
    between parses.
    """
    if parser is None:
        from services.parsers import _predefined_parsers
        parser = _predefined_parsers()[key]
    return parser.parse_report(open_fixture(key, filename), filename)
