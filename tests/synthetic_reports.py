"""Hand-written scan reports for the tests that used to read real scan reports kept outside the public tree.

The files under `tests/fixtures/synthetic_reports/` are written by hand from each tool's documented output format.
Every component, CVE id (`CVE-2099-...`), path, host (`*.example.test`), hash and line of code in them is invented;
none is copied or derived from a real scan. They are not parser fixtures: `tests/fixtures/parsers/` is what the
contract test and the identity lock read, and these files are in neither (so adding one needs no lock regeneration).

What each file covers, and the totals the tests pin (counted from the file, not from the parser):

* `trivy-container-report.json`: a container image with an OS result and a Java result. 10 vulnerability rows of 8
  distinct CVEs (two CVEs hit two packages each), 16 CVSS blocks across the rows (4.0, 3.1 and one 2.0), 11 CWE ids,
  58 reference URLs. `CVE-2099-10001` carries three providers (ghsa 4.0, nvd 3.1, redhat 3.1), two CWEs, 10 URLs.
* `dependency-check-report.json`: a Dependency-Check 12 JSON report of 7 dependencies, one of them clean. 7
  vulnerabilities, 9 CVSS blocks (7 v3, 2 v4 from a GitHub source), 9 CWE ids, 15 distinct reference URLs (one URL is
  listed twice for `CVE-2099-20007`).
* `fortify-scan-metadata.fvdl`: a clean FVDL with the run's own record (engine, three rule packs, files, lines, scan
  time, policy, filtered categories, one warning, host).
* `fortify-rule-examples.fvdl`: four findings of three rules whose texts hold `<pre>` code examples, PCI requirements,
  OWASP 2025 and CWE Top 25 groups. `fortify_example_fpr()` wraps it into an FPR with a source archive, so each
  finding also carries its "Vulnerable Code" block.
"""
import io
import os
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DIRECTORY = os.path.join(ROOT, 'tests', 'fixtures', 'synthetic_reports')

#: The files `fortify-rule-examples.fvdl` points at: (path in the report, flagged line).
FORTIFY_EXAMPLE_FILES = (('src/main/java/demo/CipherUtil.java', 14), ('src/main/java/demo/UserDao.java', 55),
                         ('src/main/java/demo/ReportDao.java', 101), ('src/main/java/demo/FileStore.java', 30))


def path(name):
    return os.path.join(DIRECTORY, name)


def read(name):
    with open(path(name), 'rb') as handle:
        return handle.read()


def fortify_example_source(flagged_line):
    """A source file of `flagged_line + 6` lines; the flagged one is the only line that is not filler."""
    lines = [f'// demo line {number}' for number in range(1, flagged_line + 7)]
    lines[flagged_line - 1] = f'    flagged(line{flagged_line});'
    return '\n'.join(lines) + '\n'


def fortify_wrap(fvdl, members=None):
    """An FPR (a ZIP) holding `fvdl` as `audit.fvdl` and the extra `members` {name: text}."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, 'w') as archive:
        archive.writestr('audit.fvdl', fvdl)
        for name, text in (members or {}).items():
            archive.writestr(name, text)
    return buffer.getvalue()


def fortify_example_fpr():
    """`fortify-rule-examples.fvdl` as an FPR with a `src-archive/` that holds the four flagged files."""
    members = {}
    entries = []
    for number, (report_path, line) in enumerate(FORTIFY_EXAMPLE_FILES, 1):
        member = f'src-archive/{number}'
        members[member] = fortify_example_source(line)
        entries.append(f'<entry key="{report_path}">{member}</entry>')
    members['src-archive/index.xml'] = '<index>' + ''.join(entries) + '</index>'
    return fortify_wrap(read('fortify-rule-examples.fvdl'), members)
