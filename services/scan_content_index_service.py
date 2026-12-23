"""ADV-15 step (c): the content index a scan upload carries, so the content check needs no download for its findings.

A CI job that built the application has the artifacts at hand (`~/.m2`, the Gradle cache, site-packages,
`node_modules`). It sends their file lists with the report, as API v3's optional `content_index` upload: JSON Lines,
plain or gzipped, one artifact version a line:

    {"ecosystem": "maven", "package": "io.netty:netty-codec-http", "version": "4.1.132.Final",
     "sha256": "<the archive's digest, optional>", "entries": ["io/netty/...", "META-INF/MANIFEST.MF", ...]}

`entries` are the archive's raw file names (`unzip -Z1` for a jar, the path column of an installed package's `RECORD`,
an npm tarball's member names). The server normalizes them with the index's own rules
(`advisory_content_service.UPLOAD_NORMALIZERS`), so a list compares with a downloaded one as it is.

What is trusted, and how far (plan, section 5; K3 = A):
- the lists are kept per test (`n_scan_artifact_content`) and read only for the findings that test's import reported
  (`scan_index_for`); they never reach `n_artifact_content_index`, so one CI job cannot answer for another project;
- the content check reads them first, but a list that disagrees with the stored index answers nothing, and an empty
  list is not evidence (`advisory_content_service._side_paths`);
- a file in which more than half of the artifacts list no code is set aside whole: it looks like a job that indexed
  the wrong directory. The report is still imported.

A file that cannot be read as a content index is refused before anything is imported (`ContentIndexError`, a 422 in
API v3): the collector is broken, and v3 does not guess.

How long the lists are kept (Q1 = A): an upload that keeps lists and may close its stream's package findings replaces
the lists of the stream's earlier runs, in the import's own transaction (`ImportService._earlier_scan_list_tests`
picks the runs, `delete_scan_content` removes their rows). A stream holds about one run's lists, not one per CI run.
"""
import gzip
import hashlib
import json
import re
import zlib
from dataclasses import dataclass, field

from services import content_index_package_service as _package

ECOSYSTEMS = ('maven', 'pypi', 'npm')
#: The caps of step (b)'s content index package, for the same kind of data; constants, not settings (plan, section 4).
#: The whole file, after gunzip. Lower than a content index package's 4 GiB member cap: this is read on the import
#: request path, where a file near 4 GiB would hold a gunicorn worker for minutes; a real file is a few MB.
MAX_UNPACKED_BYTES = 512 * 1024 * 1024
MAX_LINE_BYTES = _package.MAX_LINE_BYTES
MAX_ENTRIES = _package.MAX_PATHS                    # file names of one artifact
MAX_ARTIFACTS = 5_000                               # artifact versions in one file (plan, section 4)
MAX_PACKAGE_CHARS = 300                             # the columns' sizes
MAX_VERSION_CHARS = 100
#: How many artifact names a warning quotes.
NAMED_IN_WARNING = 5
#: Q1 = A, replacing earlier runs' lists (`delete_scan_content`): the rows one DELETE removes, and the most one import
#: removes. What is left goes with the stream's next upload that replaces, so lists that piled up (uploads that could
#: not close, then one that can) never hold an import past its request timeout. One run holds at most MAX_ARTIFACTS
#: rows, so the steady state, one earlier run, goes in a single import.
REPLACE_BATCH_ROWS = 1_000
REPLACE_MAX_ROWS = 2 * MAX_ARTIFACTS

_SHA256 = re.compile(r'^[0-9a-f]{64}$')
_MAVEN_PACKAGE = re.compile(r'^[^:\s]+:[^:\s]+$')
_CHUNK = 1024 * 1024


class ContentIndexError(Exception):
    """The upload is not a content index this service can read. `detail` says what and where, for the caller."""

    def __init__(self, detail):
        super().__init__(detail)
        self.detail = detail


@dataclass
class ScanArtifact:
    ecosystem: str
    package: str                # `package_key`: maven group:artifact, pypi PEP 503-normalized, npm as sent
    version: str
    sha256: object              # str or None
    entry_count: int            # normalized paths
    paths_gz: bytes             # `advisory_content_service.pack_paths`
    digest: str                 # of the normalized list, to tell a repeated line from a different one


@dataclass
class ScanContentIndex:
    """A read `content_index` upload."""
    sha256: str                                     # of the file as sent: the import signature's `index:` part
    artifacts: list = field(default_factory=list)   # ScanArtifact, one per artifact version
    empty: int = 0                                  # artifacts whose list holds no code
    differing: list = field(default_factory=list)   # artifact versions listed twice with other files; left out
    refused: bool = False                           # K3: more than half list no code; the file is set aside

    @property
    def stored(self) -> list:
        """What an import keeps: nothing when the file was set aside."""
        return [] if self.refused else self.artifacts

    def warnings(self) -> list:
        """The API response's `warnings` for this file: what of it the content check will not read, and why."""
        out = []
        if self.refused:
            out.append(f'content_index is not used: {self.empty} of {len(self.artifacts)} artifacts list no code '
                       f'files, which looks like the wrong directory was indexed. The report is imported without it.')
        elif not self.artifacts and not self.differing:
            out.append('content_index lists no artifacts; nothing of it is kept.')
        if self.differing:
            named = ', '.join(f'{e}:{p}@{v}' for e, p, v in self.differing[:NAMED_IN_WARNING])
            more = len(self.differing) - NAMED_IN_WARNING
            out.append(f'content_index lists {len(self.differing)} artifact version(s) twice with different files '
                       f'({named}{f", and {more} more" if more > 0 else ""}); neither copy is used.')
        return out


def package_key(ecosystem, package) -> str:
    """How a package is looked up among the uploaded lists: PyPI names compare PEP 503-normalized, since a report, an
    advisory and a `RECORD` may spell one project differently; Maven coordinates and npm names as they are."""
    package = (package or '').strip()
    return re.sub(r'[-_.]+', '-', package).lower() if ecosystem == 'pypi' else package


def _digest_of(file_obj) -> str:
    file_obj.seek(0)
    digest = hashlib.sha256()
    for chunk in iter(lambda: file_obj.read(_CHUNK), b''):
        digest.update(chunk)
    file_obj.seek(0)
    return digest.hexdigest()


def _artifact(record, number):
    """(key, sha256, entries) of one line, or ContentIndexError naming the line and what is wrong with it."""
    where = f'content_index line {number}'
    if not isinstance(record, dict):
        raise ContentIndexError(f'{where} is not a JSON object.')
    ecosystem = record.get('ecosystem')
    ecosystem = ecosystem.strip().lower() if isinstance(ecosystem, str) else ecosystem
    if ecosystem not in ECOSYSTEMS:
        raise ContentIndexError(f"{where}: ecosystem must be one of {', '.join(ECOSYSTEMS)}, not {ecosystem!r}.")
    package = record.get('package')
    package = package.strip() if isinstance(package, str) else ''
    if not package or len(package) > MAX_PACKAGE_CHARS:
        raise ContentIndexError(f'{where}: package must be a name of 1 to {MAX_PACKAGE_CHARS} characters.')
    if ecosystem == 'maven' and not _MAVEN_PACKAGE.match(package):
        raise ContentIndexError(f'{where}: a maven package is group:artifact, not {package!r}.')
    version = record.get('version')
    version = version.strip() if isinstance(version, str) else ''
    if not version or len(version) > MAX_VERSION_CHARS:
        raise ContentIndexError(f'{where}: version must be 1 to {MAX_VERSION_CHARS} characters.')
    sha256 = record.get('sha256')
    if sha256 is not None:
        sha256 = sha256.strip().lower() if isinstance(sha256, str) else sha256
        if not isinstance(sha256, str) or not _SHA256.match(sha256):
            raise ContentIndexError(f'{where}: sha256 must be 64 hexadecimal characters, or left out.')
    entries = record.get('entries')
    if not isinstance(entries, list):
        raise ContentIndexError(f'{where}: entries must be a list of the archive\'s file names.')
    if len(entries) > MAX_ENTRIES:
        raise ContentIndexError(f'{where}: {len(entries)} entries, above the limit of {MAX_ENTRIES} per artifact.')
    if not all(isinstance(entry, str) and entry for entry in entries):
        raise ContentIndexError(f'{where}: every entry must be a non-empty file name.')
    return (ecosystem, package_key(ecosystem, package), version), sha256, entries


def read_content_index(file_obj) -> ScanContentIndex:
    """Read and check a `content_index` upload (JSON Lines, plain or gzipped). Raises ContentIndexError.

    The file is read line by line and each artifact's list is packed as soon as it is read, so memory holds the
    packed lists, never the whole file. A blank line is skipped; anything else that is not a valid artifact line
    refuses the file. An artifact version listed twice counts once when both lines list the same files, and is left
    out, and named in the warnings, when they do not.
    """
    from services.advisory_content_service import UPLOAD_NORMALIZERS, ArchiveRefused, pack_paths
    sha256 = _digest_of(file_obj)
    head = file_obj.read(2)
    file_obj.seek(0)
    if head == b'PK':
        raise ContentIndexError('content_index is a zip archive. Send JSON Lines, plain or gzipped; the content index '
                                'package (a zip) is loaded on Settings > Advisory instead.')
    stream = gzip.GzipFile(fileobj=file_obj, mode='rb') if head == b'\x1f\x8b' else file_obj
    found, seen, differing = {}, set(), []
    number = unpacked = 0
    try:
        while True:
            line = stream.readline(MAX_LINE_BYTES + 1)
            if not line:
                break
            number += 1
            unpacked += len(line)
            if unpacked > MAX_UNPACKED_BYTES:
                raise ContentIndexError(f'content_index is larger than {MAX_UNPACKED_BYTES} bytes unpacked.')
            if len(line) > MAX_LINE_BYTES:
                raise ContentIndexError(f'content_index line {number} is longer than {MAX_LINE_BYTES} bytes.')
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except ValueError:
                raise ContentIndexError(f'content_index line {number} is not JSON (JSON Lines: one object a line).')
            key, artifact_sha256, entries = _artifact(record, number)
            if key not in seen:
                seen.add(key)
                if len(seen) > MAX_ARTIFACTS:
                    raise ContentIndexError(f'content_index lists more than {MAX_ARTIFACTS} artifact versions.')
            elif key in differing:
                continue
            try:
                paths = UPLOAD_NORMALIZERS[key[0]](entries)
            except ArchiveRefused:
                raise ContentIndexError(f'content_index line {number} lists a file name with a control character '
                                        '(a newline included).')
            listed = hashlib.sha256('\n'.join(sorted(paths)).encode('utf-8')).hexdigest()
            if key in found:
                if found[key].digest != listed:
                    differing.append(key)
                    del found[key]
                continue
            found[key] = ScanArtifact(ecosystem=key[0], package=key[1], version=key[2], sha256=artifact_sha256,
                                      entry_count=len(paths), paths_gz=pack_paths(paths), digest=listed)
    except EOFError:
        raise ContentIndexError('content_index ends in the middle of its gzip data: the file was cut short.')
    except (OSError, zlib.error) as exc:
        raise ContentIndexError(f'content_index could not be unpacked: its gzip data is damaged ({exc}).')
    index = ScanContentIndex(sha256=sha256, artifacts=list(found.values()), differing=differing)
    index.empty = sum(1 for artifact in index.artifacts if not artifact.entry_count)
    # K3: "more than half" of what is listed; one empty list among two is not yet a wrong directory.
    index.refused = bool(index.artifacts) and index.empty * 2 > len(index.artifacts)
    return index


def store_scan_content(session, test_id, test_import_id, index) -> int:
    """Keep an upload's lists for its test, in the import's own transaction (plan, section 4: the post-import check
    finds them). Returns how many were kept; nothing when the file was set aside."""
    from sqlalchemy import insert
    from models.native import NativeScanArtifactContent
    rows = [{'test_id': test_id, 'test_import_id': test_import_id, 'ecosystem': artifact.ecosystem,
             'package': artifact.package, 'version': artifact.version, 'sha256': artifact.sha256,
             'entry_count': artifact.entry_count, 'paths_gz': artifact.paths_gz}
            for artifact in index.stored]
    if rows:
        session.execute(insert(NativeScanArtifactContent), rows)
    return len(rows)


def delete_scan_content(session, test_ids) -> int:
    """Delete the lists of `test_ids` in the caller's transaction: the oldest test first, REPLACE_BATCH_ROWS rows a
    statement, at most REPLACE_MAX_ROWS in all. Returns how many rows went.

    Each statement finds its rows by `test_id`, the leading column of the table's unique key, so it reads that index
    however large the table grows, and deletes them by primary key.
    """
    from sqlalchemy import delete, select
    from models.native import NativeScanArtifactContent
    table = NativeScanArtifactContent.__table__
    removed = 0
    for test_id in sorted(set(test_ids)):
        while removed < REPLACE_MAX_ROWS:
            size = min(REPLACE_BATCH_ROWS, REPLACE_MAX_ROWS - removed)
            batch = select(table.c.id).where(table.c.test_id == test_id).limit(size)
            gone = session.execute(delete(table).where(table.c.id.in_(batch))).rowcount
            removed += gone
            if gone < size:
                break
        if removed >= REPLACE_MAX_ROWS:
            break
    return removed


# -- reading them back for one finding ------------------------------------------------------------------------------

@dataclass
class ScanList:
    paths: set
    source: str                 # 'scan:<import id>', the evidence's name for it
    sha256: object


class ScanIndex:
    """The uploaded lists that may speak for one finding: those of its tests, newest first (`scan_index_for`)."""

    def __init__(self, session, test_ids):
        self.session = session
        self.test_ids = sorted(set(test_ids), reverse=True)
        self._found = {}

    def lookup(self, ecosystem, package, version):
        """The newest of these tests' lists for exactly this artifact version, or None."""
        from models.native import NativeScanArtifactContent
        from services.advisory_content_service import unpack_paths
        key = (ecosystem, package_key(ecosystem, package), (version or '').strip())
        if key not in self._found:
            row = (self.session.query(NativeScanArtifactContent)
                   .filter(NativeScanArtifactContent.test_id.in_(self.test_ids),
                           NativeScanArtifactContent.ecosystem == key[0],
                           NativeScanArtifactContent.package == key[1],
                           NativeScanArtifactContent.version == key[2])
                   .order_by(NativeScanArtifactContent.test_id.desc()).first())
            self._found[key] = None if row is None else ScanList(
                unpack_paths(row.paths_gz), f'scan:{row.test_import_id}', row.sha256)
        return self._found[key]


def scan_index_for(ctx, finding):
    """The uploaded lists that may speak for `finding` (K3 = A), or None.

    A finding stays on the test that created it while later imports of its stream report it again, each under a test
    of its own; the lists that came with any of them describe the build that finding was reported from. So: its own
    test, and every test whose import reported it (`n_finding_observation`, except an import that closed it, whose
    report did not contain it). No other test's list is read, whatever it holds. Once a later upload of the stream has
    replaced the earlier runs' lists (Q1 = A), a finding that upload reported reads its lists, and one only earlier
    runs reported reads none.

    One query per finding, none at all while no upload has carried a content index (`ctx.scan_content`).
    """
    from sqlalchemy import or_, select
    from models.native import NativeFindingObservation, NativeScanArtifactContent
    session = getattr(ctx, 'session', None)
    finding_id = getattr(finding, 'id', None)
    if session is None or finding_id is None:
        return None
    if ctx.scan_content is None:
        ctx.scan_content = session.query(NativeScanArtifactContent.id).first() is not None
    if not ctx.scan_content:
        return None
    reported = select(NativeFindingObservation.test_id).where(
        NativeFindingObservation.finding_id == finding_id, NativeFindingObservation.outcome != 'closed')
    scope = NativeScanArtifactContent.test_id.in_(reported)
    if getattr(finding, 'test_id', None) is not None:
        scope = or_(scope, NativeScanArtifactContent.test_id == finding.test_id)
    test_ids = [test_id for (test_id,) in session.query(NativeScanArtifactContent.test_id).filter(scope).distinct()]
    return ScanIndex(session, test_ids) if test_ids else None
