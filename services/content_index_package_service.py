"""ADV-15 step (b): load the content index package, so the content check answers without internet.

The package is what the intel feed (INT-02) will carry in its `content-index/` section; until the feed client exists
(INT-03) an admin uploads it on Settings > Advisory. It is a zip:

    content-index/manifest.json                  optional: {"snapshot": "<id>"}
    content-index/versions/<ecosystem>.jsonl.gz  a line per package: {"package", "versions": [...], "as_of"}
    content-index/paths/<ecosystem>.jsonl.gz     a line per artifact version: {"package", "version", "sha256", "paths",
                                                 "resources"}

`<ecosystem>` is maven, pypi or npm; a member may also be plain `.jsonl`. Paths are already normalized the way
`n_artifact_content_index` stores them (`advisory_content_service.maven_paths` and the others). Maven packages are
`group:artifact`.

`resources` (optional boolean, Maven only; ADV-16 round three): for a jar with no `.class` entry, whether it carries
web resources, scripts or native libraries (`advisory_content_service.maven_carries_resources`). An empty Maven list
counts as "no code" only with `"resources": false`; `true` stores a `resources` row (no list), and without the field
the empty list is stored as it is and the content check does not take it as "no code". Ignored next to a list with
paths, and for PyPI and npm (their lists already hold native modules).

`pom_kind` (optional string, Maven only; INT-09 part 4): for a coordinate with no jar, what its POM is, so the content
check answers offline what it would otherwise read from the registry (`advisory_content_service._maven_pom_check`).
One of `distribution` (a pure distribution POM whose `.zip` or `.tar.gz` the producer saw published: stored as
`aggregate`, "no code, decided from the advisory's other packages"), or `parent`, `bom`, `alias`, `relocation`,
`other` (stored `not_found` with the kind in its note, which the evidence repeats). It goes with an empty `paths`: next
to a list with paths it is ignored, and with `"resources"` it rejects the line (a jar and no jar). A package without the
field is read exactly as before, and an unknown value rejects the line. A stored `ok` or `resources` row (a jar was
read) is never replaced by a no-jar line: it counts as a conflict. A `not_found` row that carries a POM kind the
application read itself (a source other than `feed:`; `recorded_pom_kind`) is never replaced by a `pom_kind` line
either: another kind counts as a conflict, the same kind as unchanged (INT-09 review F5).

What a line does:
- a version list replaces the stored one for that package (`n_package_versions`);
- a path list fills `n_artifact_content_index` where it has no row, or only a failed read (`not_found`, `error`,
  `too_large`): a published version does not change, so a failure is only a missing answer. A row in one of the
  permanent statuses (`advisory_content_service.PERMANENT_STATUSES`) is kept:
  - `ok`: when its paths differ from the package's, the line counts as a conflict and nothing is written;
  - `aggregate` (a distribution POM, no jar) and `resources` (a jar with no class but web resources, scripts or native
    libraries; ADV-16): they hold no list. The package's empty list says the same thing (`paths_unchanged`); a list
    with paths contradicts them and counts as a conflict, and nothing is written. Replacing them with an empty `ok`
    list would turn "not proof of no code" into "no code".
  - an empty Maven `ok` row nobody checked for resources (`advisory_content_service.empty_list_is_no_code` is false)
    is the exception: a line that says `resources` replaces it, since that is what the row was missing.

A malformed line is skipped and counted. A package that is not one (not a zip, no content-index members, a member
too large unpacked) is refused before anything is written. A member that breaks off while it is read (a truncated
gzip, a line past the limit) stops the load: its uncommitted batch is rolled back, and the batches already committed
stay, since each line is a fact on its own; loading the package again finishes it.
"""
import gzip
import json
import logging
import re
import zipfile
import zlib
from datetime import datetime, timedelta, timezone

from utils.errors import AdminInputError, N_

logger = logging.getLogger(__name__)

ECOSYSTEMS = ('maven', 'pypi', 'npm')
#: INT-09 part 3: the intel feed's `package-versions` section carries these (NuGet too); the content index package
#: itself stays at `ECOSYSTEMS`.
VERSION_ECOSYSTEMS = ('npm', 'pypi', 'maven', 'nuget')
_MEMBER = re.compile(r'(?:^|/)content-index/(versions|paths)/(maven|pypi|npm)\.jsonl(\.gz)?$')
_SHA256 = re.compile(r'^[0-9a-f]{64}$')
_CONTROL_CHARS_RE = re.compile(r'[\x00-\x1f\x7f]')
#: Limits of the package itself. Constants, not settings: nobody tunes them (the largest artifact ADV-13 met has
#: 14,359 paths, about 1.3 MB of text on one line).
MAX_MEMBER_BYTES = 4 * 1024 ** 3          # uncompressed, per member (a zip bomb stops here)
MAX_LINE_BYTES = 32 * 1024 ** 2
MAX_PATHS = 200_000
MAX_VERSIONS = 20_000
#: The feed's `package-versions` file: a line cap and an unpacked size cap, as the NVD and release-digest readers have
#: (`nvd_cve_service.FEED_MAX_LINES` / `FEED_MAX_DECOMPRESSED`). The largest ecosystem list is npm's, about 3 million
#: packages; the unpacked cap leaves room for it and stops a gzip bomb of small lines.
VERSIONS_MAX_LINES = 5_000_000
VERSIONS_MAX_DECOMPRESSED = 4 * 1024 ** 3
#: An `as_of` further ahead of the clock than this is a bad line (clock skew between producer and installation is
#: minutes, not days).
AS_OF_FUTURE_TOLERANCE = timedelta(days=1)
#: What one odd line can raise besides a plain bad value: a year-1 time with an offset (OverflowError), a line nested
#: deeper than the parser's stack (RecursionError).
LINE_ERRORS = (ValueError, OverflowError, RecursionError)
BATCH = 500
REJECTIONS_KEPT = 20


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _as_of(value):
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace('Z', '+00:00'))
        return parsed.astimezone(timezone.utc).replace(tzinfo=None) if parsed.tzinfo else parsed
    except LINE_ERRORS:
        return None


def as_of_in_future(value) -> bool:
    """True when `value` (an `as_of` stamp) is more than `AS_OF_FUTURE_TOLERANCE` ahead of the clock. A future stamp
    would read as age 0 to the No-Fix freshness gate until the clock reached it. No stamp, or one that cannot be read,
    is not in the future (it is no stamp)."""
    stamp = _as_of(value)
    return stamp is not None and stamp > _now() + AS_OF_FUTURE_TOLERANCE


def _snapshot(archive, members, fallback):
    manifest = next((m for m in members if m.filename.endswith('content-index/manifest.json')), None)
    if manifest is not None and manifest.file_size <= 1024 * 1024:
        try:
            value = json.loads(archive.read(manifest)).get('snapshot')
            if isinstance(value, str) and value.strip():
                return value.strip()[:140]
        except (ValueError, AttributeError):
            pass
    return (fallback or 'upload')[:140]


def _lines(archive, member, gzipped):
    """(line number, text) of a member, read as a stream with a bounded line length."""
    raw = archive.open(member)
    stream = gzip.GzipFile(fileobj=raw) if gzipped else raw
    number = 0
    while True:
        line = stream.readline(MAX_LINE_BYTES + 1)
        if not line:
            return
        number += 1
        if len(line) > MAX_LINE_BYTES:
            raise AdminInputError(N_('Line %(line)s of %(member)s is longer than the limit.'), line=number,
                                  member=member.filename)
        yield number, line


def _package(ecosystem, value):
    if not isinstance(value, str) or not value.strip() or len(value) > 300:
        return None
    value = value.strip()
    if ecosystem == 'maven' and ':' not in value:
        return None
    return value


def valid_version_list(versions) -> bool:
    """A version list as both the content index package and the feed's `package-versions` section write it: a list of
    at most `MAX_VERSIONS` non-empty strings of at most 100 characters."""
    return (isinstance(versions, list) and len(versions) <= MAX_VERSIONS
            and all(isinstance(v, str) and 0 < len(v) <= 100 for v in versions))


def store_version_list(session, ecosystem, package, versions, *, source, as_of, existing=None):
    """Write one package's version list to `n_package_versions`, replacing the stored one; the row.

    The one writer for the two packages that carry such lists (the content index, the feed's `package-versions`).
    `existing` is the row the caller already read, when it did.
    """
    from models.native import NativePackageVersions
    row = existing
    if row is None:
        row = (session.query(NativePackageVersions).filter_by(ecosystem=ecosystem, package=package).first())
    if row is None:
        row = NativePackageVersions(ecosystem=ecosystem, package=package)
        session.add(row)
    row.versions, row.source, row.as_of, row.updated_at = versions, source, _as_of(as_of), _now()
    return row


def ingest_package_versions(session, file_obj, ecosystem, *, source, mode='feed', uploaded_by_id=None) -> dict:
    """INT-09 part 3: load one `package-versions/<ecosystem>.jsonl.gz` file of the intel feed (a gzipped, or plain,
    JSON-lines file; a line per package: `{"package", "versions": [...], "as_of"}`, the content index's own version
    line). Each line replaces that package's stored list, whichever package or snapshot wrote it before.

    A malformed line is skipped and counted, as in the content index package. A file that breaks off (a truncated gzip,
    a line past the limit) stops the load: its uncommitted batch is rolled back and `AdminInputError` is raised; the
    batches already committed stay, since each line is a fact on its own and the next day's file replaces them.
    Returns the counts.
    """
    from models.native import NativePackageVersions, NativeVulnIntelIngestLog
    from services.feed_version_source import canonical_name
    if ecosystem not in VERSION_ECOSYSTEMS:
        raise AdminInputError(N_('%(member)s is not a package version file of a known ecosystem.'),
                              member=str(ecosystem))
    head = file_obj.read(2)
    file_obj.seek(0)
    stream = gzip.GzipFile(fileobj=file_obj, mode='rb') if head == b'\x1f\x8b' else file_obj
    stats = {'source': source, 'versions': 0, 'rejected': 0, 'rejections': []}
    batch = {}

    def reject(number, reason):
        stats['rejected'] += 1
        if len(stats['rejections']) < REJECTIONS_KEPT:
            stats['rejections'].append(f'{ecosystem}:{number}: {reason}')

    def flush():
        if not batch:
            return
        rows = {row.package: row for row in session.query(NativePackageVersions)
                .filter(NativePackageVersions.ecosystem == ecosystem, NativePackageVersions.package.in_(list(batch)))}
        for package, (versions, as_of) in batch.items():
            store_version_list(session, ecosystem, package, versions, source=source, as_of=as_of,
                               existing=rows.get(package))
        session.commit()
        batch.clear()

    number = 0
    unpacked = 0
    try:
        while True:
            line = stream.readline(MAX_LINE_BYTES + 1)
            if not line:
                break
            number += 1
            unpacked += len(line)
            if number > VERSIONS_MAX_LINES or unpacked > VERSIONS_MAX_DECOMPRESSED:
                raise AdminInputError(N_('%(member)s is larger than the limit when unpacked.'), member=str(ecosystem))
            if len(line) > MAX_LINE_BYTES:
                raise AdminInputError(N_('Line %(line)s of %(member)s is longer than the limit.'), line=number,
                                      member=str(ecosystem))
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except LINE_ERRORS:
                reject(number, 'not JSON')
                continue
            if not isinstance(record, dict):
                reject(number, 'not an object')
                continue
            # The name is stored canonical (PyPI by PEP 503, npm and NuGet lower case), the form the No-Fix check looks
            # a package up by, whatever spelling the producer wrote.
            package = canonical_name(ecosystem, record.get('package'))
            if package is None:
                reject(number, 'no valid package name')
                continue
            versions = record.get('versions')
            if not valid_version_list(versions):
                reject(number, 'versions is not a list of version strings')
                continue
            if as_of_in_future(record.get('as_of')):
                # A future stamp would read as age 0 to the No-Fix freshness gate until the clock reached it.
                reject(number, 'as_of is in the future')
                continue
            batch[package] = (versions, record.get('as_of'))
            stats['versions'] += 1
            if len(batch) >= BATCH:
                flush()
        flush()
    except AdminInputError:
        session.rollback()
        raise
    except (OSError, EOFError, zlib.error) as exc:
        session.rollback()
        raise AdminInputError(N_('%(member)s could not be read: %(error)s'), member=str(ecosystem),
                              error=type(exc).__name__)
    session.add(NativeVulnIntelIngestLog(source='package_versions', mode=mode, uploaded_by_id=uploaded_by_id,
                                         record_count=stats['versions']))
    session.commit()
    logger.info('[PACKAGE-VERSIONS] loaded %s %s: %s', source, ecosystem,
                {k: v for k, v in stats.items() if k != 'rejections'})
    return stats


def ingest_content_index(session, file_obj, *, filename=None, uploaded_by_id=None, mode='manual') -> dict:
    """Load a content index package. Returns the counts; raises AdminInputError for a package that is not one."""
    from models.native import NativeArtifactContentIndex, NativePackageVersions, NativeVulnIntelIngestLog
    from services.advisory_content_service import (AGGREGATE, FEED_NO_RESOURCES_NOTE, FEED_POM_KINDS,
                                                    FEED_RESOURCES_NOTE, PERMANENT_STATUSES, POM_KIND_NOTE, RESOURCES,
                                                    empty_list_is_no_code, feed_pom_row, pack_paths, recorded_pom_kind,
                                                    unpack_paths)

    try:
        archive = zipfile.ZipFile(file_obj)
    except (zipfile.BadZipFile, OSError):
        raise AdminInputError(N_('The file is not a zip archive; the content index comes as one.'))
    members = archive.infolist()
    wanted = [(m, _MEMBER.search(m.filename)) for m in members]
    wanted = [(m, match) for m, match in wanted if match]
    if not wanted:
        raise AdminInputError(N_('The zip holds no content-index/versions or content-index/paths files.'))
    for member, _ in wanted:
        if member.file_size > MAX_MEMBER_BYTES:
            raise AdminInputError(N_('%(member)s is larger than the limit when unpacked.'), member=member.filename)

    stem = (filename or '').rsplit('/', 1)[-1].rsplit('.', 1)[0]
    source = f'feed:{_snapshot(archive, members, stem)}'
    stats = {'source': source, 'versions': 0, 'paths_added': 0, 'paths_replaced': 0, 'paths_unchanged': 0,
             'paths_conflict': 0, 'rejected': 0, 'rejections': []}

    def reject(member, number, reason):
        stats['rejected'] += 1
        if len(stats['rejections']) < REJECTIONS_KEPT:
            stats['rejections'].append(f'{member.filename}:{number}: {reason}')

    # Version lists first: a path list is useful only once the check can choose the version to compare.
    wanted.sort(key=lambda pair: pair[1].group(1) != 'versions')
    pending = 0
    for member, match in wanted:
        kind, ecosystem, gzipped = match.group(1), match.group(2), bool(match.group(3))
        try:
            for number, line in _lines(archive, member, gzipped):
                if not line.strip():
                    continue
                try:
                    record = json.loads(line)
                except ValueError:
                    reject(member, number, 'not JSON')
                    continue
                if not isinstance(record, dict):
                    reject(member, number, 'not an object')
                    continue
                package = _package(ecosystem, record.get('package'))
                if package is None:
                    reject(member, number, 'no valid package name')
                    continue
                if kind == 'versions':
                    versions = record.get('versions')
                    if not valid_version_list(versions):
                        reject(member, number, 'versions is not a list of version strings')
                        continue
                    if as_of_in_future(record.get('as_of')):
                        reject(member, number, 'as_of is in the future')    # as the feed's section does (Q3)
                        continue
                    store_version_list(session, ecosystem, package, versions, source=source,
                                       as_of=record.get('as_of'))
                    stats['versions'] += 1
                else:
                    version, paths, sha256 = record.get('version'), record.get('paths'), record.get('sha256')
                    if not isinstance(version, str) or not version.strip() or len(version) > 100:
                        reject(member, number, 'no valid version')
                        continue
                    if (not isinstance(paths, list) or len(paths) > MAX_PATHS
                            or not all(isinstance(p, str) and p for p in paths)):
                        reject(member, number, 'paths is not a list of paths')
                        continue
                    if any(_CONTROL_CHARS_RE.search(p) for p in paths):
                        # The index stores a list as the paths joined by a newline (`pack_paths`).
                        reject(member, number, 'a path holds a control character')
                        continue
                    if sha256 is not None and not (isinstance(sha256, str) and _SHA256.match(sha256.lower())):
                        reject(member, number, 'sha256 is not a hex digest')
                        continue
                    resources = record.get('resources')
                    if resources is not None and not isinstance(resources, bool):
                        reject(member, number, 'resources is not a boolean')
                        continue
                    pom_kind = record.get('pom_kind')
                    if pom_kind is not None and pom_kind not in FEED_POM_KINDS:
                        reject(member, number, 'pom_kind is not a POM kind')
                        continue
                    paths = set(paths)
                    # INT-09 part 4: a Maven coordinate with no jar. Next to a list with paths, or for another
                    # ecosystem, the field says nothing; next to `resources` (a jar) it contradicts it.
                    says_pom = pom_kind if ecosystem == 'maven' and not paths else None
                    if says_pom and resources is not None:
                        reject(member, number, 'pom_kind and resources together')
                        continue
                    # ADV-16 round three: what the line says about a Maven jar with no class (None: nothing).
                    says_resources = resources if ecosystem == 'maven' and not paths else None
                    row = (session.query(NativeArtifactContentIndex)
                           .filter_by(ecosystem=ecosystem, artifact=package, version=version.strip()).first())
                    unchecked_empty = (row is not None and row.status == 'ok' and not row.entry_count
                                       and not empty_list_is_no_code(row.error))
                    # An `aggregate` row the first rule of ADV-16 wrote (no POM kind) is what a kind replaces.
                    unkinded_aggregate = (row is not None and row.status == AGGREGATE
                                          and POM_KIND_NOTE not in (row.error or ''))
                    # A POM kind the application read from the POM itself is a reading, not a failed read: a line
                    # does not override it (INT-09 review F5), or a BOM would become a neutral `aggregate` for good.
                    own_pom_kind = (recorded_pom_kind(row.error)
                                    if says_pom and row is not None and row.status == 'not_found'
                                    and not (row.source or '').startswith('feed:') else None)
                    if own_pom_kind:
                        if own_pom_kind == says_pom:
                            stats['paths_unchanged'] += 1
                        else:
                            stats['paths_conflict'] += 1
                            logger.warning('[CONTENT-INDEX] %s %s %s: the package says the POM is %s, the stored '
                                           'index read %s (%s); kept the stored one', ecosystem, package, version,
                                           says_pom, own_pom_kind, row.source)
                        continue
                    if row is not None and row.status in PERMANENT_STATUSES \
                            and not (unchecked_empty and says_resources is not None) \
                            and not (unkinded_aggregate and says_pom):
                        # `aggregate` and `resources` keep no list: only an empty one agrees with them (ADV-16).
                        stored = unpack_paths(row.paths_gz) if row.status == 'ok' else set()
                        # A line that says "no jar" never agrees with a jar the application read (`ok`, `resources`),
                        # nor with an `aggregate` row of another kind.
                        no_jar_disagrees = bool(says_pom) and (
                            row.status != AGGREGATE or says_pom != 'distribution')
                        if stored == paths and not no_jar_disagrees:
                            stats['paths_unchanged'] += 1
                            if sha256 and not row.sha256:
                                row.sha256 = sha256.lower()
                        else:
                            stats['paths_conflict'] += 1
                            logger.warning('[CONTENT-INDEX] %s %s %s: the package lists other paths than the stored '
                                           'index (%s); kept the stored one', ecosystem, package, version,
                                           row.source)
                        continue
                    if row is None:
                        row = NativeArtifactContentIndex(ecosystem=ecosystem, artifact=package,
                                                         version=version.strip())
                        session.add(row)
                        stats['paths_added'] += 1
                    else:
                        stats['paths_replaced'] += 1
                    row.source, row.fetched_at = source, _now()
                    row.sha256 = sha256.lower() if sha256 else None
                    if says_pom:
                        # No jar, and what the POM is: the row `_maven_pom_check` would write for it.
                        row.status, row.error = feed_pom_row(says_pom)
                        row.entry_count, row.paths_gz = None, None
                    elif says_resources:
                        # No class, but web resources, scripts or native libraries: what the jar's own reading
                        # writes (`fetch_maven_paths`), not "no code".
                        row.status, row.error = RESOURCES, FEED_RESOURCES_NOTE
                        row.entry_count, row.paths_gz = None, None
                    else:
                        row.status, row.entry_count, row.paths_gz = 'ok', len(paths), pack_paths(paths)
                        row.error = FEED_NO_RESOURCES_NOTE if says_resources is False else None
                pending += 1
                if pending >= BATCH:
                    session.commit()
                    pending = 0
        except AdminInputError:
            session.rollback()
            raise
        except (OSError, EOFError, zipfile.BadZipFile) as exc:
            session.rollback()
            raise AdminInputError(N_('%(member)s could not be read: %(error)s'), member=member.filename,
                                  error=type(exc).__name__)
    session.add(NativeVulnIntelIngestLog(source='content_index', mode=mode, uploaded_by_id=uploaded_by_id,
                                         record_count=stats['versions'] + stats['paths_added']
                                         + stats['paths_replaced']))
    session.commit()
    logger.info('[CONTENT-INDEX] loaded %s: %s', source, {k: v for k, v in stats.items() if k != 'rejections'})
    return stats


def content_index_status(session) -> dict:
    """What the Advisory tab shows about the local index: its sizes, which sources its path lists came from
    (`content_source_service.stored_counts`: the feed's snapshots and the registry profiles add up under their kind),
    and the last package loaded."""
    from sqlalchemy import func
    from models.native import NativeArtifactContentIndex, NativePackageVersions, NativeVulnIntelIngestLog
    from services.content_source_service import stored_counts
    last = (session.query(NativeVulnIntelIngestLog).filter_by(source='content_index')
            .order_by(NativeVulnIntelIngestLog.created_at.desc()).first())
    rows = (session.query(NativeArtifactContentIndex.source, func.count(NativeArtifactContentIndex.id))
            .filter(NativeArtifactContentIndex.status == 'ok')
            .group_by(NativeArtifactContentIndex.source).all())
    versions = session.query(func.count(NativePackageVersions.id)).scalar()
    return {'last': last, 'all_paths': sum(count for _source, count in rows), 'by_source': stored_counts(rows),
            'versions': versions or 0}
