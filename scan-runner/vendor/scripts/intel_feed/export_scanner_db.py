"""INT-02 part 7: fill the OSV-Scanner part of the scanner database volume from a feed package (K16 = A).

    python -m scripts.intel_feed.export_scanner_db feed-1050.zip /mnt/scanner-db --pub feed.pub
    python -m scripts.intel_feed.export_scanner_db /work/feed/1050 /mnt/scanner-db --ecosystems npm,PyPI --pub feed.pub
    python -m scripts.intel_feed.export_scanner_db feed-1050.zip /mnt/scanner-db --delta feed-1057.zip --pub feed.pub
    python -m scripts.intel_feed.export_scanner_db feed-1050.zip /mnt/scanner-db --pub feed.pub --allow-older   # rollback
    python -m scripts.intel_feed.export_scanner_db feed-1050.zip /mnt/scanner-db --pub feed.pub --depcheck
    python -m scripts.intel_feed.export_scanner_db feed-1057.zip /mnt/scanner-db --pub feed.pub --depcheck --no-osv

The application cannot write the runner's volume (AIR-06: the scan Jobs mount the claim read-only, in another
namespace), so the installation fills it. The feed's `osv-scanner` section says how: its `layout` maps a path on the
volume, `osv/osv-scalibr/<Ecosystem>/all.zip`, to the package's own `osv/<Ecosystem>/all.zip` blob, which is OSV's dump
as published, so nothing is converted and nothing is copied twice into the package. The Jobs mount the claim's `osv/`
at `/db/osv` and point `OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY` at it (`services/k8s_scan_job_service.py`), and OSV-Scanner
reads `<dir>/osv-scalibr/<Ecosystem>/all.zip` (`scan-runner/runner.py` reads the same files for `db_version`).
The directory is `osv-scalibr`, not the `osv-scanner` of OSV-Scanner's documentation: the runner image's OSV-Scanner
2.6.0, run offline with no network, loads a database from the first and calls one in the second "not available"
(`common.OSV_SCANNER_DB_DIRECTORY`). `<volume>` is therefore the root of the claim, the directory that holds `osv/` and
`trivy/`. This tool writes nothing under `trivy/`: Trivy's databases are not in the feed (plan section 12, phase 2).

The package is a feed bundle (the zip the upload form takes) or a package directory (`manifest.json`,
`manifest.json.minisig` and `blobs/sha256/<hex>`, as `build.py` and `sign.py` leave it). A delta points at its
snapshot's dumps and does not carry them, so export from the snapshot's package, or from a delta bundled with
`bundle.py --with-refs`.

- Every file is checked before the volume is touched: its size and SHA-256 against the package's manifest, and that it
  is a zip. All files are copied into a staging directory on the volume first (`.feed-export-*`, at the claim's root,
  which no Job mounts), and only when every one has passed are they moved into place, each by an atomic rename. A bad
  blob, a missing one or a full disk therefore leaves the volume as it was, with no partial file, and the staging
  directory is removed on every exit. A rename that fails part way (a permission, say) leaves the files already moved
  whole and is reported.
- `--pub feed.pub` (a minisign public key file) is required (INT-02 open item 13): the manifest's signature is checked
  with that key, like `bundle.py --pub` and `sign.py verify`, before any file is read; it needs the `cryptography`
  package. Without `--pub` the tool refuses and writes nothing: the digests are checked against the package's own
  manifest, which catches damage but not a forged package, and a forged OSV database on the scanner volume would make
  every scan miss what the forger chose. `--unsigned-test-only` skips the check and is for tests only; it prints a
  warning. The tool does not read the application's `TRUSTED_KEYS` (it runs outside the application) and it does not
  download: the package is a local bundle or directory, so there is no URL mode and no licence key here.
- The exported file's modification time is the date of the dump it holds. OSV's own dumps carry no time on their members
  (month 0 in the zip), so the runner dates the database by this file (`scan-runner/runner.py`,
  `_osv_database_date`, which takes the newest file), and the scan readiness panel compares that date with the feed's.
  **Each dump is dated by its own ecosystem** when the snapshot gives one (`osv.ecosystems.<Eco>.as_of`, the newest
  advisory that dump holds), else by the package's `osv-scanner.as_of`; the date this tool reports for the volume
  (`as_of` in the summary, and per file under `written`) is the **oldest** of them, so one stale ecosystem next to a
  fresh one shows. A package whose own `as_of` is missing or not plausible (before 2000, or more than a day ahead), or a
  dump with such a date, is **refused**, because the files would otherwise carry the time they were written and report
  old data as fresh: `--allow-undated` writes it anyway and names itself in the summary's `overrides`.
- Two more refusals, each with a recovery flag that says what it overrides. A package or delta past its `not_after` (the
  application refuses it too) is refused unless `--allow-expired`. A package whose dump is dated **earlier** than the
  dump already on the volume at that path (compared with that file's modification time; the same date is a rerun) is
  refused unless `--allow-older`, so a stale or replayed signed package cannot roll the scanner back with exit 0. All
  three refusals come before anything is written.
- Files of the volume that the package does not name (another ecosystem, Trivy's databases) are left alone.
- After a successful export, an empty `<volume>/maven/` is made when nothing is at that path (INT-09-MVN-B): in feed mode
  a scan Job mounts the `maven` subPath read-only, and a pod whose subPath is missing does not start. A link, a
  directory with content or a file already there is left alone. `--no-maven-directory` skips it (the scanner data
  updater passes it).
- `--delta <package>` (INT-02 open item 12, option a) brings the volume up to the delta's day. The first argument is
  then the **snapshot** and `--delta` its newest cumulative delta: a delta carries no dumps, only the OSV records
  modified since its base. Both are verified with `--pub`, each against its own manifest, before anything else is
  read, and a delta whose `base_sequence` is not that snapshot's sequence is refused, as is a delta that lists, for any
  dump the snapshot lays out (not only the ecosystems it has records for), another digest than the snapshot's. For every
  ecosystem the delta has records for, the volume's `all.zip` becomes the snapshot's dump with the delta's records merged
  in: a record with the same id is replaced by the delta's, a record the delta marks `withdrawn` (OSV's field: a non-empty
  time) is left out, any other record is added. A delta record must carry the id its member is named for and, when it
  names ecosystems, the one it is merged into. Run it every day with the same snapshot and the day's delta: the result
  depends on those two files only, so a rerun gives the same dump. The merged file is written member by member (nothing
  is held whole) to a temporary file **in the staging directory** (on the same volume, so the rename stays atomic, and
  outside `osv/`, which the Jobs mount), flushed, fsynced and renamed over the old file, so a scan that is reading the
  old file keeps it and an error on the way leaves the old one; a run that is killed leaves the file where the next run
  reports it with the staging directories, and that run removes and reports any `*.tmp` an older version of this tool
  left under `osv/`. An ecosystem the delta has no record for is copied from the snapshot as before. A dump the delta
  touched is as new as the newer of its own date and the delta's (`osv.ecosystems.<Eco>.as_of` of the delta, else its
  `osv-scanner.as_of`), and the zip time of every record the delta wrote is that date. The merged file's SHA-256
  is in no signed manifest: it follows from the two signed packages and this deterministic merge, and the summary
  prints it.
- Limits on what is unpacked (the snapshot dump being merged and the delta; `MAX_ARCHIVE_MEMBERS`,
  `MAX_ARCHIVE_UNPACKED_BYTES`, `MAX_COMPRESSION_RATIO`): the member count and declared sizes are checked before any
  member is read, the bytes really read are counted against the same total, and the declared total against the
  archive's own size is the compression ratio. A plain byte-for-byte copy of a dump is not unpacked and has no such
  limit. Every staged and merged file is fsynced before its rename and its directory after, so a power cut after the
  exit leaves no half-written dump.

**Dependency-Check's data (INT-09 part 9, `--depcheck`).** The `nvd-datafeed`, `retirejs` and `dc-suppressions` sections
(and the `kev` blob a second time) are written to `<volume>/depcheck/feed/` under the names Dependency-Check's updater
is given as `file:` URLs (`--nvdDatafeed`, `--retireJsUrl`, `--hostedSuppressionsUrl`, `--kevURL`):
`nvdcve-2.0-<year>.json.gz`, `nvdcve-2.0-modified.json.gz`, their `.meta` files, `cache.properties`,
`jsrepository.json`, `publishedSuppressions.xml` and `known_exploited_vulnerabilities.json`. It is opt-in because it is
about 240 MB: a volume sized for OSV's dumps may not hold it. The same checks apply (size and SHA-256 against the
manifest, then a check of what each file is: a complete gzip stream, JSON, XML without a document type, NVD's `.meta`
lines, `cache.properties`' keys and times), everything is staged first, and `cache.properties` is moved last so a
reader never sees it name files that are not there yet. `--no-osv` skips the OSV part.

What the export checks about the Dependency-Check files (review of P9-1/P9-2, 2026-10-09, F1 to F9), all before the
first byte is written:

- `cache.properties` is checked against what it describes, not by its grammar: our prefix; `lastModifiedDate` and
  `lastModifiedDate.modified` equal to the section's `as_of`; exactly one `lastModifiedDate.<year>` per year of the
  section's `years`, equal to it and to that year's `.meta`, and no other year key; every date between 2002 and now
  plus a day. The years run from 2002 to the newest without a hole, and the newest is the data's own year or the year
  before. A file is read the way Java reads a properties file: only printable ASCII and line ends are allowed, so no
  character can split a line differently in Python and in Java. Each NVD `.json.gz` is checked against its `.meta`
  (packed size, unpacked size, SHA-256, line length, NVD 2.0 header). The suppressions file is read by expat with
  document types and entities refused (a UTF-16 file is refused, not parsed), and a rule that matches everything is
  refused; deeply nested JSON is a refusal.
- The volume keeps `depcheck/feed/feed-manifest.json`: the package's sequence, kind, the snapshot whose yearly files the
  volume holds (`snapshot_sequence`), the NVD `as_of`, and the SHA-256 of every file in the directory. It is written
  last, and the updater (`scan-runner/runner.py depcheck-update`) checks every file it reads against it.
- A delta is exported only over the snapshot it names (`base_sequence` = the volume's `snapshot_sequence`), and every
  file the delta leaves in place is hashed against the volume's manifest first: yearly files of another snapshot, or
  changed since the export, refuse it. A volume with no readable manifest takes a snapshot, not a delta.
- A package older than the one on the volume (a lower sequence, or an earlier NVD `as_of`) is refused, as the application
  refuses a package that is not newer. `--allow-older` exports it anyway (a rollback; recovery only) and the summary
  says so: it is the one flag for the OSV dumps and for this data, with one rule, a lower sequence or an earlier date
  is refused without it. The same sequence again is a rerun and is accepted. The expiry refusal (`--allow-expired`) and
  the signature check (`--pub`) apply as for the OSV dumps.
- `--depcheck` takes its data from the first package. With `--delta` it is refused: export the delta's
  Dependency-Check data on its own (`<delta> <volume> --depcheck --no-osv`), which writes it over the snapshot the
  volume's manifest names.
"""
import argparse
import errno
import gzip
import hashlib
import json
import os
import re
import shutil
import sys
import tempfile
import zipfile
import zlib
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

if __package__ in (None, ''):          # run as a file: python scripts/intel_feed/export_scanner_db.py
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts.intel_feed import common
from scripts.intel_feed.common import CHUNK, ProducerError, log

#: The layout on the volume (`common.OSV_SCANNER_DB_DIRECTORY`). The ecosystem's first character is a letter and the
#: rest letters, digits, `.`, `_` and `-`: no `..`, no separator, nothing that leaves the volume, whoever wrote the
#: manifest.
_LAYOUT = f'osv/{common.OSV_SCANNER_DB_DIRECTORY}/<Ecosystem>/all.zip'
#: `\A ... \Z` and `fullmatch`, never `^ ... $`: `$` also matches before a trailing newline, and a name that ends in one
#: is not the name of any file another reader will look for.
_TARGET = re.compile(rf'\Aosv/{re.escape(common.OSV_SCANNER_DB_DIRECTORY)}/(?P<ecosystem>[A-Za-z][A-Za-z0-9._-]*)/all\.zip\Z')
_SHA256 = re.compile(r'\A[0-9a-f]{64}\Z')
MAX_MANIFEST_BYTES = 1024 * 1024
MAX_SIGNATURE_BYTES = 16 * 1024
STAGING_PREFIX = '.feed-export-'
#: A delta record is read whole to see whether it is withdrawn; a bigger one is not an OSV record. The snapshot's
#: members are never read whole: they are copied COPY_CHUNK bytes at a time.
MAX_RECORD_BYTES = 32 * 1024 * 1024
COPY_CHUNK = CHUNK
#: What an archive this tool unpacks (the snapshot's dump being merged, and the delta) may hold, in the spirit of
#: `nvd_cve_service.FEED_MAX_DECOMPRESSED` / `FEED_MAX_LINES`. A signed producer is trusted, but a damaged or wrongly
#: built package must not fill the volume or run for hours: the member count and the sizes the zip declares are checked
#: before anything is read, the bytes really read are counted against the same total (the declared sizes are not
#: trusted), and the declared total against the archive's own size is the compression ratio. OSV's largest dump (npm)
#: holds a few hundred thousand records of a few kilobytes at a ratio of some tens.
MAX_ARCHIVE_MEMBERS = 2_000_000
MAX_ARCHIVE_UNPACKED_BYTES = 16 * 1024 ** 3
MAX_COMPRESSION_RATIO = 500
#: A member of an OSV dump: `<id>.json` at the root of the zip (ids like `GHSA-xxxx-xxxx-xxxx`, `RHSA-2020:1234`).
_RECORD_MEMBER = re.compile(r'\A[A-Za-z0-9][A-Za-z0-9._:+@=-]{0,250}\.json\Z')
_ZERO_DATE = (1980, 0, 0, 0, 0, 0)       # what OSV's own dumps carry on every member: no date
_READ_ERRORS = (OSError, EOFError, zipfile.BadZipFile, zlib.error)


# ---------------------------------------------------------------------------
# The package: a bundle zip, or a directory laid out as the HTTP feed is
# ---------------------------------------------------------------------------

class _ZipPackage:
    """A feed bundle: `manifest.json`, `manifest.json.minisig` and `blobs/sha256/<hex>` at the zip's root."""

    def __init__(self, path):
        try:
            self._zip = zipfile.ZipFile(path)
        except (zipfile.BadZipFile, OSError) as exc:
            raise ProducerError(f'{path} is not a feed bundle (a zip): {type(exc).__name__}') from None
        self._names = set(self._zip.namelist())

    def close(self):
        self._zip.close()

    def small(self, name, limit):
        """At most `limit` bytes of member `name`, or None when there is none."""
        if name not in self._names:
            return None
        try:
            with self._zip.open(name) as stream:
                data = stream.read(limit + 1)
        except _READ_ERRORS:
            raise ProducerError(f'{name} could not be read from the bundle') from None
        if len(data) > limit:
            raise ProducerError(f'{name} is over {limit} bytes: not a feed package')
        return data

    def has_blob(self, digest):
        return f'blobs/sha256/{digest}' in self._names

    def open_blob(self, digest):
        try:
            return self._zip.open(f'blobs/sha256/{digest}')
        except (KeyError, *_READ_ERRORS):
            return None


class _DirectoryPackage:
    """A package directory, as `build.py` and `sign.py` write it."""

    def __init__(self, root):
        self.root = Path(root)

    def close(self):
        pass

    def small(self, name, limit):
        path = self.root / name
        try:
            if not path.is_file():
                return None
            if path.stat().st_size > limit:
                raise ProducerError(f'{path} is over {limit} bytes: not a feed package')
            return path.read_bytes()
        except OSError as exc:
            raise ProducerError(f'cannot read {path}: {exc.strerror or type(exc).__name__}') from None

    def has_blob(self, digest):
        return (common.blob_directory(self.root) / digest).is_file()

    def open_blob(self, digest):
        try:
            return open(common.blob_directory(self.root) / digest, 'rb')
        except OSError:
            return None


def open_package(source):
    path = Path(source).expanduser()
    if path.is_dir():
        return _DirectoryPackage(path)
    if path.is_file():
        return _ZipPackage(path)
    raise ProducerError(f'{source} is neither a feed bundle (a zip) nor a package directory')


# ---------------------------------------------------------------------------
# The manifest, and what it says to write
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Target:
    path: str            # on the volume: osv/osv-scalibr/<Ecosystem>/all.zip
    ecosystem: str       # '' for a Dependency-Check file
    logical: str         # in the package: osv/<Ecosystem>/all.zip
    sha256: str
    size: int
    check: str = 'zip'   # what the staged file must be: zip, gzip, json, xml, meta or properties


def load_manifest(manifest_bytes):
    """The manifest's JSON, for what an export needs. Only a package of this feed and this format is read."""
    try:
        manifest = json.loads(manifest_bytes.decode('utf-8'))
    except (UnicodeDecodeError, ValueError):
        raise ProducerError('manifest.json is not JSON') from None
    if not isinstance(manifest, dict) or manifest.get('feed') != common.FEED_NAME:
        raise ProducerError(f'manifest.json is not a manifest of the {common.FEED_NAME} feed')
    if manifest.get('format_version') != common.FORMAT_VERSION or isinstance(manifest.get('format_version'), bool):
        raise ProducerError(f'the package has format version {manifest.get("format_version")!r}; this tool reads '
                            f'format {common.FORMAT_VERSION}: use the tool of the release the package belongs to')
    return manifest


def _osv_scanner_section(manifest):
    """The manifest's `osv-scanner` section, or None when there is none (or the manifest's sections are no object)."""
    sections = manifest.get('sections')
    section = sections.get('osv-scanner') if isinstance(sections, dict) else None
    return section if isinstance(section, dict) else None


def _file_entries(manifest):
    files = manifest.get('files')
    if not isinstance(files, list):
        raise ProducerError('the manifest has no files list')
    entries = {}
    for entry in files:
        if (not isinstance(entry, dict) or not isinstance(entry.get('path'), str)
                or not isinstance(entry.get('sha256'), str) or not _SHA256.fullmatch(entry['sha256'])
                or not isinstance(entry.get('size'), int) or isinstance(entry.get('size'), bool)
                or entry['size'] < 0):
            raise ProducerError('the manifest has a damaged files entry')
        entries[entry['path']] = entry
    return entries


def plan_targets(manifest, selected=None):
    """The files to write, from the `osv-scanner` section's layout, or ProducerError naming what is wrong.

    Every target path is held to AIR-06's shape, and every source to the manifest's own file list, before anything
    is read: the manifest may be an unverified one (no `--pub`), and a path that leaves the volume must not be
    followed."""
    section = _osv_scanner_section(manifest)
    layout = section.get('layout') if section is not None else None
    if not isinstance(layout, dict) or not layout:
        raise ProducerError('this package has no osv-scanner section: it lays out no OSV dump for the scanner '
                            'database volume, so there is nothing to export')
    entries = _file_entries(manifest)
    targets = []
    for target, logical in sorted(layout.items()):
        match = _TARGET.fullmatch(target) if isinstance(target, str) else None
        if match is None:
            raise ProducerError(f'the manifest lays a file out at {target!r}, which is not {_LAYOUT}; '
                                'nothing was written')
        entry = entries.get(logical) if isinstance(logical, str) else None
        if entry is None:
            raise ProducerError(f'the osv-scanner layout names {logical!r}, which the manifest does not list')
        targets.append(Target(path=target, ecosystem=match['ecosystem'], logical=logical, sha256=entry['sha256'],
                              size=entry['size']))
    if selected:
        available = {target.ecosystem.lower(): target.ecosystem for target in targets}
        wanted = {name.strip().lower() for name in selected if name.strip()}
        unknown = sorted(wanted - set(available))
        if unknown or not wanted:
            raise ProducerError(f'the package lays out no dump for {", ".join(unknown) or "the ecosystems named"}; '
                                f'it has {", ".join(sorted(available.values()))}')
        targets = [target for target in targets if target.ecosystem.lower() in wanted]
    return targets


def _check_carried(package, manifest, targets):
    """Every target's blob must be in the package; say which are not, and what to do about it."""
    missing = [target for target in targets if not package.has_blob(target.sha256)]
    if not missing:
        return
    names = ', '.join(target.ecosystem for target in missing)
    if manifest.get('kind') == 'delta':
        raise ProducerError(
            f'this delta does not carry the dumps of {names}: its osv-scanner layout points at snapshot '
            f'{manifest.get("base_sequence")}\'s files. Export from that snapshot\'s package, or from a delta '
            'bundled with bundle.py --with-refs; nothing was written')
    carried = sorted(target.ecosystem for target in targets if target not in missing)
    raise ProducerError(f'the package does not carry the dump of {names}'
                        + (f' (it carries {", ".join(carried)}); name those with --ecosystems' if carried else '')
                        + '; nothing was written')


# ---------------------------------------------------------------------------
# Dependency-Check's data (INT-09 part 9)
# ---------------------------------------------------------------------------

#: Where the files go on the volume, and what the updater (`scan-runner`, part 3) is given as `file:` URLs.
DEPCHECK_DIRECTORY = 'depcheck/feed'
FEED_PREFIX = 'nvdcve-2.0-'
KEV_FILE = 'known_exploited_vulnerabilities.json'
#: Matched with `fullmatch`, and with ASCII digits: `$` also matches before a trailing newline and `\d` matches Arabic-Indic
#: and other Unicode digits, so the old pattern wrote `nvdcve-2.0-2003.meta\n` to the volume (review F4).
_NVD_FILE = re.compile(rf'nvd-datafeed/{re.escape(FEED_PREFIX)}(?P<name>[0-9]{{4}}|modified)\.(?P<ext>json\.gz|meta)')
_NVD_CACHE = 'nvd-datafeed/cache.properties'
_DEPCHECK_SINGLE = {'retirejs': ('retirejs/jsrepository.json', 'jsrepository.json', 'json'),
                    'dc-suppressions': ('dc-suppressions/publishedSuppressions.xml', 'publishedSuppressions.xml', 'xml')}
_KEV_LOGICAL = 'kev/known_exploited_vulnerabilities.json'
#: What each kind of file may be at most, whatever the manifest says (real sizes, 2026-10-10: the largest NVD file is
#: 34.7 MB, jsrepository.json 0.6 MB, the suppressions 86 KB, KEV 1.8 MB), and how much a gzip may unpack to.
_MAX_BYTES = {'gzip': 1024 ** 3, 'json': 64 * 1024 ** 2, 'xml': 32 * 1024 ** 2, 'meta': 4096, 'properties': 64 * 1024}
_MAX_UNPACKED = 8 * 1024 ** 3
#: The producer's own line limit for Retire.js's repository and the suppressions file (`sources.MAX_LINE_BYTES`, which this tool
#: does not import): the export repeats it for those two. The KEV catalog has none (the producer sets none).
_MAX_LINE = 1024 * 1024
#: The file that says what the directory holds (`_plan_feed_state`); the updater reads it.
MANIFEST_FILE = 'feed-manifest.json'
MANIFEST_SCHEMA = 1
DEPCHECK_SECTIONS = ('nvd-datafeed', 'retirejs', 'dc-suppressions')


def _section(manifest, name):
    sections = manifest.get('sections')
    section = sections.get(name) if isinstance(sections, dict) else None
    return section if isinstance(section, dict) else None


def _section_paths(section, name):
    paths = section.get('files')
    if not isinstance(paths, list) or not paths or not all(isinstance(path, str) for path in paths):
        raise ProducerError(f'the {name} section does not list its files; nothing was written')
    if len(set(paths)) != len(paths):
        raise ProducerError(f'the {name} section lists a file twice; nothing was written')
    return paths


def has_depcheck_data(manifest) -> bool:
    return any(_section(manifest, name) is not None for name in DEPCHECK_SECTIONS)


def _refusal(error):
    """A `common` check's message, as an export refusal."""
    return ProducerError(f'{error}; nothing was written')


def section_times(nvd):
    """`(as_of, {year: datetime})` of an `nvd-datafeed` section, or ProducerError: every date is a time, the years run from
    2002 to the newest without a hole (Dependency-Check would never learn the CVEs of a missing year: review F3b), and the
    newest is the data's own year or the year before and not a year to come."""
    as_of = common.parse_timestamp(nvd.get('as_of'))
    if as_of is None:
        raise ProducerError('the nvd-datafeed section has no usable as_of; nothing was written')
    years = {}
    for year, value in nvd['years'].items():
        years[year] = common.parse_timestamp(value)
        if years[year] is None:
            raise ProducerError(f'the nvd-datafeed section gives no usable date for {year}; nothing was written')
    try:
        common.check_years(years, as_of, 'the nvd-datafeed section')
    except ProducerError as exc:
        raise _refusal(exc) from None
    if int(max(years)) > common.now_utc().year:
        raise ProducerError(f'the nvd-datafeed section lists the year {max(years)}, which has not begun; nothing was '
                            'written')
    return as_of, years


def plan_depcheck_targets(manifest, volume=None):
    """The files to write to `<volume>/depcheck/feed/`, or ProducerError naming what is wrong. Every logical path is held
    to the layout the format fixes (section 15) before anything is read, whoever wrote the manifest; a snapshot must be
    complete (every year its `years` lists, the `modified` pair and `cache.properties`); a delta must find its
    snapshot's yearly files on `volume`."""
    entries = _file_entries(manifest)
    targets = []

    def add(logical, name, check):
        entry = entries.get(logical)
        if entry is None:
            raise ProducerError(f'a Dependency-Check section names {logical!r}, which the manifest does not list; '
                                'nothing was written')
        if entry['size'] > _MAX_BYTES[check]:
            raise ProducerError(f'{logical} is {entry["size"]} bytes, more than a {check} file of this kind may be; '
                                'nothing was written')
        targets.append(Target(path=f'{DEPCHECK_DIRECTORY}/{name}', ecosystem='', logical=logical,
                              sha256=entry['sha256'], size=entry['size'], check=check))

    nvd = _section(manifest, 'nvd-datafeed')
    if nvd is not None:
        paths = _section_paths(nvd, 'nvd-datafeed')
        listed = set(paths)
        for logical in paths:
            if logical == _NVD_CACHE:
                add(logical, 'cache.properties', 'properties')
                continue
            match = _NVD_FILE.fullmatch(logical)
            if match is None:
                raise ProducerError(f'the nvd-datafeed section names {logical!r}, which is not a file of NVD\'s feed '
                                    f'({FEED_PREFIX}<year or modified>.json.gz or .meta, cache.properties); '
                                    'nothing was written')
            add(logical, logical.rsplit('/', 1)[1], 'gzip' if match['ext'] == 'json.gz' else 'meta')
        years = nvd.get('years')
        if not isinstance(years, dict) or not years or not all(
                isinstance(year, str) and common.YEAR.fullmatch(year) for year in years):
            raise ProducerError('the nvd-datafeed section lists no years; nothing was written')
        section_times(nvd)          # as_of and every year's date are times; the years have no hole
        needed = {_NVD_CACHE, f'nvd-datafeed/{FEED_PREFIX}modified.json.gz', f'nvd-datafeed/{FEED_PREFIX}modified.meta'}
        if not needed <= listed:
            raise ProducerError('the nvd-datafeed section lacks the modified file, its .meta or cache.properties; '
                                'nothing was written')
        yearly = {f'nvd-datafeed/{FEED_PREFIX}{year}.{ext}' for year in years for ext in ('json.gz', 'meta')}
        if manifest.get('kind') == 'delta':
            if yearly & listed:
                raise ProducerError('a delta\'s nvd-datafeed section carries a yearly file: it should hold the '
                                    'modified file only; nothing was written')
            if volume is not None:
                absent = sorted(year for year in years
                                if not (Path(volume) / DEPCHECK_DIRECTORY / f'{FEED_PREFIX}{year}.json.gz').is_file())
                if absent:
                    raise ProducerError(
                        f'this delta builds on snapshot {manifest.get("base_sequence")}, whose yearly NVD files are '
                        f'not on the volume ({", ".join(absent[:5])}{"..." if len(absent) > 5 else ""}): export that '
                        'snapshot\'s package first; nothing was written')
        elif not yearly <= listed:
            raise ProducerError('a snapshot\'s nvd-datafeed section lacks a yearly file or .meta it lists in years; '
                                'nothing was written')
    for name, (logical_path, file_name, check) in _DEPCHECK_SINGLE.items():
        section = _section(manifest, name)
        if section is not None:
            if _section_paths(section, name) != [logical_path]:
                raise ProducerError(f'the {name} section must name {logical_path} alone; nothing was written')
            add(logical_path, file_name, check)
    kev = _section(manifest, 'kev')
    if kev is not None and _section_paths(kev, 'kev') == [_KEV_LOGICAL]:
        add(_KEV_LOGICAL, KEV_FILE, 'json')
    elif targets:
        log('warning: the package has no kev section, so known_exploited_vulnerabilities.json is not written')
    if not any(target.logical != _KEV_LOGICAL for target in targets):
        raise ProducerError('this package has no Dependency-Check section (nvd-datafeed, retirejs or dc-suppressions): '
                            'there is nothing to export for --depcheck')
    # cache.properties last: a reader that finds it finds the files it names.
    return sorted(targets, key=lambda target: (target.logical == _NVD_CACHE, target.path))


def _check_unpacks(staged, what):
    total = 0
    try:
        with gzip.open(staged, 'rb') as stream:
            while True:
                chunk = stream.read(CHUNK)
                if not chunk:
                    break
                total += len(chunk)
                if total > _MAX_UNPACKED:
                    raise ProducerError(f'{what} unpacks to more than {_MAX_UNPACKED} bytes; nothing was written')
    except _READ_ERRORS:
        raise ProducerError(f'{what} is not a complete gzip file; nothing was written') from None


def _check_lines(data, what):
    for line in data.split(b'\n'):
        if len(line) > _MAX_LINE:
            raise ProducerError(f'{what} has a line over {_MAX_LINE} bytes: not the file it should be; nothing was '
                                'written')


def _check_content(target, staged):
    """What a staged Dependency-Check file must be, beyond its digest. ProducerError otherwise. The files that must agree
    with one another (`cache.properties`, the `.meta` files, the NVD files) are checked together afterwards
    (`_nvd_cross_check`), still before the first rename."""
    what = target.logical
    if target.check == 'gzip':
        _check_unpacks(staged, what)
        return
    data = Path(staged).read_bytes()
    try:
        if target.check == 'json':
            if what.startswith('retirejs/'):
                _check_lines(data, what)
            try:
                document = json.loads(data.decode('utf-8'))
            except (UnicodeDecodeError, ValueError):
                raise ProducerError(f'{what} is not JSON; nothing was written') from None
            except RecursionError:       # nested far past anything real: a refusal, not a traceback (review F6)
                raise ProducerError(f'{what} is nested too deeply to be the JSON it should be; nothing was '
                                    'written') from None
            if not isinstance(document, dict) or not document:
                raise ProducerError(f'{what} is not a JSON object with content; nothing was written')
        elif target.check == 'xml':
            _check_lines(data, what)
            common.check_suppressions(data, what)
        elif target.check == 'meta':
            common.parse_nvd_meta(data, what)
        elif target.check == 'properties':
            common.parse_cache_properties(data, what)
    except ProducerError as exc:
        if str(exc).endswith('nothing was written'):
            raise
        raise _refusal(exc) from None


def _nvd_cross_check(manifest, staged, volume, now):
    """The NVD files, their `.meta` files and `cache.properties` agree with one another and with the section, or
    ProducerError (review F1, F3, F7). `staged` is {file name: staged path}. A name that is not staged (a delta does not
    carry the yearly files) is read from the volume, where `_check_held_files` has already shown it is the file the volume's
    manifest names."""
    nvd = _section(manifest, 'nvd-datafeed')
    if nvd is None:
        return
    as_of, years = section_times(nvd)
    feed = Path(volume) / DEPCHECK_DIRECTORY
    metas = {}
    try:
        for key in [*sorted(years), 'modified']:
            gz_name, meta_name = f'{FEED_PREFIX}{key}.json.gz', f'{FEED_PREFIX}{key}.meta'
            meta_path = staged.get(meta_name) or feed / meta_name
            meta = common.parse_nvd_meta(meta_path.read_bytes(), meta_name)
            if not common.plausible_nvd_time(meta.moment, now):
                raise ProducerError(f'{meta_name} is dated {common.rfc3339(meta.moment)}: not a date of NVD data')
            metas[key] = meta.moment
            if gz_name in staged:
                common.check_nvd_file(staged[gz_name], meta, gz_name)
        common.check_cache_properties(staged[_NVD_CACHE.rpartition('/')[2]].read_bytes(), years=years, as_of=as_of,
                                      ceiling=now, metas=metas)
    except ProducerError as exc:
        raise _refusal(exc) from None
    except OSError as exc:
        raise ProducerError(f'cannot read a file to check it ({exc.strerror or type(exc).__name__}); nothing was '
                            'written') from None


# ---------------------------------------------------------------------------
# What the volume holds (review F1, F2): `depcheck/feed/feed-manifest.json`
# ---------------------------------------------------------------------------

def read_volume_state(volume):
    """`(state, problem)`: the volume's `feed-manifest.json` as a dict, or `(None, None)` when there is none, or
    `(None, reason)` when it cannot be read as one. A volume exported before the manifest existed has none."""
    path = Path(volume) / DEPCHECK_DIRECTORY / MANIFEST_FILE
    try:
        if not path.is_file():
            return None, None
        if path.stat().st_size > MAX_MANIFEST_BYTES:
            return None, f'{path} is over {MAX_MANIFEST_BYTES} bytes'
        state = json.loads(path.read_bytes().decode('utf-8'))
    except (OSError, UnicodeDecodeError, ValueError):
        return None, f'{path} cannot be read as JSON'
    files = state.get('files') if isinstance(state, dict) else None
    sequence, snapshot = (state.get('sequence'), state.get('snapshot_sequence')) if isinstance(state, dict) else (None, None)
    if (not isinstance(files, dict) or state.get('schema') != MANIFEST_SCHEMA
            or not isinstance(sequence, int) or isinstance(sequence, bool)
            or not (snapshot is None or (isinstance(snapshot, int) and not isinstance(snapshot, bool)))
            or not all(isinstance(name, str) and name == Path(name).name and isinstance(digest, str)
                       and _SHA256.fullmatch(digest) for name, digest in files.items())):
        return None, f'{path} is not a feed manifest of this tool'
    return state, None


def _plan_feed_state(manifest, targets, volume, held, problem, *, allow_older, overrides):
    """The `feed-manifest.json` to write with these targets, or ProducerError. Before anything is written it checks:

    - the package is not older than what the volume holds (F2): a lower sequence, or an earlier NVD `as_of`;
    - a delta names the snapshot the volume holds (F1) and every file it leaves in place is still the file the volume's
      manifest names (so the yearly files are the snapshot's, and unchanged since the export)."""
    sequence, kind = manifest.get('sequence'), manifest.get('kind')
    if not isinstance(sequence, int) or isinstance(sequence, bool):
        raise ProducerError('the manifest has no sequence number; nothing was written')
    nvd = _section(manifest, 'nvd-datafeed')
    as_of = common.parse_timestamp(nvd.get('as_of')) if nvd is not None else None
    names = {Path(target.path).name: target.sha256 for target in targets if target.ecosystem == ''}
    feed = Path(volume) / DEPCHECK_DIRECTORY
    if held is not None:
        older = []
        if sequence < held['sequence']:
            older.append(f'sequence {sequence}, the volume holds {held["sequence"]}')
        held_as_of = common.parse_timestamp(held.get('as_of'))
        if as_of is not None and held_as_of is not None and as_of < held_as_of:
            older.append(f'NVD data as of {common.rfc3339(as_of)}, the volume holds {common.rfc3339(held_as_of)}')
        if older:
            if not allow_older:
                raise ProducerError(f'the package is older than the Dependency-Check data already on the volume '
                                    f'({"; ".join(older)}): exporting it would put old data under the volume\'s '
                                    'manifest. --allow-older exports it anyway (a rollback; recovery only); nothing '
                                    'was written')
            log(f'warning: --allow-older: the package is older than the data on the volume ({"; ".join(older)})')
            if 'allow-older' not in overrides:
                overrides.append('allow-older')
    files, snapshot = {}, (sequence if nvd is not None else None)
    if kind == 'delta':
        base = manifest.get('base_sequence')
        if held is None:
            raise ProducerError(
                f'this delta builds on snapshot {base}, and the volume has no usable {MANIFEST_FILE} to show which '
                f'snapshot its yearly files belong to{f" ({problem})" if problem else ""}: export the snapshot\'s '
                'package first; nothing was written')
        if nvd is not None:
            if held['snapshot_sequence'] != base:
                raise ProducerError(
                    f'this delta builds on snapshot {base}, but the yearly NVD files on the volume are snapshot '
                    f'{held["snapshot_sequence"]}\'s ({MANIFEST_FILE}): Dependency-Check would load old files under '
                    f'newer dates. Export snapshot {base}\'s package first; nothing was written')
            snapshot = base
            absent = sorted(f'{FEED_PREFIX}{year}.{ext}' for year in nvd['years'] for ext in ('json.gz', 'meta')
                            if f'{FEED_PREFIX}{year}.{ext}' not in held['files'])
            if absent:
                raise ProducerError(f'the volume\'s {MANIFEST_FILE} does not list {", ".join(absent[:3])}'
                                    f'{"..." if len(absent) > 3 else ""}; export the snapshot again; nothing was '
                                    'written')
        else:
            snapshot = held['snapshot_sequence']
        files = dict(held['files'])
        changed = []
        for name, digest in sorted(held['files'].items()):
            if name in names:
                continue                 # this export replaces it
            log(f'checking {name} on the volume')
            try:
                actual = common.sha256_file(feed / name)[0]
            except OSError:
                actual = None
            if actual != digest:
                changed.append(name)
        if changed:
            raise ProducerError(
                f'{", ".join(changed[:3])}{"..." if len(changed) > 3 else ""} on the volume '
                f'{"is" if len(changed) == 1 else "are"} not what {MANIFEST_FILE} names: the files changed after '
                'the export. Export the snapshot again; nothing was written')
    files.update(names)
    as_of_text = common.rfc3339(as_of) if as_of is not None else (held or {}).get('as_of')
    return {'schema': MANIFEST_SCHEMA, 'sequence': sequence, 'kind': kind, 'snapshot_sequence': snapshot,
            'as_of': as_of_text, 'files': dict(sorted(files.items()))}


# ---------------------------------------------------------------------------
# Writing
# ---------------------------------------------------------------------------

def _stage(package, target, staging, index):
    """Copy one blob into the staging directory, reading at most its size + 1 bytes and checking size, digest and
    that it is a zip (a Dependency-Check file: what its `check` names, `_check_content`). Returns the staged path."""
    stream = package.open_blob(target.sha256)
    if stream is None:
        raise ProducerError(f'{target.logical} is not in the package; nothing was written')
    staged = staging / f'{index}.part'
    digest = hashlib.sha256()
    read = 0
    try:
        with stream, open(staged, 'wb') as out:
            while read <= target.size:
                chunk = stream.read(min(CHUNK, target.size + 1 - read))
                if not chunk:
                    break
                read += len(chunk)
                digest.update(chunk)
                out.write(chunk)
            out.flush()
            os.fsync(out.fileno())
    except _READ_ERRORS as exc:
        reason = getattr(exc, 'strerror', None) or type(exc).__name__          # "No space left on device"
        raise ProducerError(f'{target.logical} could not be read from the package or written to the volume '
                            f'({reason}); nothing was written') from None
    if read != target.size:
        raise ProducerError(f'{target.logical} is not the size the manifest gives; nothing was written')
    if digest.hexdigest() != target.sha256:
        raise ProducerError(f'{target.logical} does not match its digest in the manifest; nothing was written')
    if target.check == 'zip':
        if not zipfile.is_zipfile(staged):
            raise ProducerError(f'{target.logical} is not a zip archive; nothing was written')
    else:
        _check_content(target, staged)
    return staged


def _as_of(manifest):
    """The date of the dumps the package's layout points at, which is what a volume filled from this package alone
    holds. A snapshot's `osv-scanner.as_of` is that. A delta's is the date of the volume once its records are merged
    in (`--delta`); the dumps it points at are its base's, dated by `base_as_of` (a delta of an older producer has no
    such field, and its `as_of` is the base's)."""
    section = _osv_scanner_section(manifest)
    if section is None:
        return None
    if manifest.get('kind') == 'delta':
        base = common.parse_timestamp(section.get('base_as_of'))
        if base is not None:
            return base
    return common.parse_timestamp(section.get('as_of'))


#: The earliest `as_of` worth writing on a file, and how far ahead of now one may be (clock skew): anything else is
#: a bad date, and stamping it would make the database look fresh for ever (the scan readiness warning would never
#: fire) or ancient.
_EARLIEST_AS_OF = datetime(2000, 1, 1, tzinfo=timezone.utc)
_LATEST_AS_OF_AHEAD = timedelta(days=1)


def _plausible(moment):
    return moment is not None and _EARLIEST_AS_OF <= moment <= common.now_utc() + _LATEST_AS_OF_AHEAD


def _own_dates(manifest):
    """{ecosystem: the date of its own dump} from a snapshot's `osv` section (each entry's `as_of` is the newest advisory
    that dump holds). Only a snapshot's entries date the dumps: a delta's are the date of its records, and the dumps it
    points at are dated by `_as_of`."""
    if manifest.get('kind') != 'snapshot':
        return {}
    sections = manifest.get('sections')
    section = sections.get('osv') if isinstance(sections, dict) else None
    ecosystems = section.get('ecosystems') if isinstance(section, dict) else None
    if not isinstance(ecosystems, dict):
        return {}
    return {name: moment for name, entry in ecosystems.items() if isinstance(entry, dict)
            for moment in [common.parse_timestamp(entry.get('as_of'))] if moment is not None}


def dump_dates(manifest, targets, merge=None):
    """{ecosystem: datetime or None} for the dumps `targets` will put on the volume (I6).

    Each dump is dated by its own ecosystem when the snapshot gives one, else by the package's `as_of`; a dump with the
    delta's records merged in is as new as the newer of that and the delta's date for it. A package whose own `as_of`
    is missing or not a plausible date dates nothing (None for every dump): a stamp taken from the rest of its
    manifest would be a guess, and the caller decides whether to refuse (`--allow-undated` lets the files keep the
    time they were written)."""
    package = merge.as_of if merge is not None else _as_of(manifest)
    if not _plausible(package):
        return {target.ecosystem: None for target in targets}
    own, fallback = _own_dates(manifest), _as_of(manifest)
    dates = {}
    for target in targets:
        moment = own.get(target.ecosystem) or fallback
        if merge is not None and target.ecosystem in merge.files:
            newer = merge.dates.get(target.ecosystem)
            moment = max((value for value in (moment, newer) if value is not None), default=None)
        dates[target.ecosystem] = moment
    return dates


def _file_time(as_of):
    """The modification time (whole seconds, UTC) for a dump dated `as_of`, or None to leave the file as written."""
    return int(as_of.timestamp()) if _plausible(as_of) else None


def check_signature(package, manifest_bytes, public_key_text):
    """Verify the manifest's signature with the given public key file; returns the signing key's id."""
    signature = package.small(common.SIGNATURE_NAME, MAX_SIGNATURE_BYTES)
    if signature is None:
        raise ProducerError(f'the package has no {common.SIGNATURE_NAME} to check with --pub')
    try:
        from scripts.intel_feed import sign
    except ImportError:
        raise ProducerError('--pub needs the cryptography package (pip install cryptography)') from None
    return sign.key_id_hex(sign.verify_signature(manifest_bytes, signature, public_key_text).key_id)


# ---------------------------------------------------------------------------
# The delta: planning the merge, and merging one archive
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Merge:
    """What `--delta` adds: the delta's package, and per ecosystem the delta blob to merge into the snapshot's dump."""

    sequence: int
    as_of: datetime | None           # the newest date the two packages give: the package-level date of the merged volume
    files: dict                      # ecosystem -> Target (its `logical` is the delta's osv/<Eco>/modified-since-N.zip)
    dates: dict = field(default_factory=dict)       # ecosystem -> the delta's own date for its records (or None)


def plan_merge(snapshot_manifest, delta_manifest, targets) -> Merge:
    """Which delta files merge into which of `targets`, or ProducerError. The delta must be built on exactly this
    snapshot (its `base_sequence` is the snapshot's sequence, and where it lists the snapshot's dump its digest is
    the same one), and it must be a delta of a snapshot: a merge of anything else would put records of one history
    into the dumps of another."""
    if snapshot_manifest.get('kind') != 'snapshot':
        raise ProducerError(f'the package given with --delta as the base is a {snapshot_manifest.get("kind")}, not a '
                            'snapshot: give the snapshot the delta is built on; nothing was written')
    if delta_manifest.get('kind') != 'delta':
        raise ProducerError(f'the package given with --delta is a {delta_manifest.get("kind")}, not a delta; '
                            'nothing was written')
    base, sequence = delta_manifest.get('base_sequence'), delta_manifest.get('sequence')
    if (isinstance(base, bool) or not isinstance(base, int) or base != snapshot_manifest.get('sequence')):
        raise ProducerError(f'the delta (sequence {sequence}) is built on snapshot {base!r}, not on the snapshot given '
                            f'(sequence {snapshot_manifest.get("sequence")}): it was not made from these dumps; '
                            'nothing was written')
    if isinstance(sequence, bool) or not isinstance(sequence, int) or sequence <= base:
        raise ProducerError('the delta\'s sequence is not above its base\'s; nothing was written')
    delta_entries = _file_entries(delta_manifest)
    # Every dump the snapshot lays out, not only those the delta has records for (and whatever `--ecosystems` selects):
    # a snapshot of the same sequence with another dump of an untouched ecosystem would be written, dated by the delta.
    for held in plan_targets(snapshot_manifest):
        listed_base = delta_entries.get(held.logical)
        if listed_base is not None and listed_base['sha256'] != held.sha256:
            raise ProducerError(f'the delta lists a different {held.logical} than the snapshot given: it was not '
                                'made from these dumps; nothing was written')
    section = delta_manifest.get('sections', {}).get('osv') if isinstance(delta_manifest.get('sections'), dict) else None
    ecosystems = section.get('ecosystems') if isinstance(section, dict) else None
    if ecosystems is not None and (not isinstance(ecosystems, dict) or section.get('kind') != 'delta'):
        raise ProducerError('the delta\'s osv section is not a delta of records (kind "delta"): this tool merges '
                            'only that; nothing was written')
    files, dates, own = {}, [], {}
    scanner = _osv_scanner_section(delta_manifest)
    scanner_date = common.parse_timestamp(scanner.get('as_of')) if scanner is not None else None
    wanted = {target.ecosystem: target for target in targets}
    for ecosystem, entry in sorted((ecosystems or {}).items()):
        target = wanted.get(ecosystem)
        if target is None:
            log(f'the delta has records for {ecosystem}, which is not exported here; left out')
            continue
        listed = entry.get('files') if isinstance(entry, dict) else None
        if not isinstance(listed, list) or len(listed) != 1 or not isinstance(listed[0], str):
            raise ProducerError(f'the delta\'s osv/{ecosystem} entry does not name exactly one file; nothing was written')
        record_file = delta_entries.get(listed[0])
        if record_file is None:
            raise ProducerError(f'the delta\'s osv/{ecosystem} entry names {listed[0]!r}, which the manifest does not '
                                'list; nothing was written')
        files[ecosystem] = Target(path=target.path, ecosystem=ecosystem, logical=listed[0],
                                  sha256=record_file['sha256'], size=record_file['size'])
        own[ecosystem] = common.parse_timestamp(entry.get('as_of')) or scanner_date
        dates.append(own[ecosystem])
    dates.append(scanner_date)
    dates.append(_as_of(snapshot_manifest))
    as_of = max((moment for moment in dates if moment is not None), default=None)
    return Merge(sequence=sequence, as_of=as_of, files=files, dates=own)


def _is_withdrawn(record) -> bool:
    """OSV `withdrawn` is an RFC 3339 time; set (non-empty) means the publisher retracted the advisory
    (`services/vuln_intel_service._is_withdrawn` reads it the same way)."""
    return bool(str(record.get('withdrawn') or '').strip())


class _Budget:
    """The bytes an archive may still give when unpacked; counts what was really read, not what the zip declares."""

    def __init__(self, what):
        self.what = what
        self.left = MAX_ARCHIVE_UNPACKED_BYTES

    def spend(self, amount):
        self.left -= amount
        if self.left < 0:
            raise ProducerError(f'{self.what} unpacks to more than {MAX_ARCHIVE_UNPACKED_BYTES} bytes: not an OSV '
                                'dump; nothing was written')


def _check_archive_limits(archive, path, what):
    """Refuse an archive that holds too many members, declares too much, or is packed too tightly to be an OSV dump.
    Reads the central directory only."""
    infos = archive.infolist()
    if len(infos) > MAX_ARCHIVE_MEMBERS:
        raise ProducerError(f'{what} holds {len(infos)} members, over the limit of {MAX_ARCHIVE_MEMBERS}: not an OSV '
                            'dump; nothing was written')
    declared = sum(info.file_size for info in infos)
    if declared > MAX_ARCHIVE_UNPACKED_BYTES:
        raise ProducerError(f'{what} declares {declared} unpacked bytes, over the limit of '
                            f'{MAX_ARCHIVE_UNPACKED_BYTES}: not an OSV dump; nothing was written')
    try:
        packed = max(os.path.getsize(path), 1)
    except OSError:
        raise ProducerError(f'{what} could not be read; nothing was written') from None
    if declared / packed > MAX_COMPRESSION_RATIO:
        raise ProducerError(f'{what} is packed {declared // packed} to 1, over the limit of {MAX_COMPRESSION_RATIO} '
                            'to 1: not an OSV dump; nothing was written')


def _base_ecosystem(value):
    """OSV names a distribution's release after a colon (`Debian:12`); the feed's eight ecosystems have none."""
    return value.split(':', 1)[0] if isinstance(value, str) else None


def _check_record_identity(name, record, ecosystem):
    """A delta record is the OSV record its member is named for, and one of the ecosystem it is merged into: a record
    filed under another id would be added next to the one it was meant to replace, and one of another ecosystem would
    put foreign advisories into this ecosystem's dump. A record that names no ecosystem at all cannot disagree."""
    if record.get('id') != name[:-len('.json')]:
        raise ProducerError(f'{name} in the delta has the id {str(record.get("id"))[:80]!r}, not the id its member is '
                            'named for; nothing was written')
    affected = record.get('affected')
    if affected is None or affected == []:
        return
    if not isinstance(affected, list):
        raise ProducerError(f'{name} in the delta has an affected field that is not a list; nothing was written')
    named = {_base_ecosystem(item['package'].get('ecosystem')) for item in affected
             if isinstance(item, dict) and isinstance(item.get('package'), dict)}
    named.discard(None)
    if named and ecosystem not in named:
        raise ProducerError(f'{name} in the delta is a record of {", ".join(sorted(named))}, not of {ecosystem}, whose '
                            'dump it would be merged into; nothing was written')


def _read_delta_records(delta, ecosystem=None, budget=None):
    """{member name: withdrawn?} of an OSV delta zip. One record is held at a time, and each is read to see whether it
    is a JSON object with a withdrawal; a member that is not an OSV record file, a duplicate, an over-size or an
    unreadable one refuses the delta (a half-read delta would leave the dump partly updated). With `ecosystem`, a
    record must also carry the id of its member name and belong to that ecosystem (`_check_record_identity`)."""
    records = {}
    budget = budget or _Budget('the delta')
    for info in delta.infolist():
        if info.is_dir():
            continue
        name = info.filename
        if not _RECORD_MEMBER.fullmatch(name):
            raise ProducerError(f'the delta holds a member called {name[:80]!r}, which is not an OSV record file '
                                '(<id>.json at the root of the zip); nothing was written')
        if name in records:
            raise ProducerError(f'the delta holds {name} twice; nothing was written')
        if info.file_size > MAX_RECORD_BYTES:
            raise ProducerError(f'{name} in the delta is over {MAX_RECORD_BYTES} bytes: not an OSV record; '
                                'nothing was written')
        data = _read_record(delta, info)
        budget.spend(len(data))
        try:
            record = json.loads(data)
        except (ValueError, RecursionError):
            raise ProducerError(f'{name} in the delta is not JSON; nothing was written') from None
        if not isinstance(record, dict):
            raise ProducerError(f'{name} in the delta is not a JSON object; nothing was written')
        if ecosystem is not None:
            _check_record_identity(name, record, ecosystem)
        records[name] = _is_withdrawn(record)
    return records


def _read_record(delta, info) -> bytes:
    """One delta member, at most MAX_RECORD_BYTES (the size the zip declares is not trusted)."""
    try:
        with delta.open(info) as stream:
            data = stream.read(MAX_RECORD_BYTES + 1)
    except (*_READ_ERRORS, RuntimeError, NotImplementedError, zipfile.LargeZipFile):
        raise ProducerError(f'{info.filename} could not be read from the delta; nothing was written') from None
    if len(data) > MAX_RECORD_BYTES:
        raise ProducerError(f'{info.filename} in the delta is over {MAX_RECORD_BYTES} bytes: not an OSV record; '
                            'nothing was written')
    return data


def check_delta(delta_path, ecosystem):
    """Read a staged delta file the way the merge will, and refuse it unless it is a set of OSV records of
    `ecosystem` (limits, names, ids). Writes nothing; `_write` calls it before any merge starts."""
    try:
        with zipfile.ZipFile(delta_path) as delta:
            _check_archive_limits(delta, delta_path, f'the {ecosystem} delta')
            _read_delta_records(delta, ecosystem, _Budget(f'the {ecosystem} delta'))
    except ProducerError:
        raise
    except (*_READ_ERRORS, RuntimeError, NotImplementedError, KeyError, zipfile.LargeZipFile) as exc:
        reason = getattr(exc, 'strerror', None) or type(exc).__name__
        raise ProducerError(f'the {ecosystem} delta could not be read ({reason}); nothing was written') from None


def _zip_time(stamp):
    """The zip time (DOS time, two seconds) for the records the delta writes: the delta's date, rounded up to the next
    even second so it is never earlier than the file's own time (the readiness check compares to the second). No date:
    the zero date OSV's dumps carry."""
    if stamp is None:
        return _ZERO_DATE
    return datetime.fromtimestamp(stamp + stamp % 2, timezone.utc).timetuple()[:6]


def _copy_member(source_zip, info, out, budget=None):
    """Copy one member of the snapshot's dump into `out`, `COPY_CHUNK` bytes at a time, with its own zip time. The
    bytes really copied are counted in `budget`."""
    copy = zipfile.ZipInfo(info.filename, info.date_time)
    copy.compress_type = zipfile.ZIP_DEFLATED
    copy.external_attr = info.external_attr
    if info.is_dir():
        out.writestr(copy, b'')
        return
    # lets zipfile decide on zip64 before the data is known; a size the archive claims beyond the total cap is no hint
    copy.file_size = min(info.file_size, MAX_ARCHIVE_UNPACKED_BYTES)
    with source_zip.open(info) as source, out.open(copy, 'w') as target:
        while True:
            chunk = source.read(COPY_CHUNK)
            if not chunk:
                break
            if budget is not None:
                budget.spend(len(chunk))
            target.write(chunk)


def merge_archive(snapshot_path, delta_path, output_path, stamp=None) -> dict:
    """Write `output_path`: the snapshot's dump with the delta's records merged in; returns the counts. A record of
    the delta replaces the snapshot's with the same id, a withdrawn one removes it, the others are added (after the
    snapshot's own, in name order). The snapshot's members are streamed through, one chunk at a time; the delta's
    records are read one at a time. Raises ProducerError; the caller removes `output_path`."""
    counts = {'kept': 0, 'replaced': 0, 'added': 0, 'removed': 0}
    member_time = _zip_time(stamp)
    try:
        with zipfile.ZipFile(delta_path) as delta:
            _check_archive_limits(delta, delta_path, 'the delta')
            records = _read_delta_records(delta)
            with zipfile.ZipFile(snapshot_path) as snapshot, open(output_path, 'wb') as handle:
                _check_archive_limits(snapshot, snapshot_path, 'the snapshot dump')
                copied = _Budget('the snapshot dump')
                with zipfile.ZipFile(handle, 'w', zipfile.ZIP_DEFLATED, allowZip64=True) as out:
                    seen = set()
                    for info in snapshot.infolist():
                        withdrawn = records.get(info.filename)
                        if withdrawn is None:
                            _copy_member(snapshot, info, out, copied)
                            counts['kept'] += 1
                        elif info.filename not in seen:
                            seen.add(info.filename)
                            counts['removed' if withdrawn else 'replaced'] += 1
                    for name in sorted(records):
                        if records[name]:
                            continue
                        counts['added'] += name not in seen
                        record = zipfile.ZipInfo(name, member_time)
                        record.compress_type = zipfile.ZIP_DEFLATED
                        record.external_attr = 0o644 << 16
                        out.writestr(record, _read_record(delta, delta.getinfo(name)))
                handle.flush()
                os.fsync(handle.fileno())
    except ProducerError:
        raise
    except (*_READ_ERRORS, RuntimeError, NotImplementedError, KeyError, zipfile.LargeZipFile) as exc:
        reason = getattr(exc, 'strerror', None) or type(exc).__name__           # "No space left on device"
        raise ProducerError(f'the merge could not be written ({reason}); the volume was left as it was') from None
    return counts


def _sha256_of(path):
    digest = hashlib.sha256()
    with open(path, 'rb') as handle:
        for chunk in iter(lambda: handle.read(CHUNK), b''):
            digest.update(chunk)
    return digest.hexdigest()


def _missing_parents(directory, volume):
    """The directories from `volume` down to `directory` that do not exist yet, top first."""
    missing = []
    while directory != volume and not directory.exists() and volume in directory.parents:
        missing.append(directory)
        directory = directory.parent
    return missing[::-1]


# ---------------------------------------------------------------------------
# Export
# ---------------------------------------------------------------------------

def _open_checked(source, public_key, what='package', *, allow_expired=False, overrides=None):
    """(package, manifest, key id) of a package whose signature was checked with `public_key` (None: not checked; the
    caller has warned). A package past its `not_after` is refused (I2): the signed statement that it must no longer be
    used, which the application also honours; `allow_expired` exports it anyway, with a warning, and names itself in
    `overrides`. The package is closed again when anything fails."""
    package = open_package(source)
    try:
        manifest_bytes = package.small(common.MANIFEST_NAME, MAX_MANIFEST_BYTES)
        if manifest_bytes is None:
            raise ProducerError(f'the {what} has no {common.MANIFEST_NAME}')
        manifest = load_manifest(manifest_bytes)
        key_id = check_signature(package, manifest_bytes, public_key) if public_key is not None else None
        expires = common.parse_timestamp(manifest.get('not_after'))
        if expires is not None and expires < common.now_utc():
            if not allow_expired:
                raise ProducerError(f'the {what} expired on {common.rfc3339(expires)}: the application refuses it and '
                                    'its data is out of date. --allow-expired exports it anyway (recovery only); '
                                    'nothing was written')
            log(f'warning: --allow-expired: the {what} expired on {common.rfc3339(expires)}: the application would '
                'refuse it, and its data is out of date')
            if overrides is not None and 'allow-expired' not in overrides:
                overrides.append('allow-expired')
        return package, manifest, key_id
    except BaseException:
        package.close()
        raise


def _resolve_dates(manifest, targets, merge, *, allow_undated, overrides):
    """{ecosystem: file time in whole seconds, or None} (I1, I6). A dump with no usable date is refused, naming the
    flag that lets it through; with `--allow-undated` its file keeps the time it was written, which the scan then
    reads as the database's date."""
    dates = dump_dates(manifest, targets, merge)
    undated = sorted(ecosystem for ecosystem, moment in dates.items() if not _plausible(moment))
    if undated:
        if not allow_undated:
            raise ProducerError(
                f'the package gives no usable as_of for {", ".join(undated)} (missing, before '
                f'{_EARLIEST_AS_OF:%Y}, or more than a day ahead): the scan would read the dump as dated the day it '
                'was written and report old data as fresh. --allow-undated writes it anyway (recovery only); nothing '
                'was written')
        log(f'warning: --allow-undated: the package gives no usable as_of for {", ".join(undated)}, so those files keep '
            'the time they were written, which the scan will read as the database\'s date')
        if 'allow-undated' not in overrides:
            overrides.append('allow-undated')
    return {ecosystem: _file_time(moment) for ecosystem, moment in dates.items()}, dates


def _check_not_older(volume, targets, stamps, *, allow_older, overrides):
    """Refuse (I2) a package whose dump is dated before the one the volume already holds at that path: a stale or
    replayed signed package would roll the scanner back to older advisories with a clean exit. The volume's dump is
    dated by its file's time, which is what this tool and the runner use. The same date is not older (a rerun)."""
    older = []
    for target in targets:
        stamp = stamps.get(target.ecosystem)
        if stamp is None:
            continue
        try:
            held = int((volume / target.path).stat().st_mtime)
        except OSError:
            continue
        if stamp < held:
            older.append(f'{target.ecosystem} (package {datetime.fromtimestamp(stamp, timezone.utc):%Y-%m-%dT%H:%M:%SZ}, '
                         f'volume {datetime.fromtimestamp(held, timezone.utc):%Y-%m-%dT%H:%M:%SZ})')
    if not older:
        return
    if not allow_older:
        raise ProducerError(f'the package is older than the dump already on the volume for {", ".join(older)}: '
                            'exporting it would roll the scanner back to older advisories. --allow-older exports it '
                            'anyway (recovery only); nothing was written')
    log(f'warning: --allow-older: the package is older than the dump already on the volume for {", ".join(older)}')
    if 'allow-older' not in overrides:
        overrides.append('allow-older')


def export(source, volume, *, ecosystems=None, public_key=None, unsigned_test_only=False, delta=None,
           allow_undated=False, allow_expired=False, allow_older=False, depcheck=False, osv=True,
           maven_directory=True) -> dict:
    """Write the package's OSV dumps onto `volume` in AIR-06's layout; returns a summary. Raises ProducerError, and
    then the volume is as it was (see the module's docstring for the one exception, a rename that fails part way).
    The manifest's signature is checked with `public_key`; without one the export is refused, unless
    `unsigned_test_only` (tests only) says to go on without the check. With `delta` (a package: the snapshot's newest
    cumulative delta) the delta's OSV records are merged into the snapshot's dumps (see the module's docstring); its
    signature is checked with the same key, against its own manifest, before anything is read from either.

    Fail closed, each with a recovery flag that names what it overrides: an expired package (`allow_expired`), a dump
    with no usable date (`allow_undated`) and a package older than what the volume holds (`allow_older`, for the OSV
    dumps and for Dependency-Check's data alike).

    With `depcheck` (INT-09 part 9) Dependency-Check's data is written to `depcheck/feed/` too, and its
    `feed-manifest.json` last; a package without an `osv-scanner` section then exports that data alone, and `osv=False`
    skips the OSV dumps. A delta of that data is written only over the snapshot the volume's manifest names. It is
    refused together with `delta`: export the delta's Dependency-Check data on its own.

    `maven_directory` (INT-09-MVN-B): in feed mode a scan Job mounts the volume's `maven` subPath read-only, and a pod
    whose subPath is missing does not start. When nothing is at `<volume>/maven` yet, an empty directory is made there
    after a successful export (the scanner data updater replaces an empty one with its generation link and leaves any
    other thing alone). `False` is for the updater itself, which writes into a staging area and makes the link itself."""
    if not osv and not depcheck:
        raise ProducerError('nothing to export: the OSV dumps are skipped and Dependency-Check\'s data was not asked for')
    if depcheck and delta is not None:
        raise ProducerError('--depcheck cannot be combined with --delta: export the delta\'s Dependency-Check data on its '
                            'own (<delta> <volume> --depcheck --no-osv), then merge its OSV records with --delta; '
                            'nothing was written')
    if public_key is None and not unsigned_test_only:
        raise ProducerError('no public key: give the feed\'s public key file with --pub. The package\'s signature is '
                            'checked before anything is written, because a forged database on the scanner volume '
                            'would make every scan trust it (--unsigned-test-only exists for tests, not for use)')
    volume = Path(volume).expanduser()
    if not volume.is_dir():
        raise ProducerError(f'{volume} is not a directory: give the mounted scanner database volume (it is not '
                            'created here, so a wrong path cannot fill the wrong disk)')
    if not os.access(volume, os.W_OK):
        raise ProducerError(f'{volume} is not writable')
    if public_key is None:
        log('warning: --unsigned-test-only: the manifest\'s signature was NOT checked; the files were checked '
            'against the package\'s own manifest, which shows damage but not a forgery. Never use this on a '
            'real volume')
    package, delta_package, overrides = None, None, []
    try:
        package, manifest, key_id = _open_checked(source, public_key, allow_expired=allow_expired, overrides=overrides)
        merge, delta_key_id = None, None
        if delta is not None:
            delta_package, delta_manifest, delta_key_id = _open_checked(
                delta, public_key, 'delta', allow_expired=allow_expired, overrides=overrides)
        targets = []
        if osv and (_osv_scanner_section(manifest) is not None or not depcheck):
            targets = plan_targets(manifest, ecosystems.split(',') if isinstance(ecosystems, str) else ecosystems)
            if delta is not None:
                merge = plan_merge(manifest, delta_manifest, targets)
                _check_delta_carried(delta_package, merge)
            _check_carried(package, manifest, targets)
        elif osv:
            log('the package has no osv-scanner section: only Dependency-Check data is exported')
        stamps, dates = _resolve_dates(manifest, targets, merge, allow_undated=allow_undated, overrides=overrides)
        _check_not_older(volume, targets, stamps, allow_older=allow_older, overrides=overrides)
        cross_check = finishing = state = None
        if depcheck:
            depcheck_targets = plan_depcheck_targets(manifest, volume)
            missing = sorted(target.logical for target in depcheck_targets if not package.has_blob(target.sha256))
            if missing:
                raise ProducerError(f'the package does not carry {", ".join(missing[:5])}'
                                    f'{"..." if len(missing) > 5 else ""} (a bundle carries the Dependency-Check '
                                    f'files only when made with bundle.py --with-depcheck); nothing was written')
            held, problem = read_volume_state(volume)
            if held is None and problem:
                log(f'warning: {problem}; the volume\'s Dependency-Check data is treated as unknown')
            state = _plan_feed_state(manifest, depcheck_targets, volume, held, problem, allow_older=allow_older,
                                     overrides=overrides)
            targets = targets + depcheck_targets
            now = common.now_utc()
            cross_check = lambda staged: _nvd_cross_check(manifest, staged, volume, now)      # noqa: E731
            finishing = [(f'{DEPCHECK_DIRECTORY}/{MANIFEST_FILE}', common.canonical_json(state))]
        written = _write(package, volume, targets, stamps, merge=merge, delta_package=delta_package,
                         cross_check=cross_check, finishing=finishing)
    finally:
        if package is not None:
            package.close()
        if delta_package is not None:
            delta_package.close()
    maven_made = _ensure_maven_directory(volume) if maven_directory else None
    known = [moment for moment in dates.values() if moment is not None and _plausible(moment)]
    oldest = min(known) if known and len(known) == len(dates) else None
    for entry in written:
        ecosystem = entry.pop('ecosystem')
        if not ecosystem:
            continue                                 # a Dependency-Check file: dated by its own content, not here
        moment = dates.get(ecosystem)
        entry['as_of'] = common.rfc3339(moment, fraction=True) if moment and stamps.get(ecosystem) else None
    summary = {'package': str(source), 'sequence': manifest.get('sequence'), 'kind': manifest.get('kind'),
               'as_of': common.rfc3339(oldest, fraction=True) if oldest else None,
               'signature': f'verified (key {key_id})' if key_id else 'not checked',
               'volume': str(volume), 'written': written}
    if maven_made is not None:
        summary['maven_directory'] = maven_made
    if depcheck:
        nvd = _section(manifest, 'nvd-datafeed')
        summary['depcheck'] = {'directory': DEPCHECK_DIRECTORY,
                               'nvd_as_of': nvd.get('as_of') if nvd is not None else None,
                               'snapshot_sequence': state['snapshot_sequence']}
    if overrides:
        summary['overrides'] = sorted(overrides)
    if merge is not None:
        summary['delta'] = {'package': str(delta), 'sequence': merge.sequence,
                            'signature': f'verified (key {delta_key_id})' if delta_key_id else 'not checked'}
    return summary


MAVEN_DIRECTORY = 'maven'


def _ensure_maven_directory(volume):
    """Make `<volume>/maven` an empty directory when nothing is there, so a feed-mode scan Job's read-only `maven` subPath
    exists (INT-09-MVN-B). Anything already there (the updater's generation link, a directory with POMs, a file) is left
    as it is. Returns 'created', 'present', or 'not made' (a warning is logged: the volume was exported, only this
    directory could not be made, and the updater makes it on its first run)."""
    path = volume / MAVEN_DIRECTORY
    if os.path.lexists(path):
        return 'present'
    try:
        path.mkdir(mode=0o755)
        os.chmod(path, 0o755)
        _fsync_directory(volume)
    except OSError as exc:
        log(f'warning: could not make the empty {path} ({exc.strerror or type(exc).__name__}); a scan Job in feed mode '
            'needs it: make it, or run the scanner data updater once, before turning feed mode on')
        return 'not made'
    log(f'made the empty {path}: a feed-mode scan Job mounts it for Trivy\'s Maven repository; the scanner data updater '
        'fills it')
    return 'created'


def _check_delta_carried(delta_package, merge):
    missing = [target.logical for target in merge.files.values() if not delta_package.has_blob(target.sha256)]
    if missing:
        raise ProducerError(f'the delta does not carry {", ".join(missing)}; nothing was written')


def _fsync_file(path):
    with open(path, 'rb') as handle:
        os.fsync(handle.fileno())


def _fsync_directory(directory):
    """Make a rename or a new directory entry in `directory` durable. A filesystem that cannot sync a directory
    (EINVAL, ENOTSUP) is not an error: the rename is still atomic."""
    try:
        descriptor = os.open(directory, os.O_RDONLY)
    except OSError as exc:
        if exc.errno in (errno.EINVAL, errno.ENOTSUP, errno.EISDIR, errno.EACCES):
            return
        raise
    try:
        os.fsync(descriptor)
    except OSError as exc:
        if exc.errno not in (errno.EINVAL, errno.ENOTSUP):
            raise
    finally:
        os.close(descriptor)


def _remove_stale_temporaries(volume):
    """Delete the `*.tmp` files an earlier run that was killed left under `osv/` (before I3 the merge wrote its temporary
    file next to its destination, in the tree the Jobs mount), and return what was removed as `(relative path, bytes)`.
    The merge now writes in the staging directory, so nothing current lives under `osv/` with that suffix."""
    removed = []
    for directory, _, files in os.walk(volume / 'osv'):
        for name in sorted(files):
            if not name.endswith('.tmp'):
                continue
            path = Path(directory) / name
            try:
                size = path.lstat().st_size
                path.unlink()
            except OSError:
                log(f'warning: could not remove the leftover {path}; delete it when no export is running')
                continue
            removed.append((str(path.relative_to(volume)), size))
    return removed


def _write(package, volume, targets, stamps, merge=None, delta_package=None, *, cross_check=None, finishing=None):
    """Stage every target (and merge the delta's records), check them, then move each into place. `cross_check` gets
    the staged Dependency-Check files ({file name: staged path}) before the first rename; `finishing` is a list of
    `(path on the volume, bytes)` written after every target, the volume's `feed-manifest.json`."""
    try:
        leftovers = sorted(entry.name for entry in volume.iterdir() if entry.name.startswith(STAGING_PREFIX))
        removed = _remove_stale_temporaries(volume)
        staging = Path(tempfile.mkdtemp(prefix=STAGING_PREFIX, dir=volume))
    except OSError as exc:
        raise ProducerError(f'cannot write to {volume}: {exc.strerror or type(exc).__name__}') from None
    if removed:
        log(f'warning: removed {len(removed)} temporary file(s) of an earlier run that was killed from the tree the scan '
            f'Jobs mount: {", ".join(f"{path} ({size} bytes)" for path, size in removed)}')
    if leftovers:
        # A run that was killed (not stopped) cannot clean up. They may also be another run's, so none is deleted.
        log(f'warning: {volume} holds staging directories of an earlier run ({", ".join(leftovers)}); they take '
            'space and nothing reads them: delete them when no export is running')
    written, made, finished = [], [], False
    try:
        staged = []
        for index, target in enumerate(targets):
            log(f'checking {target.logical} ({target.size} bytes)')
            staged.append((target, _stage(package, target, staging, index)))
        deltas = {}
        for index, (ecosystem, target) in enumerate(sorted((merge.files if merge else {}).items())):
            log(f'checking {target.logical} ({target.size} bytes) of the delta')
            deltas[ecosystem] = _stage(delta_package, target, staging, f'delta-{index}')
            check_delta(deltas[ecosystem], ecosystem)
        if cross_check is not None:
            cross_check({Path(target.path).name: path for target, path in staged if target.ecosystem == ''})
        ready = []                                   # (target, file to move into place, counts of a merge)
        for target, path in staged:
            if target.ecosystem not in deltas:
                ready.append((target, path, None))
                continue
            # In the staging directory, on the volume (so the rename stays atomic) and outside `osv/`, which the Jobs
            # mount: a run that dies without a `finally` leaves it where the next run reports it with the staging
            # directories, not as a multi-gigabyte file inside the tree the scans read (I3).
            try:
                handle, temporary = tempfile.mkstemp(prefix=f'merge-{target.ecosystem}-', suffix='.tmp', dir=staging)
                os.close(handle)
            except OSError as exc:
                raise ProducerError(f'cannot write in {staging}: {exc.strerror or type(exc).__name__}; the '
                                    'volume was left as it was') from None
            log(f'merging the delta\'s {target.ecosystem} records into {target.logical}')
            counts = merge_archive(path, deltas[target.ecosystem], temporary, stamps.get(target.ecosystem))
            os.unlink(path)                          # the staged snapshot dump is not needed any more
            ready.append((target, Path(temporary), counts))
        for number, (relative, data) in enumerate(finishing or ()):
            path = staging / f'finish-{number}.part'
            try:
                with open(path, 'wb') as out:
                    out.write(data)
                    out.flush()
                    os.fsync(out.fileno())
            except OSError as exc:
                raise ProducerError(f'cannot write in {staging}: {exc.strerror or type(exc).__name__}; the volume was '
                                    'left as it was') from None
            ready.append((Target(path=relative, ecosystem='', logical=relative, sha256=hashlib.sha256(data).hexdigest(),
                                 size=len(data), check='manifest'), path, None))
        for target, path, counts in ready:
            final = volume / target.path
            stamp = stamps.get(target.ecosystem)
            try:
                for directory in _missing_parents(final.parent, volume):
                    directory.mkdir(mode=0o755)
                    made.append(directory)
                if stamp is not None:
                    try:
                        os.utime(path, (stamp, stamp))
                    except (OSError, OverflowError, ValueError):
                        log(f'warning: could not set the modification time of {final}; the scan will date the '
                            'database by the time it was written')
                os.chmod(path, 0o644)
                _fsync_file(path)                    # data and the time just set, before the rename makes it visible
                size, digest = (target.size, target.sha256) if counts is None else (path.stat().st_size,
                                                                                    _sha256_of(path))
                os.replace(path, final)
                _fsync_directory(final.parent)
            except OSError as exc:
                raise ProducerError(
                    f'cannot write {final}: {exc.strerror or type(exc).__name__}; {len(written)} of {len(ready)} '
                    'files were already moved into place, each whole') from None
            entry = {'path': target.path, 'bytes': size, 'sha256': digest, 'ecosystem': target.ecosystem}
            if counts is not None:
                entry['merged'] = counts
            written.append(entry)
            log(f'wrote {final}')
        try:
            for directory in {directory.parent for directory in made}:
                _fsync_directory(directory)          # the directories this run made are entries of their parents
        except OSError as exc:
            raise ProducerError(f'cannot sync {volume}: {exc.strerror or type(exc).__name__}; the files were moved '
                                'into place, each whole') from None
        finished = True
    finally:
        shutil.rmtree(staging, ignore_errors=True)
        if not finished:
            for directory in reversed(made):         # directories this run made and nothing now fills
                try:
                    directory.rmdir()
                except OSError:
                    pass
    return written


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------

def _parse_args(argv):
    parser = argparse.ArgumentParser(
        prog='export_scanner_db.py', allow_abbrev=False,
        description="Fill the OSV-Scanner part of the scanner database volume from a feed package.",
        epilog='<volume> is the root of the claim (MANUAL_SCAN_SCANNER_DB_VOLUME): the directory that holds osv/ and '
               'trivy/. The files are written to <volume>/' + _LAYOUT + '.')
    parser.add_argument('package', help='a feed bundle (zip), or a package directory with manifest.json and blobs/')
    parser.add_argument('volume', help='the mounted scanner database volume, an existing directory')
    parser.add_argument('--ecosystems', help='export only these ecosystems, comma separated (default: all the package '
                                             'lays out)')
    parser.add_argument('--pub', help='a minisign public key file: verify the manifest\'s signature first (required)')
    parser.add_argument('--delta', help='the snapshot\'s newest cumulative delta (a package, as the first argument): '
                                        'merge its OSV records into the snapshot\'s dumps, so the volume is as old as '
                                        'the delta, not the snapshot')
    parser.add_argument('--allow-undated', action='store_true',
                        help='recovery only: write a dump even though the package gives it no usable as_of (missing, '
                             'before 2000 or more than a day ahead); the file then keeps the time it was written, '
                             'which the scan reads as the database\'s date. Overrides the refusal of an undated '
                             'package')
    parser.add_argument('--allow-expired', action='store_true',
                        help='recovery only: export a package (or delta) whose not_after has passed. Overrides the '
                             'refusal of an expired package')
    parser.add_argument('--allow-older', action='store_true',
                        help='recovery only: replace a dump on the volume with a package whose as_of is earlier than '
                             'that dump\'s date, or with --depcheck Dependency-Check data with a package of a lower '
                             'sequence or an earlier NVD date (a rollback). Overrides the refusal of an older package')
    parser.add_argument('--unsigned-test-only', action='store_true',
                        help='for tests only: export without checking the signature (prints a warning)')
    parser.add_argument('--depcheck', action='store_true',
                        help=f'also write Dependency-Check\'s data (nvd-datafeed, retirejs, dc-suppressions and the KEV '
                             f'file) to <volume>/{DEPCHECK_DIRECTORY}/ (about 240 MB for a snapshot)')
    parser.add_argument('--no-osv', action='store_true', help='with --depcheck: do not write the OSV dumps')
    parser.add_argument('--no-maven-directory', action='store_true',
                        help='do not make the empty <volume>/maven directory a feed-mode scan Job mounts (the scanner '
                             'data updater passes this: it writes into a staging area and makes its own link)')
    args = parser.parse_args(argv)
    if args.no_osv and not args.depcheck:
        parser.error('--no-osv needs --depcheck: there would be nothing to export')
    if args.no_osv and args.ecosystems:
        parser.error('--ecosystems names OSV dumps and cannot be used with --no-osv')
    return args


def main(argv=None) -> int:
    args = _parse_args(argv)
    try:
        if args.pub and args.unsigned_test_only:
            raise ProducerError('--pub and --unsigned-test-only contradict each other: give one')
        public_key = None
        if args.pub:
            try:
                public_key = Path(args.pub).read_text(encoding='utf-8')
            except (OSError, UnicodeDecodeError) as exc:
                raise ProducerError(f'cannot read the public key file {args.pub}: {type(exc).__name__}') from None
        summary = export(args.package, args.volume, ecosystems=args.ecosystems, public_key=public_key,
                         unsigned_test_only=args.unsigned_test_only, delta=args.delta,
                         allow_undated=args.allow_undated, allow_expired=args.allow_expired,
                         allow_older=args.allow_older, depcheck=args.depcheck, osv=not args.no_osv,
                         maven_directory=not args.no_maven_directory)
    except ProducerError as exc:
        print(f'error: {exc}', file=sys.stderr)
        return 1
    print(json.dumps(summary, indent=1, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())
