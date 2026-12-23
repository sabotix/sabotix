"""services/advisory_content_service.py — ADV-13: does the flagged artifact carry the advisory package's code?

The name verdict (`advisory_verdict_service`) says whether the finding's package IS the one an advisory names. It
cannot tell whether the package CONTAINS it: `tomcat-embed-core` carries every class of `tomcat-catalina`, and the old
single-jar `netty` 3.7.0 carries Netty's HTTP code under another package name. This module answers from the
artifacts themselves (ADV-06 decision, 2026-09-29):

- the finding's artifact at its exact version, and the advisory package at a version inside the advisory's vulnerable
  range (`pick_advisory_version`), are indexed: Maven `.class` paths, PyPI module files, npm tarball paths;
- each advisory package's outcome is one of `no_code`, `disjoint`, `bundled`, `relocated_bundle`, `partial`,
  `aggregate` or `unavailable` (the research thresholds, `compare_*`; ADV-16: `aggregate`, a Maven coordinate that
  carries no code at all);
- the finding's result combines them (`combine`): `carries_code`, `partial`, `absent` or `undecided`.

npm is a narrower check than Maven and PyPI (ADV-27): only the finding's own tarball is read, and `absent` means "the
advisory package is not vendored under `node_modules/<package>/` inside it" (a bundled dependency). Code a bundler
inlined into another package's files (esbuild or rollup output) is not seen: no file list of the advisory's package is
compared, so such a copy looks `disjoint`. The note and the page say what was checked, not a file count.

Downloads go through the same registry routing as No-Fix (`RegistryCatalog`: a matching Maven/PyPI/npm profile, else
the public registry), only while `ADV_CONTENT_CHECK_ENABLED` is on. ADV-15: the public registry only while
`ADV_CONTENT_PUBLIC_DOWNLOAD_ENABLED` is on too; without it a package with no stored index and no profile stays
unanswered (`undecided`), and nothing closes on it. Only the path list is kept, gzipped, per artifact
version (`n_artifact_content_index`); the artifact itself never is. Closing anything on the result is not done here
(`ADV_CONTENT_AUTO_DISMISS_ENABLED`, step b).

ADV-15 step (c): a scan upload may carry the lists of the artifacts its build used (API v3 `content_index`,
`n_scan_artifact_content`). They come first, for the findings that scan reported only, and under the K3 rules
(`_side_paths`): a list that disagrees with the stored index answers nothing, and an empty one is not evidence.
"""
import bz2
import gzip
import io
import json
import logging
import lzma
import re
import tarfile
import zipfile
import zlib
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from functools import cmp_to_key
from urllib.parse import quote, urljoin, urlparse, urlsplit

import requests
from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import InvalidVersion, Version

logger = logging.getLogger(__name__)

# -- outcomes -------------------------------------------------------------------------------------------------------

NO_CODE = 'no_code'                    # the finding's artifact holds no code at all (starter, BOM, metadata jar)
DISJOINT = 'disjoint'                  # it holds none of the advisory package's code
BUNDLED = 'bundled'                    # it holds at least BUNDLED_MIN of the advisory package's code paths
RELOCATED_BUNDLE = 'relocated_bundle'  # at least RELOCATED_MIN of the class names, under another package
PARTIAL = 'partial'                    # some shared code, below both thresholds
UNAVAILABLE = 'unavailable'            # an artifact could not be read: no answer
# ADV-16: the advisory package is a Maven coordinate without code: a pure distribution POM, such as
# `org.apache.tomcat:tomcat` (its jar is 404, its POM says `packaging=pom` and has no modules, dependencies,
# dependencyManagement or relocation, and a .zip or .tar.gz of the same version exists; `_maven_pom_check`). Neutral
# next to other outcomes (`combine`). A parent, BOM, alias or relocation POM is not this: it stays `unavailable`.
AGGREGATE = 'aggregate'
# ADV-16: an index status, not an outcome. A Maven jar with no `.class` entry that carries web resources, scripts or
# native libraries (`META-INF/resources/webjars/`, `.js`, `.so`, `.dll`, `.dylib`, `.jnilib`): the index lists classes
# only, so it cannot tell whether that is the code an advisory means. On the finding's side it is `unavailable`, never
# `no_code`.
RESOURCES = 'resources'
UNSUPPORTED = 'unsupported'            # not a Maven/PyPI/npm pair we can compare

CARRIES_CODE = 'carries_code'
PARTIAL_RESULT = 'partial'
ABSENT = 'absent'
UNDECIDED = 'undecided'

#: The thresholds the ADV-06 research used, unchanged (internal review evidence).
BUNDLED_MIN = 0.5
RELOCATED_MIN = 0.3
RELOCATED_MIN_CLASSES = 10

SUPPORTED_ECOSYSTEMS = ('maven', 'pypi', 'npm')
#: A published version does not change, so an `ok` index is kept for good; anything else is tried again after this.
RETRY_AFTER = timedelta(days=7)
#: ADV-16: index statuses that, like `ok`, describe a published version for good and are never tried again.
PERMANENT_STATUSES = ('ok', AGGREGATE, RESOURCES)
#: ADV-16: a Maven `not_found` row records what the POM said in its `error`, after this. A row without it was written
#: before the POM was read (production's rows from before ADV-16) and is read once more, not after RETRY_AFTER.
POM_NOTE = '; pom '
#: ADV-16 round two: the POM's kind, in the `error` of a Maven row whose POM says `packaging=pom` (`pom=parent`). An
#: `aggregate` row without it was written by the first, broader rule (any `packaging=pom`) and is read once more.
POM_KIND_NOTE = '; pom='
#: The kinds of a `packaging=pom` POM (`pom_kind`). Only a `distribution` with its archive published is `aggregate`.
POM_DISTRIBUTION = 'distribution'
POM_KINDS = ('parent', 'bom', 'alias', 'relocation', 'other')
#: INT-09 part 4: the values of a content index line's optional `pom_kind` (Maven, a coordinate with no jar): the kinds
#: above, and `distribution` for a pure distribution POM whose `.zip` or `.tar.gz` the producer saw published (what
#: `_maven_pom_check` calls `aggregate`).
FEED_POM_KINDS = (POM_DISTRIBUTION,) + POM_KINDS
#: ADV-16 round two: the `error` of a Maven `ok` row with no class, once the jar was read for resources and native
#: libraries. An empty `ok` row without it (written before) is read once more, unless it came from a feed.
RESOURCES_CHECKED_NOTE = 'no .class entries; resources checked'
#: ADV-16 round three: the `error` of a Maven `ok` row with no class that a content index package (the feed) wrote
#: with `"resources": false`: its builder read the jar and found no web resources, scripts or native libraries either.
#: `"resources": true` writes a `resources` row with FEED_RESOURCES_NOTE. Without the field the feed's empty list says
#: nothing about them.
FEED_NO_RESOURCES_NOTE = 'no .class entries; feed: resources false'
FEED_RESOURCES_NOTE = 'no .class entries; feed: resources true'
#: ADV-16 round three: the evidence's `finding_holds` for a Maven artifact whose stored list is empty but whose jar
#: nobody read for web resources, scripts or native libraries (no RESOURCES_CHECKED_NOTE, no `"resources": false`).
NO_CLASS_UNCHECKED = 'no_class_unchecked'
#: ADV-16-F2: the advisory side of the same question. `advisory_holds` says why a chosen advisory version gave no list
#: to compare: `resources` (no class, but web resources, scripts or native libraries), `no_class_checked` (an empty
#: list of a Maven jar read for those, or of a PyPI package without modules such as a meta-package),
#: `no_class_unchecked` (an empty list nobody read for them), or the index row's own status (`not_found`, `error`,
#: `too_large`). It explains an `unavailable`; it never changes an outcome.
NO_CLASS_CHECKED = 'no_class_checked'
#: ADV-16-F2: the evidence's `reason` when no version of the advisory package could be chosen from a version list.
NO_VERSIONS = 'no_versions'
DEFAULT_MAX_ARTIFACT_MB = 100
DEFAULT_TIMEOUT = 30
_SAMPLE = 3

PUBLIC_MAVEN = 'https://repo1.maven.org/maven2'
PUBLIC_PYPI = 'https://pypi.org/pypi'
PUBLIC_NPM = 'https://registry.npmjs.org'


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


# -- indexing: an artifact's bytes -> its code paths ----------------------------------------------------------------

_MR_JAR_RE = re.compile(r'^META-INF/versions/\d+/')

#: ADV-15-F1 review (F-03): what an sdist may hold before the check stops reading it. Constants, nobody tunes them. A
#: tar header compresses about 350 to 1, so the compressed size cap alone leaves millions of members; past either number
#: the archive is not read ("nothing" with the reason), and the content index producer (not part of this repository)
#: reads sdists by the same function.
MAX_SDIST_MEMBERS = 2_000_000
MAX_SDIST_TAR_BYTES = 1024 ** 3
_CONTROL_CHARS_RE = re.compile(r'[\x00-\x1f\x7f]')


class ArchiveRefused(ValueError):
    """An archive the content check will not read; the message is the reason, a sentence for a note or a log."""


class UnsafeMemberName(ArchiveRefused):
    """A member name holds a control character (a newline included). An honest artifact has none, and the index stores
    a list as the paths joined by a newline, so such a name would come back as several paths (F-05)."""

    def __init__(self):
        super().__init__('member names with control characters')


class SdistTooLarge(ArchiveRefused):
    pass


def refuse_control_names(names):
    """Raise `UnsafeMemberName` when any of `names` holds a character below 0x20 or 0x7f."""
    for name in names:
        if _CONTROL_CHARS_RE.search(name):
            raise UnsafeMemberName()


def maven_paths(data: bytes) -> set:
    """`.class` paths of a jar; multi-release copies folded, module-info/package-info and META-INF left out."""
    with zipfile.ZipFile(io.BytesIO(data)) as jar:
        return maven_paths_from_names(jar.namelist())


_WEBJAR_PREFIX = 'META-INF/resources/webjars/'
#: A native library (`libnetty_transport_native_epoll_x86_64.so`, also a versioned `.so.1`), or a script.
_NATIVE_OR_SCRIPT_RE = re.compile(r'(\.js|\.so(\.\d+)*|\.dll|\.dylib|\.jnilib)$', re.IGNORECASE)


def maven_carries_resources(names) -> bool:
    """ADV-16: whether a jar's member names include files the class index cannot see: a webjar's resources, any
    JavaScript file or a native library (`.so`, `.dll`, `.dylib`, `.jnilib`: netty's transport-native jars)."""
    return any(not name.endswith('/') and (name.startswith(_WEBJAR_PREFIX) or _NATIVE_OR_SCRIPT_RE.search(name))
               for name in names)


def maven_paths_from_names(names) -> set:
    """`maven_paths` over a jar's member names (`unzip -Z1`): the one rule, for a download and a scan upload alike.
    Raises `UnsafeMemberName` for a name with a control character."""
    names = list(names)
    refuse_control_names(names)
    out = set()
    for name in names:
        if not name.endswith('.class'):
            continue
        name = _MR_JAR_RE.sub('', name)
        if name.startswith('META-INF/') or name.endswith(('module-info.class', 'package-info.class')):
            continue
        out.add(name)
    return out


def pypi_wheel_paths(data: bytes) -> set:
    """Module files of a wheel, relative to site-packages."""
    with zipfile.ZipFile(io.BytesIO(data)) as wheel:
        return pypi_paths_from_names(wheel.namelist())


def pypi_paths_from_names(names) -> set:
    """`pypi_wheel_paths` over file names relative to site-packages: a wheel's members, or the paths an installed
    package's `RECORD` lists. RECORD also names the files installed outside site-packages (`../../../bin/tool`);
    they are the wheel's `.data/` files, which a wheel's list leaves out, so they are left out here too.
    Raises `UnsafeMemberName` for a name with a control character."""
    names = list(names)
    refuse_control_names(names)
    return {n for n in names
            if n.endswith(('.py', '.pyi', '.so', '.pyd')) and '.dist-info/' not in n and '.data/' not in n
            and not n.startswith(('../', '/'))}


class _CappedStream:
    """The decompressed tar stream, counted: it fails when more than `limit` bytes are read from it."""

    def __init__(self, raw, limit):
        self.raw, self.limit, self.total = raw, limit, 0

    def read(self, size=-1):
        data = self.raw.read(size)
        self.total += len(data)
        if self.total > self.limit:
            raise SdistTooLarge(f'the sdist holds more than {MAX_SDIST_TAR_BYTES} bytes of tar data')
        return data


def _tar_stream(data: bytes):
    """The uncompressed byte stream of a tar, gzip, bzip2 or xz file (what `tarfile.open('r:*')` accepts)."""
    raw = io.BytesIO(data)
    if data[:2] == b'\x1f\x8b':
        return gzip.GzipFile(fileobj=raw)
    if data[:3] == b'BZh':
        return bz2.BZ2File(raw)
    if data[:6] == b'\xfd7zXZ\x00':
        return lzma.LZMAFile(raw)
    return raw


def _tar_member_names(data: bytes):
    """Member names of a tar archive, one at a time: members are not kept (`getnames()` keeps a `TarInfo` for each and
    a tar header compresses about 350 to 1), and the count and the decompressed size are capped (F-03). A damaged
    compressed stream is a `tarfile.ReadError`, as it is for `tarfile.open`."""
    stream = _CappedStream(_tar_stream(data), MAX_SDIST_TAR_BYTES)
    count = 0
    try:
        with tarfile.open(fileobj=stream, mode='r|') as archive:
            while True:
                member = archive.next()
                if member is None:
                    return
                count += 1
                if count > MAX_SDIST_MEMBERS:
                    raise SdistTooLarge(f'the sdist holds more than {MAX_SDIST_MEMBERS} members')
                archive.members = []
                yield member.name
    except (EOFError, OSError, zlib.error, lzma.LZMAError) as exc:
        raise tarfile.ReadError(f'unreadable compressed stream: {type(exc).__name__}') from None


def pypi_sdist_paths(data: bytes, filename: str) -> set:
    """Python files of an sdist, relative to the package root (a `src/` layout folded; tests and docs left out).
    Raises `ArchiveRefused` (`SdistTooLarge`: past `MAX_SDIST_MEMBERS` members or `MAX_SDIST_TAR_BYTES` of tar data;
    `UnsafeMemberName`) for an sdist the check will not read."""
    if filename.endswith('.zip'):
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            names = archive.namelist()
        if len(names) > MAX_SDIST_MEMBERS:
            raise SdistTooLarge(f'the sdist holds more than {MAX_SDIST_MEMBERS} members')
    else:
        names = _tar_member_names(data)
    out = set()
    for name in names:
        refuse_control_names((name,))
        parts = name.split('/')[1:]
        if parts and parts[0] == 'src':
            parts = parts[1:]
        if len(parts) < 2 or parts[0] in ('tests', 'test', 'docs', 'examples'):
            continue
        if name.endswith(('.py', '.pyi')):
            out.add('/'.join(parts))
    return out


def npm_paths(data: bytes) -> set:
    """Every path in an npm tarball."""
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        return set(archive.getnames())


def npm_paths_from_names(names) -> set:
    """`npm_paths` over an installed package's file names, as its tarball would list them: under `package/`.

    A scan upload sends the tarball's names (`package/index.js`); a name without that root is read as relative to the
    package's directory and gets it. `compare_npm` looks for `/node_modules/<name>/` inside the list, so a bundled
    dependency listed as `node_modules/<name>/...` must not lose the root in front of it.
    """
    names = list(names)
    refuse_control_names(names)
    out = set()
    for name in names:
        name = name[2:] if name.startswith('./') else name
        out.add(name if name.startswith('package/') else f'package/{name}')
    return out


#: How a scan upload's raw file names become the paths the index keeps, per ecosystem (ADV-15 step c).
UPLOAD_NORMALIZERS = {'maven': maven_paths_from_names, 'pypi': pypi_paths_from_names, 'npm': npm_paths_from_names}


def pack_paths(paths) -> bytes:
    """The stored form: the paths joined by a newline. A path that holds a control character (a newline included) is
    refused, not joined: it would come back as several paths (`UnsafeMemberName`)."""
    paths = list(paths)
    refuse_control_names(paths)
    return gzip.compress('\n'.join(sorted(paths)).encode('utf-8'))


def unpack_paths(blob) -> set:
    if not blob:
        return set()
    text = gzip.decompress(bytes(blob)).decode('utf-8')
    return set(text.split('\n')) if text else set()


# -- versions -------------------------------------------------------------------------------------------------------

_MAVEN_QUALIFIERS = {'alpha': 1, 'a': 1, 'beta': 2, 'b': 2, 'milestone': 3, 'm': 3, 'rc': 4, 'cr': 4,
                     'snapshot': 5, '': 6, 'final': 6, 'ga': 6, 'release': 6, 'sp': 7}


_RELEASE = (0, 0, 6)


def _maven_parts(version):
    parts = []
    for part in re.findall(r'\d+|[A-Za-z]+', version or ''):
        if part.isdigit():
            parts.append((1, int(part), 0))
        else:
            lowered = part.lower()
            parts.append((0, 0, _MAVEN_QUALIFIERS[lowered]) if lowered in _MAVEN_QUALIFIERS else (0, -1, 0))
    while parts and parts[-1] == _RELEASE:
        parts.pop()
    return parts


def _maven_compare(a, b):
    """Maven's ComparableVersion order, close enough for picking a version: numbers numerically, known qualifiers in
    their order, and a missing part read as a plain release. So 2.0-rc1 < 2.0 < 2.0-sp1 < 2.0.1, which comparing the
    part lists as they are (the research script's key) got wrong: it put 2.0 before 2.0-rc1."""
    pa, pb = _maven_parts(a), _maven_parts(b)
    width = max(len(pa), len(pb))
    pa += [_RELEASE] * (width - len(pa))
    pb += [_RELEASE] * (width - len(pb))
    return (pa > pb) - (pa < pb)


maven_key = cmp_to_key(_maven_compare)


def is_maven_prerelease(version) -> bool:
    """alpha, beta, milestone, rc or snapshot: anything Maven orders before the plain release."""
    return any(kind == 0 and rank == 0 and qualifier < _RELEASE[2]
               for kind, rank, qualifier in _maven_parts(version))


_RANGE_CLAUSE_RE = re.compile(r'(>=|<=|>|<|==|=)?\s*(.+)')


def maven_in_range(version, version_range) -> bool:
    """Whether `version` is inside a GHSA-style range (">= 2.12.0, < 2.25.4"). An empty range is everything."""
    key = maven_key(version)
    for clause in (version_range or '').split(','):
        match = _RANGE_CLAUSE_RE.match(clause.strip())
        if not match or not match.group(2):
            continue
        op, bound = (match.group(1) or '='), maven_key(match.group(2).strip())
        if ((op == '>=' and not key >= bound) or (op == '>' and not key > bound)
                or (op == '<=' and not key <= bound) or (op == '<' and not key < bound)
                or (op in ('=', '==') and not key == bound)):
            return False
    return True


def pep440_in_range(version, version_range) -> bool:
    if not (version_range or '').strip():
        return True
    try:
        return Version(version) in SpecifierSet(re.sub(r'\s+', '', version_range))
    except (InvalidVersion, InvalidSpecifier):
        return False


def _pep440_key(version):
    try:
        return (1, Version(version))
    except InvalidVersion:
        return (0, Version('0'))


def _version_rules(ecosystem):
    if ecosystem == 'maven':
        return maven_in_range, maven_key
    # npm's ranges in GHSA data use the same comparison operators; semver and PEP 440 order plain releases alike.
    return pep440_in_range, _pep440_key


def same_version_family(ecosystem, finding_package, advisory_package) -> bool:
    """Whether the finding's version number means the same thing for the advisory package.

    Maven modules of one project (Spring, Netty, Tomcat) are released together, so 4.1.132.Final of one is
    4.1.132.Final of another. One project can span nested groupIds: Tomcat publishes `tomcat-embed-core` under
    `org.apache.tomcat.embed` and `tomcat-catalina` under `org.apache.tomcat`, in lockstep. So a group counts as the
    same family when it equals the other or is its dotted prefix. Anywhere else, and for two different PyPI or npm
    packages, a shared number is a coincidence: `litellm-proxy-extras` 0.1.0 has nothing to do with `litellm` 0.1.0.
    """
    if ecosystem == 'maven' and ':' in (finding_package or '') and ':' in (advisory_package or ''):
        finding_group = finding_package.split(':', 1)[0]
        advisory_group = advisory_package.split(':', 1)[0]
        return (finding_group == advisory_group or finding_group.startswith(advisory_group + '.')
                or advisory_group.startswith(finding_group + '.'))
    return (finding_package or '').lower() == (advisory_package or '').lower()


#: ADV-16: the evidence's `advisory_version_basis` when the compared version is a stand-in, not a vulnerable one.
NEAREST_PUBLISHED = 'nearest_published'


def pick_advisory_version(ecosystem, finding_package, finding_version, advisory_package, available, ranges, *,
                          first_patched=None, nearest_published=False, with_basis=False):
    """The advisory package version to compare against, or None when no published version is vulnerable.

    In the finding's own version family: that same version when it is vulnerable, else the nearest vulnerable version
    below it, else above (the research rule). Anywhere else: the highest vulnerable version, the one nearest the
    range's upper bound (organizer, 2026-09-29), since a coinciding number picked litellm 0.1.0 for litellm-enterprise.

    ADV-16, `nearest_published=True` (the content check): when versions are published but none of them is inside any
    range (the registry deleted the vulnerable ones: litellm 1.40.x), a stand-in (`nearest_published_version`).
    `with_basis`: (version, basis), basis None for a version from the ranges and NEAREST_PUBLISHED for a stand-in.
    """
    chosen = _pick_in_ranges(ecosystem, finding_package, finding_version, advisory_package, available, ranges)
    basis = None
    if chosen is None and nearest_published:
        chosen = nearest_published_version(ecosystem, available, ranges, first_patched)
        basis = NEAREST_PUBLISHED if chosen else None
    return (chosen, basis) if with_basis else chosen


def _pick_in_ranges(ecosystem, finding_package, finding_version, advisory_package, available, ranges):
    in_range, key = _version_rules(ecosystem)
    ranges = [r for r in (ranges or []) if r is not None]
    vulnerable = [v for v in (available or []) if not ranges or any(in_range(v, r) for r in ranges)]
    if ecosystem == 'maven':
        # A published release when there is one: comparing a 4.0.0.Alpha1 says little about what 4.0.0 shipped.
        # (PEP 440 specifiers already leave pre-releases out.)
        releases = [v for v in vulnerable if not is_maven_prerelease(v)]
        vulnerable = releases or vulnerable
    if not vulnerable:
        return None
    if not same_version_family(ecosystem, finding_package, advisory_package):
        return max(vulnerable, key=key)
    if finding_version in vulnerable:
        return finding_version
    finding_key = key(finding_version)
    below = [v for v in vulnerable if key(v) <= finding_key]
    return max(below, key=key) if below else min(vulnerable, key=key)


def _strict_key(ecosystem, version):
    """A version's sort key, or None when it cannot be ordered (an invalid PEP 440 string)."""
    if ecosystem == 'maven':
        return maven_key(version) if re.search(r'\d', version or '') else None
    try:
        return Version(version)
    except InvalidVersion:
        return None


def _is_prerelease(ecosystem, version):
    if ecosystem == 'maven':
        return is_maven_prerelease(version)
    try:
        return Version(version).is_prerelease
    except InvalidVersion:
        return True


def _side_of_range(ecosystem, version, version_range):
    """'above' or 'below' when `version` is outside `version_range` past its upper or lower bound, else None."""
    key = _strict_key(ecosystem, version)
    side = None
    for clause in (version_range or '').split(','):
        match = _RANGE_CLAUSE_RE.match(clause.strip())
        if not match or not match.group(2):
            continue
        bound = _strict_key(ecosystem, match.group(2).strip())
        if key is None or bound is None:
            return None
        op = match.group(1) or '='
        if (op == '<' and key >= bound) or (op in ('<=', '=', '==') and key > bound):
            side = 'above'
        elif (op == '>' and key <= bound) or (op in ('>=', '=', '==') and key < bound):
            side = 'below'
    return side


def nearest_published_version(ecosystem, available, ranges, first_patched=None):
    """ADV-16: the published version that stands in for a vulnerable range none of whose versions is published.

    Only when the list is not empty and every published version is known to lie outside every range (one that
    cannot be compared means no stand-in: unknown is not permission). Then, in order: the advisory's first patched
    version when it is published; else the lowest published version above every range; else the highest one below
    every range. A release is preferred to a pre-release, as for the vulnerable version itself. None otherwise.

    Round two: the "none is in range" check runs over the whole published list, as the registry gave it. Filtering out
    the versions that cannot be ordered first would let a vulnerable one hide among them (`1.40.5-custom` is not a
    PEP 440 version, yet it may be the vulnerable build); any such version means no stand-in. The strict key only
    orders the candidates.
    """
    available = [v for v in (available or []) if v]
    ranges = [r for r in (ranges or []) if r]
    if not available or not ranges:
        return None
    if any(_strict_key(ecosystem, v) is None or version_in_ranges(ecosystem, v, ranges) is not False
           for v in available):
        return None

    def releases_first(versions):
        return [v for v in versions if not _is_prerelease(ecosystem, v)] or versions

    def key(version):
        return _strict_key(ecosystem, version)

    patched_keys = [key(p) for p in (first_patched or []) if p and key(p) is not None]
    patched = releases_first([v for v in available if any(key(v) == k for k in patched_keys)])
    if patched:
        return min(patched, key=key)
    above = releases_first([v for v in available
                            if all(_side_of_range(ecosystem, v, r) == 'above' for r in ranges)])
    if above:
        return min(above, key=key)
    below = releases_first([v for v in available
                            if all(_side_of_range(ecosystem, v, r) == 'below' for r in ranges)])
    return max(below, key=key) if below else None


# -- comparison -----------------------------------------------------------------------------------------------------

def compare_maven(finding_paths: set, advisory_paths: set) -> dict:
    if not finding_paths:
        return {'outcome': NO_CODE}
    shared = finding_paths & advisory_paths
    coverage = len(shared) / len(advisory_paths) if advisory_paths else 0.0
    advisory_names = {p.rsplit('/', 1)[-1] for p in advisory_paths}
    elsewhere = {p.rsplit('/', 1)[-1] for p in finding_paths - shared}
    relocated = (len(advisory_names & elsewhere) / len(advisory_names)
                 if len(advisory_names) >= RELOCATED_MIN_CLASSES else 0.0)
    if coverage >= BUNDLED_MIN:
        outcome = BUNDLED
    elif relocated >= RELOCATED_MIN:
        outcome = RELOCATED_BUNDLE
    elif not shared:
        outcome = DISJOINT
    else:
        outcome = PARTIAL
    return {'outcome': outcome, 'finding_entries': len(finding_paths), 'advisory_entries': len(advisory_paths),
            'shared': len(shared), 'coverage': round(coverage, 4), 'relocated': round(relocated, 4),
            'shared_sample': sorted(shared)[:_SAMPLE]}


def compare_pypi(finding_paths: set, advisory_paths: set) -> dict:
    if not finding_paths:
        return {'outcome': NO_CODE}
    modules = {p for p in advisory_paths if not p.endswith('__init__.py')} or set(advisory_paths)
    exact = finding_paths & modules
    # A vendored copy: the advisory's module path under some prefix of the finding's (pkg/_vendor/<module>).
    vendored = {m for m in modules if any(p.endswith('/' + m) for p in finding_paths)} - exact
    coverage = len(exact | vendored) / len(modules) if modules else 0.0
    if coverage >= BUNDLED_MIN:
        outcome = BUNDLED
    elif not exact and not vendored:
        outcome = DISJOINT
    else:
        outcome = PARTIAL
    return {'outcome': outcome, 'finding_entries': len(finding_paths), 'advisory_entries': len(modules),
            'shared': len(exact), 'vendored': len(vendored), 'coverage': round(coverage, 4),
            'shared_sample': sorted(exact | vendored)[:_SAMPLE]}


def compare_npm(finding_paths: set, advisory_package: str) -> dict:
    if not finding_paths:
        return {'outcome': NO_CODE}
    marker = f'/node_modules/{advisory_package}/'
    bundled = sorted(p for p in finding_paths if marker in p)
    return {'outcome': BUNDLED if bundled else DISJOINT, 'finding_entries': len(finding_paths),
            'shared': len(bundled), 'shared_sample': bundled[:_SAMPLE]}


def combine(outcomes) -> str:
    """The finding's result from its comparable advisory packages' outcomes.

    ADV-16: `aggregate` (a coordinate without code) is neutral: the result comes from the other packages. With nothing
    else to go on it is `undecided`, since which component the advisory means is not known.
    """
    outcomes = [o for o in outcomes if o != AGGREGATE]
    if not outcomes:
        return UNDECIDED
    if any(o in (BUNDLED, RELOCATED_BUNDLE) for o in outcomes):
        return CARRIES_CODE
    if any(o == PARTIAL for o in outcomes):
        return PARTIAL_RESULT
    if all(o in (DISJOINT, NO_CODE) for o in outcomes):
        return ABSENT
    return UNDECIDED


# -- fetching -------------------------------------------------------------------------------------------------------

class RouteClosed(Exception):
    """The request gate refused a public URL (the intel feed is on, or its setting could not be read). Not a failed
    read of the artifact: the callers record nothing, so a later index or a route that opens is not kept away for
    RETRY_AFTER (INT-09 review F6; ADV-15: an unroutable artifact records nothing)."""


class _Fetch:
    OK, NOT_FOUND, TOO_LARGE, ERROR = 'ok', 'not_found', 'too_large', 'error'
    AGGREGATE = AGGREGATE
    RESOURCES = RESOURCES


@dataclass
class ContentContext:
    """One run's settings, registry routing and caches. Build with `ContentContext.build(session)`."""
    session: object
    catalog: object = None
    max_bytes: int = DEFAULT_MAX_ARTIFACT_MB * 1024 * 1024
    versions_cache: dict = field(default_factory=dict)
    paths_cache: dict = field(default_factory=dict)
    # ADV-15: may a package without a profile route be downloaded from the public registry? Off unless the context is
    # built from ADV_CONTENT_PUBLIC_DOWNLOAD_ENABLED, so a hand-made context never reaches the internet by default.
    allow_public: bool = False
    unindexed: set = field(default_factory=set)       # keys looked up with no stored index and no allowed route
    sources: dict = field(default_factory=dict)       # (ecosystem, artifact, version) -> where its index came from
    # ADV-15 (c): whether any scan upload carried a content index at all; asked once per context (None: not yet). A
    # scan's lists are never kept in `paths_cache` or `sources`: those serve every finding, a scan's list only its own.
    scan_content: object = None
    # ADV-16: (ecosystem, artifact, version) -> the index status `artifact_paths` read or wrote, so `check_pair` can
    # tell a coordinate without code (`aggregate`) from an artifact that could not be read.
    statuses: dict = field(default_factory=dict)
    # ADV-16 round two: (ecosystem, artifact, version) -> the kind of a Maven POM-only coordinate (`recorded_pom_kind`).
    pom_kinds: dict = field(default_factory=dict)
    # ADV-16 round three: Maven keys whose stored list is empty and known to mean no code (`empty_list_is_no_code`).
    # An empty Maven list outside this set is not "no code" (`check_pair`).
    no_code_known: set = field(default_factory=set)
    # FEED-ENRICH-01 part 5: the enrichment readers' cache for one run (`file_named_advisory_package`).
    enrichment_cache: dict = field(default_factory=dict)

    @classmethod
    def build(cls, session, settings=None):
        from services.package_registry_service import RegistryCatalog
        from services.settings_service import SettingsService
        settings = settings or SettingsService()
        # The size cap is a constant, not a setting (user, 2026-09-29: no config nobody needs). None of the 493
        # artifacts production's candidates downloaded came near it.
        return cls(session=session, catalog=RegistryCatalog(session, settings_service=settings),
                   allow_public=public_download_enabled(settings))

    def may_fetch(self, ecosystem, package) -> bool:
        """ADV-15: a download goes to a configured registry profile, or to the public registry when that is allowed."""
        return self.allow_public or self._target(ecosystem, package) is not None

    # -- one route per (ecosystem, package): a configured profile, else the public registry --
    def _target(self, ecosystem, package):
        if self.catalog is None:
            return None
        targets = self.catalog.resolve(ecosystem, package)
        usable = [t for t in targets if not t.config_error]
        return usable[0] if usable else None


#: The error text of a refused URL; the status is `ERROR`, so the callers need no new branch.
OFFSITE = 'offsite'
_REDIRECTS = (301, 302, 303, 307, 308)
_MAX_REDIRECTS = 5
_DEFAULT_PORTS = {'http': 80, 'https': 443}


def _origin(url):
    """(scheme, host, port) of an http(s) URL with no user information, else None."""
    try:
        parts = urlsplit(url)
        scheme, host, port = parts.scheme.lower(), (parts.hostname or '').rstrip('.').lower(), parts.port
    except (ValueError, AttributeError, TypeError):
        return None
    if scheme not in _DEFAULT_PORTS or not host or parts.username is not None or parts.password is not None:
        return None
    return scheme, host, port or _DEFAULT_PORTS[scheme]


def _offsite(url, target):
    """Whether a URL may not be requested with `target`'s credential (ADV-15, 2026-10-09).

    A registry answer names URLs (an npm `dist.tarball`, a PyPI simple link, a redirect's `Location`), and the profile
    is validated only by its own base URL. So a URL goes out with the profile's headers and `auth` only when its
    scheme, host and port are the base URL's, and only when `netcheck` finds the host neither a loopback, link-local
    or metadata address nor a name that resolves to one (the base URL passed a weaker test when it was saved).
    Anything else is `OFFSITE` and nothing is sent.
    """
    from services.integrations import netcheck
    origin = _origin(url)
    if origin is None or origin != _origin(target.base_url):
        return True
    return not netcheck.check_host(origin[1], origin[2]).ok


def _open(method, url, target, kwargs):
    """The response for `url`, or `OFFSITE`. With a profile no redirect is followed blindly: each `Location` passes
    `_offsite` before it is requested, so the credential never leaves the profile's origin. Without a profile (the
    public registries) `_open_public` follows a redirect only within the request's own origin."""
    if target is None:
        return _open_public(method, url, kwargs)
    for _ in range(_MAX_REDIRECTS + 1):
        if _offsite(url, target):
            return OFFSITE
        response = method(url, allow_redirects=False, **kwargs)
        location = response.headers.get('Location') if response.status_code in _REDIRECTS else None
        if not isinstance(location, str) or not location:
            return response
        response.close()
        url = urljoin(url, location)
    raise requests.TooManyRedirects('too many redirects')


def _open_public(method, url, kwargs):
    """The response for a public request (no registry profile), or `OFFSITE`. A redirect is followed only to the scheme,
    host and port the request was made to (ADV-15-F1 review O-1): a public registry or a mirror that answers with
    `Location: http://169.254.169.254/...` or another host sends nothing further. The first request is the caller's URL
    as it always was; at most `_MAX_REDIRECTS` hops."""
    origin = _origin(url)
    for _ in range(_MAX_REDIRECTS + 1):
        response = method(url, **{**kwargs, 'allow_redirects': False})
        location = response.headers.get('Location') if response.status_code in _REDIRECTS else None
        if not isinstance(location, str) or not location:
            return response
        response.close()
        url = urljoin(url, location)
        if origin is None or _origin(url) != origin:
            return OFFSITE
    raise requests.TooManyRedirects('too many redirects')


def http_get(url, *, target=None, max_bytes, accept=None):
    """(status, body) for `url`: body only when status is ok. Size-capped while streaming, never read past it.

    With a registry profile (`target`) only an address of the profile itself is requested; any other is
    `(ERROR, 'offsite')` and sends nothing (see `_offsite`).


    INT-09 part 4: without a registry profile (`target`) this is a public request, and none is sent while the intel
    feed is on or cannot be read: it raises `RouteClosed`, which `artifact_paths` and `available_versions` (and the CPE
    check's release store) turn into "no route", never into a stored failure. A public request
    follows a redirect only within its own scheme, host and port; any other is `(ERROR, 'offsite')` (`_open_public`)."""
    from services.registry_clients import _request_kwargs
    if target is None and _public_request_refused():
        raise RouteClosed()
    headers = dict(target.headers) if target else {}
    if accept:
        headers['Accept'] = accept
    kwargs = _request_kwargs(headers=headers, auth=target.auth if target else None,
                             verify_tls=target.verify if target else True,
                             timeout=target.timeout if target else DEFAULT_TIMEOUT)
    try:
        opened = _open(lambda u, **kw: requests.get(u, stream=True, **kw), url, target, kwargs)
        if opened is OFFSITE:
            return _Fetch.ERROR, OFFSITE
        with opened as response:
            if response.status_code == 404:
                return _Fetch.NOT_FOUND, None
            if response.status_code >= 400:
                return _Fetch.ERROR, f'HTTP {response.status_code}'
            declared = response.headers.get('Content-Length')
            if declared and declared.isdigit() and int(declared) > max_bytes:
                return _Fetch.TOO_LARGE, None
            body = bytearray()
            for chunk in response.iter_content(64 * 1024):
                body.extend(chunk)
                if len(body) > max_bytes:
                    return _Fetch.TOO_LARGE, None
            return _Fetch.OK, bytes(body)
    except requests.RequestException as exc:
        return _Fetch.ERROR, type(exc).__name__


_HTTP_FAILURE = re.compile(r'HTTP \d{3}')


def failure_note(body):
    """The part of an `http_get` failure that may be stored and shown: `HTTP <code>` or `OFFSITE`, else None.

    `http_get` answers a failure with `HTTP <code>`, `OFFSITE`, or the class name of a `requests` exception (a timeout,
    a connection error); a 404 and a size refusal carry None. Only the first two are fixed text a person can act on, so
    nothing else is passed on: never response content, a URL or an exception's text."""
    if body == OFFSITE:
        return OFFSITE
    return body if isinstance(body, str) and _HTTP_FAILURE.fullmatch(body) else None


def http_exists(url, *, target=None):
    """ADV-16: True when `url` exists, False when it is 404, None when the registry did not say. Never reads a body:
    a HEAD request, and only where the registry refuses HEAD (405, 501) a GET whose body is left unread. An address
    outside the profile is no answer (None), as in `http_get`.

    INT-09 parts 3 and 4: while the intel feed is on (or its setting cannot be read), no request goes to the public
    registry (`target` None): it raises `RouteClosed`, as `http_get` does, and nothing is sent (INT-09 review F6). It
    asks about a file (ADV-16 asks whether the distribution archive beside a POM exists), which a list of released
    versions cannot answer, so the stored lists are not read here; only a customer registry profile (`target`) is
    still asked.

    A public request follows a redirect only within its own scheme, host and port; any other is no answer (None)."""
    from services.registry_clients import _request_kwargs
    if target is None and _public_request_refused():
        raise RouteClosed()
    kwargs = _request_kwargs(headers=dict(target.headers) if target else {}, auth=target.auth if target else None,
                             verify_tls=target.verify if target else True,
                             timeout=target.timeout if target else DEFAULT_TIMEOUT)
    try:
        response = _open(lambda u, **kw: requests.head(u, **{'allow_redirects': True, **kw}), url, target, kwargs)
        if response is OFFSITE:
            return None
        if response.status_code in (405, 501):
            streamed = _open(lambda u, **kw: requests.get(u, stream=True, **kw), url, target, kwargs)
            if streamed is OFFSITE:
                return None
            with streamed:
                status = streamed.status_code
        else:
            status = response.status_code
    except requests.RequestException:
        return None
    if status == 404:
        return False
    return True if status < 400 else None


_MAVEN_TIMESTAMPED_RE = re.compile(r'^(.+)-\d{8}\.\d{6}-\d+$')


def maven_version_folder(version):
    """The version folder of a Maven coordinate: a timestamped snapshot (`1.0.0-20261009.141244-222`) lives under
    `1.0.0-SNAPSHOT/` and keeps the timestamped name in its files; every other version is its own folder."""
    match = _MAVEN_TIMESTAMPED_RE.match(version)
    return f'{match.group(1)}-SNAPSHOT' if match else version


def _maven_base(ctx, package):
    target = ctx._target('maven', package)
    return (target.base_url.rstrip('/') if target else PUBLIC_MAVEN), target


def maven_versions(ctx, package):
    from services.registry_clients import _maven_metadata_versions
    group, artifact = package.split(':', 1)
    base, target = _maven_base(ctx, package)
    status, body = http_get(f"{base}/{group.replace('.', '/')}/{artifact}/maven-metadata.xml",
                            target=target, max_bytes=ctx.max_bytes)
    if status != _Fetch.OK:
        return None
    try:
        return _maven_metadata_versions(body)[1]
    except Exception:
        return None


def pom_packaging(body: bytes):
    """The `<packaging>` of a POM, read with defusedxml: `jar` when the element is missing (Maven's default), None
    when the POM is not XML."""
    shape = pom_kind(body)
    return shape[0] if shape else None


def _local(tag):
    return tag.rsplit('}', 1)[-1] if isinstance(tag, str) else ''


def pom_kind(body: bytes):
    """ADV-16 round two: (packaging, kind) of a POM, read with defusedxml; None when it is not XML.

    `kind` is None unless the packaging is `pom`. Then, from the project's own elements only (a `<dependencies>`
    inside `<dependencyManagement>`, `<build>` or `<profiles>` is not a direct one): `relocation` (a
    `<distributionManagement><relocation>`, also checked first whatever the packaging says), `parent` (`<modules>`),
    `bom` (`<dependencyManagement>`), `alias` (direct `<dependencies>`), else `distribution`: a POM that carries
    nothing but its own coordinate. Whether a distribution's archive is published is `_maven_pom_check`'s question.
    """
    from defusedxml import ElementTree
    try:
        root = ElementTree.fromstring(body)
    except Exception:
        return None
    children = {}
    for child in root:
        children.setdefault(_local(child.tag), child)
    packaging_element = children.get('packaging')
    packaging = ((packaging_element.text or '').strip() if packaging_element is not None else '') or 'jar'
    management = children.get('distributionManagement')
    if management is not None and any(_local(c.tag) == 'relocation' for c in management):
        return packaging, 'relocation'
    if packaging != 'pom':
        return packaging, None
    if 'modules' in children:
        return packaging, 'parent'
    if 'dependencyManagement' in children:
        return packaging, 'bom'
    if 'dependencies' in children:
        return packaging, 'alias'
    return packaging, POM_DISTRIBUTION


def _maven_pom_check(ctx, base, target, group, artifact, version):
    """(status, error) for a version whose jar is 404 (ADV-16): `aggregate` only for a pure distribution POM whose
    `.zip` or `.tar.gz` of the same version is published (`org.apache.tomcat:tomcat`), else `not_found`.

    The POM goes the jar's way: the same `http_get`, registry route and size cap; the archive is only asked whether
    it exists (`http_exists`, same route), never downloaded. `error` always holds the POM note (`POM_NOTE`), so the row
    is not read again before RETRY_AFTER, and for a `packaging=pom` POM its kind (`POM_KIND_NOTE`: `pom=parent`,
    `bom`, `alias`, `relocation`, `other`, or `distribution` for an aggregate), which the evidence repeats.
    """
    folder = f"{base}/{group.replace('.', '/')}/{artifact}/{maven_version_folder(version)}/{artifact}-{version}"
    status, body = http_get(f'{folder}.pom', target=target, max_bytes=ctx.max_bytes)
    if status != _Fetch.OK:
        note = failure_note(body)
        return _Fetch.NOT_FOUND, f'jar 404{POM_NOTE}{status}' + (f': {note}' if note else '')
    return pom_reading(body, lambda extension: http_exists(f'{folder}.{extension}', target=target))


#: The archives beside a distribution POM, in the order they are asked about (ADV-16).
POM_ARCHIVE_EXTENSIONS = ('zip', 'tar.gz')


def pom_reading(body: bytes, archive_exists):
    """(status, error) of a Maven coordinate whose jar is 404, from its POM `body` (ADV-16; the part of
    `_maven_pom_check` after the POM was read). `archive_exists(extension)` answers True, False or None ("the registry
    did not say") for the `.zip` and then the `.tar.gz` of the same version, and is asked only for a distribution POM.

    One rule for the content check's own reading and the feed's content index producer (ADV-15-F1; the producer is
    not part of this repository), which reads the same POM and asks the same question.
    """
    shape = pom_kind(body)
    if shape is None:
        return _Fetch.NOT_FOUND, f'jar 404{POM_NOTE}unreadable'
    packaging, kind = shape
    note = f'jar 404{POM_NOTE}packaging={packaging[:40]}'
    if kind is None:
        return _Fetch.NOT_FOUND, note
    if kind != POM_DISTRIBUTION:
        return _Fetch.NOT_FOUND, f'{note}{POM_KIND_NOTE}{kind}'
    unanswered = False
    for extension in POM_ARCHIVE_EXTENSIONS:
        exists = archive_exists(extension)
        if exists:
            return _Fetch.AGGREGATE, f'{note}{POM_KIND_NOTE}{POM_DISTRIBUTION}; archive={extension}'
        unanswered = unanswered or exists is None
    # No published archive: a POM that carries nothing, but nothing shows it is a distribution either.
    return _Fetch.NOT_FOUND, f'{note}{POM_KIND_NOTE}other; archive={"unknown" if unanswered else "none"}'


def recorded_pom_kind(error):
    """The POM kind a Maven index row's `error` records (`POM_KIND_NOTE`), or None."""
    match = re.search(re.escape(POM_KIND_NOTE) + r'([a-z]+)', error or '')
    return match.group(1) if match else None


def feed_pom_row(kind):
    """(status, error) of the index row a content index line stores for a Maven coordinate with no jar and the POM
    kind `kind` (INT-09 part 4, `FEED_POM_KINDS`): the row `_maven_pom_check` would write for the same POM, so
    `artifact_paths`, `recorded_pom_kind` and `_read_once_more` treat it as the application's own reading. A
    distribution is `aggregate` (kept for good); any other kind is `not_found` with the kind in its note."""
    status = AGGREGATE if kind == POM_DISTRIBUTION else _Fetch.NOT_FOUND
    return status, f'jar 404{POM_NOTE}packaging=pom{POM_KIND_NOTE}{kind}; feed'


def _feed_pom_row(row) -> bool:
    """A `not_found` row a content index line wrote with a POM kind. The version's POM does not change once it is
    published, so unlike a failed read it is not tried again after RETRY_AFTER (with the intel feed on there is no
    route to try it again by, and the kind would turn into `no_index`)."""
    return (row.status == _Fetch.NOT_FOUND and (row.source or '').startswith('feed:')
            and recorded_pom_kind(row.error) is not None)


def fetch_maven_paths(ctx, package, version):
    group, artifact = package.split(':', 1)
    base, target = _maven_base(ctx, package)
    folder = f"{base}/{group.replace('.', '/')}/{artifact}/{maven_version_folder(version)}/{artifact}-{version}"
    status, body = http_get(f'{folder}.jar', target=target, max_bytes=ctx.max_bytes)
    if status == _Fetch.NOT_FOUND:
        status, error = _maven_pom_check(ctx, base, target, group, artifact, version)
        return status, None, (target.name if target else 'public'), error
    if status != _Fetch.OK:
        return status, None, (target.name if target else 'public'), body
    try:
        with zipfile.ZipFile(io.BytesIO(body)) as jar:
            names = jar.namelist()
        paths = maven_paths_from_names(names)
        if not paths and maven_carries_resources(names):
            # ADV-16: no class, but web resources or scripts. Not "no code": kept as its own status, no list.
            return (_Fetch.RESOURCES, None, (target.name if target else 'public'),
                    'no .class entries; web resources, scripts or native libraries')
        return _Fetch.OK, paths, (target.name if target else 'public'), None
    except ArchiveRefused as exc:
        return _Fetch.ERROR, None, (target.name if target else 'public'), str(exc)
    except zipfile.BadZipFile:
        return _Fetch.ERROR, None, (target.name if target else 'public'), 'not a zip archive'


def _pypi_files_public(ctx, package, version):
    """[(filename, url)] of one PyPI release, from the JSON API."""
    status, body = http_get(f'{PUBLIC_PYPI}/{quote(package)}/{quote(version)}/json', max_bytes=ctx.max_bytes)
    if status != _Fetch.OK:
        return status, None
    try:
        return _Fetch.OK, [(u['filename'], u['url']) for u in json.loads(body).get('urls') or []]
    except (ValueError, KeyError, TypeError):
        return _Fetch.ERROR, None


def _pypi_simple_links(ctx, target, package):
    """(status, links, note): the files a profile's simple index lists for `package` as [(filename, url)], or None and,
    for a failed read, the `failure_note` of the answer (`HTTP 401`; None when there is no fixed text to give)."""
    from services.registry_clients import _SimpleIndexParser, _pep503_normalize
    url = urljoin(target.base_url.rstrip('/') + '/', quote(_pep503_normalize(package), safe='-') + '/')
    status, body = http_get(url, target=target, max_bytes=ctx.max_bytes, accept='text/html')
    if status != _Fetch.OK:
        return status, None, failure_note(body)
    parser = _SimpleIndexParser()
    parser.feed(body.decode('utf-8', 'replace'))
    links = []
    for href in parser.files:
        absolute = urljoin(url, href.split('#', 1)[0])
        links.append((urlparse(absolute).path.rsplit('/', 1)[-1], absolute))
    return _Fetch.OK, links, None


def pypi_versions(ctx, package):
    target = ctx._target('pypi', package)
    if target:
        from services.registry_clients import _pypi_versions_from_simple_html
        from services.registry_clients import _pep503_normalize
        url = urljoin(target.base_url.rstrip('/') + '/', quote(_pep503_normalize(package), safe='-') + '/')
        status, body = http_get(url, target=target, max_bytes=ctx.max_bytes, accept='text/html')
        return _pypi_versions_from_simple_html(body.decode('utf-8', 'replace')) if status == _Fetch.OK else None
    status, body = http_get(f'{PUBLIC_PYPI}/{quote(package)}/json', max_bytes=ctx.max_bytes)
    if status != _Fetch.OK:
        return None
    try:
        return list((json.loads(body).get('releases') or {}).keys())
    except ValueError:
        return None


def fetch_pypi_paths(ctx, package, version):
    from packaging.utils import parse_sdist_filename, parse_wheel_filename
    target = ctx._target('pypi', package)
    source = target.name if target else 'public'
    if target:
        status, links, _ = _pypi_simple_links(ctx, target, package)
        if status == _Fetch.OK:
            wanted = []
            for filename, url in links:
                try:
                    found = (parse_wheel_filename(filename)[1] if filename.endswith('.whl')
                             else parse_sdist_filename(filename)[1])
                except (InvalidVersion, ValueError):
                    continue
                if str(found) == str(Version(version)):
                    wanted.append((filename, url))
            links = wanted
    else:
        status, links = _pypi_files_public(ctx, package, version)
    if status != _Fetch.OK:
        return status, None, source, None
    choice = pypi_artifact_choice(links)
    if choice is None:
        return _Fetch.NOT_FOUND, None, source, None
    filename, url = choice
    status, body = http_get(url, target=target, max_bytes=ctx.max_bytes)
    if status != _Fetch.OK:
        return status, None, source, body
    try:
        return _Fetch.OK, pypi_archive_paths(body, filename), source, None
    except ArchiveRefused as exc:
        return _Fetch.ERROR, None, source, str(exc)
    except (zipfile.BadZipFile, tarfile.TarError):
        return _Fetch.ERROR, None, source, 'unreadable archive'


def pypi_artifact_choice(links):
    """The one file of a PyPI release whose names are indexed, from its [(filename, url)]: a pure-Python wheel first,
    else the first wheel by name; an sdist (`.tar.gz`, `.zip`) only when there is no wheel. None when there is neither.
    The content check's reading and the feed's content index producer (ADV-15-F1) choose by this one rule."""
    wheels = sorted((l for l in links if l[0].endswith('.whl')), key=lambda l: ('none-any' not in l[0], l[0]))
    sdists = [l for l in links if l[0].endswith(('.tar.gz', '.zip'))]
    candidates = wheels[:1] + sdists[:1]
    return candidates[0] if candidates else None


def pypi_archive_paths(data: bytes, filename: str) -> set:
    """The index paths of a PyPI file `pypi_artifact_choice` chose: a wheel's module files, or an sdist's Python
    files. Raises `zipfile.BadZipFile` or `tarfile.TarError` for an archive that cannot be read."""
    return pypi_wheel_paths(data) if filename.endswith('.whl') else pypi_sdist_paths(data, filename)


def _npm_document_read(ctx, package):
    """(status, document, target, note): the package document and, when it could not be read, the status of the read and
    its `failure_note`. A status `ok` with no document is an answer that is not JSON."""
    target = ctx._target('npm', package)
    base = target.base_url.rstrip('/') if target else PUBLIC_NPM
    status, body = http_get(f'{base}/{package.replace("/", "%2f")}', target=target, max_bytes=ctx.max_bytes)
    if status != _Fetch.OK:
        return status, None, target, failure_note(body)
    try:
        return _Fetch.OK, json.loads(body), target, None
    except ValueError:
        return _Fetch.OK, None, target, None


def _npm_document(ctx, package):
    _, document, target, _ = _npm_document_read(ctx, package)
    return document, target


def npm_versions(ctx, package):
    document, _ = _npm_document(ctx, package)
    return list((document or {}).get('versions', {}).keys()) if document else None


def fetch_npm_paths(ctx, package, version):
    document, target = _npm_document(ctx, package)
    source = target.name if target else 'public'
    try:
        tarball = document['versions'][version]['dist']['tarball']
    except (TypeError, KeyError):
        return _Fetch.NOT_FOUND, None, source, None
    status, body = http_get(tarball, target=target, max_bytes=ctx.max_bytes)
    if status != _Fetch.OK:
        return status, None, source, body
    try:
        paths = npm_paths(body)
        refuse_control_names(paths)
        return _Fetch.OK, paths, source, None
    except ArchiveRefused as exc:
        return _Fetch.ERROR, None, source, str(exc)
    except tarfile.TarError:
        return _Fetch.ERROR, None, source, 'unreadable archive'


_FETCHERS = {'maven': fetch_maven_paths, 'pypi': fetch_pypi_paths, 'npm': fetch_npm_paths}
_VERSION_LISTERS = {'maven': maven_versions, 'pypi': pypi_versions, 'npm': npm_versions}


# -- the index ------------------------------------------------------------------------------------------------------

def artifact_paths(ctx, ecosystem, artifact, version):
    """The code paths of one artifact version, or None when it could not be read.

    Read from `n_artifact_content_index` when known; otherwise fetched and recorded. A failed read is recorded too and
    not tried again for RETRY_AFTER, so one missing artifact does not cost a download per finding per day.
    ADV-16: `aggregate` is kept for good like `ok`; a Maven `not_found` row without its POM note is read once more.
    The status is left in `ctx.statuses`, and a POM's kind (`recorded_pom_kind`) in `ctx.pom_kinds`.
    Round two reads three kinds of Maven row once more, each only once (`_read_once_more`).
    """
    from models.native import NativeArtifactContentIndex
    key = (ecosystem, artifact, version)
    if key in ctx.paths_cache:
        return ctx.paths_cache[key]
    row = (ctx.session.query(NativeArtifactContentIndex)
           .filter_by(ecosystem=ecosystem, artifact=artifact, version=version).first())
    fresh = row is not None and (row.status in PERMANENT_STATUSES
                                 or (row.fetched_at and _now() - row.fetched_at < RETRY_AFTER)
                                 or _feed_pom_row(row))
    if fresh and ecosystem == 'maven' and _read_once_more(row) and ctx.may_fetch(ecosystem, artifact):
        fresh = False     # ADV-16: written under an older rule; once, then the row's note says it was read again
    if not fresh and not ctx.may_fetch(ecosystem, artifact):
        # ADV-15: no stored index and no allowed route. Nothing is recorded: a failure row would keep a later index
        # (a profile, the public download turned on) away for RETRY_AFTER.
        ctx.unindexed.add(key)
        ctx.paths_cache[key] = None
        return None
    if not fresh:
        try:
            status, paths, source, error = _FETCHERS[ecosystem](ctx, artifact, version)
        except RouteClosed:
            # The gate refused the request (a context built before the feed was switched on, or an unreadable
            # setting): no route after all, so nothing is recorded (INT-09 review F6).
            ctx.unindexed.add(key)
            ctx.paths_cache[key] = None
            return None
        if row is None:
            row = NativeArtifactContentIndex(ecosystem=ecosystem, artifact=artifact, version=version)
            ctx.session.add(row)
        row.status, row.source, row.fetched_at = status, source, _now()
        row.error = None if status == _Fetch.OK else (error or status)
        if ecosystem == 'maven' and status == _Fetch.OK and not paths:
            row.error = RESOURCES_CHECKED_NOTE    # read for resources too: not read once more (round two)
        if ecosystem == 'maven' and status == _Fetch.NOT_FOUND and POM_NOTE not in row.error:
            # A fetcher that did not read the POM: say so, so this row is not taken for one written before ADV-16.
            row.error += f'{POM_NOTE}not checked'
        row.entry_count = len(paths) if paths is not None else None
        row.paths_gz = pack_paths(paths) if paths is not None else None
        ctx.session.flush()
    result = unpack_paths(row.paths_gz) if row.status == _Fetch.OK else None
    ctx.paths_cache[key] = result
    ctx.sources[key] = row.source
    ctx.statuses[key] = row.status
    if ecosystem == 'maven' and recorded_pom_kind(row.error):
        ctx.pom_kinds[key] = recorded_pom_kind(row.error)
    _note_no_code_known(ctx, key, row, result)
    return result


def empty_list_is_no_code(error) -> bool:
    """ADV-16 round three: whether a Maven `ok` row with no class is known to hold no code: the application read the
    jar for resources itself (RESOURCES_CHECKED_NOTE), or the feed said `"resources": false` (FEED_NO_RESOURCES_NOTE).
    Anything else is an empty list nobody checked for web resources, scripts or native libraries."""
    error = error or ''
    return RESOURCES_CHECKED_NOTE in error or FEED_NO_RESOURCES_NOTE in error


def _note_no_code_known(ctx, key, row, paths):
    if key[0] == 'maven' and row.status == _Fetch.OK and paths is not None and not paths \
            and empty_list_is_no_code(row.error):
        ctx.no_code_known.add(key)


def _read_once_more(row) -> bool:
    """ADV-16: whether a stored Maven row was written under an older rule and is read once more, whatever its age.

    - `not_found` without the POM note: written before the POM was read (before ADV-16);
    - `aggregate` without the POM kind: written by round one's rule, which took any `packaging=pom` (a parent or a BOM
      too) for a coordinate without code;
    - `ok` with no class whose empty list is not known to mean no code (`empty_list_is_no_code`): written before the
      jar was read for native libraries (netty's transport-native jars carry `.so` files and no class), or by a feed
      whose record did not say `"resources"` (round three: a feed's empty list is not exempt any more).
    Each rewrite carries its note, so a row is read once more only once.
    """
    error = row.error or ''
    if row.status == _Fetch.NOT_FOUND:
        return POM_NOTE not in error
    if row.status == AGGREGATE:
        return POM_KIND_NOTE not in error
    if row.status == _Fetch.OK and not row.entry_count:
        return not empty_list_is_no_code(error)
    return False


def available_versions(ctx, ecosystem, package):
    """The package's published versions, or None. A content index package's list (source `feed:`) comes first, as the
    plan orders the sources. A live read is remembered (`_remember_versions`, INT-09 review F9), and the remembered list
    answers only where no route is allowed -- with the intel feed on there is no live read, and a settled content result
    must be re-checkable from local data. With a route the list is read live as before, so it never goes stale."""
    key = (ecosystem, package)
    if key not in ctx.versions_cache:
        may_fetch = ctx.may_fetch(ecosystem, package)
        stored = _stored_versions(ctx, ecosystem, package)
        if stored is not None and (_from_feed(stored.source) or not may_fetch):
            # ADV-15 (b): the content index package's list comes first, as the plan orders the sources.
            ctx.versions_cache[key], ctx.sources[key] = stored.versions, stored.source
        elif may_fetch:
            target = ctx._target(ecosystem, package)
            try:
                listed = _VERSION_LISTERS[ecosystem](ctx, package)
            except RouteClosed:
                ctx.unindexed.add(key)      # the gate refused: no route after all (INT-09 review F6)
                ctx.versions_cache[key] = None
            else:
                ctx.versions_cache[key] = listed
                ctx.sources[key] = target.name if target else 'public'
                _remember_versions(ctx, ecosystem, package, listed, ctx.sources[key])
        else:
            ctx.unindexed.add(key)          # ADV-15: no allowed route to the version list
            ctx.versions_cache[key] = None
    return ctx.versions_cache[key]


def _from_feed(source) -> bool:
    """Whether a stored version list came from a content index package (`feed:<snapshot>`)."""
    return (source or '').startswith('feed:')


def _remember_versions(ctx, ecosystem, package, listed, source):
    """INT-09 review F9: keep a list a live read returned in `n_package_versions` (source `public`, or the profile's
    name), so the check can run again from local data when the intel feed is switched on and there is no route to read
    it by. It never replaces a content index package's list, and a later live read replaces it."""
    if ctx.session is None or not listed or not isinstance(listed, list):
        return
    from sqlalchemy.dialects.postgresql import insert
    from models.native import NativePackageVersions
    table = NativePackageVersions.__table__
    values = {'ecosystem': ecosystem, 'package': package, 'versions': [str(v) for v in listed],
              'source': str(source)[:160], 'as_of': _now(), 'updated_at': _now()}
    statement = insert(table).values(**values)
    statement = statement.on_conflict_do_update(
        index_elements=['ecosystem', 'package'],
        set_={k: statement.excluded[k] for k in ('versions', 'source', 'as_of', 'updated_at')},
        where=~table.c.source.like('feed:%'))
    ctx.session.execute(statement)


def _stored_versions(ctx, ecosystem, package):
    if ctx.session is None:
        return None
    from models.native import NativePackageVersions
    return (ctx.session.query(NativePackageVersions)
            .filter_by(ecosystem=ecosystem, package=package).first())


# -- one pair, one finding --------------------------------------------------------------------------------------------

def check_pair(ctx, ecosystem, finding_package, finding_version, advisory_package, ranges, scan=None,
               first_patched=None) -> dict:
    """The outcome for one (finding artifact, advisory package) pair, with the evidence behind it.

    `scan`: the lists the finding's own scans uploaded (ADV-15 step c, `scan_content_index_service.scan_index_for`).
    Both sides read them first, under the trust rules of `_side_paths`; the advisory side only for the exact version
    chosen, which the upload never influences (it carries no version lists).
    `first_patched`: the advisory's first patched versions of this package, for a stand-in version (ADV-16).
    """
    evidence = {'advisory_package': advisory_package, 'finding_version': finding_version, 'ranges': list(ranges or [])}
    if ecosystem not in SUPPORTED_ECOSYSTEMS or (ecosystem == 'maven' and ':' not in (finding_package or '')
                                                  or ecosystem == 'maven' and ':' not in (advisory_package or '')):
        return {**evidence, 'outcome': UNSUPPORTED}
    finding_key = (ecosystem, finding_package, finding_version)
    finding_paths, finding_source, notes = _side_paths(ctx, scan, finding_key)
    if finding_paths is None:
        if ctx.statuses.get(finding_key) == RESOURCES and notes.get('reason') != 'conflict':
            # ADV-16: no class, but web resources or scripts: not proof of "no code" (ADV-13 follow-up). Not said over
            # a K3 conflict: a cold context, which never read this row's status, gives the conflict alone too.
            notes = {**notes, 'finding_holds': RESOURCES}
        return {**evidence, 'outcome': UNAVAILABLE, 'missing': 'finding', **notes}
    evidence['finding_source'] = finding_source
    evidence.update(notes)
    if not finding_paths:
        if ecosystem == 'maven' and finding_key not in ctx.no_code_known:
            # ADV-16 round three: an empty Maven list nobody read for web resources, scripts or native libraries (a
            # feed record without `"resources": false`, an old row that could not be read once more). Absence of
            # evidence is not "no code": no answer.
            return {**evidence, 'outcome': UNAVAILABLE, 'missing': 'finding', 'finding_entries': 0,
                    'finding_holds': NO_CLASS_UNCHECKED}
        # Nothing to compare: whatever the advisory package holds, this artifact holds no code.
        return {**evidence, 'outcome': NO_CODE, 'finding_entries': 0}
    if ecosystem == 'npm':
        return {**evidence, **compare_npm(finding_paths, advisory_package)}
    advisory_version, basis = pick_advisory_version(
        ecosystem, finding_package, finding_version, advisory_package,
        available_versions(ctx, ecosystem, advisory_package) or [], ranges,
        first_patched=first_patched, nearest_published=True, with_basis=True)
    evidence['advisory_version'] = advisory_version
    if basis == NEAREST_PUBLISHED:
        # ADV-16: no vulnerable version is published any more; compared with the nearest one that is.
        evidence['advisory_version_basis'] = NEAREST_PUBLISHED
        evidence['vulnerable_versions_published'] = 0
    if ctx.sources.get((ecosystem, advisory_package)):
        evidence['versions_source'] = ctx.sources[(ecosystem, advisory_package)]
    if not advisory_version:
        # ADV-16-F2: a version list that gave no version says so; `no_index` (no list at all) replaces it.
        return {**evidence, 'outcome': UNAVAILABLE, 'missing': 'advisory', 'reason': NO_VERSIONS,
                **_no_index(ctx, (ecosystem, advisory_package))}
    advisory_key = (ecosystem, advisory_package, advisory_version)
    advisory_paths, advisory_source, notes = _side_paths(ctx, scan, advisory_key)
    if not advisory_paths:
        pom = ctx.pom_kinds.get(advisory_key) if advisory_paths is None else None
        conflict = notes.get('reason') == 'conflict'
        if ctx.statuses.get(advisory_key) == AGGREGATE and pom == POM_DISTRIBUTION and not conflict:
            # ADV-16: no jar, and a pure distribution POM whose archive is published: not "could not be read";
            # `combine` decides from the other packages the advisory names. A jar with no classes is not this: it may
            # carry web resources or scripts the index does not list, so it stays unavailable. So does an aggregate
            # row the first rule wrote (no POM kind) until it is read again.
            # Round three: never over a K3 conflict (a scan lists classes for this coordinate). A context that read
            # the row before (warm) and one that did not (cold) both give `unavailable` + `reason: conflict`.
            return {**evidence, 'outcome': AGGREGATE, 'packaging': 'pom',
                    'advisory_source': ctx.sources.get(advisory_key), **notes}
        if pom in POM_KINDS and not conflict:
            # Round two: a parent, BOM, alias or relocation names more than its own coordinate (GHSA names a parent
            # for the whole project): the code may sit in a module the advisory does not name. A person decides.
            notes = {**notes, 'pom_kind': pom}
        elif not conflict and 'reason' not in notes:
            # ADV-16-F2: the advisory side's reason, as `finding_holds` is the finding side's. Only when nothing else
            # already explains the pair (a conflict, no local index, a POM kind).
            hold = _advisory_hold(ctx, ecosystem, advisory_key, advisory_paths)
            if hold:
                notes = {**notes, 'advisory_holds': hold}
        return {**evidence, 'outcome': UNAVAILABLE, 'missing': 'advisory', **notes}
    evidence['advisory_source'] = advisory_source
    compare = compare_maven if ecosystem == 'maven' else compare_pypi
    return {**evidence, **compare(finding_paths, advisory_paths)}


def _advisory_hold(ctx, ecosystem, key, paths):
    """ADV-16-F2: why the advisory version `key` gave no list to compare, or None when the context does not know.

    `paths`: None (the artifact could not be read) or an empty set (read, no class). Nothing here is an outcome.
    """
    status = ctx.statuses.get(key)
    if status == RESOURCES:
        return RESOURCES
    if paths is not None:
        # An empty list. Maven's counts as read only when someone checked the jar for resources (round three).
        return NO_CLASS_UNCHECKED if ecosystem == 'maven' and key not in ctx.no_code_known else NO_CLASS_CHECKED
    if status in (_Fetch.NOT_FOUND, _Fetch.ERROR, _Fetch.TOO_LARGE):
        return status
    return None


def _side_paths(ctx, scan, key):
    """(paths, source, notes) for one side of a pair: the first source that holds the list (plan §2), under K3 (§5).

    - The lists the finding's scans uploaded come first. A list with code answers, unless the stored index (a feed,
      profile or public row; nothing is downloaded to look) holds a different list for the same artifact and version:
      then nothing answers (`conflict: scan_vs_<kind>`). A rebuilt or patched artifact may differ for good reasons,
      and the safe side is to stay open.
    - An uploaded list with no code is not evidence: a CI step that indexed the wrong directory writes one for every
      artifact. The other sources are asked; no code stands only when they hold an empty list too, and a list with
      code there is a conflict.
    - Without an uploaded list: the stored index, a registry profile, the public registry (`artifact_paths`).

    `notes`: evidence fields. Without an answer, why (`reason`: `no_index` or `conflict`); `scan_source` and
    `scan_entries: 0` name an empty uploaded list that was set aside.
    """
    listed = scan.lookup(*key) if scan is not None else None
    if listed is None:
        paths = artifact_paths(ctx, *key)
        return (paths, ctx.sources.get(key), {}) if paths is not None else (None, None, _no_index(ctx, key))
    if listed.paths:
        stored, stored_source = _stored_paths(ctx, key)
        if stored is not None and stored != listed.paths:
            return None, None, _conflict(listed.source, stored_source)
        return listed.paths, listed.source, {}
    set_aside = {'scan_source': listed.source, 'scan_entries': 0}
    paths = artifact_paths(ctx, *key)
    if paths is None:
        return None, None, {**set_aside, **_no_index(ctx, key)}
    if paths:
        return None, None, _conflict(listed.source, ctx.sources.get(key))
    return paths, ctx.sources.get(key), set_aside


def _stored_paths(ctx, key):
    """(paths, source) of the stored index's permanent row for `key`, or (None, None). Never downloads: the conflict
    check (K3) looks at what the index already holds, it does not fetch an artifact the upload has already listed.

    An `ok` row gives its list. ADV-16 round two: a `resources` row (no class, but web resources, scripts or native
    libraries) or an `aggregate` row (no jar at all) gives an empty set, so any uploaded list with code conflicts with
    it instead of being taken: the index says this artifact version has no class to list.
    """
    if key in ctx.paths_cache:
        paths = ctx.paths_cache[key]
        if paths is None and ctx.statuses.get(key) in (RESOURCES, AGGREGATE):
            return set(), ctx.sources.get(key)
        return (paths, ctx.sources.get(key)) if paths is not None else (None, None)
    if ctx.session is None:
        return None, None
    from models.native import NativeArtifactContentIndex
    ecosystem, artifact, version = key
    row = (ctx.session.query(NativeArtifactContentIndex)
           .filter_by(ecosystem=ecosystem, artifact=artifact, version=version)
           .filter(NativeArtifactContentIndex.status.in_(PERMANENT_STATUSES)).first())
    if row is None:
        return None, None
    if row.status != _Fetch.OK:
        # Not cached: `artifact_paths` answers None for these rows, not an empty list (that would read "no code").
        return set(), row.source
    paths = unpack_paths(row.paths_gz)
    if ecosystem == 'maven' and _read_once_more(row):
        # Round three: not cached either. `artifact_paths` may read this row once more; a cached copy would skip that.
        return paths, row.source
    # What `artifact_paths` would answer for this key as well: an `ok` row is kept for good.
    ctx.paths_cache[key], ctx.sources[key], ctx.statuses[key] = paths, row.source, row.status
    _note_no_code_known(ctx, key, row, paths)
    return paths, row.source


def source_kind(raw) -> str:
    """The kind of a stored source string, as the view names it (`content_source_service.describe`): `scan`, `feed`,
    `public`, `registry` (a profile's own name), or `unknown` when there is none. One reading for the evidence's
    `conflict: scan_vs_<kind>` and for everything that draws a source."""
    from services.content_source_service import UNKNOWN_SOURCE, describe
    source = describe(raw)
    return source.key if source is not None else UNKNOWN_SOURCE


def _conflict(scan_source, index_source) -> dict:
    """K3: an uploaded list and the stored index disagree on one artifact version. Neither is taken."""
    return {'reason': 'conflict', 'conflict': f'scan_vs_{source_kind(index_source)}', 'scan_source': scan_source,
            'index_source': index_source}


def _no_index(ctx, key) -> dict:
    """ADV-15: the evidence's reason when the answer is missing because nothing local holds it."""
    return {'reason': 'no_index'} if key in ctx.unindexed else {}


def check_finding(ctx, finding, verdict) -> tuple[str, list]:
    """(content result, per-package evidence) for a finding whose name verdict is mismatch or undecided.

    ADV-28: a Maven finding whose `file_path` names another artifact than the scanner did (`artifact_identity`) is
    judged by that artifact: the result is the comparison of the file's own coordinate (`artifact.compare_result`) and
    the evidence items are that comparison's. What the scanner's name alone would have said stays in the `artifact`
    evidence for audit (`name_result`, `name_outcomes`); `source` stays `file_path` and `decides` marks the row as
    judged this way (`artifact_recheck_needed`). A file that is itself one of the advisory's packages in range never
    comes out `absent` (`file_is_advisory_package`: at most `undecided`). Any other finding is judged by its name, as
    before.
    """
    from services.advisory_ecosystems import canonical_ecosystem
    from services.no_fix_auto_ra_service import resolve_ecosystem_and_package
    ecosystem, package, version_override = resolve_ecosystem_and_package(finding)
    ecosystem = canonical_ecosystem(ecosystem)
    version = (version_override or finding.component_version or '').strip()
    if ecosystem not in SUPPORTED_ECOSYSTEMS or not package or not version:
        return UNDECIDED, [{'outcome': UNSUPPORTED, 'reason': 'no supported package identity'}]
    ranges_by_package, patched_by_package = advisory_ranges(ecosystem, verdict.advisory_packages)
    # ADV-15 (c): the lists this finding's own scans uploaded, read before every other source (K3: test-scoped).
    from services.scan_content_index_service import scan_index_for
    scan = scan_index_for(ctx, finding) if ranges_by_package else None
    evidence = [check_pair(ctx, ecosystem, package, version, name, ranges, scan=scan,
                           first_patched=patched_by_package.get(name, []))
                for name, ranges in sorted(ranges_by_package.items())]
    result = _combined_result(ecosystem, package, evidence)
    if ecosystem == 'maven' and ranges_by_package:
        artifact, file_pairs = _artifact_compare(ctx, finding, verdict, scan=scan, with_pairs=True)
        if artifact is not None:
            artifact['name_result'] = result
            artifact['name_outcomes'] = {item['advisory_package']: item.get('outcome') for item in evidence}
            artifact['decides'] = True
            result, evidence = artifact['compare_result'], file_pairs
            for item in evidence:
                item['artifact'] = artifact
    if result == ABSENT and getattr(ctx, 'session', None) is not None:
        # FEED-ENRICH-01 part 5: the enrichment says the scanned file is one of the advisory's packages in range. No
        # code of it cannot be the answer; a person decides. Only ever lowers `absent` to `undecided`.
        hit = file_named_advisory_package(ctx.session, finding, verdict, getattr(ctx, 'enrichment_cache', None))
        if hit is not None:
            result = UNDECIDED
            for item in evidence:
                item['artifact_file_name'] = {key: hit[key] for key in ('package', 'version', 'in_range', 'file')}
    return result, evidence


def _group_of(package):
    return (package or '').split(':', 1)[0].strip().lower() if ':' in (package or '') else ''


def same_distribution(finding_package, aggregate_package) -> bool:
    """ADV-28 part 6: whether a Maven distribution coordinate (`aggregate`) is the finding's own distribution: its
    groupId is the finding's, or either is the other's prefix at a dot (`org.apache.tomcat` and
    `org.apache.tomcat.embed`)."""
    finding_group, aggregate_group = _group_of(finding_package), _group_of(aggregate_package)
    if not finding_group or not aggregate_group:
        return False
    return (finding_group == aggregate_group or finding_group.startswith(aggregate_group + '.')
            or aggregate_group.startswith(finding_group + '.'))


def _combined_result(ecosystem, package, evidence):
    """`combine` over the evidence, except that a distribution coordinate of the finding's own distribution makes the
    result `undecided` (ADV-28 part 6): the advisory may mean any module of it, the finding's included. Such an item
    is marked `same_distribution`. Only lowers a result to `undecided`, never raises one."""
    result = combine(e['outcome'] for e in evidence)
    if ecosystem != 'maven':
        return result
    own = [e for e in evidence if e.get('outcome') == AGGREGATE
           and same_distribution(package, e.get('advisory_package'))]
    for item in own:
        item['same_distribution'] = True
    return UNDECIDED if own else result


def _artifact_compare(ctx, finding, verdict, *, scan=None, compare=True, with_pairs=False):
    """ADV-28: the `artifact` evidence of a finding whose scanned file differs from the scanner's name, or None.

    The identity (`artifact_identity`), and with `compare` the content result the same check gives for the file's
    own coordinate (`compare_result`, with each advisory package's `compare_outcomes`). A file that is the advisory's
    own package in range is never `absent` (`file_is_advisory_package`; the result is lowered to `undecided` and the
    evidence says so). With `with_pairs` the answer is `(artifact, pairs)`: the file's per-package comparisons, which
    `check_finding` stores as the evidence items. The caller that stores the result sets `decides`.
    """
    from services.artifact_identity import differing_identity
    identity = differing_identity(finding)
    if identity is None:
        return (None, None) if with_pairs else None
    artifact = dict(identity)
    ranges_by_package, patched_by_package = (advisory_ranges('maven', verdict.advisory_packages)
                                             if compare else ({}, {}))
    if not ranges_by_package:
        return (artifact, None) if with_pairs else artifact
    pairs = [check_pair(ctx, 'maven', identity['package'], identity['version'], name, ranges, scan=scan,
                        first_patched=patched_by_package.get(name, []))
             for name, ranges in sorted(ranges_by_package.items())]
    artifact['compare_result'] = _combined_result('maven', identity['package'], pairs)
    artifact['compare_outcomes'] = {pair['advisory_package']: pair.get('outcome') for pair in pairs}
    if artifact['compare_result'] == ABSENT and file_is_advisory_package(finding, verdict, identity):
        # The file is the advisory's package inside its range: no code of it cannot be the answer. A person decides.
        artifact['compare_result'] = UNDECIDED
        artifact['file_is_advisory_package'] = True
    return (artifact, pairs) if with_pairs else artifact


def artifact_decides(verdict) -> bool:
    """Whether a verdict's stored content result was given by the scanned file's own coordinate (ADV-28 train 2)."""
    stored = stored_artifact_compare(verdict)
    return bool(stored and stored.get('decides'))


def artifact_recheck_needed(finding, verdict) -> bool:
    """ADV-28 train 2: whether a settled content result must be checked again because of the scanned file.

    A row stored before the file decided (no `decides` marker) whose file differs from the scanner's name is checked
    once under the new rule; after that its marker is there and the usual rule (an answer is kept while the advisory
    fingerprint holds) applies. A row judged by a file whose coordinate or version is no longer the finding's
    (a re-import changed `file_path`), or by a file that no longer differs, is checked again too. A finding whose file
    never differed from the scanner's name is never rechecked here: it behaves as before.
    """
    from services.artifact_identity import differing_identity
    identity = differing_identity(finding)
    stored = stored_artifact_compare(verdict)
    if not (stored and stored.get('decides')):
        return identity is not None
    return identity is None or (stored.get('package'), stored.get('version')) != (identity['package'],
                                                                                   identity['version'])


def advisory_ranges(ecosystem, advisory_packages):
    """({package: [vulnerable ranges]}, {package: [first patched versions]}) of the advisory packages of `ecosystem`
    among a verdict's `advisory_packages` (one entry per `n_advisory_intel` row of the finding's CVE or advisory id).
    A row with no range counts as '' (every version). The content check reads them per package (`check_pair`), and the
    feed's content index producer (ADV-15-F1) groups the advisory records the same way to choose the versions it
    indexes."""
    from services.advisory_ecosystems import canonical_ecosystem
    ranges_by_package, patched_by_package = {}, {}
    for advisory in advisory_packages or []:
        if canonical_ecosystem(advisory.get('canonical_ecosystem') or advisory.get('ecosystem')) != ecosystem:
            continue
        name = advisory.get('name')
        if name:
            ranges_by_package.setdefault(name, []).append(advisory.get('vulnerable_version_range') or '')
            patched = advisory.get('first_patched_version')
            patched = patched.get('identifier') if isinstance(patched, dict) else patched
            if isinstance(patched, str) and patched.strip():
                patched_by_package.setdefault(name, []).append(patched.strip())
    return ranges_by_package, patched_by_package


#: Name verdicts the content check applies to: a name that already matches needs no content check (ADV-13, S3).
CHECKED_VERDICTS = ('mismatch', 'undecided')


def advisory_fingerprint(verdict) -> str:
    """A hash of the advisory data a content result depends on: packages, ranges, first patched versions and ids.

    Not a timestamp: the advisory sync rewrites every row's `updated_at` on each run (production 2026-09-29: some
    300,000 rows in one day), so `advisory_data_as_of` moves daily whether or not anything changed (organizer,
    2026-09-29). This moves only when the content check's input does.
    """
    import hashlib
    packages = sorted(
        (str(p.get('canonical_ecosystem') or p.get('ecosystem') or '').lower(), str(p.get('name') or ''),
         str(p.get('vulnerable_version_range') or ''), str(p.get('first_patched_version') or ''))
        for p in (verdict.advisory_packages or []))
    payload = json.dumps({'packages': packages, 'ids': sorted(verdict.advisory_ids or [])}, sort_keys=True)
    return hashlib.sha256(payload.encode('utf-8')).hexdigest()


def content_check_enabled(settings=None) -> bool:
    from services.settings_service import SettingsService, parse_bool
    settings = settings or SettingsService()
    from services.setting_registry import default_of
    return parse_bool(settings.get('ADV_CONTENT_CHECK_ENABLED'), default_of('ADV_CONTENT_CHECK_ENABLED'),
                      key='ADV_CONTENT_CHECK_ENABLED')


def public_download_enabled(settings=None) -> bool:
    """ADV-15: may the check download from Maven Central, PyPI and npm when nothing local has the package?

    INT-09 part 4: never while the intel feed is on, whatever the switch holds. An install on the feed contacts no
    other data source (user, 2026-10-09): the checks read the local content index, the feed's tables and the
    customer's own registry profiles, and a package none of them has stays undecided (`reason: no_index`).
    This is the one decision: ``ContentContext.build`` (so the content check and the CPE check's ``ReleaseStore``),
    the CPE readiness card, Connected features' ``package_content`` row and the request gate in ``http_get`` and
    ``http_exists`` all ask it or ``feed_closes_public_download``, so a row and a request cannot disagree.
    """
    from services.setting_registry import default_of
    from services.settings_service import SettingsService, SettingUnreadable, parse_bool
    settings = settings or SettingsService()
    if not parse_bool(settings.get('ADV_CONTENT_PUBLIC_DOWNLOAD_ENABLED'),
                      default_of('ADV_CONTENT_PUBLIC_DOWNLOAD_ENABLED'), key='ADV_CONTENT_PUBLIC_DOWNLOAD_ENABLED'):
        return False
    try:
        return not feed_closes_public_download(settings, strict=True)
    except SettingUnreadable:
        # INT-09 review F2: a feed switch that cannot be read is not "feed off". The primary switch above may come
        # from the environment and say yes while the database is down, which is exactly when this must say no.
        return False


def feed_closes_public_download(settings=None, strict=False) -> bool:
    """INT-09 part 4: whether the intel feed is on (``intel_feed_client.feed_enabled``), which closes every public
    artifact download of the content and CPE checks. A registry profile is the customer's own system and stays.

    ``strict=True`` (the decisions that open or close a request) raises ``SettingUnreadable`` when the settings
    backend cannot answer; the default is the lenient read the pages use to describe the state."""
    from services.intel_feed_client import feed_enabled
    return feed_enabled(settings, strict=strict)


def _public_request_refused() -> bool:
    """The request gate of ``http_get`` and ``http_exists`` for a URL with no registry profile behind it (the public
    registries). A backstop behind ``ContentContext.may_fetch``: a hand-made context, or a caller that never asked it,
    still sends nothing while the feed is on. Outside an application context there is no installation, so no feed;
    an unreadable settings backend is not a yes: the strict read raises there and the request is refused (INT-09
    review F2; the lenient read answered "off" on a database error, so this refusal could never fire)."""
    from flask import has_app_context
    from services.settings_service import SettingUnreadable
    if not has_app_context():
        return False
    try:
        return feed_closes_public_download(strict=True)
    except SettingUnreadable:
        logger.warning('Public artifact request refused: the intel feed setting could not be read')
        return True


def record_content_results(session, finding_ids=None, *, settings=None, ctx=None) -> dict:
    """Check and record the content result of every open finding whose name verdict is mismatch or undecided.

    Only while `ADV_CONTENT_CHECK_ENABLED` is on: with it off nothing is downloaded and nothing is written, and a
    missing result means "not checked". A row is checked again only when it has no answer yet (no result, or
    undecided) or its advisory fingerprint changed (`advisory_fingerprint`); the daily sync alone never re-runs it,
    so a registry that is briefly unreachable cannot flip a settled finding open and closed again.
    Commits per finding, so a long run keeps what it learned.

    ADV-16 round two: a stored result whose name verdict left `CHECKED_VERDICTS` is withdrawn first
    (`_withdraw_left_verdicts`), whatever the switch says: it downloads nothing, and reopening a closure that no
    longer holds must not wait for the check to be on (as `apply_content_reopens` does not).

    ADV-28 train 2: a Maven finding whose scanned file is another artifact than the scanner named is judged by the
    file (`check_finding`). A settled row stored before that, or one whose file changed, is checked once more
    (`artifact_recheck_needed`, counted as `artifact_rechecked`); nothing else is rechecked because of it. When that
    recheck is `undecided` only because nothing could be read, the old answer stays and the next sweep tries again
    (`artifact_recheck_deferred`, `store_rechecked_content_result`).
    """
    from models.native import NativeFinding, NativeFindingAdvisoryVerdict
    from services.findings_service import FindingsService
    stats = {'checked': 0, 'skipped_unchanged': 0, CARRIES_CODE: 0, PARTIAL_RESULT: 0, ABSENT: 0, UNDECIDED: 0}
    _withdraw_left_verdicts(session, finding_ids, stats)
    if not content_check_enabled(settings):
        stats['disabled'] = True
        return stats
    ctx = ctx or ContentContext.build(session, settings)
    # Open findings, and the ones this check closed: those stay under watch, so a finding whose advisory now names
    # code its artifact does carry is reopened (`apply_content_reopens`).
    query = (session.query(NativeFindingAdvisoryVerdict, NativeFinding)
             .join(NativeFinding, NativeFinding.id == NativeFindingAdvisoryVerdict.finding_id)
             .filter(NativeFindingAdvisoryVerdict.verdict.in_(CHECKED_VERDICTS),
                     FindingsService._robust_active_filter()
                     | (NativeFindingAdvisoryVerdict.auto_action == AUTO_DISMISSED)))
    if finding_ids is not None:
        query = query.filter(NativeFindingAdvisoryVerdict.finding_id.in_(list(finding_ids)))
    for verdict, finding in query.order_by(NativeFindingAdvisoryVerdict.finding_id).all():
        fingerprint = advisory_fingerprint(verdict)
        settled = (verdict.content_result not in (None, UNDECIDED)
                   and verdict.content_advisory_fingerprint == fingerprint)
        if settled and not artifact_recheck_needed(finding, verdict):
            stats['skipped_unchanged'] += 1
            continue
        if settled:
            # ADV-28 train 2: a settled row whose scanned file is not the scanner's name was judged by the name; it is
            # judged by the file now, once (the file's marker keeps it from being checked again).
            stats['artifact_rechecked'] = stats.get('artifact_rechecked', 0) + 1
        result, evidence = check_finding(ctx, finding, verdict)
        if settled and not store_rechecked_content_result(verdict, result, evidence, fingerprint):
            # The file could not be read: the settled answer stands and the next sweep tries again.
            session.commit()
            stats['artifact_recheck_deferred'] = stats.get('artifact_recheck_deferred', 0) + 1
            continue
        if not settled:
            store_content_result(verdict, result, evidence, fingerprint)
        session.commit()
        stats['checked'] += 1
        stats[result] += 1
    return stats


def store_content_result(verdict, result, evidence, fingerprint=None) -> None:
    """Write a content check's answer on the verdict row (nothing is committed): the record_content_results path and
    the RETRO relabel (ADV-28) store it the same way."""
    verdict.content_result = result
    verdict.content_evidence = evidence
    verdict.content_checked_at = _now()
    verdict.content_advisory_as_of = verdict.advisory_data_as_of
    verdict.content_advisory_fingerprint = fingerprint or advisory_fingerprint(verdict)


def _deferred_artifact(verdict, result, evidence):
    """ADV-28 train 2 (review F1): the `artifact` evidence to keep beside a settled row's old items when its recheck
    under the jar rule is `undecided` only because nothing could be read, else None.

    That is: the row has an answer to keep, the file decides, and every file-pair outcome is `unavailable`. An
    `undecided` that comes from the `file_is_advisory_package` clamp, from `same_distribution` or from a real mixed
    comparison is an answer and is not deferred.
    """
    if verdict.content_result in (None, UNDECIDED) or result != UNDECIDED:
        return None
    items = [item for item in evidence or [] if isinstance(item, dict)]
    artifact = next((item['artifact'] for item in items if isinstance(item.get('artifact'), dict)), None)
    if not artifact or not artifact.get('decides') or artifact.get('file_is_advisory_package'):
        return None
    if any(item.get('same_distribution') for item in items):
        return None
    outcomes = list((artifact.get('compare_outcomes') or {}).values())
    if not outcomes or any(outcome != UNAVAILABLE for outcome in outcomes):
        return None
    kept = {key: value for key, value in artifact.items() if key not in ('decides', 'name_result', 'name_outcomes')}
    kept['deferred'] = True
    return kept


def store_rechecked_content_result(verdict, result, evidence, fingerprint=None) -> bool:
    """Write a settled row's recheck (nothing is committed); False when it was deferred instead (`_deferred_artifact`).

    A deferred recheck keeps the stored result, its fingerprint and its items, and attaches the file's `artifact`
    evidence (identity, `compare_result`, `compare_outcomes`, `deferred`) beside the items, without the `decides`
    marker, so the next sweep checks the row again. One helper for `record_content_results` and the RETRO relabel.
    """
    artifact = _deferred_artifact(verdict, result, evidence)
    if artifact is None:
        store_content_result(verdict, result, evidence, fingerprint)
        return True
    verdict.content_evidence = [dict(item, artifact=artifact) if isinstance(item, dict) else item
                                for item in verdict.content_evidence or []]
    return False


def _withdraw_left_verdicts(session, finding_ids, stats) -> None:
    """ADV-16 round two: a row whose name verdict left `CHECKED_VERDICTS` but still carries a content result.

    The result answered "does this artifact carry the advisory's code" for a name verdict that no longer holds, so it
    is set to `undecided`, with an evidence note naming the new verdict (`VERDICT_LEFT_REASON`). A finding this check
    had closed on it is then reopened by `apply_content_reopens`. Open findings and this check's closures only, as
    for the check itself; a row already carrying the note for the same verdict is left alone.
    """
    from models.native import NativeFinding, NativeFindingAdvisoryVerdict
    from services.findings_service import FindingsService
    from sqlalchemy import or_
    query = (session.query(NativeFindingAdvisoryVerdict)
             .join(NativeFinding, NativeFinding.id == NativeFindingAdvisoryVerdict.finding_id)
             .filter(or_(NativeFindingAdvisoryVerdict.verdict.is_(None),
                         NativeFindingAdvisoryVerdict.verdict.notin_(CHECKED_VERDICTS)),
                     NativeFindingAdvisoryVerdict.content_result.isnot(None),
                     FindingsService._robust_active_filter()
                     | (NativeFindingAdvisoryVerdict.auto_action == AUTO_DISMISSED)))
    if finding_ids is not None:
        query = query.filter(NativeFindingAdvisoryVerdict.finding_id.in_(list(finding_ids)))
    for verdict in query.order_by(NativeFindingAdvisoryVerdict.finding_id).all():
        note = {'outcome': UNSUPPORTED, 'reason': VERDICT_LEFT_REASON, 'verdict': verdict.verdict}
        if verdict.content_result == UNDECIDED and list(verdict.content_evidence or []) == [note]:
            stats['skipped_unchanged'] += 1
            continue
        verdict.content_result = UNDECIDED
        verdict.content_evidence = [note]
        verdict.content_checked_at = _now()
        session.commit()
        stats['verdict_left'] = stats.get('verdict_left', 0) + 1


# -- step (b): closing on the result, reopening, and running it -----------------------------------------------------

AUTO_DISMISSED = 'dismissed_fp'
AUTO_REOPENED = 'reopened'
HUMAN_REOPENED = 'human_reopened'

SYSTEM_ACTOR_NAME = 'Advisory content check'
SYSTEM_ACTOR_EMAIL = 'advisory-content@secops.local'
#: The advisory data a closing decision rests on must be this recent (ADV-13, item 5).
ADVISORY_FRESHNESS = timedelta(days=7)
CONTENT_SWEEP_JOB_NAME = 'advisory_content_sweep'

from services.threat_intel_service import BLOCK_VERIFIED as _BLOCK_VERIFIED  # noqa: E402

# Why a finding the content check found no code in is still left to a person. Reason codes, for the dry run.
BLOCK_NOT_ABSENT = 'not_absent'
BLOCK_ALREADY_ACTED = 'already_acted'
BLOCK_NOT_OPEN = 'not_open'
BLOCK_HUMAN_ACTION = 'human_action'
BLOCK_HUMAN_ASSESSMENT = 'human_assessment'
#: AUTOCLOSE-VERIFIED-01: a person verified the finding (`threat_intel_service.verified_blocker`).
BLOCK_VERIFIED = _BLOCK_VERIFIED
BLOCK_FP_WITHDRAWN = 'fp_withdrawn'
BLOCK_ADVISORY_STALE = 'advisory_stale'
BLOCK_RISK_UNTRACKED = 'risk_untracked'
BLOCK_ADVISORY_ID_ONLY = 'advisory_id_only'
#: ADV-28: the file the finding scanned (`file_path`) is itself one of the advisory's packages, at a version inside its
#: vulnerable range (or one that cannot be compared), whatever name the scanner gave it.
BLOCK_FILE_IS_ADVISORY_PACKAGE = 'file_is_advisory_package'

#: What a name verdict may have been judged by for this check to close its finding (ADV-17). Both kinds: a verdict
#: judged by the finding's GitHub advisory id, because its scanner gave no CVE, closes like one judged by a CVE (user
#: decision, 2026-10-03). Kept as a named allow-list so the scope can be narrowed again in one place: a kind removed
#: here leaves its findings to people (`BLOCK_ADVISORY_ID_ONLY`), and the dry run counts them under that reason.
#: Same pattern as No-Fix's `NO_FIX_ECOSYSTEMS`.
AUTO_DISMISS_IDENTITY_KINDS = frozenset({'cve', 'advisory_id'})
#: ADV-16 round two: the name verdict is no longer one the content check applies to (`CHECKED_VERDICTS`).
BLOCK_VERDICT_NOT_CHECKED = 'verdict_not_checked'
#: The evidence note `record_content_results` leaves on a row whose name verdict left `CHECKED_VERDICTS`.
VERDICT_LEFT_REASON = 'verdict_not_checked'


def _actor():
    from utils.audit import system_actor
    return system_actor(SYSTEM_ACTOR_NAME, email=SYSTEM_ACTOR_EMAIL)


def auto_dismiss_enabled(settings=None) -> bool:
    from services.settings_service import SettingsService, parse_bool
    settings = settings or SettingsService()
    from services.setting_registry import default_of
    return parse_bool(settings.get('ADV_CONTENT_AUTO_DISMISS_ENABLED'), default_of('ADV_CONTENT_AUTO_DISMISS_ENABLED'),
                      key='ADV_CONTENT_AUTO_DISMISS_ENABLED')


def fp_ever_withdrawn(session, finding_id) -> bool:
    """Whether anyone but this check ever took the finding out of a false positive.

    Read from the lifecycle events every withdrawal path writes (the status toggle, withdrawing a bundle, removing a
    finding from one), so it covers decisions made before ADV-13 and findings that had no verdict row yet. It does not
    tell a person from another automation; either way the finding was put back in front of people, and this check
    does not close it again (ADV-06 decision, item 5: a human decision is sticky).
    """
    from models.native import NativeFindingLifecycleEvent
    return session.query(NativeFindingLifecycleEvent.id).filter(
        NativeFindingLifecycleEvent.finding_id == finding_id,
        NativeFindingLifecycleEvent.old_state == 'false_positive',
        NativeFindingLifecycleEvent.new_state != 'false_positive',
        db_or_null_ne(NativeFindingLifecycleEvent.actor_email, SYSTEM_ACTOR_EMAIL),
    ).first() is not None


def db_or_null_ne(column, value):
    return (column.is_(None)) | (column != value)


def dismissal_blocker(session, finding, verdict, *, now=None, intel=None, cache=None):
    """Why this finding must not be closed on its content result, or None when it may be.

    `cache`: a dict kept for one pass over many findings (the project index of `untracked_advisory_risk`).
    """
    from models.dashboard import AIReview
    from services.findings_service import FindingsService
    from services.threat_intel_service import kev_or_urgent_blocker, verified_blocker
    from models.native import NativeFinding
    now = now or _now()
    if verdict.content_result != ABSENT:
        return BLOCK_NOT_ABSENT
    if verdict.verdict not in CHECKED_VERDICTS:
        # ADV-16 round two: the name verdict moved (to `match`, say) after the content was checked. The stored
        # `absent` answered a question that no longer applies; `record_content_results` turns it to undecided.
        return BLOCK_VERDICT_NOT_CHECKED
    # ADV-28: the scanned jar is the advisory's own package in its vulnerable range; the scanner's name compared the
    # wrong artifact. Before everything that depends on who acted, so the dry run counts every such finding here.
    if file_is_advisory_package(finding, verdict, session=session, cache=cache):
        return BLOCK_FILE_IS_ADVISORY_PACKAGE
    if verdict.auto_action in (AUTO_DISMISSED, HUMAN_REOPENED):
        return BLOCK_ALREADY_ACTED
    is_open = session.query(NativeFinding.id).filter(
        NativeFinding.id == finding.id, FindingsService._robust_active_filter()).first() is not None
    if not is_open:
        return BLOCK_NOT_OPEN
    if verdict.human_action:
        return BLOCK_HUMAN_ACTION
    if session.query(AIReview.id).filter(AIReview.finding_id == finding.id,
                                         AIReview.human_assessment.isnot(None)).first() is not None:
        return BLOCK_HUMAN_ASSESSMENT
    # AUTOCLOSE-VERIFIED-01: a person's statement that the finding is real is as sticky as their other decisions.
    if verified_blocker(finding):
        return BLOCK_VERIFIED
    if fp_ever_withdrawn(session, finding.id):
        return BLOCK_FP_WITHDRAWN
    # "The advisory sync ran in the last 7 days": the verdict's own advisory_data_as_of is the latest sync the verdict
    # sweep saw, refreshed every day while syncing works. Not when the content was checked: that moves only when the
    # advisory fingerprint does (organizer, 2026-09-29).
    as_of = verdict.advisory_data_as_of
    if as_of is None or now - _naive(as_of) > ADVISORY_FRESHNESS:
        return BLOCK_ADVISORY_STALE
    # The advisory's own package is in this project, in its vulnerable range, and nothing in the project reports this
    # CVE for it: this finding is then the project's only sign of that risk, and closing it would erase it (organizer
    # measurement, 2026-09-29: 264 of 7,405 closures; litellm, and Spring and Netty modules in other environments).
    if untracked_advisory_risk(session, finding, verdict, cache):
        return BLOCK_RISK_UNTRACKED
    # Only KEV and urgent, deliberately not all of `auto_action_blocker`: an unscored or stale-scored finding is
    # blocked there because its score cannot be trusted, and this decision does not rest on the score. It rests on
    # the artifact's content (ADV-06 decision, 2026-09-29, item 4; organizer, 2026-09-29). The dry run still counts
    # what the full blocker would have held back (`dry_run_summary`).
    blocker = kev_or_urgent_blocker(finding, session=session, intel=intel)
    if blocker:
        return blocker
    # ADV-17: last but one, so that the dry run's count of this reason is what allowing it would close (less what
    # part 11 below would still hold).
    from services.advisory_verdict_service import verdict_identity_kind
    if verdict_identity_kind(verdict) not in AUTO_DISMISS_IDENTITY_KINDS:
        return BLOCK_ADVISORY_ID_ONLY
    # CPE-02 part 11, last: a package-level match (an OSS Index claim in the Dependency-Check report, or a
    # package-matching scanner reporting this CVE for this package in the project) confirms the CVE for this
    # package; a name mismatch does not close it. Only narrows: the dry run counts exactly what it holds back.
    from services.cpe_package_confirmation import PACKAGE_CONFIRMED, package_confirmation
    if package_confirmation(session, finding):
        return PACKAGE_CONFIRMED
    return None


def file_is_advisory_package(finding, verdict, identity=None, *, session=None, cache=None):
    """ADV-28: {'package', 'version', 'in_range'} when the file the finding scanned is one of the advisory's Maven
    packages at a version inside its vulnerable ranges (`in_range` True) or one that cannot be compared (None:
    unknown is not permission); None otherwise, and for a finding whose file is the artifact its scanner named.

    The advisory's packages are matched on the artifact id, whole (`_names_package`), not on the groupId the identity
    assumes: a wrong group must not let the file pass.

    FEED-ENRICH-01 part 5: with `session` (only the dismissal blocker passes it), a version outside the advisory's own
    ranges is compared once more with a derived fix version's wider range beside them (`derived_ranges`), so the
    answer can only move from None to a hit, which holds the finding. Callers for whom a hit is not a hold (the derived
    findings' "the file is in the scan") do not pass it. With `session` the file's name is also looked up in the
    enrichment's `artifact_file_name` rows when the identity gave no hit (`file_named_advisory_package`), which can
    only add a hit too.
    """
    from services.artifact_identity import differing_identity
    identity = identity if identity is not None else differing_identity(finding)
    if identity and identity.get('differs'):
        ranges_by_package, _patched = advisory_ranges('maven', getattr(verdict, 'advisory_packages', None))
        widened = None
        for name, ranges in sorted(ranges_by_package.items()):
            if not _names_package('maven', name, [identity['package']]):
                continue
            in_range = version_in_ranges('maven', identity['version'], ranges)
            if in_range is False and session is not None:
                if widened is None:
                    widened = derived_ranges(session, finding, verdict, 'maven', cache)
                if widened.get(name):
                    in_range = version_in_ranges('maven', identity['version'], ranges + widened[name])
            if in_range is not False:
                return {'package': name, 'version': identity['version'], 'in_range': in_range,
                        'file': identity.get('file'), 'scanner_package': identity.get('scanner_package')}
    if session is not None:
        return file_named_advisory_package(session, finding, verdict, cache)
    return None


#: The `source` of a `file_is_advisory_package` hit the enrichment's file name rows gave.
SOURCE_ARTIFACT_FILE_NAME = 'artifact_file_name'


def file_named_advisory_package(session, finding, verdict, cache=None):
    """FEED-ENRICH-01 part 5 (`artifact_file_name`): {'package', 'version', 'in_range', 'file', 'scanner_package',
    'source'} when an enrichment row says the finding's scanned file (by its whole name) is one of the advisory's
    Maven packages, at a version inside its vulnerable ranges or one that cannot be compared; None otherwise.

    The file name gives the coordinate whatever group the scanner guessed (ADV-28 part 1 has to take the scanner's
    group). A hit only holds the finding (the dismissal blocker, and `check_finding` keeps the result off `absent`);
    the coordinate is never compared, so no answer that closes anything comes from it. Without rows: None."""
    from services.artifact_identity import ARCHIVE_SUFFIXES
    from services.advisory_enrichment_service import file_name_packages
    from services.parsers.base import scanned_file_name
    file_name = scanned_file_name(getattr(finding, 'file_path', None))
    if not file_name or not file_name.lower().endswith(ARCHIVE_SUFFIXES):
        return None
    ranges_by_package, _patched = advisory_ranges('maven', getattr(verdict, 'advisory_packages', None))
    if not ranges_by_package:
        return None
    keys = [getattr(verdict, 'cve', None), getattr(finding, 'cve', None), getattr(finding, 'resolved_cve', None),
            getattr(finding, 'advisory_id', None)] + list(getattr(verdict, 'advisory_ids', None) or [])
    by_name = {normalized_package_name(name): (name, ranges) for name, ranges in ranges_by_package.items()}
    for row in file_name_packages(session, keys=keys, file_name=file_name, cache=cache):
        name, ranges = by_name.get(normalized_package_name(row['package']), (None, None))
        if name is None:
            continue
        in_range = version_in_ranges('maven', row['version'], ranges)
        if in_range is not False:
            return {'package': name, 'version': row['version'], 'in_range': in_range, 'file': file_name,
                    'scanner_package': (getattr(finding, 'component_name', None) or '').strip() or None,
                    'source': SOURCE_ARTIFACT_FILE_NAME}
    return None


def file_name_hold_sentence(hit) -> str:
    """The one plain sentence for a `file_named_advisory_package` hit: why the content check is left to a person.

    Plain English for stored text (a reopen note, the audit detail); the finding card says the same in its own
    translated words. The file name comes from scan data: whitespace is collapsed and the length capped, and
    whoever shows the note escapes it."""
    file_name = re.sub(r'\s+', ' ', str(hit.get('file') or '')).strip()[:200]
    package = re.sub(r'\s+', ' ', str(hit.get('package') or '')).strip()[:200]
    return (f"The scanned file {file_name} is a known file of {package} (feed: artifact file names), so this check "
            f"needs a person.")


def stored_file_name_hit(evidence):
    """The `artifact_file_name` hit `check_finding` recorded on a verdict's content evidence, or None."""
    for item in evidence or []:
        hit = item.get('artifact_file_name') if isinstance(item, dict) else None
        if isinstance(hit, dict) and hit.get('file') and hit.get('package'):
            return hit
    return None


def normalized_package_name(name):
    """Lower case, every run of `-`, `_` and `.` read as one `-` (PEP 503, applied to every ecosystem here), and no
    PEP 508 extras (`googleapis-common-protos[grpc]` is `googleapis-common-protos`; finding 239336)."""
    from services.advisory_ecosystems import without_extras
    return re.sub(r'[-_.]+', '-', without_extras(name)).lower()


def _names_package(ecosystem, advisory_package, names) -> bool:
    """Whether any of a finding's component names is the advisory package, both normalized.

    Every ecosystem: the same normalized name. Maven also: the bare artifact id, or anything ending in `:artifact`.
    """
    target = normalized_package_name(advisory_package)
    if not target:
        return False
    names = [normalized_package_name(n) for n in names if (n or '').strip()]
    if ecosystem == 'maven':
        artifact = target.split(':')[-1]
        return any(n == target or n.split(':')[-1] == artifact for n in names)
    return target in names


def version_in_ranges(ecosystem, version, ranges):
    """True or False when `version` can be compared with every range, None when it cannot (unknown is not
    permission). An empty range is every version."""
    version = (version or '').strip()
    if not version:
        return None
    ranges = [r or '' for r in ranges] or ['']
    if ecosystem == 'maven':
        if not re.search(r'\d', version):
            return None
        for version_range in ranges:
            for clause in version_range.split(','):
                clause = clause.strip()
                if clause and (not _RANGE_CLAUSE_RE.match(clause) or not re.search(r'\d', clause)):
                    return None
        return any(maven_in_range(version, r) for r in ranges)
    try:
        parsed = Version(version)
        specifiers = [SpecifierSet(re.sub(r'\s+', '', r)) for r in ranges]
    except (InvalidVersion, InvalidSpecifier):
        return None
    # A pre-release is still that version for a vulnerability range; SpecifierSet leaves it out unless asked.
    return any(spec.contains(parsed, prereleases=True) for spec in specifiers)


def _project_of(session, finding, cache):
    from models.native import NativeEnvironment, NativeTest
    key = ('test', finding.test_id)
    if key not in cache:
        cache[key] = (session.query(NativeEnvironment.product_id)
                      .join(NativeTest, NativeTest.environment_id == NativeEnvironment.id)
                      .filter(NativeTest.id == finding.test_id).scalar())
    return cache[key]


def _project_packages(session, project_id, cache):
    """Every finding of one project (all environments and tests, open or closed), indexed by normalized component
    name and by its last `:` segment (a Maven artifact id). One query per project and run. Each row also carries its
    `test_id`, `environment_id` and `open` (ADV-27).

    ADV-14: a withdrawn derived finding is left out. It is the application taking its own record back, so it tracks
    nothing, and the wrong findings it stood for are held for untracked risk again.

    ADV-28: a Maven finding whose scanned file is another artifact than its scanner's name (`artifact_identity`) gets a
    second row, under the file's coordinate and version (`source: file_path`), with the same id, place and CVEs. The
    scanner's row stays, so whatever matched before still matches; `untracked_advisory_risk` makes sure the second row
    can only add held-back risk (`_untracked_hit`)."""
    from types import SimpleNamespace
    from sqlalchemy import or_
    from models.native import NativeEnvironment, NativeFinding, NativeTest
    from services.artifact_identity import ARCHIVE_SUFFIXES, SOURCE_FILE_PATH, differing_identity
    from services.derived_finding_service import WITHDRAWN_KINDS
    key = ('project', project_id)
    if key not in cache:
        by_name, by_artifact = {}, {}
        rows = (session.query(NativeFinding.id, NativeFinding.component_name, NativeFinding.component_version,
                              NativeFinding.cve, NativeFinding.resolved_cve, NativeFinding.advisory_id,
                              NativeFinding.test_id, NativeTest.environment_id,
                              NativeFinding.active, NativeFinding.mitigated, NativeFinding.false_p,
                              NativeFinding.duplicate, NativeFinding.out_of_scope, NativeFinding.risk_accepted,
                              NativeFinding.file_path, NativeFinding.tags)
                .join(NativeTest, NativeTest.id == NativeFinding.test_id)
                .join(NativeEnvironment, NativeEnvironment.id == NativeTest.environment_id)
                .filter(NativeEnvironment.product_id == project_id, NativeFinding.component_name.isnot(None),
                        or_(NativeFinding.derived_kind.is_(None),
                            NativeFinding.derived_kind.notin_(WITHDRAWN_KINDS))))
        for (finding_id, name, version, cve, resolved_cve, advisory_id, test_id, environment_id, active, mitigated,
             false_p, duplicate, out_of_scope, risk_accepted, file_path, tags) in rows:
            normalized = normalized_package_name(name)
            if not normalized:
                continue
            row = {'id': finding_id, 'name': name, 'version': (version or '').strip(),
                   # ADV-27: where it lives and whether it is open (`FindingsService._robust_active_filter`), so a
                   # page can name the findings that track a risk.
                   'test_id': test_id, 'environment_id': environment_id,
                   'open': bool(active) and mitigated is None and not (false_p or duplicate or out_of_scope
                                                                         or risk_accepted),
                   'cves': {(c or '').strip().upper() for c in (cve, resolved_cve)} - {''},
                   # ADV-17: read only for a finding judged by its advisory id.
                   'advisory_id': (advisory_id or '').strip().upper()}
            by_name.setdefault(normalized, []).append(row)
            by_artifact.setdefault(normalized.split(':')[-1], []).append(row)
            if not (file_path or '').lower().rstrip().endswith(ARCHIVE_SUFFIXES):
                continue
            identity = differing_identity(SimpleNamespace(
                id=finding_id, component_name=name, component_version=version, file_path=file_path, tags=tags))
            if identity is None:
                continue
            jar = normalized_package_name(identity['package'])
            if not jar:
                continue
            jar_row = dict(row, name=identity['package'], version=identity['version'], source=SOURCE_FILE_PATH)
            by_name.setdefault(jar, []).append(jar_row)
            by_artifact.setdefault(jar.split(':')[-1], []).append(jar_row)
        cache[key] = (by_name, by_artifact)
    return cache[key]


def _environment_of(session, finding, cache):
    from models.native import NativeTest
    key = ('environment', finding.test_id)
    if key not in cache:
        cache[key] = session.query(NativeTest.environment_id).filter(NativeTest.id == finding.test_id).scalar()
    return cache[key]


def _advisory_packages_in_project(session, finding, verdict, cache, ecosystem=None):
    """For each package the advisory names in the finding's ecosystem that its project holds: ``(advisory_package,
    ranges, named_rows, tracks)``, `tracks(row)` being whether that finding of the project carries this CVE.

    Shared by `untracked_advisory_risk` (is the package's risk reported by nobody?) and `tracking_findings` (who
    reports it?), so that both read the same project index and the same rule.

    `ecosystem` (ADV-29): the canonical ecosystem to read the advisory's packages of, instead of the finding's own. A
    cross-ecosystem candidate's advisories name other ecosystems only (`untracked_risk_in_ecosystems`); every other
    caller leaves it None and reads exactly what it read before.
    """
    from services.advisory_ecosystems import canonical_ecosystem
    from services.no_fix_auto_ra_service import resolve_ecosystem_and_package
    if finding.test_id is None:
        return None, []
    if ecosystem is None:
        ecosystem, _package, _override = resolve_ecosystem_and_package(finding)
        ecosystem = canonical_ecosystem(ecosystem) if ecosystem else None
    ranges_by_package = {}
    for advisory in verdict.advisory_packages or []:
        if canonical_ecosystem(advisory.get('canonical_ecosystem') or advisory.get('ecosystem')) != ecosystem:
            continue
        if advisory.get('name'):
            ranges_by_package.setdefault(advisory['name'], []).append(advisory.get('vulnerable_version_range') or '')
    if not ranges_by_package:
        return ecosystem, []
    project_id = _project_of(session, finding, cache)
    if project_id is None:
        return ecosystem, []
    by_name, by_artifact = _project_packages(session, project_id, cache)
    cves = {(c or '').strip().upper() for c in (verdict.cve, finding.cve, finding.resolved_cve)} - {''}
    # ADV-17: a verdict judged by the finding's advisory id is tracked by a finding reporting that GHSA too.
    from services.advisory_verdict_service import IDENTITY_ADVISORY_ID, verdict_identity_kind
    by_advisory_id = verdict_identity_kind(verdict) == IDENTITY_ADVISORY_ID
    if by_advisory_id:
        cves.add((getattr(finding, 'advisory_id', None) or '').strip().upper())
        cves.discard('')

    def tracks(row):
        keys = row['cves'] | {row['advisory_id']} if by_advisory_id else row['cves']
        return bool(keys & cves)

    found = []
    for advisory_package, ranges in sorted(ranges_by_package.items()):
        target = normalized_package_name(advisory_package)
        candidates = by_artifact.get(target.split(':')[-1], []) if ecosystem == 'maven' else by_name.get(target, [])
        named = [row for row in candidates if row['id'] != finding.id
                 and _names_package(ecosystem, advisory_package, [row['name']])]
        if named:
            found.append((advisory_package, ranges, named, tracks))
    return ecosystem, found


def untracked_advisory_risk(session, finding, verdict, cache=None) -> list:
    """The advisory's packages this project holds in a vulnerable version with no finding of this CVE for them.

    For each advisory package of the finding's ecosystem, over every finding of the finding's project (all its
    environments and tests, open or closed) whose component name is that package (`_names_package`):
    - tracked: one of them carries this CVE (`cve` or `resolved_cve`); open or closed, a scanner or a person has
      dealt with it. Nothing to report;
    - otherwise at risk when any of their versions is inside one of the package's vulnerable ranges, or cannot be
      compared (unknown is not permission).
    Each hit is {'package', 'version', 'in_range': True | None}; empty when nothing is untracked. `cache` (a dict
    kept for one pass) holds each project's index, so a sweep asks the database once per project.

    ADV-27: this is the rule ADV-13 closes on, and it is project-wide. ADV-09's per-test state does not enter it.

    ADV-28: the rows of scanned files (`source: file_path`, `_project_packages`) are read too. A package is held when
    it is held with them, or when it is held without them (the rule before ADV-28): a file row that carries the CVE
    must never release a hold the scanners' names made.

    FEED-ENRICH-01 part 5: a package the ranges alone do not hold is asked once more with a derived fix version's wider
    range beside its own (`derived_ranges`); that can only add a hit. Whether a finding tracks the CVE is not touched.
    """
    cache = {} if cache is None else cache
    ecosystem, packages = _advisory_packages_in_project(session, finding, verdict, cache)
    return _untracked_hits(session, finding, verdict, ecosystem, packages, cache)


def untracked_risk_in_ecosystems(session, finding, verdict, ecosystems, cache=None) -> list:
    """ADV-29: `untracked_advisory_risk`'s rule, asked for each of `ecosystems` (canonical names) instead of the
    finding's own.

    A cross-ecosystem candidate's advisories name packages of other ecosystems only, so the finding's own ecosystem
    holds none of them. This reads, for each named ecosystem, the advisory's packages of that ecosystem over the same
    project index, and returns the hits of all of them (each also carries its `ecosystem`). Empty when the project
    holds none of the named packages in a vulnerable (or not comparable) version without a finding of this CVE on it.
    `untracked_advisory_risk` itself is unchanged: it is this rule for the finding's own ecosystem.
    """
    cache = {} if cache is None else cache
    hits = []
    for ecosystem in sorted(set(ecosystems or ())):
        _eco, packages = _advisory_packages_in_project(session, finding, verdict, cache, ecosystem=ecosystem)
        hits.extend(dict(hit, ecosystem=ecosystem)
                    for hit in _untracked_hits(session, finding, verdict, ecosystem, packages, cache))
    return hits


def _untracked_hits(session, finding, verdict, ecosystem, packages, cache):
    """The body of `untracked_advisory_risk` for one ecosystem and the packages `_advisory_packages_in_project` found."""
    from services.artifact_identity import SOURCE_FILE_PATH
    derived = None
    hits = []
    for advisory_package, ranges, named, tracks in packages:
        scanner_rows = [r for r in named if r.get('source') != SOURCE_FILE_PATH]
        row = _untracked_hit(ecosystem, ranges, named, tracks)
        if row is None:
            row = _untracked_hit(ecosystem, ranges, scanner_rows, tracks)
        if row is None:
            if derived is None:
                derived = derived_ranges(session, finding, verdict, ecosystem, cache)
            widened = derived.get(advisory_package)
            if widened:
                row = (_untracked_hit(ecosystem, ranges + widened, named, tracks)
                       or _untracked_hit(ecosystem, ranges + widened, scanner_rows, tracks))
        if row is not None:
            row, in_range = row
            hits.append({'package': advisory_package, 'version': row['version'] or None, 'in_range': in_range})
    return hits


def derived_ranges(session, finding, verdict, ecosystem, cache=None):
    """FEED-ENRICH-01 part 5: {advisory package: [widened ranges]} for the verdict's advisory rows of `ecosystem` that
    give no fixed version and whose `<= X` range a derived fix version widens
    (`advisory_enrichment_service.widened_ranges`). Only ever read beside the advisory's own ranges, to add a hold;
    never in the content comparison itself (`check_pair`), whose answer can close a finding."""
    from services.advisory_ecosystems import canonical_ecosystem
    from services.advisory_enrichment_service import widened_ranges
    packages = {}
    for advisory in getattr(verdict, 'advisory_packages', None) or []:
        if canonical_ecosystem(advisory.get('canonical_ecosystem') or advisory.get('ecosystem')) != ecosystem:
            continue
        if advisory.get('name'):
            packages.setdefault(advisory['name'], []).append((advisory.get('vulnerable_version_range') or '',
                                                              advisory.get('first_patched_version')))
    if not packages:
        return {}
    keys = [getattr(verdict, 'cve', None), getattr(finding, 'cve', None), getattr(finding, 'resolved_cve', None),
            getattr(finding, 'advisory_id', None)] + list(getattr(verdict, 'advisory_ids', None) or [])
    widened = widened_ranges(session, keys=keys, ecosystem=ecosystem, packages=packages, cache=cache)
    return {name: sorted(set(by_range.values())) for name, by_range in widened.items()}


def _untracked_hit(ecosystem, ranges, named, tracks):
    """(row, in_range) of the first of `named` (by id) inside `ranges` or not comparable, when none of them carries
    the CVE; None otherwise."""
    if not named or any(tracks(row) for row in named):
        return None
    for row in sorted(named, key=lambda r: (r['id'], r.get('source') or '')):
        in_range = version_in_ranges(ecosystem, row['version'], ranges)
        if in_range is not False:
            return row, in_range
    return None


#: The most trackers a page or a note names; the rest are left out, not counted.
MAX_TRACKERS = 10


def tracking_findings(session, finding, verdict, cache=None, limit=MAX_TRACKERS) -> list:
    """ADV-27: the findings of the finding's project that carry this CVE on a package the advisory names.

    The same project-wide set `untracked_advisory_risk` treats as "tracked" (`cve` or `resolved_cve`, open or
    closed, any environment or test). Each row is {'id', 'package', 'version', 'open', 'same_environment',
    'same_test'}, open before closed, the finding's own environment before other environments, then by id; at most
    `limit`. Empty when nothing tracks the risk: then the finding is the CVE's only record in its project.
    """
    cache = {} if cache is None else cache
    _ecosystem, packages = _advisory_packages_in_project(session, finding, verdict, cache)
    if not packages:
        return []
    from services.artifact_identity import SOURCE_FILE_PATH
    environment_id = _environment_of(session, finding, cache)
    seen, rows = set(), []
    for _package, _ranges, named, tracks in packages:
        # ADV-28: a finding listed under its scanned file and under its scanner's name is named by its file.
        for row in sorted(named, key=lambda r: r.get('source') != SOURCE_FILE_PATH):
            if row['id'] in seen or not tracks(row):
                continue
            seen.add(row['id'])
            rows.append({'id': row['id'], 'package': row['name'], 'version': row['version'] or None,
                         'open': row['open'], 'same_environment': row['environment_id'] == environment_id,
                         'same_test': row['test_id'] == finding.test_id})
    rows.sort(key=lambda r: (not r['open'], not r['same_environment'], r['id']))
    return rows[:limit]


def _naive(value):
    return value.astimezone(timezone.utc).replace(tzinfo=None) if getattr(value, 'tzinfo', None) else value


def _dismissal_note(session, finding, verdict, cache=None):
    """The false-positive justification: what was compared, what was found, where the advisory's package is."""
    from services.advisory_verdict_service import (IDENTITY_ADVISORY_ID, _test_siblings, finding_identity_keys,
                                                   sibling_carries_cve, verdict_identity_kind)
    from services.content_source_service import is_npm_tarball_check
    from services.artifact_identity import differing_identity
    own_name = f"{verdict.package_name or finding.component_name} {finding.component_version or ''}".rstrip()
    lines = [f"The advisory content check found none of the advisory package's code in {own_name}."]
    identity = differing_identity(finding)
    if identity is not None:
        # ADV-28: say which file was scanned when it is not the artifact the scanner named.
        scanner = f"{identity['scanner_package']} {identity['scanner_version']}".rstrip()
        lines.append(f"The scanned file is {identity['file']} ({identity['package']} {identity['version']}); the "
                     f"scanner named it {scanner}.")
    for item in verdict.content_evidence or []:
        if item.get('outcome') == NO_CODE:
            lines.append(f"- {item.get('advisory_package')}: this artifact holds no code at all.")
        elif item.get('outcome') == AGGREGATE:
            lines.append(f"- {item.get('advisory_package')} {item.get('advisory_version') or ''}: a coordinate "
                         f"without code (a distribution POM); decided by the other packages the advisory names.")
        elif is_npm_tarball_check(item):
            # ADV-27: npm compares no file list of the advisory's package; it looks in the finding's own tarball
            # for `node_modules/<advisory package>/`. Say that, not a count that was never made.
            pkg = item.get('advisory_package')
            if item.get('outcome') == BUNDLED:
                lines.append(f"- {own_name}'s published package bundles {pkg} ({item.get('shared', 0)} of its "
                             f"{item.get('finding_entries')} files are under node_modules/{pkg}/).")
            else:
                lines.append(f"- {own_name}'s published package does not bundle {pkg} (none of its "
                             f"{item.get('finding_entries')} files is under node_modules/{pkg}/).")
        else:
            stand_in = (' (the nearest published version: no vulnerable version is published)'
                        if item.get('advisory_version_basis') == NEAREST_PUBLISHED else '')
            lines.append(f"- {item.get('advisory_package')} {item.get('advisory_version') or ''}{stand_in}: "
                         f"{item.get('shared', 0)} of its {item.get('advisory_entries', '?')} code files are in this "
                         f"artifact of {item.get('finding_entries', '?')}.")
    advisory_packages = {(item.get('advisory_package') or '').lower() for item in verdict.content_evidence or []}
    cve = (finding.cve or '').strip().upper()
    # ADV-17: for a verdict judged by the advisory id, the same advisory, not "the same blank CVE".
    own_keys = (finding_identity_keys(finding, IDENTITY_ADVISORY_ID)
                if verdict_identity_kind(verdict) == IDENTITY_ADVISORY_ID else None)

    def same(sibling):
        if own_keys is None:
            return sibling_carries_cve(sibling, cve)
        return bool(finding_identity_keys(sibling, IDENTITY_ADVISORY_ID) & own_keys)

    owners, owner_ids = [], set()
    for s in _test_siblings(session, finding.test_id):
        # ADV-28: a sibling listed under its scanned file and under its scanner's name is named once.
        if (s['id'] != finding.id and s['id'] not in owner_ids
                and (s['package'] or '').lower() in advisory_packages and same(s)):
            owners.append(s)
            owner_ids.add(s['id'])
    if owners:
        lines.append('The advisory\'s package in this scan: ' + ', '.join(
            f"finding #{s['id']} ({s['package']} {s['version'] or ''}".rstrip() + (')' if s['open'] else ', closed)')
            for s in owners))
    # ADV-27: who tracks the risk, project-wide (the rule this closure passed), same environment first.
    trackers = tracking_findings(session, finding, verdict, cache)
    open_trackers = [t for t in trackers if t['open']]
    closed_trackers = [t for t in trackers if not t['open']]

    def describe_trackers(rows):
        return ', '.join(f"#{t['id']} ({t['package']} {t['version'] or ''}".rstrip() + ')' for t in rows)
    if open_trackers:
        lines.append('Tracked by ' + describe_trackers(open_trackers) + ' (open findings of this CVE in this project).')
    elif closed_trackers:
        lines.append('Carried only by closed findings of this CVE in this project: '
                     + describe_trackers(closed_trackers) + '.')
    if verdict.advisory_ids:
        lines.append('Advisory: ' + ', '.join(verdict.advisory_ids))
    return '\n'.join(lines)


def _lock_for_closing(session, finding_id):
    """The finding and its verdict row, read again under `FOR UPDATE`, in that order.

    The order every other writer of both rows uses: a status transition locks the finding first
    (`finding_state_service._lock_finding`) and `note_false_positive_withdrawn` then writes the verdict, and the verdict
    upsert locks verdict rows only. `populate_existing` replaces what the session holds with the committed values.
    Either is None when its row is gone.
    """
    from models.native import NativeFinding, NativeFindingAdvisoryVerdict
    finding = (session.query(NativeFinding).filter(NativeFinding.id == finding_id)
               .populate_existing().with_for_update().first())
    verdict = (session.query(NativeFindingAdvisoryVerdict)
               .filter(NativeFindingAdvisoryVerdict.finding_id == finding_id)
               .populate_existing().with_for_update().first())
    return finding, verdict


def apply_content_dismissals(session, finding_ids=None, *, settings=None) -> dict:
    """Mark false positive every open finding the content check found no advisory code in, and no gate holds back.

    Only while `ADV_CONTENT_AUTO_DISMISS_ENABLED` is on. Goes through the one false-positive path the AI auto-FP uses
    (`mark_false_positive`), as the system actor, with its audit row in the same transaction; one commit per finding.
    `human_action` is left alone: it is ADV-06's precision record and counts people only.
    A finding that passes the blockers is locked with its verdict row and checked again before it is closed
    (`_lock_for_closing`, CPE-02 part 1), so it is closed on the name verdict that is current, not on the one read
    before a concurrent recompute committed.
    """
    from models.native import NativeFinding, NativeFindingAdvisoryVerdict
    from services.false_positive_service import mark_false_positive
    from utils.async_sync import trigger_finding_sync
    from utils.audit import forward_audit, log_action
    stats = {'dismissed': 0, 'blocked': {}}
    if not auto_dismiss_enabled(settings):
        stats['disabled'] = True
        return stats
    query = session.query(NativeFindingAdvisoryVerdict).filter(NativeFindingAdvisoryVerdict.content_result == ABSENT)
    if finding_ids is not None:
        query = query.filter(NativeFindingAdvisoryVerdict.finding_id.in_(list(finding_ids)))
    cache = {}
    for verdict in query.order_by(NativeFindingAdvisoryVerdict.finding_id).all():
        finding = session.get(NativeFinding, verdict.finding_id)
        blocker = dismissal_blocker(session, finding, verdict, cache=cache)
        if not blocker:
            # CPE-02 part 1: check, lock, check again. The verdict recompute (the import worker's, or the sweep's)
            # can commit a new name verdict after the read above; closing on the old one would close a finding that
            # `_withdraw_left_verdicts` reopens on the next pass. Under the locks the upsert waits for this commit.
            finding, verdict = _lock_for_closing(session, verdict.finding_id)
            blocker = (dismissal_blocker(session, finding, verdict, cache=cache)
                       if finding is not None and verdict is not None else BLOCK_NOT_OPEN)
            if blocker:
                session.rollback()   # release the two row locks before the next finding
        if blocker:
            stats['blocked'][blocker] = stats['blocked'].get(blocker, 0) + 1
            continue
        note = _dismissal_note(session, finding, verdict, cache)
        try:
            fp = mark_false_positive(
                finding.id, actor=_actor(), actor_email=SYSTEM_ACTOR_EMAIL, actor_name=SYSTEM_ACTOR_NAME,
                justification=note, fp_name=f"Advisory content check: Finding #{finding.id}",
                note_prefix='Automatically marked as False Positive', commit=False)
            if not fp:
                session.rollback()
                stats['blocked']['fp_refused'] = stats['blocked'].get('fp_refused', 0) + 1
                continue
            verdict.auto_action, verdict.auto_action_at = AUTO_DISMISSED, _now()
            verdict.auto_action_detail = note
            entry = log_action('advisory_content_auto_dismissed', target_type='finding', target_id=finding.id,
                               detail=f"Marked finding #{finding.id} false positive: its artifact carries none of the "
                                      f"advisory package's code (ADV-13).",
                               actor=_actor(), session=session, commit=False)
            session.commit()
        except Exception as exc:
            logger.error('Advisory content check: dismissing finding #%s failed: %s', finding.id, exc)
            session.rollback()
            stats['blocked']['error'] = stats['blocked'].get('error', 0) + 1
            continue
        forward_audit(entry)
        trigger_finding_sync(finding.id)
        stats['dismissed'] += 1
    return stats


def apply_content_reopens(session, finding_ids=None) -> dict:
    """Reopen a finding this check closed once its content result no longer says the code is absent.

    Runs whatever `ADV_CONTENT_AUTO_DISMISS_ENABLED` says: switching the closing off must not freeze the closures
    already made. A finding a person reopened is not this check's to touch (`note_false_positive_withdrawn`).
    """
    from models.native import NativeFinding, NativeFindingAdvisoryVerdict
    from services.finding_state_service import transition_finding_status
    from utils.audit import forward_audit, log_action
    stats = {'reopened': 0}
    query = session.query(NativeFindingAdvisoryVerdict).filter(
        NativeFindingAdvisoryVerdict.auto_action == AUTO_DISMISSED,
        NativeFindingAdvisoryVerdict.content_result.isnot(None),
        NativeFindingAdvisoryVerdict.content_result != ABSENT)
    if finding_ids is not None:
        query = query.filter(NativeFindingAdvisoryVerdict.finding_id.in_(list(finding_ids)))
    for verdict in query.order_by(NativeFindingAdvisoryVerdict.finding_id).all():
        finding = session.get(NativeFinding, verdict.finding_id)
        reason = (f"The advisory content check no longer holds: its result is now '{verdict.content_result}' "
                  f"(advisory data of {verdict.content_advisory_as_of or verdict.advisory_data_as_of}).")
        # FEED-ENRICH-01 part 7: say it when the result went to `undecided` because the scanned file's name is one of
        # the advisory's packages (the same hold the finding card and the dismissal blocker name).
        file_hit = stored_file_name_hit(verdict.content_evidence)
        if file_hit is not None:
            reason = f'{reason} {file_name_hold_sentence(file_hit)}'
        if finding is not None and finding.false_p:
            ok, error = transition_finding_status(
                session, finding.id, 'false_p', False, actor=_actor(), actor_email=SYSTEM_ACTOR_EMAIL,
                actor_name=SYSTEM_ACTOR_NAME, reason=reason, commit=False)
            if not ok:
                logger.error('Advisory content check: reopening finding #%s failed: %s', finding.id, error)
                session.rollback()
                continue
        verdict.auto_action, verdict.auto_action_at, verdict.auto_action_detail = AUTO_REOPENED, _now(), reason
        entry = log_action('advisory_content_auto_reopened', target_type='finding', target_id=verdict.finding_id,
                           detail=reason, actor=_actor(), session=session, commit=False)
        session.commit()
        forward_audit(entry)
        stats['reopened'] += 1
    return stats


def note_false_positive_withdrawn(session, finding_id, actor) -> None:
    """Called by every path that takes a finding out of a false positive, before it commits.

    When a person undoes this check's closure, that is a disagreement with automation and ADV-06 counts it:
    `human_action='disagree'`, and `auto_action='human_reopened'` so it is never closed automatically again.
    Nothing is recorded for a system actor, or for a finding this check never closed.
    """
    from models.native import NativeFindingAdvisoryVerdict
    from utils.audit import ACTOR_HUMAN
    if getattr(actor, 'actor_type', None) != ACTOR_HUMAN:
        return
    verdict = session.get(NativeFindingAdvisoryVerdict, finding_id)
    if verdict is None or verdict.auto_action != AUTO_DISMISSED:
        return
    verdict.auto_action, verdict.auto_action_at = HUMAN_REOPENED, _now()
    verdict.auto_action_detail = f'Reopened by {actor.name or actor.email}.'
    if not verdict.human_action:
        verdict.human_action = 'disagree'
        verdict.human_action_by_id = str(actor.user_id) if actor.user_id else None
        verdict.human_action_at = _now()
        verdict.human_action_notes = 'Reopened a finding the advisory content check had closed.'


def _count(bucket, key):
    bucket[key] = bucket.get(key, 0) + 1


def dry_run_summary(session) -> dict:
    """What closing would do now, whether or not it is switched on: the numbers the organizer checks before it is.

    ADV-23 adds `no_advisory_source`: open OS-package findings, which the check never compares.

    ADV-15 step (e) adds two breakdowns that change none of the numbers above them:
    - `undecided_by`: `undecided` split by why no answer came (`content_source_service.CAUSES`: no local index, could
      not be read, not comparable); its parts add up to `undecided`;
    - `by_source`: the findings that got an answer, by the farthest source any of their lists came from
      (`answer_source_key`): `closed` (would close, and already closed by this check), `open` (an answer that leaves
      the finding open: carries the code, partial, or no code but held back).

    ADV-28 adds two sections that change none of the numbers above them:
    - `artifact_identity`: over this check's closures and the open findings, those whose scanned file is another
      artifact than the scanner's name (`differs`, split `differs_closed` / `differs_open`), those whose file is the
      advisory's package in range (`file_is_advisory_package`, closed ones included), `decided` of them whose stored
      result already comes from the file (train 2), and, where the file's own comparison is stored (`compared`), how
      it differs from what the scanner's name gives: `compare_would_change` (the two results differ),
      `compare_would_close_new` (an open finding the name keeps open, the file finds absent, past every blocker) and
      `compare_would_reopen` (a closure the file's result is not `absent` for). The name's result is
      `artifact.name_result` on a row the file decides and the stored result on one it does not decide yet, so the
      counts read the same before and after the sweep has rechecked the rows (after it, the first two are what the
      file changed, and the stored result has already moved);
    - `absent_package`: of the closures and would-be closures, those whose advisory package is in no scan of the
      project (class G), and the derived findings that would track it (`derived_finding_service`).
    """
    from models.native import NativeFinding, NativeFindingAdvisoryVerdict
    from services.artifact_identity import differing_identity
    from services.content_source_service import answer_source_key, undecided_cause
    from services.findings_service import FindingsService
    from services.threat_intel_service import auto_action_blocker
    summary = {'would_close': 0, 'held_by_full_blocker': 0, 'left_to_people': {}, CARRIES_CODE: 0,
               PARTIAL_RESULT: 0, UNDECIDED: 0, 'not_checked': 0, 'auto_dismissed': 0,
               'undecided_by': {}, 'by_source': {'closed': {}, 'open': {}}}
    identities = {'differs': 0, 'differs_closed': 0, 'differs_open': 0, BLOCK_FILE_IS_ADVISORY_PACKAGE: 0,
                  'decided': 0, 'compared': 0, 'compare_would_change': 0, 'compare_would_close_new': 0, 'compare_would_reopen': 0}
    closing = []   # (verdict, finding) closed by this check or that it would close: part 7's candidates
    rows = (session.query(NativeFindingAdvisoryVerdict, NativeFinding)
            .join(NativeFinding, NativeFinding.id == NativeFindingAdvisoryVerdict.finding_id)
            .filter(NativeFindingAdvisoryVerdict.verdict.in_(CHECKED_VERDICTS))).all()
    now = _now()
    cache = {}
    for verdict, finding in rows:
        identity = differing_identity(finding)
        if verdict.auto_action == AUTO_DISMISSED:
            summary['auto_dismissed'] += 1
            _count(summary['by_source']['closed'], answer_source_key(verdict.content_evidence))
            closing.append((verdict, finding))
            if identity is not None:
                _count_identity(session, identities, finding, verdict, identity, closed=True, now=now, cache=cache)
            continue
        if not session.query(NativeFinding.id).filter(NativeFinding.id == finding.id,
                                                     FindingsService._robust_active_filter()).first():
            continue
        if identity is not None:
            _count_identity(session, identities, finding, verdict, identity, closed=False, now=now, cache=cache)
        if verdict.content_result is None:
            summary['not_checked'] += 1
            continue
        if verdict.content_result != ABSENT:
            summary[verdict.content_result] += 1
            if verdict.content_result == UNDECIDED:
                _count(summary['undecided_by'], undecided_cause(verdict.content_evidence))
            else:
                _count(summary['by_source']['open'], answer_source_key(verdict.content_evidence))
            continue
        blocker = dismissal_blocker(session, finding, verdict, now=now, cache=cache)
        if blocker:
            summary['left_to_people'][blocker] = summary['left_to_people'].get(blocker, 0) + 1
            _count(summary['by_source']['open'], answer_source_key(verdict.content_evidence))
            continue
        summary['would_close'] += 1
        closing.append((verdict, finding))
        _count(summary['by_source']['closed'], answer_source_key(verdict.content_evidence))
        # The organizer's line: what the whole auto_action_blocker would have held back of these.
        if auto_action_blocker(finding, session=session):
            summary['held_by_full_blocker'] += 1
    # ADV-23: the open OS-package findings this check never compares (no advisory source for any distribution). A
    # count beside the others, which it changes none of; a run stored before ADV-23 has no such key.
    summary['no_advisory_source'] = (
        session.query(NativeFindingAdvisoryVerdict.finding_id)
        .join(NativeFinding, NativeFinding.id == NativeFindingAdvisoryVerdict.finding_id)
        .filter(NativeFindingAdvisoryVerdict.verdict == 'no_advisory_source', FindingsService._robust_active_filter())
        .count())
    summary['artifact_identity'] = identities
    from services.derived_finding_service import absent_package_dry_run
    summary['absent_package'] = absent_package_dry_run(session, closing, cache)
    return summary


class _ResultAs:
    """A verdict row read with another content result: the dry run asks `dismissal_blocker` what the file's own
    comparison would do (ADV-28), without touching the row. Needed for a row the file does not decide yet; for one it
    decides the stored result is that comparison already."""

    def __init__(self, verdict, content_result):
        self._verdict = verdict
        self.content_result = content_result

    def __getattr__(self, name):
        return getattr(self._verdict, name)


def stored_artifact_compare(verdict):
    """The `artifact` evidence (ADV-28) stored with a verdict's content result, or None."""
    for item in verdict.content_evidence or []:
        if isinstance(item, dict) and isinstance(item.get('artifact'), dict):
            return item['artifact']
    return None


def _count_identity(session, identities, finding, verdict, identity, *, closed, now, cache):
    identities['differs'] += 1
    identities['differs_closed' if closed else 'differs_open'] += 1
    if file_is_advisory_package(finding, verdict, identity):
        identities[BLOCK_FILE_IS_ADVISORY_PACKAGE] += 1
    artifact = stored_artifact_compare(verdict)
    compare_result = (artifact or {}).get('compare_result')
    if not compare_result:
        return
    identities['compared'] += 1
    # The scanner-name result: recorded beside a row the file decides; the stored result for a row it does not.
    decided = bool(artifact.get('decides'))
    identities['decided'] += decided
    name_result = artifact.get('name_result') if decided else verdict.content_result
    if compare_result != name_result:
        identities['compare_would_change'] += 1
    if closed:
        if compare_result != ABSENT:
            identities['compare_would_reopen'] += 1
    elif compare_result == ABSENT and name_result != ABSENT:
        if dismissal_blocker(session, finding, _ResultAs(verdict, ABSENT), now=now, cache=cache) is None:
            identities['compare_would_close_new'] += 1


def run_content_check(session, finding_ids=None, *, settings=None) -> dict:
    """Check, reopen what no longer holds, then close what may be closed. One pass, for an import or the sweep."""
    checked = record_content_results(session, finding_ids, settings=settings)
    reopened = apply_content_reopens(session, finding_ids)
    dismissed = apply_content_dismissals(session, finding_ids, settings=settings)
    return {'check': checked, 'reopen': reopened, 'dismiss': dismissed}


def trigger_content_check(app, finding_ids):
    """After an import: run the pass for the imported findings in the background; the import does not wait."""
    import threading
    if not finding_ids:
        return

    def _worker():
        with app.app_context():
            from models import db
            try:
                run_content_check(db.session, list(finding_ids))
            except Exception as exc:
                logger.error('Post-import advisory content check failed: %s', exc)
                db.session.rollback()

    threading.Thread(target=_worker, daemon=True).start()


def _claim_content_sweep_slot(session, today, job_name=CONTENT_SWEEP_JOB_NAME) -> bool:
    """Today's run, claimed once across every worker."""
    from services.advisory_verdict_service import _claim_advisory_verdict_daily_slot
    return _claim_advisory_verdict_daily_slot(session, today, job_name=job_name)


def content_pass_needed(session, finding_ids=None) -> bool:
    """Whether a content pass has anything to do: the check is on, or a finding it closed is among these (all of
    them when `finding_ids` is None). Reopening does not wait for the switch, so a closed finding alone is enough.

    One gate for the daily sweep and the post-import worker (`trigger_advisory_verdict_evaluation`): with the check
    off and nothing closed, an import used to read the setting and run two empty queries for nothing.
    """
    from models.native import NativeFindingAdvisoryVerdict
    if content_check_enabled():
        return True
    query = session.query(NativeFindingAdvisoryVerdict.finding_id).filter(
        NativeFindingAdvisoryVerdict.auto_action == AUTO_DISMISSED)
    if finding_ids is not None:
        query = query.filter(NativeFindingAdvisoryVerdict.finding_id.in_(list(finding_ids)))
    return query.first() is not None


def run_advisory_content_sweep(app=None):
    """The daily pass, after the advisory verdict sweep: refresh the closed findings' name verdicts (the verdict sweep
    covers open ones only), then check, reopen and close. `job_run` wraps all of it."""
    from datetime import date
    from models import db
    from models.native import NativeFindingAdvisoryVerdict
    from services.advisory_verdict_service import recompute_advisory_verdicts
    from services.job_health_service import job_run

    def _execute():
        if not content_pass_needed(db.session):
            logger.info('Advisory content sweep: the check is off and nothing it closed is open to review; skipping.')
            return None
        if not _claim_content_sweep_slot(db.session, date.today()):
            logger.info("Advisory content sweep: another worker already claimed today's run, skipping.")
            return None
        with job_run(CONTENT_SWEEP_JOB_NAME) as outcome:
            try:
                dismissed_ids = [fid for (fid,) in db.session.query(NativeFindingAdvisoryVerdict.finding_id).filter(
                    NativeFindingAdvisoryVerdict.auto_action == AUTO_DISMISSED)]
                if dismissed_ids:
                    recompute_advisory_verdicts(session=db.session, finding_ids=dismissed_ids)
                result = run_content_check(db.session)
                # ADV-28 part 7: after the closing step, the derived findings for packages in no scan (gated, never raises).
                from services.derived_finding_service import run_absent_package_pass
                result['absent_package'] = run_absent_package_pass(
                    db.session, settings=app.config.get('SETTINGS_SERVICE') if app is not None else None)
                store_dry_run_summary(db.session, trigger='sweep')
                logger.info('Advisory content sweep completed: %s', result)
                # ADV-28 part 7: a target the absent pass could not open counts as failed here, so Job Health shows it.
                outcome.report(succeeded=result['check'].get('checked', 0),
                               failed=(result.get('absent_package') or {}).get('failed', 0))
                return result
            except Exception as exc:
                logger.error('Advisory content sweep failed: %s', exc)
                db.session.rollback()
                outcome.report(failed=1)
                raise

    if app is not None:
        with app.app_context():
            return _execute()
    return _execute()



def store_dry_run_summary(session, *, trigger='sweep'):
    """Compute `dry_run_summary` and keep it, with when it was computed. Pages show the stored one; this is heavy
    (a few queries per finding), so it runs at the end of the sweep or in the background, never in a request."""
    from models.native import NativeAdvisoryContentRun
    row = NativeAdvisoryContentRun(computed_at=_now(), trigger=trigger, summary=dry_run_summary(session))
    session.add(row)
    session.commit()
    return row


#: This check's own dry run triggers. `n_advisory_content_run` also keeps the CPE check's runs (CPE-02 part 10:
#: `cpe_sweep`, `cpe_manual`, `cpe_measure`), whose summaries have other keys.
DRY_RUN_TRIGGERS = ('sweep', 'manual')


def latest_dry_run_summary(session):
    """The newest stored summary of this check (its own triggers only), or None."""
    from models.native import NativeAdvisoryContentRun
    return (session.query(NativeAdvisoryContentRun)
            .filter(NativeAdvisoryContentRun.trigger.in_(DRY_RUN_TRIGGERS))
            .order_by(NativeAdvisoryContentRun.computed_at.desc(), NativeAdvisoryContentRun.id.desc()).first())


def auto_dismiss_confirmation(new_value):
    """The Advisory tab's confirmation text for ADV_CONTENT_AUTO_DISMISS_ENABLED (setting_registry `confirm_text`).

    Turning it on names how many findings the next sweep would mark false positive: the stored dry run's
    `would_close`. Without a dry run it says the number is not known. Turning it off: None (the static warning).
    """
    from flask_babel import gettext
    from models import db
    from services.settings_service import parse_bool
    if not parse_bool(new_value, False):
        return None
    run = latest_dry_run_summary(db.session)
    if run is None:
        return gettext('No dry run has been computed yet, so how many findings the next sweep would mark false '
                       'positive is not known. Compute one from the Advisory mismatch view first.')
    count = int((run.summary or {}).get('would_close') or 0)
    return gettext('About %(num)s findings will be marked false positive at the next sweep (dry run of '
                   '%(when)s UTC).', num=count, when=run.computed_at.strftime('%Y-%m-%d %H:%M'))


DRY_RUN_JOB_NAME = 'advisory_content_dry_run'
#: One "compute now" per window across every worker: each run costs a few queries per finding.
DRY_RUN_WINDOW = timedelta(minutes=10)


def claim_dry_run_slot(session, now=None) -> bool:
    """Whether this request may start a dry run: no other one started within DRY_RUN_WINDOW, on any worker.

    A time-windowed ScheduledJobClaim, the same atomic UPDATE-then-INSERT claim the manual scan reconcile uses
    (a claim per run): four gunicorn workers mean an in-process flag would let four run at once.
    """
    from services.job_claim_service import claim_time_window
    return claim_time_window(session, DRY_RUN_JOB_NAME, DRY_RUN_WINDOW.total_seconds(),
                             now=now or datetime.now(timezone.utc))


def trigger_dry_run_summary(app):
    """"Compute now", for an admin: in the background, so the request returns at once."""
    import threading

    def _worker():
        with app.app_context():
            from models import db
            try:
                store_dry_run_summary(db.session, trigger='manual')
            except Exception as exc:
                logger.error('Advisory content dry run failed: %s', exc)
                db.session.rollback()

    threading.Thread(target=_worker, daemon=True).start()
