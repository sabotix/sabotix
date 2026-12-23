"""INT-02 part 5: what the producer's three tools (build, sign, bundle) share.

The producer writes the format docs/intel-feed-format.md describes. It imports nothing from the application: it runs
in INT-05's pipeline, which needs Python and `cryptography` and nothing else. The application's own verifier is what
the tests check its output against, so a drift between the two shows up as a failing test, not as a refused feed.
"""
import gzip
import hashlib
import json
import os
import re
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import zipfile
import zlib
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import NamedTuple
from xml.etree import ElementTree
from xml.parsers import expat

FEED_NAME = 'secops-intel'
FORMAT_VERSION = 1
MANIFEST_NAME = 'manifest.json'
SIGNATURE_NAME = 'manifest.json.minisig'
ATTRIBUTION_PATH = 'attribution.json'
#: K8: a package is good for 60 days after it is made.
LIFETIME = timedelta(days=60)
#: The OSV ecosystems the application can sync (`ADVISORY_ECOSYSTEMS`, K13), spelled the way OSV does. A copy of
#: `services/advisory_ecosystems.OSV_ECOSYSTEMS` (this tool imports nothing from the application);
#: `tests/test_adv_20_advisory_ecosystems.py` fails when the two differ.
OSV_ECOSYSTEMS = ('npm', 'PyPI', 'Maven', 'NuGet', 'Go', 'crates.io', 'RubyGems', 'Packagist')
#: Where OSV-Scanner keeps its offline databases under `OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY`: `<dir>/<this>/<Ecosystem>/
#: all.zip`. The runner image pins OSV-Scanner 2.6.0, and that binary, run offline with no network, finds a database
#: under `osv-scalibr/` and reports "no offline version of the OSV database is available" for one under `osv-scanner/`
#: (the name in OSV-Scanner's documentation and in AIR-06, found by INT-02 part 7). It lives here once; the manifest's
#: `osv-scanner` section is named for the tool, and only its `layout` paths carry this directory.
OSV_SCANNER_DB_DIRECTORY = 'osv-scalibr'
CHUNK = 1024 * 1024
#: A time older than any record, for ordering records that carry no time.
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
#: Every zip the producer writes carries this member time, so the same input makes the same bytes.
ZIP_DATE = (1980, 1, 1, 0, 0, 0)


class ProducerError(Exception):
    """Something the operator can fix: an argument, a source or a key. The message is written for them."""


def log(message):
    print(f'[intel-feed] {message}', file=sys.stderr)


def repo_root() -> Path:
    """The checkout this script lives in (scripts/intel_feed/common.py)."""
    return Path(__file__).resolve().parents[2]


def now_utc() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def parse_timestamp(value):
    """An ISO 8601 / RFC 3339 time as an aware UTC datetime, or None. A time with no zone is read as UTC. OSV writes
    up to nanoseconds (`...:13.828321696Z`); the part below a microsecond is dropped."""
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.strip())
    except ValueError:
        return None
    return parsed.replace(tzinfo=timezone.utc) if parsed.tzinfo is None else parsed.astimezone(timezone.utc)


def rfc3339(value: datetime, *, fraction=False) -> str:
    """`YYYY-MM-DDTHH:MM:SSZ`. The part below a second is cut, never rounded up (an `as_of` must not claim more than the
    data holds); with `fraction` the microseconds are kept when there are any, which is what makes a delta's
    "modified after the base's `as_of`" exact to the record that set it."""
    value = value.astimezone(timezone.utc)
    # The year is written by hand: `strftime('%Y')` does not pad a year below 1000 on glibc (`999-01-01...`), and a time
    # that Dependency-Check reads as year 999 is worse than a refusal (REVIEW P9-1 F7).
    stamp = f'{value.year:04d}-{value:%m-%dT%H:%M:%S}'
    if fraction and value.microsecond:
        return f'{stamp}.{value.microsecond:06d}Z'
    return f'{stamp}Z'


def canonical_json(value) -> bytes:
    """How every JSON file of the package is written: sorted keys, one-space indent, ASCII, a final newline."""
    return (json.dumps(value, indent=1, sort_keys=True, ensure_ascii=True) + '\n').encode('ascii')


def read_json(path, what):
    try:
        return json.loads(Path(path).read_bytes().decode('utf-8'))
    except OSError as exc:
        raise ProducerError(f'cannot read {what} ({path}): {exc.strerror or type(exc).__name__}') from None
    except (UnicodeDecodeError, ValueError):
        raise ProducerError(f'{what} ({path}) is not JSON') from None


def sha256_file(path):
    """(hex digest, size in bytes) of a file, read in chunks."""
    digest = hashlib.sha256()
    size = 0
    with open(path, 'rb') as stream:
        while True:
            chunk = stream.read(CHUNK)
            if not chunk:
                break
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size


def write_atomic(path, data: bytes, *, mode=0o644):
    """Write a file so that it is either the old one or the whole new one."""
    path = Path(path)
    handle, temporary = tempfile.mkstemp(prefix=f'.{path.name}.', dir=path.parent)
    try:
        with os.fdopen(handle, 'wb') as out:
            out.write(data)
        os.chmod(temporary, mode)
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
        raise


# ---------------------------------------------------------------------------
# Outbound requests: no redirect to another address, a Retry-After that always parses (ADV-15-F1 security review)
# ---------------------------------------------------------------------------

#: The most redirects one request follows, each one to an https address on the host that was asked.
MAX_REDIRECTS = 3
_REDIRECT_CODES = (301, 302, 303, 307, 308)


class _NoRedirects(urllib.request.HTTPRedirectHandler):
    """urllib follows a 3xx to http, https and ftp addresses on any host, unchecked and unpaced. This one lets the answer
    surface as an `HTTPError`, and `open_following` decides."""

    def redirect_request(self, *_args, **_kwargs):
        return None


def default_opener():
    """urlopen's openers (proxy settings and the system CA bundle included), without its redirect handling."""
    return urllib.request.build_opener(_NoRedirects).open


def retry_after_seconds(value):
    """The seconds a `Retry-After` header asks for, or None. ASCII digits only: `str.isdigit()` is true for `\u00b2` and
    Arabic-Indic digits that `int()` refuses. A number too long to be a wait is a very long wait (the caller caps it)."""
    if not isinstance(value, str):
        return None
    value = value.strip()
    if not (value.isascii() and value.isdigit()):
        return None
    return int(value) if len(value) <= 9 else 10 ** 9


def content_length(value):
    """A declared `Content-Length` as an int, or None when the header is missing or is not ASCII digits."""
    if not isinstance(value, str):
        return None
    value = value.strip()
    return int(value) if value.isascii() and value.isdigit() and len(value) <= 18 else None


#: A source's one legitimate cross-host redirect (checked against the real hosts, 2026-10-10), named per source. A
#: redirect may go to the host that was asked and to the hosts listed for that source, nowhere else.
#: - EPSS: FIRST's old address `epss.cyentia.com` answers 301 to `epss.empiricalsecurity.com`, the file's present home.
#: - GitHub archive downloads (the GHSA zip, the CVE List V5 zip): `github.com/<owner>/<repo>/archive/...` answers 302 to
#:   `codeload.github.com`, which serves the zip.
#: KEV (www.cisa.gov), OSV (the GCS bucket), NVD (nvd.nist.gov), Maven Central and the version registries answer from
#: the address they were asked at, so they get no other host.
EPSS_REDIRECT_HOSTS = ('epss.empiricalsecurity.com',)
GITHUB_ARCHIVE_REDIRECT_HOSTS = ('codeload.github.com',)


def open_following(opener, url, *, make_request, timeout, before=None, allowed_hosts=()):
    """`opener(make_request(url), timeout=timeout)`, following a redirect only to an https address on the host that was
    asked or on one of `allowed_hosts` (a source's named target, see above), with no port other than 443 and no user
    name, at most `MAX_REDIRECTS` times. `before(host)` runs before every request, the first included, so pacing and
    counting treat a hop like the first request. Raises `ValueError` for an address that is not https or a redirect that
    leaves the allowed hosts; an HTTP error status raises `HTTPError`."""
    origin = urllib.parse.urlsplit(url)
    allowed = {origin.hostname, *(host.lower() for host in allowed_hosts)}
    for hop in range(MAX_REDIRECTS + 1):
        parts = urllib.parse.urlsplit(url)
        if parts.scheme != 'https' or not parts.hostname:
            raise ValueError('not an https address' if hop == 0 else 'a redirect to an address that is not https')
        if hop and (parts.hostname not in allowed or parts.port not in (None, 443)
                    or parts.username or parts.password):
            raise ValueError('a redirect to another host')
        if before is not None:
            before(parts.hostname)
        try:
            return opener(make_request(url), timeout=timeout)
        except urllib.error.HTTPError as exc:
            location = exc.headers.get('Location') if exc.headers else None
            if exc.code not in _REDIRECT_CODES or not location:
                raise
            try:
                exc.close()
            except Exception:                                      # a synthetic error with no body
                pass
            url = urllib.parse.urljoin(url, location)
    raise ValueError('too many redirects')


def blob_directory(root) -> Path:
    """`<root>/blobs/sha256`: where a package's files live, each named by its SHA-256."""
    return Path(root) / 'blobs' / 'sha256'


def zip_info(name, *, deflate=True) -> zipfile.ZipInfo:
    """A zip member header that depends on nothing but the name: a fixed time, Unix attributes, no extra fields."""
    info = zipfile.ZipInfo(name, ZIP_DATE)
    info.compress_type = zipfile.ZIP_DEFLATED if deflate else zipfile.ZIP_STORED
    info.create_system = 3
    info.external_attr = 0o644 << 16
    return info


def canonical_ecosystems(values):
    """OSV ecosystem names in OSV's spelling, from any spelling (`pypi` -> `PyPI`), once each. Raises ProducerError."""
    names = {name.lower(): name for name in OSV_ECOSYSTEMS}
    if isinstance(values, str):
        values = values.split(',')
    result = []
    for value in values:
        text = str(value).strip()
        if not text:
            continue
        canonical = names.get(text.lower())
        if canonical is None:
            raise ProducerError(f'unknown OSV ecosystem {text!r}; the feed knows {", ".join(OSV_ECOSYSTEMS)}')
        if canonical not in result:
            result.append(canonical)
    if not result:
        raise ProducerError('no OSV ecosystem named')
    return result


# ---------------------------------------------------------------------------
# Dependency-Check's data (INT-09 part 9): what `cache.properties`, NVD's `.meta` and the suppressions file must be.
# The producer (nvd_datafeed.py, sources.py) and the export tool (export_scanner_db.py) hold their files to the same
# rules, written once here. Review of P9-1/P9-2 (2026-10-09), findings F3, F3b, F4, F5, F6, F7, F9.
# ---------------------------------------------------------------------------

#: The prefix NVD's feed files carry (`nvdcve-2.0-<year>.json.gz`) and `cache.properties` names in `prefix=`.
NVD_FEED_PREFIX = 'nvdcve-2.0-'
NVD_FIRST_YEAR = 2002
#: Clock skew allowed on a date that says "now": a day, like `FUTURE_TOLERANCE` for the advisory records.
NVD_DATE_AHEAD = timedelta(days=1)
NVD_EARLIEST = datetime(NVD_FIRST_YEAR, 1, 1, tzinfo=timezone.utc)
NVD_MAX_META_BYTES = 4096
NVD_MAX_FILE_BYTES = 1024 ** 3
NVD_MAX_UNPACKED_BYTES = 8 * 1024 ** 3
MAX_PROPERTIES_BYTES = 64 * 1024
NVD_MAX_LINE_BYTES = 4 * 1024 * 1024
_NVD_HEADER_BYTES = 16 * 1024
_NVD_CHUNK = 1024 * 1024
_NVD_FORMAT = re.compile(rb'"format"\s*:\s*"NVD_CVE"')
_NVD_VERSION = re.compile(rb'"version"\s*:\s*"2\.0"')
_NVD_TOTAL = re.compile(rb'"totalResults"\s*:\s*(\d+)')
_NVD_LIST = re.compile(rb'"vulnerabilities"\s*:\s*\[')
#: ASCII digits only and the whole string (`\d` matches Arabic-Indic digits, `$` matches before a trailing newline).
YEAR = re.compile(r'[0-9]{4}')
NVD_YEAR_FILE = re.compile(rf'{re.escape(NVD_FEED_PREFIX)}(?P<name>[0-9]{{4}}|modified)\.(?P<ext>json\.gz|meta)')
_CACHE_KEY = re.compile(r'prefix|lastModifiedDate(?:\.modified|\.[0-9]{4})?')
_CACHE_TIME = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z')
_PRINTABLE_ASCII = re.compile(r'[\x20-\x7e\r\n]*')
_SHA256_HEX = re.compile(r'[0-9A-Fa-f]{64}')


def plausible_nvd_time(moment, ceiling) -> bool:
    """A date of NVD data: not before NVD's first year, and not more than a day after `ceiling` (the package's creation,
    or now). A 2099 date would make Dependency-Check keep a year as current for ever."""
    return moment is not None and NVD_EARLIEST <= moment <= ceiling + NVD_DATE_AHEAD


def java_lines(text):
    """The lines of a text as `java.util.Properties.load` reads them: it ends a line at `\\n`, `\\r` or `\\r\\n` and nowhere else.
    Python's `splitlines()` also splits at \\x0b, \\x0c, \\x1c-\\x1e, \\x85 and U+2028/9, so a checker built on it counts a key
    that Dependency-Check reads as part of a comment. The files here may hold no such character at all (see below)."""
    return re.split(r'\r\n|\r|\n', text)


class NvdMeta(NamedTuple):
    moment: object        # aware datetime: the file's `lastModifiedDate`
    size: int             # the unpacked JSON's size
    gz_size: int          # the .json.gz file's size
    sha256: str           # of the unpacked JSON, lower case


def parse_nvd_meta(data, what) -> NvdMeta:
    """NVD's `.meta` (`key:value` lines, CRLF): `lastModifiedDate`, `size`, `gzSize` and `sha256` are required. Strict: ASCII
    printable text, lines split as Java would, numbers of ASCII digits, a 64 digit SHA-256. The date is parsed but not
    judged here (`plausible_nvd_time` is the caller's, with its own ceiling)."""
    try:
        text = data.decode('ascii')
    except UnicodeDecodeError:
        raise ProducerError(f'{what} is not a NVD .meta file') from None
    if len(data) > NVD_MAX_META_BYTES or not _PRINTABLE_ASCII.fullmatch(text):
        raise ProducerError(f'{what} is not a NVD .meta file')
    fields = {}
    for line in java_lines(text):
        key, separator, value = line.partition(':')
        if separator:
            fields[key.strip()] = value.strip()
    moment = parse_timestamp(fields.get('lastModifiedDate'))

    def number(key):
        value = fields.get(key, '')
        return int(value) if re.fullmatch(r'[0-9]{1,12}', value) else None

    size, gz_size, digest = number('size'), number('gzSize'), fields.get('sha256', '')
    if moment is None or size is None or gz_size is None or not _SHA256_HEX.fullmatch(digest):
        raise ProducerError(f'{what} is not a NVD .meta file: lastModifiedDate, size, gzSize and sha256 are required')
    if size > NVD_MAX_UNPACKED_BYTES or gz_size > NVD_MAX_FILE_BYTES:
        raise ProducerError(f'{what} announces a file of {size} bytes ({gz_size} packed), over the limits')
    return NvdMeta(moment=moment, size=size, gz_size=gz_size, sha256=digest.lower())


def check_nvd_file(path, meta, what) -> int:
    """Verify one `.json.gz` against its meta without keeping it in memory: the packed size, then the unpacked size,
    SHA-256 and longest line while reading at most `meta.size + 1` bytes, then that it is an NVD 2.0 file. Returns the
    file's `totalResults`."""
    actual = Path(path).stat().st_size
    if actual != meta.gz_size:
        raise ProducerError(f'{what} is {actual} bytes and its .meta says gzSize {meta.gz_size}: a damaged or '
                            'half-published download')
    digest = hashlib.sha256()
    read = 0
    head = b''
    line = 0
    try:
        with gzip.open(path, 'rb') as stream:
            while read <= meta.size:
                chunk = stream.read(min(_NVD_CHUNK, meta.size + 1 - read))
                if not chunk:
                    break
                read += len(chunk)
                digest.update(chunk)
                if len(head) < _NVD_HEADER_BYTES:
                    head += chunk[:_NVD_HEADER_BYTES - len(head)]
                parts = chunk.split(b'\n')
                if len(parts) == 1:
                    line += len(chunk)
                else:
                    if line + len(parts[0]) > NVD_MAX_LINE_BYTES or any(len(part) > NVD_MAX_LINE_BYTES for part in parts[1:-1]):
                        raise ProducerError(f'{what} has a line over {NVD_MAX_LINE_BYTES} bytes: not an NVD feed file')
                    line = len(parts[-1])
                if line > NVD_MAX_LINE_BYTES:
                    raise ProducerError(f'{what} has a line over {NVD_MAX_LINE_BYTES} bytes: not an NVD feed file')
    except (OSError, EOFError, zlib.error):
        raise ProducerError(f'{what} cannot be unpacked: not a gzip file, or cut off') from None
    if read != meta.size:
        raise ProducerError(f'{what} unpacks to {"more than " if read > meta.size else ""}{read} bytes and its .meta '
                            f'says size {meta.size}')
    if digest.hexdigest() != meta.sha256:
        raise ProducerError(f'{what} does not match the SHA-256 its .meta gives')
    total = _NVD_TOTAL.search(head)
    if not (_NVD_FORMAT.search(head) and _NVD_VERSION.search(head) and _NVD_LIST.search(head) and total):
        raise ProducerError(f'{what} is not an NVD JSON 2.0 feed file (no NVD_CVE 2.0 header with a '
                            '`vulnerabilities` list)')
    return int(total.group(1))


def parse_cache_properties(data, what) -> dict:
    """`cache.properties` as a dict of its keys, or ProducerError. Dependency-Check reads it with `java.util.Properties`,
    whose reading is looser than any grammar written here (a backslash continues a line, `:` and a blank end a key, `!`
    starts a comment, `\\uXXXX` is an escape, a later key wins), so the file is held to the narrowest shape instead:
    printable ASCII and line ends only, every line a comment starting in column 0 or exactly `key=value` with a key of
    ours, no key twice. Then every reader, Java's and ours, reads the same keys."""
    if len(data) > MAX_PROPERTIES_BYTES:
        raise ProducerError(f'{what} is over {MAX_PROPERTIES_BYTES} bytes')
    try:
        text = data.decode('ascii')
    except UnicodeDecodeError:
        raise ProducerError(f'{what} has a character that is not ASCII') from None
    if not _PRINTABLE_ASCII.fullmatch(text):
        raise ProducerError(f'{what} has a control character (only line ends are allowed): Java and Python would '
                            'split its lines differently')
    values = {}
    for line in java_lines(text):
        if not line or line.startswith('#'):
            continue
        key, separator, value = line.partition('=')
        if not separator or not _CACHE_KEY.fullmatch(key):
            raise ProducerError(f'{what} has a line that is not one of Dependency-Check\'s cache keys')
        if key in values:
            raise ProducerError(f'{what} gives {key} twice')
        if key != 'prefix' and not _CACHE_TIME.fullmatch(value):
            raise ProducerError(f'{what} has a time Dependency-Check cannot read ({key})')
        values[key] = value
    return values


def check_years(years, as_of, what):
    """The years of an `nvd-datafeed` section: every one from 2002 to the newest, no hole (Dependency-Check would never learn
    the CVEs of a missing year), and the newest at least the year before the data's own date."""
    if not years or not all(isinstance(year, str) and YEAR.fullmatch(year) for year in years):
        raise ProducerError(f'{what} lists no years')
    numbers = sorted(int(year) for year in years)
    if numbers != list(range(NVD_FIRST_YEAR, numbers[-1] + 1)):
        raise ProducerError(f'{what} must list every year from {NVD_FIRST_YEAR} to the newest without a hole; it lists '
                            f'{", ".join(str(number) for number in numbers[:4])}{"..." if len(numbers) > 4 else ""}')
    if as_of is not None and numbers[-1] < as_of.year - 1:
        raise ProducerError(f'{what} ends at {numbers[-1]}, but its data is from {as_of.year}: the later years would '
                            'be missing')


def check_cache_properties(data, *, years, as_of, ceiling, metas=None, what='cache.properties'):
    """`cache.properties` against what it describes, or ProducerError (review F3). `years` is {year: datetime} (the
    section's), `as_of` the `modified` file's time, `ceiling` the package's creation or now, `metas` {year or 'modified':
    datetime} of the `.meta` files at hand. It must hold exactly: our prefix; `lastModifiedDate` and
    `lastModifiedDate.modified` equal to `as_of`; one `lastModifiedDate.<year>` per year of `years`, equal to it, and no other
    year; every date plausible; and each date equal to its `.meta`'s. A missing year key makes Dependency-Check silently
    skip that year; a wrong date makes it keep old data as current."""
    values = parse_cache_properties(data, what)
    if 'prefix' in values and values['prefix'] != NVD_FEED_PREFIX:
        raise ProducerError(f'{what} gives the prefix {values["prefix"]!r}, not {NVD_FEED_PREFIX!r}')
    if 'lastModifiedDate' not in values or 'lastModifiedDate.modified' not in values:
        raise ProducerError(f'{what} lacks lastModifiedDate or lastModifiedDate.modified')
    if values.get('prefix') is None:
        raise ProducerError(f'{what} lacks the prefix')
    check_years(years, as_of, 'the nvd-datafeed section')
    seen = {key.rpartition('.')[2] for key in values if YEAR.fullmatch(key.rpartition('.')[2])}
    if seen - set(years):
        raise ProducerError(f'{what} has a key for {", ".join(sorted(seen - set(years)))}, a year the package has no '
                            'file for')
    if set(years) - seen:
        raise ProducerError(f'{what} lacks the key for {", ".join(sorted(set(years) - seen))}: Dependency-Check '
                            'would silently skip that year')
    expected = {'lastModifiedDate': as_of, 'lastModifiedDate.modified': as_of}
    expected.update({f'lastModifiedDate.{year}': moment for year, moment in years.items()})
    for key, value in sorted(values.items()):
        if key == 'prefix':
            continue
        moment = parse_timestamp(value)
        if not plausible_nvd_time(moment, ceiling):
            raise ProducerError(f'{what} has an implausible date for {key} ({value}): before {NVD_FIRST_YEAR} or in '
                                'the future')
        if moment != expected[key]:
            raise ProducerError(f'{what} says {key}={value}, which is not what the package\'s section says '
                                f'({rfc3339(expected[key])})')
    for name, moment in (metas or {}).items():
        key = 'lastModifiedDate.modified' if name == 'modified' else f'lastModifiedDate.{name}'
        if key in values and parse_timestamp(values[key]) != moment:
            raise ProducerError(f'{what} says {key}={values[key]}, but the .meta file of {name} says {rfc3339(moment)}')


class _Declared(Exception):
    pass


#: The narrowing elements of Dependency-Check's suppression schema (1.3). A rule without any of them, or whose only one
#: is a `cvssBelow` that no score reaches, suppresses every finding of every scan that uses the file.
_SUPPRESS_FILTERS = frozenset({'filePath', 'sha1', 'gav', 'packageUrl', 'cpe', 'cve', 'cwe', 'vulnerabilityName',
                               'cvssBelow'})
#: CVSS scores run from 0 to 10: "below 10" or more matches (nearly) everything.
_CVSS_BELOW_LIMIT = 10


def check_suppressions(data, what) -> int:
    """Dependency-Check's published suppressions as the file the scans will read, or ProducerError; returns the number of
    rules. The bytes are held to UTF-8 text with no byte order mark and no NUL (a UTF-16 document slips past a text
    search for `<!DOCTYPE`, while expat detects its encoding and expands the entity: review F5), parsed by expat itself
    with the declarations refused (so the check reads what the scan will read), and each rule must narrow something
    (review F9). The standard library's parser is only safe for a document without declarations; none passes."""
    try:
        text = data.decode('utf-8')
    except UnicodeDecodeError:
        raise ProducerError(f'{what} is not UTF-8 text') from None
    if text.startswith('\ufeff') or '\x00' in text:
        raise ProducerError(f'{what} has a byte order mark or a NUL: not a plain UTF-8 suppressions file')
    if re.search(r'<!(DOCTYPE|ENTITY)', text, re.IGNORECASE):
        raise ProducerError(f'{what} declares a document type or an entity: not a suppressions file')

    def refuse(*_args):
        raise _Declared()
    parser = expat.ParserCreate()
    parser.StartDoctypeDeclHandler = refuse
    parser.EntityDeclHandler = refuse
    try:
        parser.Parse(data, True)
        root = ElementTree.fromstring(data)
    except _Declared:
        raise ProducerError(f'{what} declares a document type or an entity: not a suppressions file') from None
    except (expat.ExpatError, ElementTree.ParseError):
        raise ProducerError(f'{what} is not well-formed XML') from None
    except RecursionError:
        raise ProducerError(f'{what} is nested too deeply to be a suppressions file') from None
    if root.tag.rpartition('}')[2] != 'suppressions':
        raise ProducerError(f'{what} is not a suppressions file: its root element is not `suppressions`')
    rules = [child for child in root if child.tag.rpartition('}')[2] == 'suppress']
    if not rules:
        raise ProducerError(f'{what} holds no `suppress` rule')
    for number, rule in enumerate(rules, 1):
        narrowing = [child for child in rule if child.tag.rpartition('}')[2] in _SUPPRESS_FILTERS]
        if not narrowing:
            raise ProducerError(f'{what}: rule {number} has no filter and would suppress every finding')
        if all(child.tag.rpartition('}')[2] == 'cvssBelow' for child in narrowing):
            for child in narrowing:
                try:
                    limit = float((child.text or '').strip())
                except ValueError:
                    raise ProducerError(f'{what}: rule {number} has a cvssBelow that is not a number') from None
                if limit >= _CVSS_BELOW_LIMIT:
                    raise ProducerError(f'{what}: rule {number} suppresses every finding with a CVSS score below '
                                        f'{child.text.strip()} (scores end at 10): it would hide everything')
    return len(rules)
