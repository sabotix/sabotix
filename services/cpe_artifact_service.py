"""CPE-02 part 5: what a published release of a package holds, kept in `n_artifact_release_digest`.

Plan: internal plan CPE-02, §2 (3) and Parça 5. The CPE check asks whether an artifact
changed at the release that fixed a CVE (`cpe_fix_boundary`). To answer from local data, the nightly sweep reads the
releases it needs once and keeps, per release, its entry table and declared metadata, never the artifact itself:

- every entry: path, kind, CRC32 (Maven, npm: sha256 of the content; a wheel: its RECORD sha256), size, unix mode, and
  for each non-code entry the sha256 of its content after the release's own version string was replaced
  (`versioned_digest`), so `version.properties` of 8.19.21 and of 8.19.22 compare equal when only that string moved;
- `MANIFEST.MF` attributes as written (the comparison replaces the version and skips the volatile keys);
- declared dependencies: the POM (`read_pom`), a published Gradle `.module` (`read_module`), a wheel's Requires-Dist;
  `deps_observable` False when they are not all explicit (`<parent>`, `${…}`, a versionless dependency, a
  `dependencyManagement`/BOM import, dependencies inside a profile, a `.module` that cannot be read or disagrees with
  the POM): fail closed, there is no effective-POM resolution;
- the source repository the registry metadata declares (POM `<scm>`/`<url>`, PyPI `project_urls`/`home_page` or a
  wheel's `Project-URL`/`Home-page`, npm `repository`), with its basis;
- the payload (`payload_of`): native libraries, embedded archives, bundled scripts and webjar resources outside npm,
  and whether a wheel is pure. The structural layer's payload guard reads it;
- the release file's own sha1 and sha256, computed from the bytes read, for the check's `repackaged` comparison with
  the digests Dependency-Check reported.

Reading goes through the content check's routing (K6 = a): `advisory_content_service.http_get`, a matching registry
profile, else the public registry only while ADV_CONTENT_PUBLIC_DOWNLOAD_ENABLED is on (`ContentContext.may_fetch`),
with its size cap. No new outbound path: `http_get` is the `package_content` path of `outbound_registry`, whose state
reads CPE_CHECK_ENABLED too. A Maven `ok` row is kept for good; every other row is read again after RETRY_AFTER. A
PyPI release's file set can grow (wheels are uploaded later), so its rows are never permanent. Only `ReleaseStore`
with `fetch=True` reads a registry, and only the scheduled sweep builds one; the evaluation reads stored rows.
"""
import csv
import gzip
import hashlib
import io
import json
import logging
import re
import tarfile
import zipfile
from datetime import datetime, timezone
from functools import lru_cache
from email.parser import HeaderParser
from urllib.parse import quote

from services import advisory_content_service as acs
from utils.errors import AdminInputError, N_

logger = logging.getLogger(__name__)

OK = 'ok'
NOT_FOUND = 'not_found'
TOO_LARGE = 'too_large'
ERROR = 'error'
MULTIPLE_DISTRIBUTIONS = 'multiple_distributions'
NO_WHEEL = 'no_wheel'

#: The row that holds a package's published version list.
VERSION_LIST = ''
RETRY_AFTER = acs.RETRY_AFTER
SUPPORTED_ECOSYSTEMS = ('maven', 'pypi', 'npm')
#: One sweep reads at most this many releases and version lists; the rest wait for the next night (code constant).
MAX_FETCHES_PER_RUN = 300
#: A release with more entries than this is not kept (`too_large`).
MAX_ENTRIES = 100_000
#: A non-code entry larger than this keeps no versioned digest (`v` None), and a pair with one is not observable.
MAX_ENTRY_READ = 16 * 1024 * 1024
#: Everything one release's non-code entries may unpack to; beyond it the release is `too_large`.
MAX_TOTAL_READ = 256 * 1024 * 1024
MAX_REPOS = 3
MAX_DEPENDENCIES = 500

_CODE_SUFFIXES = {
    'maven': ('.class',),
    'pypi': ('.py', '.pyi', '.pyc', '.pyd', '.so', '.dylib', '.dll'),
    'npm': ('.js', '.mjs', '.cjs', '.node', '.wasm'),
}
_SHARED_OBJECT = re.compile(r'\.so(\.\d+)+$', re.IGNORECASE)
_NATIVE = re.compile(r'(\.so(\.\d+)*|\.dll|\.dylib|\.jnilib|\.node|\.pyd)$', re.IGNORECASE)
_ARCHIVES = ('.jar', '.war', '.whl', '.egg', '.zip')
_SCRIPTS = ('.js', '.mjs', '.wasm')
_WEBJAR_PREFIX = 'META-INF/resources/webjars/'
_VERSION_MARK = b'\x00VERSION\x00'


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def store_key(ecosystem, artifact):
    """The artifact as rows are keyed: Maven `group:artifact` as written, PyPI and npm names in lower case (PEP 503
    for PyPI), so one package is one key whichever spelling a finding carries."""
    artifact = (artifact or '').strip()
    if ecosystem == 'pypi':
        return re.sub(r'[-_.]+', '-', artifact).lower()
    if ecosystem == 'npm':
        return artifact.lower()
    return artifact


# -- the release's own version string ----------------------------------------------------------------------------------

@lru_cache(maxsize=256)
def version_pattern(version, *, text=False):
    """A pattern for `version` standing as a token: not inside a longer version or word (`1.0` is not replaced inside
    `1.0.5` or `v1.0`). Replacing too little only makes two releases look different, never the same."""
    escaped = re.escape(version)
    pattern = r'(?<![0-9A-Za-z.])' + escaped + r'(?![0-9A-Za-z]|\.[0-9])'
    return re.compile(pattern if text else pattern.encode('utf-8'))


def replace_version(data, version):
    """`data` (bytes) with every token occurrence of `version` replaced by one marker."""
    if not version:
        return data
    return version_pattern(version).sub(_VERSION_MARK, data)


def replace_version_text(value, version):
    if not version or not isinstance(value, str):
        return value
    return version_pattern(version, text=True).sub('\x00VERSION\x00', value)


def versioned_digest(data, version):
    """sha256 of `data` after the release's own version string was replaced."""
    return hashlib.sha256(replace_version(data, version)).hexdigest()


def entry_kind(ecosystem, path):
    """`code`, `manifest` (a jar's MANIFEST.MF), `record` (a wheel's RECORD: the hash list of the other entries,
    compared through them) or `other`."""
    if ecosystem == 'maven' and path == 'META-INF/MANIFEST.MF':
        return 'manifest'
    if ecosystem == 'pypi' and re.match(r'^[^/]+\.dist-info/RECORD$', path):
        return 'record'
    lowered = path.lower()
    if lowered.endswith(_CODE_SUFFIXES.get(ecosystem, ())) or (ecosystem == 'pypi' and _SHARED_OBJECT.search(lowered)):
        return 'code'
    return 'other'


def payload_of(ecosystem, paths, *, wheel_pure=None):
    """What a release carries besides its own code: the structural layer's payload guard (plan §3, L)."""
    native = sorted(p for p in paths if _NATIVE.search(p))
    archives = sorted(p for p in paths if p.lower().endswith(_ARCHIVES))
    scripts = [] if ecosystem == 'npm' else sorted(p for p in paths if p.lower().endswith(_SCRIPTS))
    webjar = ecosystem != 'npm' and any(p.startswith(_WEBJAR_PREFIX) for p in paths)
    clean = not native and not archives and not scripts and not webjar and (ecosystem != 'pypi' or wheel_pure is True)
    return {'native': len(native), 'archives': len(archives), 'scripts': len(scripts), 'webjar': webjar,
            'wheel_pure': wheel_pure, 'clean': clean, 'sample': (native + archives + scripts)[:3]}


def pack_entries(entries):
    return gzip.compress(json.dumps(entries, separators=(',', ':'), sort_keys=True).encode('utf-8'))


def unpack_entries(blob):
    if not blob:
        return []
    return json.loads(gzip.decompress(blob).decode('utf-8'))


class TooLarge(Exception):
    """The release is beyond what is kept (`MAX_ENTRIES`, `MAX_TOTAL_READ`)."""


# -- reading archives --------------------------------------------------------------------------------------------------

def _mode(info):
    return (info.external_attr >> 16) & 0o7777 if info.create_system == 3 else 0


def zip_entries(data, ecosystem, version, *, hashes=None):
    """(entries, {path: content}) of a jar or wheel. Code entries are not read (their CRC32 or RECORD sha256 is the
    comparison); every other entry is, for its versioned digest. `hashes`: a wheel's RECORD, {path: 'sha256:<b64>'}.
    The returned contents are the manifest and a wheel's METADATA, which the caller parses."""
    entries, wanted, total = [], {}, 0
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        infos = [i for i in archive.infolist() if not i.is_dir()]
        if len(infos) > MAX_ENTRIES:
            raise TooLarge('entries')
        for info in infos:
            path = info.filename
            kind = entry_kind(ecosystem, path)
            entry = {'p': path, 'k': kind, 's': info.file_size, 'm': _mode(info),
                     'h': (hashes or {}).get(path) or f'crc:{info.CRC:08x}'}
            if kind != 'code':
                if info.file_size > MAX_ENTRY_READ:
                    entry['v'] = None
                else:
                    total += info.file_size
                    if total > MAX_TOTAL_READ:
                        raise TooLarge('unpacked')
                    content = archive.read(info)
                    entry['v'] = versioned_digest(content, version)
                    if kind == 'manifest' or path.endswith('.dist-info/METADATA'):
                        wanted[path] = content
            entries.append(entry)
    entries.sort(key=lambda e: e['p'])
    return entries, wanted


def parse_manifest(content):
    """The attributes of a MANIFEST.MF: the main section as `{name: value}`, a per-entry section's as
    `{'<Name>/<attribute>': value}`. Continuation lines (a leading space) are joined."""
    text = content.decode('utf-8', 'replace') if isinstance(content, bytes) else (content or '')
    attributes, section, last = {}, None, None
    for raw in text.replace('\r\n', '\n').replace('\r', '\n').split('\n'):
        if raw.startswith(' ') and last is not None:
            attributes[last] += raw[1:]
            continue
        if not raw.strip():
            section, last = None, None
            continue
        name, _, value = raw.partition(':')
        name, value = name.strip(), value.strip()
        if name == 'Name' and section is None and attributes:
            section = value
            last = None
            continue
        key = f'{section}/{name}' if section else name
        attributes[key] = value
        last = key
    return attributes


def _local(tag):
    return tag.rsplit('}', 1)[-1] if isinstance(tag, str) else ''


def _child(element, name):
    for child in element:
        if _local(child.tag) == name:
            return child
    return None


def _text_of(element, name):
    child = _child(element, name) if element is not None else None
    return (child.text or '').strip() if child is not None and child.text else ''


def read_pom(body):
    """{deps, observable, reason, repos} from a POM, read with defusedxml.

    `deps`: the direct dependencies, `group:artifact:version:scope:type:classifier:optional`, sorted. Observable only
    when every one is explicit: no `<parent>`, no `${…}` in a dependency, no versionless one, no
    `dependencyManagement` (a BOM import is one), no dependencies inside a profile. `reason` names the first rule that
    failed. `repos`: the `<scm>` URL (basis `pom_scm`), else the project `<url>` (`pom_url`), as `repo_url` reads it.
    """
    from defusedxml import ElementTree
    from services.parsers.cpe import repo_url
    try:
        root = ElementTree.fromstring(body)
    except Exception:
        return {'deps': [], 'observable': False, 'reason': 'pom_unreadable', 'repos': []}
    reason = None
    if _child(root, 'parent') is not None:
        reason = 'parent'
    deps = []
    container = _child(root, 'dependencies')
    for dep in (list(container) if container is not None else []):
        if _local(dep.tag) != 'dependency':
            continue
        fields = [_text_of(dep, name) for name in ('groupId', 'artifactId', 'version', 'scope', 'type', 'classifier',
                                                    'optional')]
        if any('${' in value for value in fields):
            reason = reason or 'property'
        if not fields[2]:
            reason = reason or 'versionless'
        if fields[3] == 'import':
            reason = reason or 'bom'
        deps.append(':'.join(fields))
    if _child(root, 'dependencyManagement') is not None:
        reason = reason or 'dependency_management'
    profiles = _child(root, 'profiles')
    if profiles is not None and any(_child(profile, 'dependencies') is not None
                                    or _child(profile, 'dependencyManagement') is not None for profile in profiles):
        reason = reason or 'profile_dependencies'
    repos = []
    scm = _child(root, 'scm')
    for basis, values in (('pom_scm', [_text_of(scm, n) for n in ('url', 'connection', 'developerConnection')]),
                          ('pom_url', [_text_of(root, 'url')])):
        for value in values:
            if value and '${' not in value:
                repo = repo_url(value)
                if repo and repo not in [r['repo'] for r in repos]:
                    repos.append({'repo': repo, 'basis': basis})
        if repos:
            break
    return {'deps': sorted(deps)[:MAX_DEPENDENCIES], 'observable': reason is None, 'reason': reason,
            'repos': repos[:MAX_REPOS]}


def read_module(body):
    """The dependencies a Gradle `.module` declares across its variants, `group:module:version`, sorted. Raises
    ValueError when it cannot be read, a dependency has no version, or it carries dependency constraints (a Gradle
    consumer applies them, a Maven one does not, so the POM would not say what is resolved)."""
    data = json.loads(body)
    if not isinstance(data, dict) or not isinstance(data.get('variants'), list):
        raise ValueError('module_unreadable')
    found = set()
    for variant in data['variants']:
        if not isinstance(variant, dict):
            raise ValueError('module_unreadable')
        if variant.get('dependencyConstraints'):
            raise ValueError('module_constraints')
        for dep in variant.get('dependencies') or []:
            version = (dep.get('version') or {}) if isinstance(dep, dict) else {}
            value = version.get('strictly') or version.get('requires') or version.get('prefers')
            if not isinstance(dep, dict) or not dep.get('group') or not dep.get('module') or not value:
                raise ValueError('module_versionless')
            found.add(f"{dep['group']}:{dep['module']}:{value}")
    return sorted(found)


_MODULE_REASONS = ('module_unreadable', 'module_constraints', 'module_versionless')


def _pom_runtime(deps):
    """The POM dependencies a Gradle module lists too: compile or runtime scope (or none), not optional."""
    out = set()
    for dep in deps:
        group, artifact, version, scope, _type, _classifier, optional = (dep.split(':') + [''] * 7)[:7]
        if scope in ('', 'compile', 'runtime') and optional != 'true':
            out.add(f'{group}:{artifact}:{version}')
    return out


def digest_maven(jar, version, *, pom=None, pom_status=OK, module=None, module_status=NOT_FOUND):
    """The row fields of a Maven release from its jar, its POM and its Gradle `.module` (None when not published)."""
    entries, wanted = zip_entries(jar, 'maven', version)
    manifest = parse_manifest(wanted['META-INF/MANIFEST.MF']) if 'META-INF/MANIFEST.MF' in wanted else None
    if pom_status == OK and pom is not None:
        info = read_pom(pom)
    else:
        info = {'deps': [], 'observable': False, 'reason': 'pom_missing', 'repos': []}
    dependencies = {'pom': info['deps'], 'module': None}
    observable, reason = info['observable'], info['reason']
    if module_status == OK and module is not None:
        try:
            dependencies['module'] = read_module(module)
        except (ValueError, TypeError) as exc:
            code = exc.args[0] if exc.args and exc.args[0] in _MODULE_REASONS else 'module_unreadable'
            observable, reason = False, reason or code
        else:
            if observable and set(dependencies['module']) != _pom_runtime(info['deps']):
                observable, reason = False, 'module_conflict'
    elif module_status not in (OK, NOT_FOUND):
        observable, reason = False, reason or 'module_unreadable'
    return {
        'status': OK, 'artifact_sha1': hashlib.sha1(jar).hexdigest(), 'artifact_sha256': hashlib.sha256(jar).hexdigest(),
        'entries': entries, 'manifest': manifest, 'dependencies': dependencies,
        'deps_observable': observable, 'deps_reason': None if observable else reason,
        'source_repos': info['repos'], 'payload': payload_of('maven', [e['p'] for e in entries]),
    }


def wheel_is_pure(filename):
    """True for a wheel whose every tag is `none-any` (pure Python), False for a platform wheel, None when the file
    name cannot be read."""
    from packaging.utils import InvalidWheelFilename, parse_wheel_filename
    try:
        tags = parse_wheel_filename(filename)[3]
    except (InvalidWheelFilename, ValueError):
        return None
    return bool(tags) and all(tag.abi == 'none' and tag.platform == 'any' for tag in tags)


def _record_hashes(content):
    hashes = {}
    for row in csv.reader(io.StringIO(content.decode('utf-8', 'replace'))):
        if len(row) >= 2 and row[1].startswith('sha256='):
            hashes[row[0]] = 'sha256:' + row[1][len('sha256='):]
    return hashes


def _metadata(content):
    """(requires_dist, repos) from a wheel's METADATA."""
    from services.parsers.cpe import repo_url
    headers = HeaderParser().parsestr(content.decode('utf-8', 'replace'))
    requires = sorted({value.strip() for value in headers.get_all('Requires-Dist') or [] if value.strip()})
    repos = []
    values = [v.split(',', 1)[-1].strip() for v in headers.get_all('Project-URL') or []]
    for basis, candidates in (('wheel_metadata', values), ('wheel_home_page', [headers.get('Home-page') or ''])):
        for value in candidates:
            repo = repo_url(value)
            if repo and repo not in [r['repo'] for r in repos]:
                repos.append({'repo': repo, 'basis': basis})
        if repos:
            break
    return requires[:MAX_DEPENDENCIES], repos[:MAX_REPOS]


def digest_wheel(wheel, filename, version):
    """The row fields of a PyPI release from its one pure wheel."""
    with zipfile.ZipFile(io.BytesIO(wheel)) as archive:
        records = [n for n in archive.namelist() if re.match(r'^[^/]+\.dist-info/RECORD$', n)]
        hashes = _record_hashes(archive.read(records[0])) if records else {}
    entries, wanted = zip_entries(wheel, 'pypi', version, hashes=hashes)
    metadata = next((content for path, content in wanted.items() if path.endswith('.dist-info/METADATA')), None)
    requires, repos = _metadata(metadata) if metadata is not None else ([], [])
    pure = wheel_is_pure(filename)
    return {
        'status': OK, 'artifact_sha1': hashlib.sha1(wheel).hexdigest(),
        'artifact_sha256': hashlib.sha256(wheel).hexdigest(),
        'entries': entries, 'manifest': None, 'dependencies': {'requires_dist': requires},
        'deps_observable': metadata is not None, 'deps_reason': None if metadata is not None else 'metadata_missing',
        'source_repos': repos, 'payload': payload_of('pypi', [e['p'] for e in entries], wheel_pure=pure),
    }


def digest_npm(tarball, version, document_version):
    """The row fields of an npm release from its tarball and its version document."""
    from services.parsers.cpe import repo_url
    entries, total = [], 0
    with tarfile.open(fileobj=io.BytesIO(tarball), mode='r:gz') as archive:
        members = [m for m in archive.getmembers() if m.isfile()]
        if len(members) > MAX_ENTRIES:
            raise TooLarge('entries')
        for member in members:
            path = member.name.split('/', 1)[1] if '/' in member.name else member.name
            kind = entry_kind('npm', path)
            entry = {'p': path, 'k': kind, 's': member.size, 'm': member.mode & 0o7777}
            if member.size > MAX_ENTRY_READ:
                entry.update({'h': None, 'v': None})
            else:
                total += member.size
                if total > MAX_TOTAL_READ:
                    raise TooLarge('unpacked')
                content = archive.extractfile(member).read()
                entry['h'] = 'sha256:' + hashlib.sha256(content).hexdigest()
                entry['v'] = versioned_digest(content, version) if kind != 'code' else None
            entries.append(entry)
    entries.sort(key=lambda e: e['p'])
    repository = (document_version or {}).get('repository')
    url = repository.get('url') if isinstance(repository, dict) else repository
    repo = repo_url(url) if isinstance(url, str) else None
    dependencies = (document_version or {}).get('dependencies') or {}
    deps = sorted(f'{name}@{spec}' for name, spec in dependencies.items()) if isinstance(dependencies, dict) else []
    return {
        'status': OK, 'artifact_sha1': hashlib.sha1(tarball).hexdigest(),
        'artifact_sha256': hashlib.sha256(tarball).hexdigest(),
        'entries': entries, 'manifest': None, 'dependencies': {'npm': deps[:MAX_DEPENDENCIES]},
        'deps_observable': isinstance(dependencies, dict), 'deps_reason': None,
        'source_repos': [{'repo': repo, 'basis': 'npm_repository'}] if repo else [],
        'payload': payload_of('npm', [e['p'] for e in entries]),
    }


# -- reading a registry (only through ReleaseStore with fetch=True) --------------------------------------------------

def _failed(status, source, error):
    return {'status': status, 'source': source, 'error': (error or status)[:200]}


def _note(body):
    """`: HTTP 401` (or `: offsite`) for the body `http_get` answered a failure with, else nothing. Only that fixed text is
    kept: a timeout or connection error stores no text, and no response content, URL or exception text is stored."""
    note = acs.failure_note(body)
    return f': {note}' if note else ''


# A release the registry answered about, where the answer is the outcome: not a failed read (Job Health: not `partial`).
DETERMINISTIC_STATUSES = frozenset({NOT_FOUND, NO_WHEEL, MULTIPLE_DISTRIBUTIONS})
_HTTP_STATUS = re.compile(r'HTTP (\d{3})')


def read_failure_kind(fields):
    """A fixed label for a failed read, for Job Health: `HTTP 401`, `too large` or `read error`. Never the stored text."""
    if fields.get('status') == TOO_LARGE:
        return 'too large'
    match = _HTTP_STATUS.search(fields.get('error') or '')
    return f'HTTP {match.group(1)}' if match else 'read error'


def fetch_maven(ctx, package, version):
    group, artifact = package.split(':', 1)
    base, target = acs._maven_base(ctx, package)
    source = target.name if target else 'public'
    folder = f"{base}/{group.replace('.', '/')}/{artifact}/{acs.maven_version_folder(version)}/{artifact}-{version}"
    status, jar = acs.http_get(f'{folder}.jar', target=target, max_bytes=ctx.max_bytes)
    if status != OK:
        return _failed(status, source, f'jar {status}{_note(jar)}')
    pom_status, pom = acs.http_get(f'{folder}.pom', target=target, max_bytes=ctx.max_bytes)
    module_status, module = acs.http_get(f'{folder}.module', target=target, max_bytes=ctx.max_bytes)
    try:
        fields = digest_maven(jar, version, pom=pom if pom_status == OK else None, pom_status=pom_status,
                              module=module if module_status == OK else None, module_status=module_status)
    except TooLarge as exc:
        return _failed(TOO_LARGE, source, f'jar {exc.args[0]}')
    except zipfile.BadZipFile:
        return _failed(ERROR, source, 'not a zip archive')
    return {**fields, 'source': source}


def _pypi_files(ctx, package, version):
    """(status, files, info, target, note): the release's files as [{filename, url, sha256, kind}] and the JSON API's
    `info` (None through a profile, whose simple index has no project metadata). `note` is the fixed text of a failed
    read (`HTTP 401`), else None."""
    from packaging.utils import parse_sdist_filename, parse_wheel_filename
    from packaging.version import InvalidVersion, Version
    target = ctx._target('pypi', package)
    if target:
        status, links, note = acs._pypi_simple_links(ctx, target, package)
        if status != OK:
            return status, None, None, target, note
        files = []
        for filename, url in links:
            try:
                found = (parse_wheel_filename(filename)[1] if filename.endswith('.whl')
                         else parse_sdist_filename(filename)[1])
                wanted = str(found) == str(Version(version))
            except (InvalidVersion, ValueError):
                continue
            if wanted:
                digest = re.search(r'#sha256=([0-9a-f]{64})', url)
                files.append({'filename': filename, 'url': url.split('#', 1)[0],
                              'sha256': digest.group(1) if digest else None})
        return OK, files, None, target, None
    status, body = acs.http_get(f'{acs.PUBLIC_PYPI}/{quote(package)}/{quote(version)}/json', max_bytes=ctx.max_bytes)
    if status != OK:
        return status, None, None, None, acs.failure_note(body)
    try:
        data = json.loads(body)
        files = [{'filename': u['filename'], 'url': u['url'], 'sha256': (u.get('digests') or {}).get('sha256')}
                 for u in data.get('urls') or []]
        return OK, files, data.get('info') or {}, None, None
    except (ValueError, KeyError, TypeError, AttributeError):
        return ERROR, None, None, None, None


def _info_repos(info):
    """The repositories PyPI's `info` declares: `project_urls`, else `home_page`."""
    from services.parsers.cpe import repo_url
    repos = []
    urls = info.get('project_urls') if isinstance(info.get('project_urls'), dict) else {}
    for basis, values in (('pypi_project_urls', sorted(urls.values(), key=str)),
                          ('pypi_home_page', [info.get('home_page') or ''])):
        for value in values:
            repo = repo_url(value) if isinstance(value, str) else None
            if repo and repo not in [r['repo'] for r in repos]:
                repos.append({'repo': repo, 'basis': basis})
        if repos:
            break
    return repos[:MAX_REPOS]


def fetch_pypi(ctx, package, version):
    status, files, info, target, note = _pypi_files(ctx, package, version)
    source = target.name if target else 'public'
    if status != OK:
        return _failed(status, source, f'release {status}' + (f': {note}' if note else ''))
    for item in files:
        name = item['filename']
        item['kind'] = ('sdist' if name.endswith(('.tar.gz', '.zip')) else
                        ('wheel_pure' if wheel_is_pure(name) else 'wheel_platform') if name.endswith('.whl')
                        else 'other')
    distributions = sorted(({k: v for k, v in item.items() if k != 'url'} for item in files),
                           key=lambda d: d['filename'])
    wheels = [item for item in files if item['kind'].startswith('wheel')]
    repos = _info_repos(info) if info else []
    if not files:
        return _failed(NOT_FOUND, source, 'no files')
    if not wheels:
        return {'status': NO_WHEEL, 'source': source, 'distributions': distributions, 'source_repos': repos,
                'error': 'no wheel'}
    if len(wheels) > 1 or wheels[0]['kind'] != 'wheel_pure':
        # A platform wheel may carry the fix in its extension while the pure one stays the same, and a finding from a
        # lock file does not say which was installed (plan §3, step 0).
        return {'status': MULTIPLE_DISTRIBUTIONS, 'source': source, 'distributions': distributions,
                'source_repos': repos, 'payload': payload_of('pypi', [], wheel_pure=False),
                'error': 'more than one wheel, or a platform wheel'}
    wheel = wheels[0]
    status, body = acs.http_get(wheel['url'], target=target, max_bytes=ctx.max_bytes)
    if status != OK:
        return _failed(status, source, f'wheel {status}{_note(body)}')
    try:
        fields = digest_wheel(body, wheel['filename'], version)
    except TooLarge as exc:
        return _failed(TOO_LARGE, source, f'wheel {exc.args[0]}')
    except zipfile.BadZipFile:
        return _failed(ERROR, source, 'not a zip archive')
    if wheel.get('sha256') and wheel['sha256'] != fields['artifact_sha256']:
        return _failed(ERROR, source, 'wheel digest differs from the registry')
    if repos:
        fields['source_repos'] = repos
    return {**fields, 'source': source, 'distributions': distributions}


def fetch_npm(ctx, package, version):
    doc_status, document, target, doc_note = acs._npm_document_read(ctx, package)
    source = target.name if target else 'public'
    if doc_status in (ERROR, TOO_LARGE):
        # A package document that could not be read is a failed read, not "the version is not in it".
        return _failed(doc_status, source, f'package document {doc_status}' + (f': {doc_note}' if doc_note else ''))
    if doc_status == OK and document is None:
        # A 200 answer that is not JSON (a sign-in page in front of a proxy) is a failed read too, not an answer.
        return _failed(ERROR, source, 'package document unreadable')
    try:
        release = document['versions'][version]
        tarball = release['dist']['tarball']
    except (TypeError, KeyError):
        return _failed(NOT_FOUND, source, 'version not in the package document')
    status, body = acs.http_get(tarball, target=target, max_bytes=ctx.max_bytes)
    if status != OK:
        return _failed(status, source, f'tarball {status}{_note(body)}')
    try:
        fields = digest_npm(body, version, release)
    except TooLarge as exc:
        return _failed(TOO_LARGE, source, f'tarball {exc.args[0]}')
    except tarfile.TarError:
        return _failed(ERROR, source, 'unreadable archive')
    return {**fields, 'source': source}


_FETCHERS = {'maven': fetch_maven, 'pypi': fetch_pypi, 'npm': fetch_npm}

_ROW_FIELDS = ('status', 'source', 'error', 'artifact_sha1', 'artifact_sha256', 'entry_count', 'entries_gz',
               'manifest', 'dependencies', 'deps_observable', 'deps_reason', 'source_repos', 'payload',
               'distributions', 'versions')


def view_of(row):
    """A plain dict of a stored row, the shape `cpe_fix_boundary` and the check read (entries unpacked)."""
    if row is None:
        return None
    return {
        'ecosystem': row.ecosystem, 'artifact': row.artifact, 'version': row.version, 'status': row.status,
        'source': row.source, 'fetched_at': row.fetched_at, 'sha1': row.artifact_sha1, 'sha256': row.artifact_sha256,
        'entries': unpack_entries(row.entries_gz) if row.status == OK else [],
        'manifest': row.manifest, 'deps': row.dependencies, 'deps_observable': row.deps_observable,
        'deps_reason': row.deps_reason, 'repos': list(row.source_repos or []), 'payload': row.payload,
        'distributions': row.distributions,
    }


class ReleaseStore:
    """The releases and version lists one run needs, from `n_artifact_release_digest`, read from a registry only when
    `fetch` is True, the context allows the route (`ContentContext.may_fetch`: a profile, or the public registry with
    ADV_CONTENT_PUBLIC_DOWNLOAD_ENABLED) and the run's budget is not spent. Without a route nothing is recorded: a
    failure row would keep a later route away for RETRY_AFTER (ADV-15's rule).

    `digest()` and `versions()` answer from what is stored even when it is old; a missing answer is None, never an
    empty release. `stats` counts what the run read.
    """

    def __init__(self, session, ctx=None, *, fetch=False, max_fetches=MAX_FETCHES_PER_RUN, now=None):
        self.session, self.ctx, self.fetch = session, ctx, fetch
        self.max_fetches = max_fetches
        self.now = now or _now()
        self._cache = {}
        self.used = set()
        # `fetch_failed`: a read that gave no usable answer (an HTTP error, an unreadable list, an unreadable or too
        # large archive), by kind in `fetch_failed_kinds`. `fetch_answered`: the registry answered and the answer is
        # that there is no single wheel, no such release or several distributions (`DETERMINISTIC_STATUSES`), by status.
        self.stats = {'fetched': 0, 'fetch_failed': 0, 'budget_spent': 0, 'unrouted': 0,
                      'fetch_failed_kinds': {}, 'fetch_answered': {}}

    def _count_read(self, fields, kind=None):
        """Count one read that did not give an ok release. A deterministic answer is not a failed read."""
        status = fields['status']
        if status in DETERMINISTIC_STATUSES:
            self.stats['fetch_answered'][status] = self.stats['fetch_answered'].get(status, 0) + 1
            return
        self.stats['fetch_failed'] += 1
        kind = kind or read_failure_kind(fields)
        self.stats['fetch_failed_kinds'][kind] = self.stats['fetch_failed_kinds'].get(kind, 0) + 1

    def _row(self, ecosystem, artifact, version, *, refresh=False):
        from models.native import NativeArtifactReleaseDigest
        query = self.session.query(NativeArtifactReleaseDigest).filter_by(ecosystem=ecosystem, artifact=artifact,
                                                                          version=version)
        return (query.populate_existing() if refresh else query).first()

    def _fresh(self, row):
        if row is None:
            return False
        if row.ecosystem == 'maven' and row.status == OK and row.version != VERSION_LIST:
            return True
        return row.fetched_at is not None and self.now - row.fetched_at < RETRY_AFTER

    def _may_fetch(self, ecosystem, artifact):
        if not self.fetch or self.ctx is None:
            return False
        if not self.ctx.may_fetch(ecosystem, artifact):
            self.stats['unrouted'] += 1
            return False
        if self.stats['fetched'] >= self.max_fetches:
            self.stats['budget_spent'] += 1
            return False
        return True

    def _write(self, ecosystem, artifact, version, fields):
        from sqlalchemy.dialects.postgresql import insert
        from models.native import NativeArtifactReleaseDigest
        entries = fields.pop('entries', None)
        values = {k: fields.get(k) for k in _ROW_FIELDS}
        if entries is not None:
            values['entries_gz'] = pack_entries(entries)
            values['entry_count'] = len(entries)
        values.update({'ecosystem': ecosystem, 'artifact': artifact, 'version': version, 'fetched_at': self.now})
        stmt = insert(NativeArtifactReleaseDigest.__table__).values(**values)
        stmt = stmt.on_conflict_do_update(
            index_elements=['ecosystem', 'artifact', 'version'],
            set_={k: stmt.excluded[k] for k in (*_ROW_FIELDS, 'fetched_at')})
        self.session.execute(stmt)
        self.session.flush()

    def digest(self, ecosystem, artifact, version):
        """The view of one release, or None when nothing is stored and it may not be read now."""
        if ecosystem not in SUPPORTED_ECOSYSTEMS or not artifact or not version:
            return None
        artifact = store_key(ecosystem, artifact)
        key = (ecosystem, artifact, version)
        if key in self._cache:
            self.used.add(key)
            return self._cache[key]
        row = self._row(*key)
        if not self._fresh(row) and self._may_fetch(ecosystem, artifact):
            self.stats['fetched'] += 1
            try:
                fields = _FETCHERS[ecosystem](self.ctx, artifact, version)
            except acs.RouteClosed:
                # The request gate refused it: no route after all, nothing is stored (INT-09 review F6).
                self.stats['fetched'] -= 1
                self.stats['unrouted'] += 1
                fields = None
            except Exception as exc:   # noqa: BLE001 — one unreadable release never stops the run
                logger.warning('CPE check: reading %s %s %s failed: %s', ecosystem, artifact, version,
                               type(exc).__name__)
                fields = _failed(ERROR, 'public', type(exc).__name__)
            if fields is not None:
                if fields['status'] != OK:
                    self._count_read(fields)
                self._write(ecosystem, artifact, version, fields)
                row = self._row(*key, refresh=True)
        view = view_of(row)
        self._cache[key] = view
        self.used.add(key)
        return view

    def versions(self, ecosystem, artifact):
        """The package's published versions: the content index package's list (ADV-15) first, then this table's list
        row, read from the registry when it is missing or older than RETRY_AFTER. None when unknown."""
        from models.native import NativePackageVersions
        if ecosystem not in SUPPORTED_ECOSYSTEMS or not artifact:
            return None
        key = (ecosystem, store_key(ecosystem, artifact), VERSION_LIST)
        if key in self._cache:
            return self._cache[key]
        # Only a content index package's list: a list the content check remembered from its own live read
        # (`acs._remember_versions`, source `public` or a profile) is not the feed's, and this store keeps its own.
        feed = (self.session.query(NativePackageVersions)
                .filter_by(ecosystem=ecosystem, package=artifact)
                .filter(NativePackageVersions.source.like('feed:%')).first())
        if feed is not None and isinstance(feed.versions, list):
            self._cache[key] = [str(v) for v in feed.versions]
            return self._cache[key]
        row = self._row(*key)
        if not self._fresh(row) and self._may_fetch(ecosystem, key[1]):
            self.stats['fetched'] += 1
            closed = False
            try:
                listed = acs._VERSION_LISTERS[ecosystem](self.ctx, artifact)
            except acs.RouteClosed:
                # The request gate refused it: no route after all, nothing is stored (INT-09 review F6).
                self.stats['fetched'] -= 1
                self.stats['unrouted'] += 1
                closed, listed = True, None
            except Exception as exc:   # noqa: BLE001
                logger.warning('CPE check: listing %s %s failed: %s', ecosystem, artifact, type(exc).__name__)
                listed = None
            if not closed:
                target = self.ctx._target(ecosystem, artifact)
                source = target.name if target else 'public'
                if listed is None:
                    fields = _failed(ERROR, source, 'version list unreadable')
                    self._count_read(fields, 'version list unreadable')
                else:
                    fields = {'status': OK, 'source': source, 'versions': [str(v) for v in listed]}
                self._write(ecosystem, key[1], VERSION_LIST, fields)
                row = self._row(*key, refresh=True)
        self._cache[key] = list(row.versions) if row is not None and row.status == OK and row.versions else None
        return self._cache[key]

    def fingerprint_of(self, key):
        """What the check's fingerprint takes from one release: its status and digests, not its read time."""
        view = self._cache.get(key)
        if view is None:
            return None
        if key[2] == VERSION_LIST:
            return hashlib.sha256(json.dumps(view, sort_keys=True).encode()).hexdigest()
        return [view['status'], view['sha256'], view['deps_observable']]


# -- the intel feed's release-digest section (CPE-02 part 13) ----------------------------------------------------------

FEED_PREFIX = 'feed:'
FEED_MAX_LINE = 32 * 1024 ** 2              # one release: its entry table is the bulk
FEED_MAX_DECOMPRESSED = 8 * 1024 ** 3
FEED_MAX_LINES = 500_000
_FEED_COMMIT = 500
_FEED_COORDINATE = re.compile(r'^[A-Za-z0-9_.\-]{1,150}:[A-Za-z0-9_.\-]{1,150}$')
_FEED_VERSION = re.compile(r'^[A-Za-z0-9_.\-+]{1,100}$')
_HEX = {'artifact_sha1': re.compile(r'^[0-9a-f]{40}$'), 'artifact_sha256': re.compile(r'^[0-9a-f]{64}$')}
_ENTRY_KINDS = ('code', 'manifest', 'record', 'other')


class ReleaseFeedError(AdminInputError):
    """The `release-digest` section's file cannot be read; the message is written for the card that shows it."""


def _text(value, limit):
    return isinstance(value, str) and len(value) <= limit


def _clean_entries(entries):
    """The entry table of a feed line, or None when it is not one: a list of `{p, k, s, m, h, v}` with their types."""
    if not isinstance(entries, list) or len(entries) > MAX_ENTRIES:
        return None
    for entry in entries:
        if (not isinstance(entry, dict) or not _text(entry.get('p'), 1000) or entry.get('k') not in _ENTRY_KINDS
                or not isinstance(entry.get('s'), int) or isinstance(entry.get('s'), bool) or entry['s'] < 0
                or not isinstance(entry.get('m'), int) or isinstance(entry.get('m'), bool)
                or not (entry.get('h') is None or _text(entry.get('h'), 100))
                or not (entry.get('v') is None or _text(entry.get('v'), 64))):
            return None
    return entries


def _clean_string_list(values, limit, item_limit=500):
    if not isinstance(values, list) or len(values) > limit or not all(_text(v, item_limit) for v in values):
        return None
    return values


def clean_feed_line(line):
    """`(artifact, version, fields, fetched_at)` of one maven line of the section, `fields` in the shape
    `ReleaseStore._write` takes; None for a line that is not one (or not Maven). Every type and length is checked: the
    section is signed, but a producer's mistake must not become a row the check cannot read."""
    if not isinstance(line, dict) or line.get('ecosystem') != 'maven' or line.get('status') != OK:
        return None
    artifact, version = line.get('artifact'), line.get('version')
    if (not isinstance(artifact, str) or not _FEED_COORDINATE.match(artifact) or not isinstance(version, str)
            or (version != VERSION_LIST and not _FEED_VERSION.match(version))):
        return None
    fetched = line.get('fetched_at')
    try:
        fetched_at = datetime.fromisoformat(fetched.replace('Z', '+00:00')) if isinstance(fetched, str) else None
        if fetched_at is not None:
            fetched_at = (fetched_at.astimezone(timezone.utc) if fetched_at.tzinfo else fetched_at).replace(tzinfo=None)
    except (ValueError, OverflowError):
        fetched_at = None
    if fetched_at is None:
        return None
    if version == VERSION_LIST:
        versions = _clean_string_list(line.get('versions'), 50_000, 100)
        if not versions:
            return None
        return artifact, version, {'status': OK, 'versions': versions}, fetched_at
    entries = _clean_entries(line.get('entries'))
    dependencies = line.get('dependencies')
    repos = line.get('source_repos')
    payload = line.get('payload')
    manifest = line.get('manifest')
    reason = line.get('deps_reason')
    if (entries is None or not isinstance(dependencies, dict) or not isinstance(line.get('deps_observable'), bool)
            or not (reason is None or _text(reason, 60)) or not isinstance(payload, dict)
            or not (manifest is None or (isinstance(manifest, dict) and len(manifest) <= 2000
                                         and all(_text(k, 1000) and _text(v, 20_000) for k, v in manifest.items())))
            or not isinstance(repos, list) or len(repos) > MAX_REPOS
            or not all(isinstance(r, dict) and _text(r.get('repo'), 2000) and _text(r.get('basis'), 40) for r in repos)
            or any(not (line.get(key) is None or (isinstance(line.get(key), str) and pattern.match(line[key])))
                   for key, pattern in _HEX.items())):
        return None
    cleaned = {}
    for key, limit in (('pom', MAX_DEPENDENCIES), ('module', MAX_DEPENDENCIES)):
        value = dependencies.get(key)
        if value is not None and _clean_string_list(value, limit) is None:
            return None
        cleaned[key] = value
    fields = {'status': OK, 'entries': entries, 'manifest': manifest, 'dependencies': cleaned,
              'deps_observable': line['deps_observable'], 'deps_reason': reason,
              'source_repos': [{'repo': r['repo'], 'basis': r['basis']} for r in repos], 'payload': payload,
              'artifact_sha1': line.get('artifact_sha1'), 'artifact_sha256': line.get('artifact_sha256')}
    return artifact, version, fields, fetched_at


def iter_feed_lines(stream, stats, *, max_line=None, max_decompressed=None):
    """Each parsed JSON object of the section's file (gzip by its magic bytes). A line that is not JSON, or is over
    `max_line`, is counted in `stats['skipped_lines']` and left out; a file that cannot be unpacked or is larger than
    the limits raises ReleaseFeedError, and nothing is written for it."""
    import zlib
    max_line = FEED_MAX_LINE if max_line is None else max_line
    max_decompressed = FEED_MAX_DECOMPRESSED if max_decompressed is None else max_decompressed
    head = stream.read(2)
    stream.seek(0)
    raw = gzip.GzipFile(fileobj=stream, mode='rb') if head == b'\x1f\x8b' else stream
    total = 0
    try:
        while True:
            line = raw.readline(max_line + 1)
            if not line:
                return
            total += len(line)
            if total > max_decompressed or stats['lines'] >= FEED_MAX_LINES:
                raise ReleaseFeedError(N_('The release digest section is larger than the application reads.'))
            if len(line) > max_line and not line.endswith(b'\n'):
                while True:
                    rest = raw.readline(max_line)
                    total += len(rest)
                    if not rest or rest.endswith(b'\n'):
                        break
                stats['lines'] += 1
                stats['skipped_lines'] += 1
                continue
            if not line.strip():
                continue
            stats['lines'] += 1
            try:
                record = json.loads(line.decode('utf-8'))
            except (ValueError, OverflowError, RecursionError):
                stats['skipped_lines'] += 1
                continue
            yield record
    except (OSError, EOFError, zlib.error):
        raise ReleaseFeedError(N_('The release digest section could not be unpacked.')) from None


def ingest_feed_file(stream, session, *, source, now=None):
    """Apply one file of the feed's `release-digest` section through `ReleaseStore._write`, the writer the nightly
    sweep uses. A Maven release is immutable, so a release this installation already holds as `ok` is kept (its own
    read stands); any other row of it is replaced. A package's version list replaces the held one only when the
    feed's was read later. Returns {lines, skipped_lines, written, kept, other_ecosystems}."""
    from models.native import NativeArtifactReleaseDigest
    now = now or _now()
    stats = {'lines': 0, 'skipped_lines': 0, 'written': 0, 'kept': 0, 'other_ecosystems': 0}
    pending = 0
    for line in iter_feed_lines(stream, stats):
        if isinstance(line, dict) and line.get('ecosystem') not in (None, 'maven'):
            stats['other_ecosystems'] += 1
            continue
        cleaned = clean_feed_line(line)
        if cleaned is None:
            stats['skipped_lines'] += 1
            continue
        artifact, version, fields, fetched_at = cleaned
        held = (session.query(NativeArtifactReleaseDigest)
                .filter_by(ecosystem='maven', artifact=artifact, version=version).first())
        if held is not None and held.status == OK:
            if version != VERSION_LIST or (held.fetched_at is not None and held.fetched_at >= min(fetched_at, now)):
                stats['kept'] += 1
                continue
        fields['source'] = source
        ReleaseStore(session, now=min(fetched_at, now))._write('maven', artifact, version, fields)
        stats['written'] += 1
        pending += 1
        if pending >= _FEED_COMMIT:
            session.commit()
            pending = 0
    session.commit()
    return stats
