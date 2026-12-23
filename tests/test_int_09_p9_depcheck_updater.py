"""INT-09 part 9, P9-3: the Dependency-Check updater in the scan runner (`runner.py depcheck-update`).

Plan: internal plan INT-09, section 4 (P9-3). No database and no Java: the updater is
driven against a fake `dependency-check.sh` that records how it was started and behaves as each test says, and against
feeds built here (`make_feed`, the layout `export_scanner_db.py --depcheck` writes). Checked:

- the feed manifest (`feed-manifest.json`, which `export_scanner_db.py --depcheck` writes) is required and every file the
  updater reads must be listed in it with its digest; `cache.properties` and the `.meta` files are read semantically
  (Java's line rule, ASCII digits, dates that agree and are plausible, no extra or repeated key), and a suppressions file
  with a byte order mark or a NUL, or deeply nested JSON, is a refusal (review of P9-1/P9-2, F3 to F7);
- the command line: `file:` addresses only, every network analyzer off, no proxy, no credential, the whole list pinned;
  the property file; the child's environment is scrubbed and its Java options are memory options only;
- it refuses, and starts nothing, when the Dependency-Check in the image is not the pinned version (or the image says
  another), when a feed file fails its `.meta` or the feed manifest, when the feed is incomplete or unreadable, and when
  the volume is missing, read-only or locked by another run;
- it fails, and leaves the database in use as it was, when Dependency-Check exits non-zero, names an http(s) address in
  its log, is stopped for taking too long, or when the new database does not verify;
- the build: `data.new` -> `data` with the previous one kept as `data.old`, by exchange and by the fallback with its
  rollback; `updated.json`; an unchanged feed does nothing; a changed one is built on top of the current database,
  unless it was written by another version or `--rebuild` says otherwise;
- the entry script and the Dockerfile; the pinned version equals the Dockerfile's.

`test_real_dependency_check_*` run the real Dependency-Check against a small feed when one is installed
(`DEPCHECK_HOME`, default `/opt/tools/dependency-check`), inside a network namespace with no route out where the
system offers one; without it they skip and say so.
"""
import errno
import gzip
import hashlib
import importlib.util
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

ROOT = Path(__file__).resolve().parent.parent
RUNNER_PATH = ROOT / 'scan-runner' / 'runner.py'
AS_OF = '2026-10-09T22:00:06Z'
LATER = '2026-10-10T22:00:08Z'
YEARS = range(2002, 2027)


def _runner():
    spec = importlib.util.spec_from_file_location('scan_runner_depcheck', RUNNER_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


runner = _runner()


# -- fixtures: a feed, a fake Dependency-Check ------------------------------------------------------------------------

LOG4SHELL = {'cve': {
    'id': 'CVE-2021-44228', 'sourceIdentifier': 'security@apache.org', 'published': '2021-12-10T10:15:09.143',
    'lastModified': '2026-01-01T00:00:00.000', 'vulnStatus': 'Analyzed',
    'descriptions': [{'lang': 'en', 'value': 'Apache Log4j2 JNDI features do not protect against attacker controlled LDAP.'}],
    'metrics': {'cvssMetricV31': [{'source': 'nvd@nist.gov', 'type': 'Primary', 'cvssData': {
        'version': '3.1', 'vectorString': 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H', 'baseScore': 10.0,
        'baseSeverity': 'CRITICAL', 'attackVector': 'NETWORK', 'attackComplexity': 'LOW', 'privilegesRequired': 'NONE',
        'userInteraction': 'NONE', 'scope': 'CHANGED', 'confidentialityImpact': 'HIGH', 'integrityImpact': 'HIGH',
        'availabilityImpact': 'HIGH'}, 'exploitabilityScore': 3.9, 'impactScore': 6.0}]},
    'configurations': [{'nodes': [{'operator': 'OR', 'negate': False, 'cpeMatch': [{
        'vulnerable': True, 'criteria': 'cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*', 'versionStartIncluding': '2.0',
        'versionEndExcluding': '2.15.0', 'matchCriteriaId': 'AAAA'}]}]}],
    'references': [{'url': 'https://logging.apache.org/log4j/2.x/security.html', 'source': 'security@apache.org'}]}}


def _stamp(moment_z):
    """NVD's way of writing a time: an offset (-04:00), not Z."""
    moment = datetime.strptime(moment_z, '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone(timedelta(hours=-4))).isoformat()


def _nvd_file(directory, name, vulnerabilities, *, gzip_bytes=None, moment=None):
    document = {'resultsPerPage': len(vulnerabilities), 'startIndex': 0, 'totalResults': len(vulnerabilities),
                'format': 'NVD_CVE', 'version': '2.0', 'timestamp': '2026-10-09T18:00:06.000',
                'vulnerabilities': vulnerabilities}
    raw = json.dumps(document).encode()
    packed = gzip_bytes if gzip_bytes is not None else gzip.compress(raw, mtime=0)
    (directory / f'nvdcve-2.0-{name}.json.gz').write_bytes(packed)
    meta = (f'lastModifiedDate:{_stamp(moment or AS_OF)}\r\nsize:{len(raw)}\r\nzipSize:0\r\ngzSize:{len(packed)}\r\n'
            f'sha256:{hashlib.sha256(raw).hexdigest()}\r\n')
    (directory / f'nvdcve-2.0-{name}.meta').write_bytes(meta.encode())


def write_manifest(directory, *, sequence=1, **extra):
    """`feed-manifest.json` for what is in `directory`, as the export writes it (every file, with its SHA-256)."""
    directory = Path(directory)
    files = {path.name: hashlib.sha256(path.read_bytes()).hexdigest() for path in sorted(directory.iterdir())
             if path.is_file() and path.name != 'feed-manifest.json'}
    cache = dict(line.split('=', 1) for line in (directory / 'cache.properties').read_text().split() if '=' in line)
    (directory / 'feed-manifest.json').write_text(json.dumps({
        'schema': 1, 'sequence': sequence, 'kind': 'snapshot', 'snapshot_sequence': sequence,
        'as_of': cache.get('lastModifiedDate'), 'files': files, **extra}, indent=1))


def make_feed(directory, *, as_of=AS_OF, years=YEARS, modified=(), kev_version='2026.10.09', sequence=1, manifest=True):
    """`<directory>` as `export_scanner_db.py --depcheck` leaves it: NVD's files and `.meta`s, cache.properties, the
    KEV, RetireJS and suppressions files, and `feed-manifest.json`. Returns the directory."""
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    for year in years:
        _nvd_file(directory, str(year), [LOG4SHELL] if year == 2021 else [])
    _nvd_file(directory, 'modified', list(modified), moment=as_of)
    lines = ['prefix=nvdcve-2.0-', f'lastModifiedDate={as_of}', f'lastModifiedDate.modified={as_of}']
    lines += [f'lastModifiedDate.{year}={AS_OF}' for year in years]
    (directory / 'cache.properties').write_text('\n'.join(lines) + '\n')
    (directory / 'known_exploited_vulnerabilities.json').write_text(json.dumps({
        'title': 'CISA Catalog of Known Exploited Vulnerabilities', 'catalogVersion': kev_version,
        'dateReleased': '2026-10-09T15:00:00.000Z', 'count': 1, 'vulnerabilities': [{
            'cveID': 'CVE-2021-44228', 'vendorProject': 'Apache', 'product': 'Log4j2',
            'vulnerabilityName': 'Apache Log4j2 Remote Code Execution', 'dateAdded': '2021-12-10',
            'shortDescription': 'x', 'requiredAction': 'Apply updates', 'dueDate': '2021-12-24',
            'knownRansomwareCampaignUse': 'Known', 'notes': '', 'cwes': ['CWE-20']}]}))
    (directory / 'jsrepository.json').write_text(json.dumps({'jquery': {'vulnerabilities': [{
        'below': '3.5.0', 'severity': 'medium', 'identifiers': {'CVE': ['CVE-2020-11022']}, 'info': ['x']}],
        'extractors': {'filename': ['jquery-([0-9.]+)\\.js']}}}))
    (directory / 'publishedSuppressions.xml').write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n<suppressions xmlns="https://jeremylong.github.io/DependencyCheck/'
        'dependency-suppression.1.3.xsd">\n<suppress><notes>x</notes><cpe>cpe:/a:nothing:nothing</cpe></suppress>\n'
        '</suppressions>\n')
    if manifest:
        write_manifest(directory, sequence=sequence)
    return directory


FAKE_DC = '''#!{python}
import json, os, pathlib, sys, time, urllib.parse
home = pathlib.Path(__file__).resolve().parent.parent
conf = json.loads((home / 'behaviour.json').read_text()) if (home / 'behaviour.json').exists() else {{}}
args = sys.argv[1:]

def opt(name):
    return args[args.index(name) + 1] if name in args else None

data = pathlib.Path(opt('--data'))
with open(home / 'calls.jsonl', 'a') as handle:
    handle.write(json.dumps({{'argv': args, 'env': dict(os.environ), 'before': sorted(os.listdir(data)) if data.is_dir() else None,
                             'db_before': (data / 'odc.mv.db').read_text() if (data / 'odc.mv.db').exists() else None}}) + '\\n')
if '--updateonly' in args:
    for line in conf.get('log_lines', ['[INFO] Checking for updates', '[INFO] Check for updates complete (1 ms)']):
        print(line, flush=True)
    if conf.get('sleep'):
        time.sleep(conf['sleep'])
    if conf.get('update_exit'):
        sys.exit(conf['update_exit'])
    feed = pathlib.Path(urllib.parse.urlparse(opt('--nvdDatafeed')).path).parent
    cache = dict(line.split('=', 1) for line in (feed / 'cache.properties').read_text().split() if '=' in line)
    db = data / 'odc.mv.db'
    previous = db.read_text() if db.exists() else ''
    if conf.get('write_db', True):
        db.write_text(previous + 'update nvd_as_of=' + cache['lastModifiedDate'] + '\\n')
    for flag in ('--retireJsUrl', '--hostedSuppressionsUrl'):
        source = pathlib.Path(urllib.parse.urlparse(opt(flag)).path)
        if conf.get('copy_small_files', True):
            (data / source.name).write_bytes(source.read_bytes())
    sys.exit(0)
for line in conf.get('probe_log_lines', []):
    print(line, flush=True)
if conf.get('probe_exit'):
    sys.exit(conf['probe_exit'])
seen = [line for line in (data / 'odc.mv.db').read_text().splitlines() if line.startswith('update nvd_as_of=')]
as_of = conf.get('probe_nvd_as_of') or seen[-1].split('=', 1)[1]
out = pathlib.Path(opt('--out'))
out.mkdir(parents=True, exist_ok=True)
(out / 'dependency-check-report.json').write_text(json.dumps({{'scanInfo': {{
    'engineVersion': conf.get('probe_engine', '12.2.2'), 'dataSource': [
        {{'name': 'NVD Cache Last Modified', 'timestamp': as_of}}]}}, 'dependencies': []}}))
'''


class Volume:
    """A scanner database volume with a feed on it and a fake Dependency-Check beside it."""

    def __init__(self, tmp_path, version='12.2.2', **feed):
        self.volume = tmp_path / 'db'
        self.base = self.volume / 'depcheck'
        self.feed = make_feed(self.base / 'feed', **feed)
        self.home = tmp_path / 'dc'
        (self.home / 'bin').mkdir(parents=True)
        (self.home / 'lib').mkdir()
        (self.home / 'lib' / f'dependency-check-core-{version}.jar').write_bytes(b'')
        script = self.home / 'bin' / 'dependency-check.sh'
        script.write_text(FAKE_DC.format(python=sys.executable))
        script.chmod(0o755)

    def behave(self, **conf):
        (self.home / 'behaviour.json').write_text(json.dumps(conf))

    def run(self, *extra):
        return runner.depcheck_update(['--volume', str(self.volume), '--dependency-check-home', str(self.home), *extra])

    def calls(self):
        path = self.home / 'calls.jsonl'
        return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []

    @property
    def data(self):
        return self.base / 'data'

    def state(self):
        return json.loads((self.data / 'updated.json').read_text())

    def build(self, *extra):
        assert self.run(*extra) == 0
        return self.state()

    def untouched(self):
        """Nothing but `data` (and `data.old`) is left in the depcheck directory by any run."""
        names = {entry.name for entry in self.base.iterdir()}
        assert names <= {'feed', 'data', 'data.old', '.update.lock'}, names


@pytest.fixture(autouse=True)
def _pod_environment(monkeypatch):
    """A pod that has proxy settings and the image's own version variable: the updater must ignore the first and agree
    with the second."""
    monkeypatch.setenv('DEPENDENCY_CHECK_VERSION', '12.2.2')
    monkeypatch.setenv('HTTPS_PROXY', 'http://proxy.invalid:3128')
    monkeypatch.setenv('JAVA_TOOL_OPTIONS', '-Dhttps.proxyHost=proxy.invalid -Dhttps.proxyPort=3128')
    monkeypatch.delenv('DEPCHECK_UPDATE_JAVA_OPTS', raising=False)
    # A fixed clock: the fixtures' dates are 2026-10-09 to 2026-10-11, and the updater refuses a date after tomorrow.
    monkeypatch.setattr(runner, '_now', lambda: datetime(2026, 10, 12, 8, tzinfo=timezone.utc))


@pytest.fixture
def vol(tmp_path):
    return Volume(tmp_path)


# -- the command line ---------------------------------------------------------------------------------------------------

def test_the_update_command_line_is_pinned_and_names_files_only():
    argv = runner.depcheck_update_argv('/opt/tools/dependency-check', '/db/depcheck/data.new', 'file:///db/depcheck/feed',
                                       '/tmp/work/dependency-check.properties')
    assert argv == [
        '/opt/tools/dependency-check/bin/dependency-check.sh',
        '--updateonly', '--data', '/db/depcheck/data.new', '--propertyfile', '/tmp/work/dependency-check.properties',
        '--nvdValidForHours', '0',
        '--nvdDatafeed', 'file:///db/depcheck/feed/nvdcve-2.0-{0}.json.gz',
        '--kevURL', 'file:///db/depcheck/feed/known_exploited_vulnerabilities.json',
        '--retireJsUrl', 'file:///db/depcheck/feed/jsrepository.json', '--retireJsForceUpdate',
        '--hostedSuppressionsUrl', 'file:///db/depcheck/feed/publishedSuppressions.xml', '--hostedSuppressionsForceUpdate',
        '--disableCentral', '--disableOssIndex', '--disableNodeAudit', '--disableYarnAudit', '--disablePnpmAudit',
        '--disableVersionCheck',
    ]
    text = ' '.join(argv).lower()
    assert 'http' not in text and 'proxy' not in text and 'password' not in text and 'token' not in text
    assert all(arg.startswith('file:///') for arg in argv if '://' in arg or arg.startswith('file:'))
    runner._assert_no_network(argv)


def test_the_probe_scan_reads_only_and_names_no_address():
    argv = runner.depcheck_probe_argv('/opt/tools/dependency-check', '/db/depcheck/data.new', '/tmp/probe', '/tmp/out')
    assert '--noupdate' in argv and '--updateonly' not in argv
    assert not any('://' in arg for arg in argv)
    runner._assert_no_network(argv)


@pytest.mark.parametrize('argument', ['https://example.com/x', 'http://example.com', '--proxyserver', '--nvdApiKey',
                                      '--nvdBearerToken', 'ftp://host/x', 'file:/relative'])
def test_the_guard_refuses_a_network_argument(argument):
    with pytest.raises(runner.DepcheckRefused):
        runner._assert_no_network(['dependency-check.sh', '--updateonly', argument])


def test_the_property_file_turns_kev_throttling_off_and_every_network_analyzer_off(tmp_path):
    path = runner.depcheck_properties(str(tmp_path / 'p.properties'))
    values = dict(line.split('=', 1) for line in Path(path).read_text().splitlines())
    assert values['kev.check.validforhours'] == '0'
    for key in ('central', 'ossindex', 'nexus', 'artifactory'):
        assert values[f'analyzer.{key}.enabled'] == 'false'
    for key in ('node.audit', 'yarn.audit', 'pnpm.audit'):
        assert values[f'analyzer.{key}.enabled'] == 'false'
    assert values['updater.versioncheck.enabled'] == 'false'
    assert not re.search(r'(?i)http|proxy', Path(path).read_text())


def test_the_child_gets_a_scrubbed_environment_and_a_private_temp_directory(vol):
    vol.build()
    update, probe = vol.calls()
    for call in (update, probe):
        assert set(call['env']) <= {'PATH', 'HOME', 'LANG', 'JAVA_OPTS', 'JAVA_HOME', 'PWD', 'SHLVL', '_', 'LC_CTYPE'}
        assert not any('proxy' in key.lower() or 'proxy' in value.lower() for key, value in call['env'].items())
        assert 'JAVA_TOOL_OPTIONS' not in call['env']
    options = update['env']['JAVA_OPTS'].split()
    assert '-XX:MaxRAMPercentage=70.0' in options
    tmp = [o for o in options if o.startswith('-Djava.io.tmpdir=')][0].split('=', 1)[1]
    assert tmp.startswith(str(vol.base)) and update['env']['HOME'].startswith(str(vol.base))


def test_only_memory_options_reach_java(vol):
    assert vol.run('--java-opts', '-Xmx3g -XX:MaxRAMPercentage=50.0') == 0
    assert '-Xmx3g' in vol.calls()[0]['env']['JAVA_OPTS'].split()
    for bad in ('-Dhttps.proxyHost=x', '-javaagent:/x.jar', '-Xmx3g;id', '-DsocksProxyHost=x', '-XX:+UnlockDiagnosticVMOptions'):
        assert runner.depcheck_update(['--volume', str(vol.volume), '--dependency-check-home', str(vol.home),
                                       f'--java-opts={bad}', '--rebuild']) == runner.DEPCHECK_EXIT_REFUSED
    assert len(vol.calls()) == 2          # the good run's update and its probe; the bad ones started nothing


# -- a good run ---------------------------------------------------------------------------------------------------------

def test_a_run_builds_the_database_and_records_what_it_was_built_from(vol, capsys):
    make_feed(vol.feed, sequence=7)
    state = vol.build()
    update, probe = vol.calls()
    assert update['argv'][0] == '--updateonly'          # the fake records its arguments, not its own path
    assert update['argv'][update['argv'].index('--data') + 1] == str(vol.base / 'data.new')
    assert '--noupdate' in probe['argv'] and probe['argv'][probe['argv'].index('--data') + 1] == str(vol.base / 'data.new')
    assert (vol.data / 'odc.mv.db').read_text() == f'update nvd_as_of={AS_OF}\n'
    assert (vol.data / 'jsrepository.json').read_bytes() == (vol.feed / 'jsrepository.json').read_bytes()
    assert state['dc_version'] == '12.2.2' and state['nvd_as_of'] == AS_OF and state['feed_sequence'] == 7
    assert re.fullmatch(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ', state['built_at'])
    assert state['kev_catalog'] == '2026.10.09 2026-10-09T15:00:00.000Z'
    assert state['retirejs_sha256'] == hashlib.sha256((vol.feed / 'jsrepository.json').read_bytes()).hexdigest()
    assert state['suppressions_sha256'] == hashlib.sha256((vol.feed / 'publishedSuppressions.xml').read_bytes()).hexdigest()
    assert state['checksums']['nvdcve-2.0-2021.json.gz'] == hashlib.sha256(
        (vol.feed / 'nvdcve-2.0-2021.json.gz').read_bytes()).hexdigest()
    names = set(state['checksums'])
    assert {'cache.properties', 'nvdcve-2.0-modified.json.gz', 'nvdcve-2.0-modified.meta', 'known_exploited_vulnerabilities.json',
            'jsrepository.json', 'publishedSuppressions.xml', 'nvdcve-2.0-2002.json.gz', 'nvdcve-2.0-2026.meta'} <= names
    assert len(names) == 2 * (len(YEARS) + 1) + 4
    vol.untouched()
    assert 'refused' not in capsys.readouterr().err


def test_the_sequence_is_the_feed_manifests_and_there_is_no_other_source_for_it(vol, monkeypatch):
    assert vol.build()['feed_sequence'] == 1
    make_feed(vol.feed, sequence=9)
    monkeypatch.setenv('DEPCHECK_FEED_SEQUENCE', '5')          # the old fallback is gone: the environment is not read
    assert vol.build('--rebuild')['feed_sequence'] == 9
    with pytest.raises(SystemExit):
        vol.run('--feed-sequence', '6')


def test_an_unchanged_feed_does_nothing_and_a_changed_one_is_built_on_the_current_database(vol, capsys):
    first = vol.build()
    assert len(vol.calls()) == 2
    assert vol.run() == 0                                  # nothing to do: no Dependency-Check, no new state
    assert len(vol.calls()) == 2 and vol.state() == first
    assert 'nothing to do' in capsys.readouterr().err
    make_feed(vol.feed, as_of=LATER, kev_version='2026.10.10')
    second = vol.build()
    update = vol.calls()[2]
    assert update['db_before'] == f'update nvd_as_of={AS_OF}\n'      # built on top of the previous database
    assert 'updated.json' not in update['before']                    # the old record is not carried over
    assert (vol.data / 'odc.mv.db').read_text() == f'update nvd_as_of={AS_OF}\nupdate nvd_as_of={LATER}\n'
    assert second['nvd_as_of'] == LATER and second['built_at'] >= first['built_at']
    assert (vol.base / 'data.old' / 'updated.json').exists()
    assert json.loads((vol.base / 'data.old' / 'updated.json').read_text())['nvd_as_of'] == AS_OF
    vol.untouched()


def test_rebuild_and_another_version_start_from_the_feed_alone(vol):
    vol.build()
    make_feed(vol.feed, as_of=LATER)
    assert vol.run('--rebuild') == 0
    assert vol.calls()[2]['db_before'] is None and vol.calls()[2]['before'] == []
    state = vol.state()
    state['dc_version'] = '12.1.0'                         # a database another Dependency-Check wrote
    (vol.data / 'updated.json').write_text(json.dumps(state))
    make_feed(vol.feed, as_of='2026-10-11T22:00:00Z')
    assert vol.run() == 0
    assert vol.calls()[4]['db_before'] is None


def test_a_database_without_its_record_is_not_built_upon(vol):
    vol.build()
    (vol.data / 'updated.json').unlink()
    make_feed(vol.feed, as_of=LATER)
    assert vol.run() == 0
    assert vol.calls()[2]['db_before'] is None


# -- refusals: nothing is started ---------------------------------------------------------------------------------------

def test_another_version_in_the_image_is_refused_before_anything_starts(tmp_path, capsys):
    vol = Volume(tmp_path, version='12.3.0')
    assert vol.run() == runner.DEPCHECK_EXIT_REFUSED
    assert vol.calls() == [] and not vol.data.exists()
    assert '12.3.0' in capsys.readouterr().err
    vol.untouched()


def test_the_image_and_the_jar_must_agree(vol, monkeypatch):
    monkeypatch.setenv('DEPENDENCY_CHECK_VERSION', '12.1.0')
    assert vol.run() == runner.DEPCHECK_EXIT_REFUSED and vol.calls() == []


def test_an_unreadable_installation_is_refused(vol):
    (vol.home / 'lib' / 'dependency-check-core-12.2.2.jar').unlink()
    assert vol.run() == runner.DEPCHECK_EXIT_REFUSED
    (vol.home / 'lib' / 'dependency-check-core-12.2.2.jar').write_bytes(b'')
    (vol.home / 'lib' / 'dependency-check-core-12.2.1.jar').write_bytes(b'')
    assert vol.run() == runner.DEPCHECK_EXIT_REFUSED
    assert vol.calls() == []


def _tamper_year(vol, year, *, replace=None):
    path = vol.feed / f'nvdcve-2.0-{year}.json.gz'
    path.write_bytes(replace if replace is not None else gzip.compress(b'{"vulnerabilities": []}', mtime=0))


def _edit_meta(vol, name, **changes):
    path = vol.feed / f'nvdcve-2.0-{name}.meta'
    lines = dict(line.split(':', 1) for line in path.read_text().splitlines())
    lines.update({key: str(value) for key, value in changes.items()})
    path.write_bytes(''.join(f'{key}:{value}\r\n' for key, value in lines.items()).encode())


@pytest.mark.parametrize('damage', [
    'another valid gzip file under the same .meta',
    'truncated gzip',
    'not gzip at all',
    'meta sha256 changed',
    'meta size changed',
    'meta gzSize changed',
    'meta without sha256',
    'a year file missing',
    'a year .meta missing',
    'modified file missing',
    'cache lists no years',
    'cache has a gap in the years',
    'cache starts after 2002',
    'cache with another prefix',
    'cache time not UTC seconds',
    'cache.properties missing',
    'kev not json',
    'kev without a vulnerabilities list',
    'retirejs not an object',
    'suppressions not xml',
    'suppressions with a document type',
    'suppressions with an entity',
    'kev missing',
    'retirejs missing',
    'suppressions missing',
    'unpacks to more than allowed',
])
def test_a_damaged_or_incomplete_feed_is_refused_and_starts_nothing(tmp_path, damage, monkeypatch, capsys):
    vol = Volume(tmp_path)
    cache = vol.feed / 'cache.properties'
    if damage == 'another valid gzip file under the same .meta':
        _tamper_year(vol, 2010)
    elif damage == 'truncated gzip':
        path = vol.feed / 'nvdcve-2.0-2021.json.gz'
        _tamper_year(vol, 2021, replace=path.read_bytes()[:-9])
        _edit_meta(vol, '2021', gzSize=path.stat().st_size)
    elif damage == 'not gzip at all':
        _tamper_year(vol, 2021, replace=b'this is not a gzip file at all')
        _edit_meta(vol, '2021', gzSize=30)
    elif damage == 'meta sha256 changed':
        _edit_meta(vol, '2005', sha256='0' * 64)
    elif damage == 'meta size changed':
        _edit_meta(vol, 'modified', size=1)
    elif damage == 'meta gzSize changed':
        _edit_meta(vol, '2005', gzSize=12345)
    elif damage == 'meta without sha256':
        _edit_meta(vol, '2005', sha256='nothex')
    elif damage == 'a year file missing':
        (vol.feed / 'nvdcve-2.0-2015.json.gz').unlink()
    elif damage == 'a year .meta missing':
        (vol.feed / 'nvdcve-2.0-2015.meta').unlink()
    elif damage == 'modified file missing':
        (vol.feed / 'nvdcve-2.0-modified.json.gz').unlink()
    elif damage == 'cache lists no years':
        cache.write_text(f'prefix=nvdcve-2.0-\nlastModifiedDate={AS_OF}\nlastModifiedDate.modified={AS_OF}\n')
    elif damage == 'cache has a gap in the years':
        cache.write_text(re.sub(r'lastModifiedDate\.2012=.*\n', '', cache.read_text()))
    elif damage == 'cache starts after 2002':
        cache.write_text(re.sub(r'lastModifiedDate\.2002=.*\n', '', cache.read_text()))
    elif damage == 'cache with another prefix':
        cache.write_text(cache.read_text().replace('nvdcve-2.0-', 'nvdcve-'))
    elif damage == 'cache time not UTC seconds':
        cache.write_text(cache.read_text().replace(AS_OF, '2026-10-09T18:00:06-04:00', 1))
    elif damage == 'cache.properties missing':
        cache.unlink()
    elif damage == 'kev not json':
        (vol.feed / 'known_exploited_vulnerabilities.json').write_text('not json')
    elif damage == 'kev without a vulnerabilities list':
        (vol.feed / 'known_exploited_vulnerabilities.json').write_text('{"title": "x"}')
    elif damage == 'retirejs not an object':
        (vol.feed / 'jsrepository.json').write_text('[1, 2]')
    elif damage == 'suppressions not xml':
        (vol.feed / 'publishedSuppressions.xml').write_text('<suppressions><suppress>')
    elif damage == 'suppressions with a document type':
        (vol.feed / 'publishedSuppressions.xml').write_text('<!DOCTYPE suppressions [<!ELEMENT suppressions ANY>]>\n<suppressions/>')
    elif damage == 'suppressions with an entity':
        (vol.feed / 'publishedSuppressions.xml').write_text('<!DOCTYPE s [<!ENTITY x "y">]>\n<suppressions>&x;</suppressions>')
    elif damage == 'kev missing':
        (vol.feed / 'known_exploited_vulnerabilities.json').unlink()
    elif damage == 'retirejs missing':
        (vol.feed / 'jsrepository.json').unlink()
    elif damage == 'suppressions missing':
        (vol.feed / 'publishedSuppressions.xml').unlink()
    elif damage == 'unpacks to more than allowed':
        monkeypatch.setattr(runner, 'DEPCHECK_MAX_UNPACKED', 100)
    assert vol.run() == runner.DEPCHECK_EXIT_REFUSED, damage
    assert vol.calls() == [] and not vol.data.exists()
    assert 'depcheck-update: refused' in capsys.readouterr().err
    vol.untouched()


_UTF16_DOCTYPE = ('<?xml version="1.0" encoding="UTF-16"?><!DOCTYPE s [<!ENTITY a "bbbb">]>'
                  '<suppressions><suppress><notes>&a;</notes></suppress></suppressions>')


@pytest.mark.parametrize('case, message', [
    ('a form feed hides a key from Java', 'has a control character'),
    ('a tab', 'has a control character'),
    ('a NUL', 'has a control character'),
    ('a key twice', 'gives lastModifiedDate.2010 twice'),
    ('a key of another name', 'is not one of Dependency-Check'),
    ('a year key written with Arabic-Indic digits', 'that is not ASCII'),
    ('a comment that is not in column 0', 'is not one of Dependency-Check'),
    ('a colon instead of an equals sign', 'is not one of Dependency-Check'),
    ('a value with a trailing space', 'no whole-second UTC time'),
    ('a date in 2099', 'in the future'),
    ('a date in 1999', 'before 2002'),
    ('modified different from lastModifiedDate', 'different times'),
    ('a year date that is not its .meta\'s', 'but nvdcve-2.0-2010.meta says'),
    ('the modified date that is not its .meta\'s', 'but nvdcve-2.0-modified.meta says'),
    ('the years end before the data\'s year', 'the later years would be missing'),
    ('a year to come', 'which has not begun'),
    ('a .meta with a control character', 'has a control character'),
    ('a .meta size in Arabic-Indic digits', 'that is not ASCII'),
    ('a .meta without a date', 'no usable size, gzSize and lastModifiedDate'),
    ('a suppressions file with a byte order mark', 'byte order mark'),
    ('a UTF-16 suppressions file', 'is not UTF-8 text'),
    ('a UTF-16 suppressions file without a mark', 'byte order mark or a NUL'),
    ('a deeply nested KEV catalog', 'nested too deeply'),
])
def test_cache_properties_and_the_meta_files_are_read_for_what_they_mean(tmp_path, case, message, capsys):
    vol = Volume(tmp_path)
    cache = vol.feed / 'cache.properties'
    text = cache.read_text()
    if case == 'a form feed hides a key from Java':
        cache.write_text(text + '# note\x0clastModifiedDate.2030=' + AS_OF + '\n')
    elif case == 'a tab':
        cache.write_text(text.replace('prefix=', 'prefix=\t', 1))
    elif case == 'a NUL':
        cache.write_bytes(text.encode() + b'\x00')
    elif case == 'a key twice':
        cache.write_text(text + f'lastModifiedDate.2010={AS_OF}\n')
    elif case == 'a key of another name':
        cache.write_text(text + 'evil=1\n')
    elif case == 'a year key written with Arabic-Indic digits':
        cache.write_text(text + f'lastModifiedDate.\u0662\u0660\u0662\u0660={AS_OF}\n')
    elif case == 'a comment that is not in column 0':
        cache.write_text(text + ' # lastModifiedDate.2030=x\n')
    elif case == 'a colon instead of an equals sign':
        cache.write_text(text.replace('prefix=', 'prefix:', 1))
    elif case == 'a value with a trailing space':
        cache.write_text(text.replace(f'lastModifiedDate.2010={AS_OF}', f'lastModifiedDate.2010={AS_OF} '))
    elif case == 'a date in 2099':
        cache.write_text(text.replace(f'lastModifiedDate.2010={AS_OF}', 'lastModifiedDate.2010=2099-01-01T00:00:00Z'))
    elif case == 'a date in 1999':
        cache.write_text(text.replace(f'lastModifiedDate.2010={AS_OF}', 'lastModifiedDate.2010=1999-01-01T00:00:00Z'))
    elif case == 'modified different from lastModifiedDate':
        cache.write_text(text.replace(f'lastModifiedDate.modified={AS_OF}', f'lastModifiedDate.modified={LATER}'))
    elif case == 'a year date that is not its .meta\'s':
        cache.write_text(text.replace(f'lastModifiedDate.2010={AS_OF}', f'lastModifiedDate.2010={LATER}'))
    elif case == 'the modified date that is not its .meta\'s':
        # lastModifiedDate and .modified together, so only the .meta differs
        cache.write_text(re.sub(r'lastModifiedDate(\.modified)?=.*\n', lambda m: f'lastModifiedDate{m.group(1) or ""}={LATER}\n', text))
    elif case == 'the years end before the data\'s year':
        cache.write_text(re.sub(r'lastModifiedDate\.202[4-6]=.*\n', '', text))
    elif case == 'a year to come':
        cache.write_text(text + f'lastModifiedDate.2027={AS_OF}\n')
    elif case == 'a .meta with a control character':
        path = vol.feed / 'nvdcve-2.0-2010.meta'
        path.write_bytes(path.read_bytes() + b'x\x0b\r\n')
    elif case == 'a .meta size in Arabic-Indic digits':
        _edit_meta(vol, '2010', size='\u0661\u0662')
    elif case == 'a .meta without a date':
        _edit_meta(vol, '2010', lastModifiedDate='yesterday')
    elif case == 'a suppressions file with a byte order mark':
        path = vol.feed / 'publishedSuppressions.xml'
        path.write_bytes(b'\xef\xbb\xbf' + path.read_bytes())
    elif case == 'a UTF-16 suppressions file':
        (vol.feed / 'publishedSuppressions.xml').write_bytes(_UTF16_DOCTYPE.encode('utf-16'))
    elif case == 'a UTF-16 suppressions file without a mark':
        (vol.feed / 'publishedSuppressions.xml').write_bytes(_UTF16_DOCTYPE.replace('UTF-16', 'UTF-16LE').encode('utf-16-le'))
    elif case == 'a deeply nested KEV catalog':
        (vol.feed / 'known_exploited_vulnerabilities.json').write_bytes(b'{"a":' * 100000 + b'1' + b'}' * 100000)
    assert vol.run() == runner.DEPCHECK_EXIT_REFUSED, case
    assert vol.calls() == [] and not vol.data.exists()
    assert message in capsys.readouterr().err, case
    vol.untouched()


def test_a_refused_feed_leaves_the_database_in_use_alone(vol):
    vol.build()
    before = (vol.data / 'odc.mv.db').read_text()
    make_feed(vol.feed, as_of=LATER)
    _tamper_year(vol, 2010)
    assert vol.run() == runner.DEPCHECK_EXIT_REFUSED
    assert (vol.data / 'odc.mv.db').read_text() == before and len(vol.calls()) == 2


def test_the_feed_manifest_is_required_and_enforced(vol, capsys):
    manifest = vol.feed / 'feed-manifest.json'
    good = json.loads(manifest.read_text())
    digest = hashlib.sha256((vol.feed / 'publishedSuppressions.xml').read_bytes()).hexdigest()

    def refused(document, message):
        manifest.write_text(document if isinstance(document, str) else json.dumps(document))
        assert vol.run() == runner.DEPCHECK_EXIT_REFUSED and vol.calls() == [], message
        assert message in capsys.readouterr().err

    manifest.unlink()
    assert vol.run() == runner.DEPCHECK_EXIT_REFUSED and vol.calls() == []
    assert 'feed-manifest.json is missing from the feed' in capsys.readouterr().err
    # a file whose digest is not the manifest's: each of the three that no .meta covers, and a yearly one
    for name in ('publishedSuppressions.xml', 'jsrepository.json', 'known_exploited_vulnerabilities.json',
                 'nvdcve-2.0-2021.json.gz', 'cache.properties'):
        refused({**good, 'files': {**good['files'], name: '1' * 64}}, f'{name} does not match the SHA-256')
    # a file the updater reads that the manifest does not list
    for name in ('publishedSuppressions.xml', 'jsrepository.json', 'known_exploited_vulnerabilities.json'):
        refused({**good, 'files': {key: value for key, value in good['files'].items() if key != name}},
                f'{name} is read but not listed')
    refused({**good, 'files': {**good['files'], 'not-in-the-feed.json': digest}},
            'not-in-the-feed.json is listed in feed-manifest.json but not in the feed')
    refused({**good, 'as_of': '2026-10-01T00:00:00Z'}, 'says NVD data as of 2026-10-01T00:00:00Z')
    for broken, message in (('not json', 'is not JSON'), ('[]', 'must name plain file names'),
                            ('{"files": {}}', 'must name plain file names'),
                            ({**good, 'files': {'../x': digest}}, 'must name plain file names'),
                            ({**good, 'files': {'x': 'short'}}, 'must name plain file names'),
                            ({**good, 'files': {'x': digest + '\n'}}, 'must name plain file names'),
                            ({**good, 'sequence': -1}, 'no sequence that is a whole number'),
                            ({**good, 'sequence': True}, 'no sequence that is a whole number'),
                            ({key: value for key, value in good.items() if key != 'sequence'},
                             'no sequence that is a whole number'),
                            ({**good, 'as_of': 5}, 'as_of that is not a time')):
        refused(broken, message)
    manifest.write_text(json.dumps({**good, 'sequence': 3}))
    assert vol.run() == 0 and vol.state()['feed_sequence'] == 3


def test_a_volume_without_a_feed_directory_is_refused_and_nothing_is_created(tmp_path, capsys):
    vol = Volume(tmp_path)
    shutil.rmtree(vol.feed)
    assert vol.run() == runner.DEPCHECK_EXIT_REFUSED and vol.calls() == []
    assert not vol.feed.exists() and 'export' in capsys.readouterr().err
    empty = tmp_path / 'empty'
    empty.mkdir()
    assert runner.depcheck_update(['--volume', str(empty), '--dependency-check-home', str(vol.home)]) == runner.DEPCHECK_EXIT_REFUSED
    assert list(empty.iterdir()) == []
    assert runner.depcheck_update(['--volume', str(tmp_path / 'absent'), '--dependency-check-home', str(vol.home)]) == \
        runner.DEPCHECK_EXIT_REFUSED


def test_a_read_only_volume_is_refused(vol, capsys):
    with mock.patch.object(runner.tempfile, 'mkstemp', side_effect=OSError(errno.EROFS, 'Read-only file system')):
        assert vol.run() == runner.DEPCHECK_EXIT_REFUSED
    assert vol.calls() == [] and 'not writable' in capsys.readouterr().err


@pytest.mark.skipif(os.geteuid() == 0, reason='root can write to a read-only directory; the mock test above covers it')
def test_a_directory_the_user_cannot_write_is_refused(vol):
    vol.base.chmod(stat.S_IRUSR | stat.S_IXUSR)
    try:
        assert vol.run() == runner.DEPCHECK_EXIT_REFUSED
    finally:
        vol.base.chmod(stat.S_IRWXU)


def test_a_path_dc_would_misread_is_refused(tmp_path):
    vol = Volume(tmp_path / 'with space')
    assert vol.run() == runner.DEPCHECK_EXIT_REFUSED
    vol = Volume(tmp_path / 'modified-cache')
    assert vol.run() == runner.DEPCHECK_EXIT_REFUSED


def test_a_second_run_on_the_same_volume_is_refused_while_the_first_holds_the_lock(vol, capsys):
    import fcntl
    with open(vol.base / '.update.lock', 'a+') as held:
        fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
        assert vol.run() == runner.DEPCHECK_EXIT_REFUSED
    assert vol.calls() == [] and 'another depcheck-update' in capsys.readouterr().err
    assert vol.run() == 0


# -- failures: the database in use stays ------------------------------------------------------------------------------------

def _fails_and_keeps(vol, **conf):
    """A first good build, a changed feed, then a run that behaves as `conf` says: failed, nothing swapped."""
    vol.build()
    before = (vol.data / 'odc.mv.db').read_text(), vol.state()
    make_feed(vol.feed, as_of=LATER)
    vol.behave(**conf)
    assert vol.run() == runner.DEPCHECK_EXIT_FAILED
    assert ((vol.data / 'odc.mv.db').read_text(), vol.state()) == before
    assert not (vol.base / 'data.old').exists()
    vol.untouched()


def test_a_dependency_check_failure_keeps_the_database(vol, capsys):
    _fails_and_keeps(vol, update_exit=3)
    assert 'exited 3' in capsys.readouterr().err


def test_an_address_in_the_log_fails_the_run_even_when_dependency_check_succeeds(vol, capsys):
    _fails_and_keeps(vol, log_lines=['[INFO] Checking for updates',
                                     '[INFO] Download Started for NVD Cache - https://services.nvd.nist.gov/rest/json/cves/2.0'])
    assert 'network address' in capsys.readouterr().err


def test_an_address_in_the_verification_scan_fails_the_run(vol):
    _fails_and_keeps(vol, probe_log_lines=['[INFO] fetching http://example.invalid/x'])


def test_a_database_that_is_not_the_feeds_is_not_swapped_in(vol, capsys):
    _fails_and_keeps(vol, probe_nvd_as_of='2020-01-01T00:00:00Z')
    assert 'NVD data as of' in capsys.readouterr().err


def test_another_engine_in_the_verification_scan_is_not_swapped_in(vol):
    _fails_and_keeps(vol, probe_engine='11.1.0')


def test_a_failed_verification_scan_is_not_swapped_in(vol):
    _fails_and_keeps(vol, probe_exit=1)


def test_no_database_written_is_a_failure(vol, capsys):
    vol.behave(write_db=False)
    assert vol.run() == runner.DEPCHECK_EXIT_FAILED
    assert 'odc.mv.db' in capsys.readouterr().err and not vol.data.exists()
    vol.untouched()


def test_small_files_that_are_not_the_feeds_are_not_swapped_in(vol, capsys):
    vol.behave(copy_small_files=False)
    assert vol.run() == runner.DEPCHECK_EXIT_FAILED
    assert 'jsrepository.json' in capsys.readouterr().err and not vol.data.exists()
    vol.untouched()


def test_a_run_that_takes_too_long_is_stopped(vol, capsys):
    vol.build()
    make_feed(vol.feed, as_of=LATER)
    vol.behave(sleep=30)
    assert vol.run('--timeout', '1') == runner.DEPCHECK_EXIT_FAILED
    assert 'still running after 1 seconds' in capsys.readouterr().err
    assert vol.state()['nvd_as_of'] == AS_OF


def test_a_binary_that_cannot_start_is_a_failure_not_a_traceback(vol):
    (vol.home / 'bin' / 'dependency-check.sh').write_text('#!/nonexistent/interpreter\n')
    assert vol.run() == runner.DEPCHECK_EXIT_FAILED
    vol.untouched()


def test_a_failure_after_the_first_build_leaves_no_database_and_no_staging(vol):
    vol.behave(update_exit=1)
    assert vol.run() == runner.DEPCHECK_EXIT_FAILED
    assert not vol.data.exists()
    vol.untouched()


# -- the swap ------------------------------------------------------------------------------------------------------------

def test_the_swap_exchanges_the_directories_when_the_system_can(vol):
    vol.build()
    make_feed(vol.feed, as_of=LATER)
    seen = []
    real = runner._exchange_directories
    runner._exchange_directories = lambda a, b: seen.append((a, b)) or real(a, b)
    try:
        assert vol.run() == 0
    finally:
        runner._exchange_directories = real
    assert len(seen) == 1                             # the first build renames; the second exchanges (or falls back)
    assert vol.state()['nvd_as_of'] == LATER and (vol.base / 'data.old').is_dir()


def test_the_swap_falls_back_to_two_renames_and_replaces_data_old(vol):
    vol.build()
    make_feed(vol.feed, as_of=LATER)
    with mock.patch.object(runner, '_exchange_directories', return_value=False):
        assert vol.run() == 0
    assert vol.state()['nvd_as_of'] == LATER
    assert json.loads((vol.base / 'data.old' / 'updated.json').read_text())['nvd_as_of'] == AS_OF
    make_feed(vol.feed, as_of='2026-10-11T22:00:00Z')
    with mock.patch.object(runner, '_exchange_directories', return_value=False):
        assert vol.run() == 0
    assert json.loads((vol.base / 'data.old' / 'updated.json').read_text())['nvd_as_of'] == LATER      # one run is kept
    vol.untouched()


def test_a_failed_second_rename_puts_the_previous_database_back(tmp_path):
    base = tmp_path / 'depcheck'
    (base / 'data').mkdir(parents=True)
    (base / 'data' / 'odc.mv.db').write_text('current')
    (base / 'data.new').mkdir()
    (base / 'data.new' / 'odc.mv.db').write_text('new')
    real = os.rename

    def flaky(source, destination):
        if str(source).endswith('data.new'):
            raise OSError(errno.EIO, 'Input/output error')
        return real(source, destination)
    with mock.patch.object(runner, '_exchange_directories', return_value=False), \
            mock.patch.object(runner.os, 'rename', side_effect=flaky), pytest.raises(OSError):
        runner.depcheck_swap(str(base))
    assert (base / 'data' / 'odc.mv.db').read_text() == 'current'


def test_the_exchange_helper_really_swaps_two_directories(tmp_path):
    (tmp_path / 'a').mkdir()
    (tmp_path / 'b').mkdir()
    (tmp_path / 'a' / 'x').write_text('a')
    (tmp_path / 'b' / 'y').write_text('b')
    if not runner._exchange_directories(str(tmp_path / 'a'), str(tmp_path / 'b')):
        pytest.skip('this file system or kernel has no RENAME_EXCHANGE; the fallback test covers depcheck_swap there')
    assert (tmp_path / 'a' / 'y').exists() and (tmp_path / 'b' / 'x').exists()


# -- the image: entry script, dispatcher, pin ---------------------------------------------------------------------------------

def test_the_entry_script_runs_the_subcommand():
    script = (ROOT / 'scan-runner' / 'bin' / 'update-depcheck').read_text()
    assert script.startswith('#!/bin/sh\n')
    assert 'exec /usr/bin/python3 /opt/scan-runner/runner.py depcheck-update "$@"' in script


def test_the_dockerfile_installs_the_script_and_pins_the_version_the_updater_expects():
    dockerfile = (ROOT / 'scan-runner' / 'Dockerfile').read_text()
    assert re.search(r'RUN chmod 0755 [^\n]*/opt/scan-runner/update-depcheck\b', dockerfile)
    assert re.search(r'^ARG DEPENDENCY_CHECK_VERSION=(\S+)$', dockerfile, re.M).group(1) == runner.DEPCHECK_PINNED_VERSION
    assert 'ENTRYPOINT ["/opt/scan-runner/runner.py"]' in dockerfile


@pytest.mark.parametrize('invoked', [['runner.py', 'depcheck-update'], ['runner.py', 'update-depcheck']])
def test_main_dispatches_both_names(invoked, monkeypatch, vol):
    monkeypatch.setattr(sys, 'argv', [*invoked, '--volume', str(vol.volume), '--dependency-check-home', str(vol.home)])
    assert runner.main() == 0 and vol.data.is_dir()


def test_the_other_commands_still_dispatch(monkeypatch):
    monkeypatch.setattr(sys, 'argv', ['runner.py', 'no-such-command'])
    with pytest.raises(SystemExit, match='depcheck-update'):
        runner.main()


def test_the_updater_is_the_only_code_that_starts_dependency_check_with_updateonly():
    assert RUNNER_PATH.read_text().count("'--updateonly'") == 1


# -- the real Dependency-Check ---------------------------------------------------------------------------------------------

REAL_HOME = os.environ.get('DEPCHECK_HOME', '/opt/tools/dependency-check')


def _real_available():
    try:
        return runner.depcheck_installed_version(REAL_HOME) == runner.DEPCHECK_PINNED_VERSION and shutil.which('java') is not None
    except runner.DepcheckRefused:
        return False


def _jar_with_log4j(path):
    manifest = ('Manifest-Version: 1.0\nImplementation-Title: Apache Log4j Core\nImplementation-Version: 2.14.1\n'
                'Implementation-Vendor: The Apache Software Foundation\nBundle-SymbolicName: org.apache.logging.log4j.core\n'
                'Bundle-Version: 2.14.1\n')
    pom = ('<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion>'
           '<groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>2.14.1</version>'
           '<name>Apache Log4j Core</name><organization><name>Apache</name></organization></project>')
    with zipfile.ZipFile(path, 'w', zipfile.ZIP_DEFLATED) as jar:
        jar.writestr('META-INF/MANIFEST.MF', manifest)
        jar.writestr('META-INF/maven/org.apache.logging.log4j/log4j-core/pom.xml', pom)
        jar.writestr('META-INF/maven/org.apache.logging.log4j/log4j-core/pom.properties',
                     'groupId=org.apache.logging.log4j\nartifactId=log4j-core\nversion=2.14.1\n')
        jar.writestr('org/apache/logging/log4j/core/Dummy.class', b'\xca\xfe\xba\xbe' + b'\0' * 32)


def _addresses(text):
    """The log lines that name an http(s) address, except the two help links of DC's scan banner."""
    return [line for line in text.splitlines()
            if re.search(r'(?i)https?://', line) and not runner._BANNER_LINK.match(line)]


def _no_network_prefix():
    probe = subprocess.run(['unshare', '-n', 'true'], capture_output=True) if shutil.which('unshare') else None
    return ['unshare', '-n'] if probe is not None and probe.returncode == 0 else []


@pytest.mark.skipif(not _real_available(), reason=f'no Dependency-Check {runner.DEPCHECK_PINNED_VERSION} and Java at {REAL_HOME}')
def test_real_dependency_check_builds_from_files_and_a_scan_finds_log4shell_with_its_kev_entry(tmp_path):
    vol = tmp_path / 'db'
    make_feed(vol / 'depcheck' / 'feed')
    prefix = _no_network_prefix()
    # The environment carries proxy settings on purpose: the updater must not pass them on.
    env = dict(os.environ, HTTPS_PROXY='http://proxy.invalid:3128', JAVA_TOOL_OPTIONS='-Dhttps.proxyHost=proxy.invalid')
    command = [*prefix, sys.executable, str(RUNNER_PATH), 'depcheck-update', '--volume', str(vol),
               '--dependency-check-home', REAL_HOME]
    done = subprocess.run(command, env=env, capture_output=True, text=True, timeout=600)
    assert done.returncode == 0, done.stderr[-3000:]
    assert _addresses(done.stderr) == []
    state = json.loads((vol / 'depcheck' / 'data' / 'updated.json').read_text())
    assert state['nvd_as_of'] == AS_OF and state['dc_version'] == runner.DEPCHECK_PINNED_VERSION
    # A second run with the same feed does nothing; a changed feed is applied on top (KEV and the NVD date move).
    again = subprocess.run(command, env=env, capture_output=True, text=True, timeout=600)
    assert again.returncode == 0 and 'nothing to do' in again.stderr
    make_feed(vol / 'depcheck' / 'feed', as_of=LATER, kev_version='2026.10.10')
    third = subprocess.run(command, env=env, capture_output=True, text=True, timeout=600)
    assert third.returncode == 0, third.stderr[-3000:]
    assert json.loads((vol / 'depcheck' / 'data' / 'updated.json').read_text())['nvd_as_of'] == LATER
    assert _addresses(third.stderr) == []
    # The scan, as the Job will run it: --noupdate on a copy of the database, same flags.
    target = tmp_path / 'target'
    target.mkdir()
    _jar_with_log4j(target / 'log4j-core-2.14.1.jar')
    scan_data = tmp_path / 'scan-data'
    shutil.copytree(vol / 'depcheck' / 'data', scan_data)
    out = tmp_path / 'out'
    scan = subprocess.run([*prefix, f'{REAL_HOME}/bin/dependency-check.sh', '--noupdate', '--data', str(scan_data), '--scan',
                           str(target), '--format', 'JSON', '--out', str(out), '--disableCentral', '--disableOssIndex',
                           '--disableNodeAudit', '--disableYarnAudit', '--disablePnpmAudit', '--disableVersionCheck'],
                          env={'PATH': os.environ['PATH'], 'HOME': str(tmp_path)}, capture_output=True, text=True, timeout=600)
    assert scan.returncode == 0, scan.stderr[-2000:] + scan.stdout[-2000:]
    report = json.loads((out / 'dependency-check-report.json').read_text())
    found = [v for dep in report['dependencies'] for v in dep.get('vulnerabilities', [])]
    assert [v['name'] for v in found] == ['CVE-2021-44228']
    assert found[0]['knownExploitedVulnerability']['Product'] == 'Log4j2'
    assert {s['name']: s['timestamp'] for s in report['scanInfo']['dataSource']}['NVD Cache Last Modified'] == LATER


@pytest.mark.skipif(not _real_available(), reason=f'no Dependency-Check {runner.DEPCHECK_PINNED_VERSION} and Java at {REAL_HOME}')
def test_real_dependency_check_never_sees_a_tampered_feed(tmp_path):
    """A tampered NVD file is refused by the updater before Java starts (the real tool never sees it)."""
    vol = tmp_path / 'db'
    make_feed(vol / 'depcheck' / 'feed')
    (vol / 'depcheck' / 'feed' / 'nvdcve-2.0-2010.json.gz').write_bytes(gzip.compress(b'{}', mtime=0))
    done = subprocess.run([sys.executable, str(RUNNER_PATH), 'depcheck-update', '--volume', str(vol),
                           '--dependency-check-home', REAL_HOME], capture_output=True, text=True, timeout=120)
    assert done.returncode == runner.DEPCHECK_EXIT_REFUSED
    assert not (vol / 'depcheck' / 'data').exists()
