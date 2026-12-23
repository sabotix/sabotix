"""INT-09-MVN-B (owner decision t54, 2026-10-17): the Maven POM repository on the scanner database volume.

In feed mode Trivy runs with `--offline-scan` and reads a project's parents and BOMs only from its local Maven repository
(internal review evidence INT-09). `runner.py scanner-data-update` keeps that repository as the
volume's fifth component (`maven -> gen/maven/<id>`), POM files only, filled from MAVEN_REPOSITORY_URL for the parents and
BOMs in MAVEN_POM_SEEDS; the scan Job mounts it read-only at Trivy's `$HOME/.m2/repository`. Driven here against a local
Maven repository (tests/intel_feed_http_support.FeedServer without a key, loopback only). Checked:

- the closure: a seed's parent chain, its imported BOM, every managed artifact, their followed dependencies (test and
  optional left out), a transitive dependency in the seed's managed version and in its declared one, a 404 recorded as
  missing, a coordinate with an unknown property never asked for;
- every POM is checked against the repository's `.sha1` (a wrong or absent one refuses the POM), a POM with a DTD is
  refused, nothing but POMs and their `.sha1` is asked for, no credential is sent, requests are spaced;
- the generation is atomic: built in the stage, `.complete` lists every file, the link moves in one step, the previous
  generation is not touched (its files are the same inodes, unchanged);
- refresh is idempotent: a second run downloads nothing, makes no request (the 404 is not asked again for a week) and
  makes no generation; a week later the 404 is asked once; a seed taken out shrinks the repository;
- budgets: a run past MAVEN_MAX_FETCHES_PER_RUN requests (every request counts: a 404 and a refused POM too) publishes
  what it verified and the next runs finish the closure, never losing a POM on the way; a 429 with a long Retry-After
  stops the step (failed, exit 1) after publishing what it had, but never a generation with fewer POMs than the live one;
- hostile POMs: a DTD or an entity in any encoding (UTF-16 included) is refused before anything is expanded; a huge
  property value is dropped and an expansion that would pass 1000 characters stops at once;
- the link always exists: no seed, or UPDATE_MAVEN=0, makes an empty repository without any request; kubelet's empty
  directory at `maven` is replaced, a directory with content is not; a seed that is not a coordinate refuses the run;
- the scan Job: in feed mode the filesystem Trivy container mounts `maven` read-only at /tmp/.m2/repository (HOME is
  /tmp); with the feed off, for Trivy Image and for the other scanners, it does not; the admission check accepts it and
  still refuses a writable or another subPath.
"""
import hashlib
import importlib.util
import json
import os
import sys
import time
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import services.k8s_scan_job_service as k8s
from tests.intel_feed_http_support import FeedServer
from tests.test_int_09_p9_depcheck_feed_mode import VOLUME, _containers, _manifest
from tests.test_air_04_semgrep_local_rules import _Task

ROOT = Path(__file__).resolve().parent.parent
PREFIX = '/maven2/'
VARIABLES = ('FEED_URL', 'UPDATE_OSV', 'UPDATE_TRIVY', 'UPDATE_DEPCHECK', 'UPDATE_MAVEN', 'MAVEN_POM_SEEDS',
             'MAVEN_REPOSITORY_URL', 'OSV_ECOSYSTEMS', 'KEEP_GENERATIONS', 'MIN_GENERATION_AGE_HOURS',
             'STALE_STAGE_HOURS', 'FETCH_DEADLINE_MINUTES', 'HTTPS_PROXY', 'https_proxy', 'HTTP_PROXY', 'http_proxy',
             'ALL_PROXY', 'all_proxy', 'NO_PROXY', 'no_proxy', 'REQUESTS_CA_BUNDLE')


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


sdu = _load('scanner_data_update_mvn_b', ROOT / 'scan-runner' / 'scanner_data_update.py')

SEED = 'org.example:example-starter-parent:1.0'


# -- a Maven repository ------------------------------------------------------------------------------------------------

def _dependency(group, artifact, version=None, scope=None, optional=False, kind=None):
    parts = [f'<groupId>{group}</groupId>', f'<artifactId>{artifact}</artifactId>']
    if version:
        parts.append(f'<version>{version}</version>')
    if kind:
        parts.append(f'<type>{kind}</type>')
    if scope:
        parts.append(f'<scope>{scope}</scope>')
    if optional:
        parts.append('<optional>true</optional>')
    return '<dependency>' + ''.join(parts) + '</dependency>'


def pom(group, artifact, version, *, parent=None, properties=None, management=(), dependencies=(), extra=''):
    """A POM as Maven Central serves them (with the POM namespace)."""
    body = ['<?xml version="1.0" encoding="UTF-8"?>',
            '<project xmlns="http://maven.apache.org/POM/4.0.0">', '<modelVersion>4.0.0</modelVersion>']
    if parent:
        body.append('<parent><groupId>{}</groupId><artifactId>{}</artifactId><version>{}</version></parent>'
                    .format(*parent.split(':')))
    if group:
        body.append(f'<groupId>{group}</groupId>')
    body.append(f'<artifactId>{artifact}</artifactId>')
    if version:
        body.append(f'<version>{version}</version>')
    if properties:
        body.append('<properties>' + ''.join(f'<{k}>{v}</{k}>' for k, v in properties.items()) + '</properties>')
    if management:
        body.append('<dependencyManagement><dependencies>' + ''.join(_dependency(*m[:3], **(m[3] if len(m) > 3 else {}))
                                                                   for m in management)
                    + '</dependencies></dependencyManagement>')
    if dependencies:
        body.append('<dependencies>' + ''.join(_dependency(*d[:3], **(d[3] if len(d) > 3 else {}))
                                              for d in dependencies) + '</dependencies>')
    body.append(extra)
    body.append('</project>')
    return '\n'.join(body).encode()


def path_of(label):
    return sdu.maven_pom_path(tuple(label.split(':')))


#: The repository the tests serve: label -> POM bytes.
REPOSITORY = {
    SEED: pom(None, 'example-starter-parent', None, parent='org.example:example-dependencies:1.0'),
    'org.example:example-dependencies:1.0': pom(
        'org.example', 'example-dependencies', '1.0', properties={'lib.version': '2.0'},
        management=[('org.example', 'lib-a', '${lib.version}'), ('org.example', 'lib-b', '1.5'),
                    ('org.other', 'other-bom', '3.0', {'scope': 'import', 'kind': 'pom'}),
                    ('org.example', 'ghost', '${not.defined}')]),
    'org.other:other-bom:3.0': pom('org.other', 'other-bom', '3.0', management=[('org.other', 'lib-c', '3.1')]),
    'org.example:lib-a:2.0': pom(
        None, 'lib-a', None, parent='org.example:lib-parent:1.0',
        dependencies=[('org.example', 'lib-d', '1.0'), ('org.example', 'lib-b', None),
                      ('junit', 'junit', '4.13', {'scope': 'test'}), ('org.example', 'opt', '1.0', {'optional': True})]),
    'org.example:lib-parent:1.0': pom('org.example', 'lib-parent', '1.0'),
    'org.example:lib-b:1.5': pom('org.example', 'lib-b', '1.5', dependencies=[('org.other', 'lib-c', '3.0'),
                                                                              ('org.example', 'gone', '9.9'),
                                                                              ('org.example', 'pinned', '[2.0]'),
                                                                              ('org.example', 'ranged', '[1.0,2.0)')]),
    'org.example:pinned:2.0': pom('org.example', 'pinned', '2.0'),
    'org.other:lib-c:3.0': pom('org.other', 'lib-c', '3.0'),
    'org.other:lib-c:3.1': pom('org.other', 'lib-c', '3.1'),
    'org.example:lib-d:1.0': pom('org.example', 'lib-d', '1.0'),
    # Never asked for: test scope, optional, and a POM no seed reaches.
    'junit:junit:4.13': pom('junit', 'junit', '4.13'),
    'org.example:opt:1.0': pom('org.example', 'opt', '1.0'),
    'org.example:unrelated:1.0': pom('org.example', 'unrelated', '1.0'),
}
CLOSURE = sorted(path_of(label) for label in (
    SEED, 'org.example:example-dependencies:1.0', 'org.other:other-bom:3.0', 'org.example:lib-a:2.0',
    'org.example:lib-parent:1.0', 'org.example:lib-b:1.5', 'org.other:lib-c:3.0', 'org.other:lib-c:3.1',
    'org.example:lib-d:1.0', 'org.example:pinned:2.0'))


class World:

    def __init__(self, tmp_path, server, monkeypatch, capsys):
        self.server, self.monkeypatch, self.capsys = server, monkeypatch, capsys
        self.volume = tmp_path / 'db'
        self.volume.mkdir()
        self.env = {'UPDATE_OSV': '0', 'UPDATE_TRIVY': '0', 'UPDATE_DEPCHECK': '0', 'UPDATE_MAVEN': '1',
                    'MAVEN_POM_SEEDS': SEED, 'MAVEN_REPOSITORY_URL': server.url}
        for label, data in REPOSITORY.items():
            self.put(label, data)

    def put(self, label, data, sha1=None):
        """A POM and its `.sha1` (by default the right one, followed by a file name as some repositories write it)."""
        self.server.put(path_of(label), data)
        text = hashlib.sha1(data).hexdigest() + '  x.pom\n' if sha1 is None else sha1
        self.server.put(path_of(label) + '.sha1', text.encode())

    def run(self, *extra, env=None):
        for name in VARIABLES:
            self.monkeypatch.delenv(name, raising=False)
        for name, value in {**self.env, **(env or {})}.items():
            if value is not None:
                self.monkeypatch.setenv(name, value)
        code = sdu.main([f'--volume={self.volume}', *extra])
        return code, self.capsys.readouterr().err

    def link(self):
        return os.readlink(self.volume / 'maven')

    def live(self):
        return self.volume / self.link()

    def generations(self):
        directory = self.volume / 'gen' / 'maven'
        return sorted(path.name for path in directory.iterdir()) if directory.is_dir() else []

    def files(self, generation=None):
        root = self.live() if generation is None else self.volume / 'gen' / 'maven' / generation
        return sorted(str(path.relative_to(root)) for path in root.rglob('*.pom'))

    def summary(self):
        return json.loads((self.live() / sdu.MAVEN_SUMMARY).read_text())

    def status(self):
        return json.loads((self.volume / '.state' / 'status.json').read_text())['components']['maven']

    def requests(self):
        return self.server.paths()


@pytest.fixture
def world(tmp_path, monkeypatch, capsys):
    waits = []
    monkeypatch.setattr(sdu, 'SLEEP', waits.append)
    with FeedServer(key=None, prefix=PREFIX) as server:
        state = World(tmp_path, server, monkeypatch, capsys)
        state.waits = waits
        yield state


# -- the closure ---------------------------------------------------------------------------------------------------------

def test_a_seed_is_opened_as_a_bom_and_its_closure_becomes_a_generation(world):
    code, err = world.run()
    assert code == 0, err
    assert world.link().startswith('gen/maven/') and len(world.generations()) == 1
    assert world.files() == CLOSURE
    for label in ('junit:junit:4.13', 'org.example:opt:1.0', 'org.example:unrelated:1.0'):
        assert path_of(label) not in world.requests()                      # test scope, optional, not reached
    # Nothing but POMs and their .sha1 files, and nothing that is not a plain coordinate (`${not.defined}`).
    assert all(path.endswith(('.pom', '.pom.sha1')) for path in world.requests())
    assert not [path for path in world.requests() if '$' in path or '..' in path]
    assert world.requests().count(path_of('org.example:gone:9.9')) == 1
    # No credential goes to the Maven repository; the User-Agent says who asks.
    for seen in world.server.seen:
        assert 'authorization' not in seen.headers
        assert seen.headers['user-agent'] == sdu.MAVEN_USER_AGENT
    # One request at a time, at most one every MAVEN_REQUEST_INTERVAL seconds (SLEEP is recorded, not slept).
    assert world.waits and all(0 < wait <= sdu.MAVEN_REQUEST_INTERVAL for wait in world.waits)
    summary = world.summary()
    assert summary['seeds'] == [SEED] and summary['poms'] == len(CLOSURE) and summary['complete'] is True
    assert list(summary['missing']) == ['org.example:gone:9.9']
    assert any(entry.startswith('org.example:ghost:${not.defined}') for entry in summary['unusable'])
    # `[2.0]` is exactly 2.0 and is taken; a real range is not resolved (no maven-metadata.xml is read).
    assert any(entry.startswith('org.example:ranged:[1.0,2.0)') for entry in summary['unusable'])
    assert summary['refused'] == {} and summary['stopped'] is None
    complete = json.loads((world.live() / '.complete').read_text())
    assert complete['component'] == 'maven' and sorted(complete['files']) == sorted(CLOSURE + [sdu.MAVEN_SUMMARY])
    assert complete['source']['downloaded'] == len(CLOSURE) and complete['source']['complete'] is True
    status = world.status()
    assert status['result'] == 'updated' and status['generation'] == world.generations()[0]


def test_a_transitive_dependency_is_taken_in_the_managed_and_in_the_declared_version(world):
    """lib-b 1.5 declares lib-c 3.0; the seed manages lib-c at 3.1 (through its imported BOM): both POMs are kept, so the
    repository has whichever one Trivy resolves. lib-a declares lib-b without a version: the seed's 1.5 is used."""
    assert world.run()[0] == 0
    files = world.files()
    assert path_of('org.other:lib-c:3.0') in files and path_of('org.other:lib-c:3.1') in files
    assert path_of('org.example:lib-b:1.5') in files


# -- checksums and refusals --------------------------------------------------------------------------------------------

@pytest.mark.parametrize('sha1, reason', [
    ('0' * 40, "is not the one the repository's .sha1 names"),
    ('not a checksum', 'does not hold a SHA-1'),
])
def test_a_pom_whose_sha1_does_not_match_is_refused(world, sha1, reason):
    world.put('org.example:lib-d:1.0', REPOSITORY['org.example:lib-d:1.0'], sha1=sha1)
    code, err = world.run()
    assert code == 0, err
    assert path_of('org.example:lib-d:1.0') not in world.files()
    assert reason in world.summary()['refused']['org.example:lib-d:1.0']
    # Asked for again on the next run and refused again: no file changed, so no new generation.
    live = world.link()
    assert world.run()[0] == 0
    assert world.link() == live and world.status()['result'] == 'unchanged'
    assert world.requests().count(path_of('org.example:lib-d:1.0')) == 2
    # Refused is not remembered: once the repository serves a matching .sha1, the next run takes the POM.
    world.put('org.example:lib-d:1.0', REPOSITORY['org.example:lib-d:1.0'])
    assert world.run()[0] == 0
    assert path_of('org.example:lib-d:1.0') in world.files() and world.summary()['refused'] == {}


def test_a_pom_without_a_sha1_is_refused(world):
    del world.server.files[path_of('org.example:lib-d:1.0') + '.sha1']
    assert world.run()[0] == 0
    assert path_of('org.example:lib-d:1.0') not in world.files()
    assert world.summary()['refused']['org.example:lib-d:1.0'] == 'the repository has no .sha1 for it'


def test_a_pom_with_a_dtd_is_refused_and_never_expanded(world):
    data = REPOSITORY['org.example:lib-d:1.0'].replace(
        b'<?xml version="1.0" encoding="UTF-8"?>',
        b'<?xml version="1.0"?><!DOCTYPE project [<!ENTITY a "aaaaaaaaaa">]>')
    world.put('org.example:lib-d:1.0', data)
    assert world.run()[0] == 0
    assert path_of('org.example:lib-d:1.0') not in world.files()
    assert world.summary()['refused']['org.example:lib-d:1.0'] == 'it declares a DTD or an entity'


DTD_POM = '<!DOCTYPE project [<!ENTITY v "9.9">]><project><version>&v;</version></project>'
PLAIN_POM = '<project><groupId>g</groupId><artifactId>a</artifactId><version>1.0</version></project>'


@pytest.mark.parametrize('encoding', ['utf-16', 'utf-16-le', 'utf-16-be', 'utf-32', 'utf-32-le', 'utf-32-be'])
def test_a_pom_that_is_not_utf8_is_refused_whatever_it_declares(encoding):
    for text in (DTD_POM, PLAIN_POM):
        with pytest.raises(sdu.PomRefused, match='not UTF-8'):
            sdu.parse_pom(text.encode(encoding))


@pytest.mark.parametrize('encoding', ['utf-16', 'utf-16-le', 'utf-16-be'])
def test_expats_own_handlers_refuse_a_dtd_in_any_encoding_and_nothing_is_expanded(encoding):
    """The byte check and the encoding refusal come first; this is the layer behind them, run on its own."""
    with pytest.raises(sdu.PomRefused, match='DTD or an entity'):
        sdu._check_no_dtd(DTD_POM.encode(encoding))
    sdu._check_no_dtd(PLAIN_POM.encode('utf-8'))


@pytest.mark.parametrize('text', [
    DTD_POM, '<!doctype project><project/>', '<!DOCTYPE project SYSTEM "http://x/y.dtd"><project/>',
    '<?xml version="1.0" encoding="ISO-8859-1"?><!DOCTYPE project [<!ENTITY v "9">]><project>&v;</project>'])
def test_a_dtd_in_utf8_is_refused(text):
    with pytest.raises(sdu.PomRefused, match='DTD or an entity'):
        sdu.parse_pom(text.encode('utf-8'))


def test_a_plain_pom_still_parses_with_or_without_a_utf8_byte_order_mark():
    for data in (PLAIN_POM.encode(), b'\xef\xbb\xbf' + PLAIN_POM.encode()):
        parsed = sdu.parse_pom(data)
        assert (parsed.artifact, parsed.version) == ('a', '1.0')
    assert sdu.parse_pom(pom('g', 'a', '1.0')).version == '1.0'


def test_a_utf16_pom_on_the_repository_is_refused(world):
    world.put('org.example:lib-d:1.0', DTD_POM.encode('utf-16'))
    assert world.run()[0] == 0
    assert path_of('org.example:lib-d:1.0') not in world.files()
    assert 'not UTF-8' in world.summary()['refused']['org.example:lib-d:1.0']


def test_a_huge_property_is_dropped_when_the_pom_is_read():
    huge = 'x' * (1 << 20)
    data = ('<project><properties><big>%s</big><ok>1</ok></properties></project>' % huge).encode()
    assert len(data) < sdu.MAVEN_MAX_POM_BYTES
    assert sdu.parse_pom(data).properties == {'ok': '1'}


def test_an_expansion_stops_as_soon_as_it_would_pass_the_cap_and_the_coordinate_is_unusable(world):
    # A property of 900 characters referenced 100000 times in one <version>: built whole it would be ~90 MB. The
    # value is under the cap on its own; the running length is what stops the expansion.
    hostile = pom('org.example', 'hostile-bom', '1.0', properties={'big': 'y' * 900},
                  management=[('org.example', 'lib-a', '${big}' * 100_000)])
    # The same through a 1 MiB property: dropped when the POM is read (read as not defined), so `${huge}` stays as it is.
    huge = pom('org.example', 'huge-bom', '1.0', properties={'huge': 'z' * (1 << 20)},
               management=[('org.example', 'lib-b', '${huge}' * 10_000), ('org.example', 'lib-c', '${huge}')])
    assert len(hostile) < sdu.MAVEN_MAX_POM_BYTES and len(huge) < sdu.MAVEN_MAX_POM_BYTES
    world.put('org.example:hostile-bom:1.0', hostile)
    world.put('org.example:huge-bom:1.0', huge)
    started = time.monotonic()
    code, err = world.run(env={'MAVEN_POM_SEEDS': 'org.example:hostile-bom:1.0,org.example:huge-bom:1.0'})
    assert code == 0, err
    assert time.monotonic() - started < 10
    assert world.files() == sorted(path_of(label) for label in ('org.example:hostile-bom:1.0',
                                                               'org.example:huge-bom:1.0'))
    assert world.summary()['unusable_count'] >= 3                  # lib-a, lib-b and lib-c: none became a request
    assert all('lib-' not in path for path in world.requests())


def test_interpolation_keeps_a_running_length():
    context = {'a': 'y' * 900, 'b': '${a}${a}'}
    assert sdu._interpolate('${a}', context) == 'y' * 900
    assert sdu._interpolate('v-${a}', context) == 'v-' + 'y' * 900
    assert sdu._interpolate('${b}', context) == '${b}'              # 1800 characters: not expanded
    assert sdu._interpolate('${a}' * 5, context) == '${a}' * 5
    started = time.monotonic()
    assert sdu._interpolate('${a}' * 200_000, context) == '${a}' * 200_000      # over the cap as given: left alone
    assert sdu._interpolate('${a}' * 150, context) == '${a}' * 150                # would be 135000: stops at once
    assert time.monotonic() - started < 1
    assert sdu._interpolate('${x}', {'x': '${y}', 'y': '1.0'}) == '1.0'
    assert sdu._interpolate('${x}', {'x': '${x}'}) == '${x}'
    assert sdu._interpolate('${nope}', {}) == '${nope}'


def test_a_coordinate_that_is_not_plain_never_becomes_a_path_or_a_request():
    for parts in (('org..example', 'a', '1'), ('.org', 'a', '1'), ('org.', 'a', '1'), ('org', '../a', '1'),
                  ('org', 'a', '../1'), ('org', 'a', '1/2'), ('org', 'a', '${x}'), ('org', 'a', '[1.0,2.0)'),
                  ('org', 'a', ''), ('org', 'a', None)):
        assert sdu.maven_coordinate(*parts) is None, parts
    assert sdu.maven_coordinate('org.example', 'a-b_c.d', '1.0+build.2') == ('org.example', 'a-b_c.d', '1.0+build.2')


@pytest.mark.parametrize('seeds', ['../evil:x:1', 'org.example:only-two', 'org.example:a:${v}'])
def test_a_seed_that_is_not_a_coordinate_refuses_the_run(world, seeds):
    code, err = world.run(env={'MAVEN_POM_SEEDS': seeds})
    assert code == sdu.EXIT_REFUSED and 'MAVEN_POM_SEEDS names' in err
    assert world.requests() == [] and not os.path.lexists(world.volume / 'maven')


def test_the_repository_address_must_be_https(world):
    code, err = world.run(env={'MAVEN_REPOSITORY_URL': 'http://repo.example.com/maven2/'})
    assert code == sdu.EXIT_REFUSED and 'MAVEN_REPOSITORY_URL must use https' in err


# -- generations and refresh ---------------------------------------------------------------------------------------------

def test_a_second_run_downloads_nothing_and_makes_no_generation(world):
    assert world.run()[0] == 0
    first, before = world.link(), len(world.requests())
    code, err = world.run()
    assert code == 0, err
    assert world.link() == first and len(world.generations()) == 1
    assert len(world.requests()) == before                         # no POM, no .sha1, and the 404 is not asked again
    assert world.status()['result'] == 'unchanged'


def test_a_week_later_the_missing_pom_is_asked_for_once_more(world, monkeypatch):
    assert world.run()[0] == 0
    gone = path_of('org.example:gone:9.9')
    later = sdu._now() + timedelta(days=sdu.MAVEN_MISSING_RETRY_DAYS)
    monkeypatch.setattr(sdu, '_now', lambda: later)
    assert world.run()[0] == 0
    assert world.requests().count(gone) == 2
    assert world.summary()['missing'] == {'org.example:gone:9.9': later.date().isoformat()}
    assert world.files() == CLOSURE


def test_a_new_generation_is_atomic_and_leaves_the_previous_one_untouched(world):
    assert world.run()[0] == 0
    previous = world.live()
    inodes = {path: os.stat(previous / path).st_ino for path in CLOSURE}
    contents = {path: (previous / path).read_bytes() for path in CLOSURE}
    world.put('org.example:extra:1.0', pom('org.example', 'extra', '1.0'))
    world.put('org.example:extra-bom:1.0', pom('org.example', 'extra-bom', '1.0',
                                               management=[('org.example', 'extra', '1.0')]))
    code, err = world.run(env={'MAVEN_POM_SEEDS': f'{SEED},org.example:extra-bom:1.0'})
    assert code == 0, err
    assert len(world.generations()) == 2 and world.live() != previous
    assert world.files() == sorted(CLOSURE + [path_of('org.example:extra:1.0'), path_of('org.example:extra-bom:1.0')])
    # The live POMs were linked, not downloaded again; the previous generation still verifies against its .complete.
    assert world.status()['source']['downloaded'] == 2
    for path in CLOSURE:
        assert os.stat(world.live() / path).st_ino == inodes[path]
        assert (previous / path).read_bytes() == contents[path]
    complete = json.loads((previous / '.complete').read_text())
    volume = sdu.Volume(str(world.volume))
    assert volume.verify('maven', previous.name, complete) == []
    assert list((world.volume / '.stage').iterdir()) == []
    # A seed taken out shrinks the repository: the generation is exactly today's closure.
    assert world.run()[0] == 0
    assert world.files() == CLOSURE and len(world.generations()) == 3


def test_a_rollback_points_maven_at_the_generation_before(world):
    assert world.run()[0] == 0
    first = world.link()
    world.put('org.example:extra-bom:1.0', pom('org.example', 'extra-bom', '1.0'))
    assert world.run(env={'MAVEN_POM_SEEDS': f'{SEED},org.example:extra-bom:1.0'})[0] == 0
    assert world.link() != first
    code, err = world.run('--rollback=maven')
    assert code == 0, err
    assert world.link() == first


# -- budgets ---------------------------------------------------------------------------------------------------------------

def test_past_the_download_budget_a_run_publishes_what_it_verified_and_the_next_runs_finish(world, monkeypatch):
    monkeypatch.setattr(sdu, 'MAVEN_MAX_FETCHES_PER_RUN', 6)         # six requests: three POMs and their .sha1
    held = []
    for _ in range(10):
        code, err = world.run()
        assert code == 0, err                                   # a budget is not a failure
        files = world.files()
        assert set(held) <= set(files)                          # nothing verified before is ever lost
        held = files
        if world.summary()['complete']:
            break
        assert world.summary()['stopped'] == 'budget' and world.summary()['pending'] > 0
        assert world.status()['result'] == 'updated'
    assert world.summary()['complete'] is True and world.files() == CLOSURE
    pom_requests = [path for path in world.requests() if path.endswith('.pom')]
    assert len(pom_requests) == len(set(pom_requests))          # no POM was downloaded twice


def test_every_request_counts_against_the_budget_a_404_too(world, monkeypatch):
    monkeypatch.setattr(sdu, 'MAVEN_MAX_FETCHES_PER_RUN', 4)
    bom = pom('org.example', 'many-bom', '1.0', management=[('org.example', f'absent-{n}', '1.0') for n in range(8)])
    world.put('org.example:many-bom:1.0', bom)
    code, err = world.run(env={'MAVEN_POM_SEEDS': 'org.example:many-bom:1.0'})
    assert code == 0, err
    assert len(world.requests()) <= 4                                # the POM and its .sha1, then 404s until the budget
    assert world.summary()['stopped'] == 'budget' and world.summary()['pending'] > 0
    assert len(world.summary()['missing']) < 8


def test_a_failure_stop_never_publishes_fewer_poms_than_the_live_generation(world):
    assert world.run()[0] == 0
    live, files = world.link(), world.files()
    world.put('org.example:small-bom:1.0', pom('org.example', 'small-bom', '1.0'))
    world.server.answer(path_of('org.example:small-bom:1.0'), 429, headers={'Retry-After': '1800'})
    code, err = world.run(env={'MAVEN_POM_SEEDS': 'org.example:small-bom:1.0'})
    assert code == sdu.EXIT_FAILED
    assert world.link() == live and world.files() == files and len(world.generations()) == 1
    status = world.status()
    assert status['result'] == 'failed' and 'live generation stays' in status['message']
    assert status['generation'] == world.generations()[0]


def test_a_budget_stop_still_publishes_a_smaller_generation(world, monkeypatch):
    assert world.run()[0] == 0
    live = world.link()
    world.put('org.example:small-bom:1.0', pom('org.example', 'small-bom', '1.0',
                                               management=[('org.example', 'small-lib', '1.0')]))
    world.put('org.example:small-lib:1.0', pom('org.example', 'small-lib', '1.0'))
    monkeypatch.setattr(sdu, 'MAVEN_MAX_FETCHES_PER_RUN', 2)
    code, err = world.run(env={'MAVEN_POM_SEEDS': 'org.example:small-bom:1.0'})
    assert code == 0, err
    assert world.link() != live and world.status()['result'] == 'updated'
    assert world.files() == [path_of('org.example:small-bom:1.0')] and world.summary()['stopped'] == 'budget'


def test_a_429_with_a_long_retry_after_stops_the_step_after_publishing_what_it_had(world):
    world.server.answer(path_of('org.example:lib-a:2.0'), 429, headers={'Retry-After': '1800'})
    code, err = world.run()
    assert code == sdu.EXIT_FAILED
    assert 'HTTP 429' in err and max(world.waits) <= sdu.RETRY_AFTER_MAX
    status = world.status()
    assert status['result'] == 'failed' and status['source']['stopped'] == 'rate_limited'
    assert world.files() == sorted(path_of(label) for label in (
        SEED, 'org.example:example-dependencies:1.0', 'org.other:other-bom:3.0'))
    assert world.summary()['complete'] is False and world.summary()['pending'] > 0
    after_stop = [path for path in world.requests() if path.endswith('.pom')]
    assert after_stop[-1] == path_of('org.example:lib-a:2.0')    # no request after the 429
    code, err = world.run()
    assert code == 0, err
    assert world.files() == CLOSURE and world.status()['result'] == 'updated'


def test_a_503_is_tried_again(world):
    world.server.answer(path_of('org.example:lib-d:1.0'), 503, headers={'Retry-After': '1'})
    code, err = world.run()
    assert code == 0, err
    assert world.files() == CLOSURE and world.requests().count(path_of('org.example:lib-d:1.0')) == 2


def test_a_redirect_is_not_followed(world):
    world.server.redirect(path_of('org.example:lib-d:1.0'), 'http://127.0.0.1:9/elsewhere.pom', times=None)
    code, err = world.run()
    assert code == sdu.EXIT_FAILED and 'redirect' in err
    assert path_of('org.example:lib-d:1.0') not in world.files()
    assert world.status()['source']['stopped'] == 'unreachable'


# -- the link always exists ----------------------------------------------------------------------------------------------

def test_without_a_seed_an_empty_repository_is_made_without_any_request(world):
    code, err = world.run(env={'MAVEN_POM_SEEDS': ''})
    assert code == 0, err
    assert world.requests() == [] and world.files() == []
    assert world.summary()['seeds'] == [] and world.status()['result'] == 'updated'
    assert world.run(env={'MAVEN_POM_SEEDS': ''})[0] == 0
    assert world.status()['result'] == 'unchanged' and len(world.generations()) == 1


def test_with_update_maven_off_the_link_is_still_made_once_and_then_left_alone(world):
    code, err = world.run(env={'UPDATE_MAVEN': '0'})
    assert code == 0, err
    assert world.requests() == [] and world.files() == [] and world.status()['result'] == 'disabled'
    first = world.link()
    assert world.run()[0] == 0 and world.files() == CLOSURE           # switched on: filled
    filled = world.link()
    assert filled != first
    assert world.run(env={'UPDATE_MAVEN': '0'})[0] == 0
    assert world.link() == filled and world.status()['result'] == 'disabled'


def test_kubelets_empty_directory_is_replaced_by_the_link(world):
    (world.volume / 'maven').mkdir()
    code, err = world.run()
    assert code == 0, err
    assert os.path.islink(world.volume / 'maven') and world.files() == CLOSURE
    assert 'empty directory kubelet made' in err


def test_kubelets_empty_directory_stays_while_the_generation_is_built_and_goes_just_before_the_swap(world, monkeypatch):
    (world.volume / 'maven').mkdir()
    seen = []
    closure, swap = sdu.PomResolver.closure, sdu.Volume.swap

    def watching_closure(self, seeds):
        result = closure(self, seeds)
        seen.append(('built', os.path.isdir(world.volume / 'maven') and not os.path.islink(world.volume / 'maven')))
        return result

    def watching_swap(self, component, generation, run_id):
        assert not os.path.lexists(world.volume / 'maven')               # removed right before the link is made
        seen.append(('swap', True))
        return swap(self, component, generation, run_id)

    monkeypatch.setattr(sdu.PomResolver, 'closure', watching_closure)
    monkeypatch.setattr(sdu.Volume, 'swap', watching_swap)
    code, err = world.run()
    assert code == 0, err
    assert seen == [('built', True), ('swap', True)]       # the whole download happened with the directory still there
    assert os.path.islink(world.volume / 'maven') and world.files() == CLOSURE


def test_a_directory_that_export_scanner_db_made_is_replaced_like_kubelets(world):
    (world.volume / 'maven').mkdir(mode=0o755)
    assert world.run(env={'MAVEN_POM_SEEDS': ''})[0] == 0
    assert os.path.islink(world.volume / 'maven') and world.status()['result'] == 'updated'


def test_a_directory_with_content_at_maven_is_not_touched(world):
    (world.volume / 'maven').mkdir()
    (world.volume / 'maven' / 'hand-made.pom').write_bytes(b'x')
    code, err = world.run()
    assert code == sdu.EXIT_FAILED
    assert (world.volume / 'maven' / 'hand-made.pom').read_bytes() == b'x'
    assert world.status()['result'] == 'failed' and 'not a generation link' in world.status()['message']


def test_the_feed_steps_still_need_their_keys_but_the_maven_step_does_not(world):
    code, err = world.run(env={'UPDATE_OSV': '1'})
    assert code == sdu.EXIT_REFUSED and 'feed step' in err
    assert world.run()[0] == 0                                    # only the Maven step: no key, no feed address


# -- the scan Job ----------------------------------------------------------------------------------------------------------

TRIVY_TASK = _Task(3, 'Trivy', ['trivy_report'])
IMAGE_TASK = _Task(4, 'Trivy Image', ['trivy_image_report'])
IMAGE_TASK.scope_paths = ['registry.other.example/team/app@sha256:' + 'c' * 64]
IMAGE_SETTINGS = {'MANUAL_SCAN_SCANNERS': 'Trivy,Trivy Image,OSV-Scanner', 'MANUAL_SCAN_IMAGE_SCAN_ENABLED': 'true'}
MAVEN_MOUNT = {'name': 'scanner-db', 'mountPath': '/tmp/.m2/repository', 'subPath': 'maven', 'readOnly': True}


def test_in_feed_mode_the_filesystem_trivy_reads_the_pom_repository_at_its_local_maven_repository():
    manifest = _manifest({'scanner_db_volume': VOLUME, 'feed_mode': True},
                         tasks=[TRIVY_TASK, IMAGE_TASK, _Task(2, 'OSV-Scanner', ['osv_report'])], **IMAGE_SETTINGS)
    containers = _containers(manifest)
    trivy = containers['scanner-trivy']
    assert MAVEN_MOUNT in trivy['volumeMounts']
    # Trivy's local repository is $HOME/.m2/repository and HOME is /tmp; --offline-scan stays.
    assert {'name': 'HOME', 'value': '/tmp'} in trivy['env']
    assert k8s.TRIVY_MAVEN_REPOSITORY_PATH == '/tmp/.m2/repository'
    assert '--offline-scan' in trivy['args']
    for name, container in containers.items():
        if name != 'scanner-trivy':
            assert all(mount.get('subPath') != 'maven' for mount in container.get('volumeMounts') or []), name
    assert k8s.admission_violations(manifest) == []


def test_with_the_feed_off_no_scan_mounts_the_pom_repository():
    for snapshot in ({'scanner_db_volume': VOLUME, 'feed_mode': False}, {'scanner_db_volume': '', 'feed_mode': False}):
        manifest = _manifest(snapshot, tasks=[TRIVY_TASK], feed=False)
        trivy = _containers(manifest)['scanner-trivy']
        assert all(mount.get('subPath') != 'maven' for mount in trivy['volumeMounts'])


def test_the_admission_check_refuses_a_writable_or_another_pom_repository_mount():
    for change in ({'readOnly': False}, {'subPath': 'maven/../gen'}, {'subPath': 'gen/maven'}):
        manifest = _manifest({'scanner_db_volume': VOLUME, 'feed_mode': True}, tasks=[TRIVY_TASK])
        mount = next(m for m in _containers(manifest)['scanner-trivy']['volumeMounts'] if m.get('subPath') == 'maven')
        mount.update(change)
        assert k8s.admission_violations(manifest), change


def test_the_job_and_the_updater_name_the_same_directory():
    assert sdu.LINKS['maven'] == k8s.MAVEN_REPOSITORY_SUBPATH
    assert {sdu.LINKS[component] for component in sdu.COMPONENTS} == set(k8s.SCANNER_DB_SUBPATHS)
    # RUNNER-01 part 2.4: the one link the updater does not write is the cache runner's Grype database; no Job mounts it.
    assert set(sdu.LINKS) - set(sdu.COMPONENTS) == {'grype'}
