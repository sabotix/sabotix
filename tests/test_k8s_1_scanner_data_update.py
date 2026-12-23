"""K8S-1 A1: `runner.py scanner-data-update`, the scanner database volume's one writer (scan-runner/scanner_data_update.py).

Design: internal plan K8S-1 (sections 2, 3.4, 3.5, 4.1, 5.3, 5.4). Driven against the
local feed service of tests/intel_feed_http_support.py (loopback only) with packages signed by a key made here; the
real export tool runs, from the copy in scan-runner/vendor/. Dependency-Check itself is replaced by a stand-in. Checked:

- a first run builds one generation per component and points the link at it; `.complete` lists every file with its
  digest; status.json and history.jsonl say what happened; a rerun on the same package changes nothing and downloads
  no blob again; a delta merges into a new generation and fetches only its own blob (the snapshot's comes from the
  cache);
- fail closed: a damaged blob, a manifest signed by another key (refused before any blob is read, asked for once more
  after 30 s), a delta whose `snapshots/<base>/` holds another package, an expired or future-dated manifest (both
  refused before any blob is read), a 401 (no further request), a redirect (never followed), a package older than the
  live one, a link that is a real directory: the live link, its generation and the rest of the volume stay as they
  were, no stage is left; a blob name that is not a digest never becomes a path;
- a broken blob is resumed, a 503 is tried again;
- `--rollback` points a component at the generation before (or `--to`), refuses one that is incomplete or changed, and
  the next update waits for a package newer than the one rolled back from;
- Trivy (task A2): nothing to do without a `trivy-db` section (the registry front is not contacted); with one, both
  databases are pulled from a local registry front by the digest the signed manifest names (manifest hashed before it is
  read, layer's size and SHA-256 checked before one byte is unpacked, only the two expected files kept, `metadata.json`'s
  schema checked), become generations and links, and are left alone on the same digest; fail closed on a manifest or layer
  that is not the signed one, a layer with anything else in it, a malformed section, a refused login (no further
  request), an older database, a digest that was rolled back from; the login's token is replaced once when it expires;
  the licence key, its Basic form and the token are in no output and no file;
- the switches, the settings that refuse a run, the lock (another run: exit 0, nothing done; no flock: a lease);
- retention keeps KEEP_GENERATIONS and anything replaced less than MIN_GENERATION_AGE_HOURS ago; drift in the live
  generation fails the run and builds it again;
- the licence key is in no line written and no file on the volume, in every path tested (an unexpected error too);
- the vendored copy is the repository's code, the Dockerfile installs it, runner.py dispatches the command, and
  depcheck-update refuses to build through a generation link.
"""
import base64
import errno
import fcntl
import gzip
import hashlib
import importlib.util
import io
import itertools
import json
import os
import re
import sys
import tarfile
import zipfile
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
from pathlib import Path

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from urllib.parse import parse_qs, urlsplit

from tests.intel_feed_http_support import KEY, FeedServer, Seen
from tests.intel_feed_support import FeedBuilder, FeedSigner, osv_record

ROOT = Path(__file__).resolve().parent.parent
RUNNER_DIR = ROOT / 'scan-runner'
PROXY_VARIABLES = ('HTTPS_PROXY', 'https_proxy', 'HTTP_PROXY', 'http_proxy', 'ALL_PROXY', 'all_proxy', 'NO_PROXY',
                   'no_proxy', 'REQUESTS_CA_BUNDLE')
SETTING_VARIABLES = ('FEED_URL', 'UPDATE_OSV', 'UPDATE_TRIVY', 'UPDATE_DEPCHECK', 'OSV_ECOSYSTEMS', 'KEEP_GENERATIONS',
                     'MIN_GENERATION_AGE_HOURS', 'STALE_STAGE_HOURS', 'FETCH_DEADLINE_MINUTES', 'DEPCHECK_JAVA_OPTS',
                     'REGISTRY_FRONT', 'REGISTRY_USERNAME', 'UPDATE_MAVEN', 'MAVEN_POM_SEEDS', 'MAVEN_REPOSITORY_URL')


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


sdu = _load('scanner_data_update_k8s1', RUNNER_DIR / 'scanner_data_update.py')
runner = _load('scan_runner_k8s1', RUNNER_DIR / 'runner.py')
vendoring = _load('update_vendored_intel_feed_k8s1', RUNNER_DIR / 'update-vendored-intel-feed.py')

ZERO_DATE = (1980, 0, 0, 0, 0, 0)
AS_OF_SECOND = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(days=2)
AS_OF = f'{AS_OF_SECOND:%Y-%m-%dT%H:%M:%S}.123456Z'
DELTA_SECOND = (datetime.now(timezone.utc) - timedelta(days=1)).replace(microsecond=0)
DELTA_SECOND = DELTA_SECOND.replace(second=DELTA_SECOND.second // 2 * 2)
DELTA_AS_OF = f'{DELTA_SECOND:%Y-%m-%dT%H:%M:%S}.250000Z'


# -- packages -------------------------------------------------------------------------------------------------------

def rec(ident, ecosystem='Maven', summary='v1', **extra):
    record = osv_record(ident, None, ecosystem, 'pkg', '1.0')
    record['summary'] = summary
    record.update(extra)
    return record


def dump(records):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, 'w', zipfile.ZIP_DEFLATED) as archive:
        for record in records:
            archive.writestr(zipfile.ZipInfo(f'{record["id"]}.json', ZERO_DATE), json.dumps(record))
    return buffer.getvalue()


MAVEN = [rec('GHSA-aaaa-aaaa-aaaa', summary='old A'), rec('GHSA-bbbb-bbbb-bbbb', summary='old B')]
NPM = [rec('GHSA-nnnn-nnnn-nnnn', 'npm')]


def snapshot(sequence=1, *, maven=MAVEN, as_of=AS_OF, created_at=None):
    builder = FeedBuilder(sequence=sequence, created_at=created_at)
    builder.osv('Maven', dump(maven))
    builder.osv('npm', dump(NPM))
    for entry in builder.sections['osv']['ecosystems'].values():
        entry['as_of'] = as_of
    builder.osv_scanner(as_of=as_of)
    return builder


def delta(base, sequence=2):
    """A delta of `base`: a new Maven record and a replaced one; the base's dumps listed, as the producer does."""
    builder = FeedBuilder(sequence=sequence, kind='delta', base_sequence=base.sequence)
    builder.osv('Maven', dump([rec('GHSA-aaaa-aaaa-aaaa', summary='new A'), rec('GHSA-dddd-dddd-dddd')]), kind='delta')
    builder.sections['osv']['ecosystems']['Maven']['as_of'] = DELTA_AS_OF
    layout = {}
    for entry in base.files:
        if entry['path'].endswith('/all.zip'):
            layout[f'osv/osv-scalibr/{entry["path"].split("/")[1]}/all.zip'] = entry['path']
            builder.add_file(entry['path'], base.blobs[entry['sha256']], 'application/zip')
    builder.osv_scanner(layout=layout, as_of=DELTA_AS_OF)
    builder.sections['osv-scanner']['base_as_of'] = AS_OF
    return builder


def members(path):
    with zipfile.ZipFile(path) as archive:
        return {info.filename: json.loads(archive.read(info)) for info in archive.infolist()}


# -- the world: a volume, a feed service, the key files ----------------------------------------------------------------

OCI_TOKEN = 'k8s1.registry-token_AbC-123'
OCI_TOKEN_2 = 'k8s1.registry-token_XyZ-456'


class OciFront(FeedServer):
    """A registry front on 127.0.0.1 (INT-08 section 3): `GET /v2/token` takes the licence key as a Basic credential and
    answers a token, every other path wants `Bearer <token>`; files are `<repository>/manifests/<digest>` and
    `<repository>/blobs/sha256:<hex>`. `rotate()` makes the token handed out so far stop working (it expired)."""

    def __init__(self):
        super().__init__(key=OCI_TOKEN, prefix='/v2/')

    def rotate(self):
        self.key = OCI_TOKEN_2

    def _serve(self, handler):
        path = self._relative(handler.path)
        if path != 'token':
            return super()._serve(handler)
        headers = {name.lower(): value for name, value in handler.headers.items()}
        with self._lock:
            self.seen.append(Seen(target=handler.path, path=path, headers=headers))
        rule = self._take(path)
        if rule is not None and rule.status is not None:
            return self._send(handler, rule.status, rule.body, rule.headers)
        accepted = 'Basic ' + base64.b64encode(f'{self.username}:{KEY}'.encode()).decode()
        if headers.get('authorization') != accepted:
            return self._send(handler, 401, b'{"errors": [{"code": "UNAUTHORIZED"}]}', {})
        body = json.dumps({'token': self.key, 'access_token': self.key, 'expires_in': 300}).encode()
        return self._send(handler, 200, body, {'Content-Type': 'application/json'})

    username = 'licence'

    def calls(self, kind):
        """The paths asked for: `token`, `manifests` or `blobs`."""
        return [path for path in self.paths() if path and (path == kind or f'/{kind}/' in path)]


class World:

    def __init__(self, tmp_path, server, signer, monkeypatch, capsys, front=None):
        self.server, self.signer, self.monkeypatch, self.capsys, self.front = server, signer, monkeypatch, capsys, front
        self.docker_dir = tmp_path / 'docker'
        self.docker_dir.mkdir()
        self.volume = tmp_path / 'db'
        self.volume.mkdir()
        secrets = tmp_path / 'credentials'
        secrets.mkdir()
        self.key_file = secrets / 'licence-key'
        self.key_file.write_text(KEY + '\n')
        self.pub = tmp_path / 'feed.pub'
        self.pub.write_text(signer.public_key_file())
        self.output = []
        self.env = {'FEED_URL': server.url, 'UPDATE_OSV': '1', 'UPDATE_TRIVY': '1', 'UPDATE_DEPCHECK': '0'}
        if front is not None:
            self.env['REGISTRY_FRONT'] = f'http://127.0.0.1:{front.port}'

    def publish(self, builder):
        return self.server.publish(builder, self.signer)

    def run(self, *extra, env=None, update=True):
        for name in SETTING_VARIABLES:
            self.monkeypatch.delenv(name, raising=False)
        for name, value in {**self.env, **(env or {})}.items():
            if value is not None:
                self.monkeypatch.setenv(name, value)
        argv = [f'--volume={self.volume}']
        if update:
            argv += [f'--feed-public-key={self.pub}', f'--licence-key-file={self.key_file}',
                     f'--docker-config-dir={self.docker_dir}']
        code = sdu.main(argv + list(extra))
        captured = self.capsys.readouterr()
        self.output.append(captured.out + captured.err)
        return code, captured.err

    def link(self, component='osv'):
        return os.readlink(self.volume / sdu.LINKS[component])

    def live(self, component='osv'):
        return self.volume / 'gen' / component / self.link(component).rsplit('/', 1)[1]

    def generations(self, component='osv'):
        directory = self.volume / 'gen' / component
        return sorted(path.name for path in directory.iterdir()) if directory.is_dir() else []

    def status(self):
        return json.loads((self.volume / '.state' / 'status.json').read_text())

    def history(self):
        return [json.loads(line) for line in (self.volume / '.state' / 'history.jsonl').read_text().splitlines()]

    def blob_requests(self):
        return [path for path in self.server.paths() if path and path.startswith('blobs/')]

    def assert_no_stage(self):
        assert list((self.volume / '.stage').iterdir()) == []
        assert list((self.volume / '.trash').iterdir()) == []

    def assert_no_secret(self, *keys, usernames=('licence',)):
        """No captured line and no file anywhere on the volume holds a key, plain or as a Basic credential."""
        forms = [form for key in (KEY, *keys) for name in usernames
                 for form in (key, base64.b64encode(f'{name}:{key}'.encode()).decode())]
        texts = list(self.output)
        for path in self.volume.rglob('*'):
            if path.is_file() and not path.is_symlink():
                texts.append(path.read_bytes().decode('latin-1'))
        for form in forms:
            for text in texts:
                assert form not in text


@pytest.fixture(scope='module')
def signer():
    return FeedSigner()


@pytest.fixture
def world(tmp_path, monkeypatch, capsys, signer):
    for name in PROXY_VARIABLES:
        monkeypatch.delenv(name, raising=False)
    waits = []
    monkeypatch.setattr(sdu, 'SLEEP', waits.append)
    with FeedServer() as server, OciFront() as front:
        state = World(tmp_path, server, signer, monkeypatch, capsys, front)
        state.waits = waits
        yield state
        assert list(state.docker_dir.iterdir()) == []         # no login file is ever written (task A2, decision 18)


# -- the update ---------------------------------------------------------------------------------------------------------

def test_a_first_run_builds_a_generation_and_points_the_link_at_it(world):
    world.publish(snapshot())
    code, err = world.run()
    assert code == 0, err
    assert re.fullmatch(r'gen/osv/[0-9]{8}T[0-9]{6}Z-1', world.link())
    live = world.live()
    assert (live / 'osv-scalibr' / 'Maven' / 'all.zip').read_bytes() == dump(MAVEN)
    assert (live / 'osv-scalibr' / 'npm' / 'all.zip').read_bytes() == dump(NPM)
    complete = json.loads((live / '.complete').read_text())
    assert complete['component'] == 'osv' and complete['generation'] == live.name
    assert sorted(complete['files']) == ['osv-scalibr/Maven/all.zip', 'osv-scalibr/npm/all.zip']
    assert complete['source']['sequence'] == 1 and complete['source']['signature'].startswith('verified (key ')
    # The runner's own date reader sees the dumps through the link, dated by the package.
    read = runner._osv_database_date(str(world.volume / 'osv' / 'osv-scalibr' / 'Maven' / 'all.zip'))
    assert read == AS_OF_SECOND.replace(tzinfo=None)
    status = world.status()
    assert status['components']['osv']['result'] == 'updated'
    assert status['components']['trivy-db']['result'] == 'nothing_to_do'
    assert status['components']['depcheck']['result'] == 'disabled'
    assert status['run']['result'] == 'ok'
    assert [event['event'] for event in world.history()] == ['update']
    assert 'trivy-db: nothing_to_do' in err and 'generations (KEEP_GENERATIONS=3' in err
    world.assert_no_stage()
    assert not (world.volume / 'trivy' / 'db').exists()


def test_a_rerun_on_the_same_package_changes_nothing_and_fetches_no_blob(world):
    world.publish(snapshot())
    assert world.run()[0] == 0
    blobs, first = len(world.blob_requests()), world.link()
    code, err = world.run()
    assert code == 0, err
    assert world.link() == first and len(world.generations()) == 1
    assert len(world.blob_requests()) == blobs
    assert 'osv: unchanged: already at sequence 1' in err


def test_a_delta_merges_into_a_new_generation_and_the_snapshot_comes_from_the_cache(world):
    base = snapshot()
    world.publish(base)
    assert world.run()[0] == 0
    first = world.link()
    world.publish(delta(base))
    code, err = world.run()
    assert code == 0, err
    assert world.link() != first and world.link().endswith('-2')
    merged = members(world.live() / 'osv-scalibr' / 'Maven' / 'all.zip')
    assert merged['GHSA-aaaa-aaaa-aaaa.json']['summary'] == 'new A'
    assert 'GHSA-dddd-dddd-dddd.json' in merged and 'GHSA-bbbb-bbbb-bbbb.json' in merged
    assert len(world.generations()) == 2                      # the previous one stays for a rollback
    snapshot_blob = world.server.blob_of(base, 'osv/Maven/all.zip')
    assert world.server.paths().count(snapshot_blob) == 1     # fetched once, then read from .cache
    assert world.status()['components']['osv']['source']['kind'] == 'delta'


def test_a_damaged_blob_leaves_the_volume_without_a_generation(world):
    builder = snapshot()
    world.publish(builder)
    world.server.put(world.server.blob_of(builder, 'osv/Maven/all.zip'), b'not the dump')
    code, err = world.run()
    assert code == 1
    assert not os.path.lexists(world.volume / 'osv') and world.generations() == []
    assert 'is not the one the manifest names' in err
    assert world.status()['components']['osv']['result'] == 'failed'
    world.assert_no_stage()


def test_a_failed_update_keeps_the_live_generation(world):
    world.publish(snapshot())
    assert world.run()[0] == 0
    first, before = world.link(), (world.live() / 'osv-scalibr' / 'Maven' / 'all.zip').read_bytes()
    newer = snapshot(3, maven=[rec('GHSA-zzzz-zzzz-zzzz')])
    world.publish(newer)
    world.server.put(world.server.blob_of(newer, 'osv/Maven/all.zip'), b'damaged')
    code, _ = world.run()
    assert code == 1
    assert world.link() == first and len(world.generations()) == 1
    assert (world.live() / 'osv-scalibr' / 'Maven' / 'all.zip').read_bytes() == before
    world.assert_no_stage()


def test_a_manifest_signed_by_another_key_is_refused_before_any_blob(world):
    world.server.publish(snapshot(), FeedSigner())
    code, err = world.run()
    assert code == 1
    assert world.blob_requests() == []
    assert world.waits.count(sdu.LATEST_RETRY_WAIT) == 1      # latest/ is asked for once more (publication race)
    assert world.server.paths().count('latest/manifest.json') == 2
    assert 'does not verify with the feed public key' in err
    assert not os.path.lexists(world.volume / 'osv')


def test_a_delta_whose_base_is_not_the_snapshot_served_is_refused_before_any_blob(world):
    base = snapshot(1)
    world.publish(delta(base))                                    # latest/: a delta built on snapshot 1
    other, signature = snapshot(3).signed(world.signer)           # snapshots/1/ holds another signed package
    world.server.put('snapshots/1/manifest.json', other)
    world.server.put('snapshots/1/manifest.json.minisig', signature)
    code, err = world.run()
    assert code == 1
    assert world.blob_requests() == []
    assert 'not the base of the delta (not_the_base)' in err
    assert not os.path.lexists(world.volume / 'osv') and world.generations() == []
    world.assert_no_stage()


def test_an_expired_or_future_dated_package_is_refused_before_any_blob(world):
    now = datetime.now(timezone.utc).replace(microsecond=0)
    world.publish(snapshot(created_at=now - timedelta(days=61)))  # not_after = created_at + 60 days: yesterday
    code, err = world.run()
    assert code == 1 and world.blob_requests() == []
    assert 'manifest.json expired on' in err
    world.publish(snapshot(2, created_at=now + timedelta(days=2)))
    code, err = world.run()
    assert code == 1 and world.blob_requests() == []
    assert 'more than a day ahead of this clock' in err
    assert not os.path.lexists(world.volume / 'osv') and world.generations() == []
    assert world.status()['components']['osv']['result'] == 'failed'


def test_a_blob_name_that_is_not_a_digest_never_becomes_a_path(tmp_path):
    cache = sdu.BlobCache(str(tmp_path / 'cache'), None)
    for name in ('../../etc/passwd', 'A' * 64, '', None):
        with pytest.raises(sdu.FeedError, match='not a SHA-256'):
            cache.get(name, 1)
    with pytest.raises(sdu.FeedError, match='usable size'):
        cache.get('0' * 64, -1)
    assert not (tmp_path / 'cache').exists()


def test_a_401_stops_every_request_of_the_run(world):
    world.publish(snapshot())
    world.key_file.write_text('wrong-key-0123456789\n')
    code, err = world.run()
    assert code == 1
    assert world.server.paths() == ['latest/manifest.json']
    assert 'did not accept the licence key (HTTP 401)' in err
    world.assert_no_secret('wrong-key-0123456789')


def test_a_redirect_is_never_followed(world):
    world.publish(snapshot())
    world.server.redirect('latest/manifest.json', world.server.url + 'elsewhere/manifest.json')
    code, err = world.run()
    assert code == 1
    assert 'elsewhere/manifest.json' not in world.server.paths()
    assert 'answered a redirect (HTTP 302)' in err


def test_a_broken_blob_is_resumed_and_a_503_is_tried_again(world):
    builder = snapshot()
    world.publish(builder)
    blob = world.server.blob_of(builder, 'osv/Maven/all.zip')
    world.server.rule(blob, drop_after=40)
    world.server.answer('latest/manifest.json', 503)
    code, err = world.run()
    assert code == 0, err
    resumed = world.server.requests_for(blob)
    assert len(resumed) == 2 and resumed[1].headers.get('range') == 'bytes=40-'
    assert sdu.BACKOFF[0] in world.waits
    assert (world.live() / 'osv-scalibr' / 'Maven' / 'all.zip').read_bytes() == dump(MAVEN)


def test_an_older_package_than_the_live_one_is_refused_unless_allowed(world):
    world.publish(snapshot(5))
    assert world.run()[0] == 0
    first = world.link()
    world.publish(snapshot(4, maven=[rec('GHSA-oooo-oooo-oooo')]))
    code, err = world.run()
    assert code == 1 and world.link() == first
    assert 'older than the live generation' in err
    code, err = world.run('--allow-older')
    assert code == 0, err
    assert world.link() != first and world.link().endswith('-4')


def test_a_link_that_is_a_real_directory_is_left_alone(world):
    world.publish(snapshot())
    legacy = world.volume / 'osv' / 'osv-scalibr' / 'Maven'
    legacy.mkdir(parents=True)
    (legacy / 'all.zip').write_bytes(b'hand made')
    code, err = world.run()
    assert code == 1
    assert 'is not a generation link but a directory' in err
    assert (legacy / 'all.zip').read_bytes() == b'hand made' and world.generations() == []


def test_drift_in_the_live_generation_fails_the_run_and_builds_it_again(world):
    world.publish(snapshot())
    assert world.run()[0] == 0
    first = world.live()
    with open(first / 'osv-scalibr' / 'Maven' / 'all.zip', 'ab') as handle:
        handle.write(b'tampered')
    code, err = world.run()
    assert code == 1
    assert 'DRIFT generation osv/' in err and 'osv-scalibr/Maven/all.zip changed' in err
    assert world.live() != first
    assert (world.live() / 'osv-scalibr' / 'Maven' / 'all.zip').read_bytes() == dump(MAVEN)


# -- Trivy's databases from the registry front (task A2) ----------------------------------------------------------------

CREATED = f'{datetime.now(timezone.utc).replace(microsecond=0) - timedelta(days=2):%Y-%m-%dT%H:%M:%SZ}'
CREATED_NEWER = f'{datetime.now(timezone.utc).replace(microsecond=0) - timedelta(days=1):%Y-%m-%dT%H:%M:%SZ}'
LAYER_TYPES = {'trivy-db': 'application/vnd.aquasec.trivy.db.layer.v1.tar+gzip',
               'trivy-java-db': 'application/vnd.aquasec.trivy.javadb.layer.v1.tar+gzip'}
REPOSITORIES = {'trivy-db': 'aquasecurity/trivy-db', 'trivy-java-db': 'aquasecurity/trivy-java-db'}
DATABASE_FILES = {'trivy-db': 'trivy.db', 'trivy-java-db': 'trivy-java.db'}
SCHEMAS = {'trivy-db': 2, 'trivy-java-db': 1}


def database_members(component, marker, version=None):
    """The files of a Trivy database layer: the database itself and its `metadata.json`."""
    metadata = {'Version': SCHEMAS[component] if version is None else version, 'NextUpdate': '2099-01-01T00:00:00Z',
                'UpdatedAt': '2026-10-15T18:00:00Z', 'DownloadedAt': '0001-01-01T00:00:00Z'}
    return {DATABASE_FILES[component]: (f'database {component} {marker} ' * 40).encode(),
            'metadata.json': json.dumps(metadata).encode()}


def tar_gz(members):
    """A gzipped tar of {name: bytes} (a `tarfile.TarInfo` value is added as it is, with no content)."""
    buffer = io.BytesIO()
    # mtime 0: the same members always make the same bytes, so the same image has the same digest on every call.
    with gzip.GzipFile(fileobj=buffer, mode='wb', mtime=0) as compressed:
        with tarfile.open(fileobj=compressed, mode='w') as archive:
            for name, data in members.items():
                if isinstance(data, tarfile.TarInfo):
                    data.name = name
                    archive.addfile(data)
                    continue
                info = tarfile.TarInfo(name)
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def image(front, component, marker, *, members=None, layer=None, media_type=None, layers=None, size=None):
    """An image in the front: its layer and its manifest, stored by digest. Returns what a section needs, and the parts a
    test may damage afterwards (`manifest_path`, `layer_path`)."""
    layer_bytes = layer if layer is not None else tar_gz(members or database_members(component, marker))
    layer_hex = hashlib.sha256(layer_bytes).hexdigest()
    descriptor = {'mediaType': media_type or LAYER_TYPES[component], 'digest': f'sha256:{layer_hex}',
                  'size': len(layer_bytes) if size is None else size,
                  'annotations': {'org.opencontainers.image.title': 'db.tar.gz'}}
    manifest = json.dumps({'schemaVersion': 2, 'mediaType': 'application/vnd.oci.image.manifest.v1+json',
                           'artifactType': 'application/vnd.aquasec.trivy.config.v1+json',
                           'config': {'mediaType': 'application/vnd.oci.empty.v1+json', 'size': 2,
                                      'digest': 'sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a'},
                           'layers': layers if layers is not None else [descriptor]}).encode()
    digest = 'sha256:' + hashlib.sha256(manifest).hexdigest()
    repository = REPOSITORIES[component]
    front.put(f'{repository}/manifests/{digest}', manifest)
    front.put(f'{repository}/blobs/sha256:{layer_hex}', layer_bytes)
    return {'digest': digest, 'layer_hex': layer_hex, 'layer': layer_bytes, 'manifest': manifest,
            'manifest_path': f'{repository}/manifests/{digest}', 'layer_path': f'{repository}/blobs/sha256:{layer_hex}'}


def trivy_section(db, java, created=CREATED, java_created=CREATED):
    return {'kind': 'oci', 'repository': 'aquasecurity/trivy-db', 'tag': '2', 'digest': db['digest'],
            'created': created, 'java': {'repository': 'aquasecurity/trivy-java-db', 'tag': '1',
                                         'digest': java['digest'], 'created': java_created}}


def with_trivy(builder, section):
    builder.sections['trivy-db'] = section
    return builder


def trivy_package(world, marker='a', sequence=1, created=CREATED, as_of=AS_OF, **damage):
    """Publish a snapshot whose `trivy-db` section names two images made here. Returns (db, java)."""
    db = image(world.front, 'trivy-db', marker, **damage.get('db', {}))
    java = image(world.front, 'trivy-java-db', marker, **damage.get('java', {}))
    world.publish(with_trivy(snapshot(sequence, as_of=as_of), trivy_section(db, java, created, created)))
    return db, java


def unpacked(monkeypatch):
    """The calls of `unpack_trivy_layer` from now on."""
    calls = []
    real = sdu.unpack_trivy_layer

    def spy(*args):
        calls.append(args)
        return real(*args)
    monkeypatch.setattr(sdu, 'unpack_trivy_layer', spy)
    return calls


def test_trivy_has_nothing_to_do_without_a_section_and_does_not_touch_the_front(world):
    world.publish(snapshot())
    code, err = world.run()
    assert code == 0, err
    status = world.status()['components']
    assert status['trivy-db']['result'] == 'nothing_to_do' and status['trivy-java-db']['result'] == 'nothing_to_do'
    assert status['osv']['result'] == 'updated'
    assert world.front.paths() == []
    assert not os.path.lexists(world.volume / 'trivy' / 'db')


def test_both_databases_are_pulled_by_digest_into_generations_and_links(world):
    db, java = trivy_package(world)
    code, err = world.run()
    assert code == 0, err
    for component, made, link in (('trivy-db', db, 'db'), ('trivy-java-db', java, 'java-db')):
        assert world.link(component) == f'../gen/{component}/' + world.link(component).rsplit('/', 1)[1]
        assert os.readlink(world.volume / 'trivy' / link) == world.link(component)
        live = world.live(component)
        members = database_members(component, 'a')
        assert sorted(path.name for path in live.iterdir()) == sorted([*members, '.complete'])
        for name, data in members.items():
            assert (live / name).read_bytes() == data                      # as the layer held them, byte for byte
            assert (world.volume / 'trivy' / link / name).read_bytes() == data   # through the link a scan Job mounts
        complete = json.loads((live / '.complete').read_text())
        assert complete['source']['digest'] == made['digest'] and complete['source']['repository'] == REPOSITORIES[component]
        assert complete['source']['layer_digest'] == 'sha256:' + made['layer_hex']
        assert complete['source']['created'] == CREATED and complete['source']['schema_version'] == SCHEMAS[component]
        assert sorted(complete['files']) == sorted(members)
        tag = {'trivy-db': '2', 'trivy-java-db': '1'}[component]
        assert re.fullmatch(rf'[0-9]{{8}}T[0-9]{{6}}Z-{tag}-{made["digest"][7:19]}', live.name)
    status = world.status()['components']
    assert status['trivy-db']['result'] == 'updated' and status['trivy-java-db']['result'] == 'updated'
    assert world.status()['run']['result'] == 'ok'
    # The wire: a token per repository, the manifest by digest, one layer, no config blob; the login only at /token.
    assert world.front.calls('token') == ['token', 'token']
    assert world.front.calls('manifests') == [db['manifest_path'], java['manifest_path']]
    assert world.front.calls('blobs') == [db['layer_path'], java['layer_path']]
    for seen in world.front.seen:
        if seen.path == 'token':
            assert seen.headers['authorization'] == 'Basic ' + base64.b64encode(f'licence:{KEY}'.encode()).decode()
            query = parse_qs(urlsplit(seen.target).query)
            assert query['service'] == [f'127.0.0.1:{world.front.port}']
            assert query['scope'][0] in ('repository:aquasecurity/trivy-db:pull', 'repository:aquasecurity/trivy-java-db:pull')
        else:
            assert seen.headers['authorization'] == f'Bearer {OCI_TOKEN}'
        if '/manifests/' in seen.path:
            assert seen.headers['accept'] == 'application/vnd.oci.image.manifest.v1+json'
    assert all('/v2/' not in path for path in world.server.paths() if path)     # the feed host saw none of it
    world.assert_no_stage()
    world.assert_no_secret(OCI_TOKEN)


def test_a_rerun_on_the_same_digest_changes_nothing_and_pulls_nothing(world):
    trivy_package(world)
    assert world.run()[0] == 0
    before, requests = world.link('trivy-db'), len(world.front.seen)
    code, err = world.run()
    assert code == 0, err
    assert world.link('trivy-db') == before and len(world.generations('trivy-db')) == 1
    assert len(world.front.seen) == requests                  # not even a token
    assert 'trivy-db: unchanged: already at sha256:' in err
    # A later feed package (a new sequence) naming the same digest is no news either.
    db, java = trivy_package(world, sequence=2)
    assert world.run()[0] == 0 and len(world.generations('trivy-db')) == 1


def test_a_new_digest_is_a_new_generation_and_the_old_one_stays_for_a_rollback(world):
    trivy_package(world, 'a')
    assert world.run()[0] == 0
    first = world.link('trivy-db')
    trivy_package(world, 'b', sequence=2, created=CREATED_NEWER)
    code, err = world.run()
    assert code == 0, err
    assert world.link('trivy-db') != first and len(world.generations('trivy-db')) == 2
    assert (world.live('trivy-db') / 'trivy.db').read_bytes() == database_members('trivy-db', 'b')['trivy.db']
    assert (world.volume / 'gen' / 'trivy-db' / first.rsplit('/', 1)[1] / 'trivy.db').read_bytes() == \
        database_members('trivy-db', 'a')['trivy.db']


# -- fail closed ------------------------------------------------------------------------------------------------------------

def test_a_manifest_that_is_not_the_signed_digest_is_never_read_and_no_layer_is_asked_for(world, monkeypatch):
    calls = unpacked(monkeypatch)
    db, _ = trivy_package(world)
    # Same path, other bytes: a registry (or a man in the middle) serving another image under the signed digest.
    other = json.loads(db['manifest'])
    other['layers'][0]['digest'] = 'sha256:' + '9' * 64
    world.front.put(db['manifest_path'], json.dumps(other).encode())
    code, err = world.run()
    assert code == 1
    assert 'is not the one the signed feed manifest names' in err
    assert not any('trivy-db/blobs' in path for path in world.front.paths() if path)
    assert world.status()['components']['trivy-db']['result'] == 'failed'
    assert world.status()['components']['trivy-java-db']['result'] == 'updated'   # the other database is its own step
    assert len(calls) == 1 and calls[0][2] == 'trivy-java-db'
    assert not os.path.lexists(world.volume / 'trivy' / 'db') and world.generations('trivy-db') == []
    world.assert_no_stage()


@pytest.mark.parametrize('damage', ['content', 'longer', 'shorter'])
def test_a_layer_that_is_not_the_manifests_is_never_unpacked(world, monkeypatch, damage):
    calls = unpacked(monkeypatch)
    db, _ = trivy_package(world)
    data = db['layer']
    world.front.put(db['layer_path'], {'content': bytes([data[0] ^ 1]) + data[1:], 'longer': data + b'tail',
                                       'shorter': data[:-3]}[damage])
    code, err = world.run()
    assert code == 1
    assert 'is not the one the manifest names' in err or 'larger than the manifest says' in err
    assert [call[2] for call in calls] == ['trivy-java-db']                      # only the intact one was unpacked
    assert world.generations('trivy-db') == [] and not os.path.lexists(world.volume / 'trivy' / 'db')
    assert world.status()['components']['trivy-db']['result'] == 'failed'
    world.assert_no_stage()


def test_a_failed_pull_keeps_the_live_database(world):
    trivy_package(world, 'a')
    assert world.run()[0] == 0
    first = world.link('trivy-db')
    db, _ = trivy_package(world, 'b', sequence=2, created=CREATED_NEWER)
    world.front.put(db['layer_path'], b'damaged')
    code, _ = world.run()
    assert code == 1
    assert world.link('trivy-db') == first and len(world.generations('trivy-db')) == 1
    assert world.status()['components']['trivy-java-db']['result'] == 'updated'
    world.assert_no_stage()


def _tampered_members(kind):
    members = database_members('trivy-db', 'a')
    if kind == 'extra file':
        members['evil.sh'] = b'#!/bin/sh'
    elif kind == 'parent path':
        members['../escape'] = b'x'
    elif kind == 'nested':
        members['sub/trivy.db'] = members.pop('trivy.db')
    elif kind == 'symlink':
        link = tarfile.TarInfo()
        link.type, link.linkname = tarfile.SYMTYPE, '/etc/passwd'
        members['trivy.db'] = link
    elif kind == 'no metadata':
        del members['metadata.json']
    elif kind == 'no database':
        del members['trivy.db']
    elif kind == 'empty database':
        members['trivy.db'] = b''
    elif kind == 'wrong schema':
        members.update(database_members('trivy-db', 'a', version=1))
    elif kind == 'metadata not json':
        members['metadata.json'] = b'{'
    return members


@pytest.mark.parametrize('kind', ['extra file', 'parent path', 'nested', 'symlink', 'no metadata', 'no database',
                                  'empty database', 'wrong schema', 'metadata not json'])
def test_a_layer_with_anything_but_the_two_files_is_refused_and_nothing_is_kept(world, kind):
    trivy_package(world, db={'members': _tampered_members(kind)})
    code, err = world.run()
    assert code == 1, err
    assert world.status()['components']['trivy-db']['result'] == 'failed'
    assert 'nothing of' in world.status()['components']['trivy-db']['message']
    assert world.generations('trivy-db') == [] and not os.path.lexists(world.volume / 'trivy' / 'db')
    assert not (world.volume.parent / 'escape').exists() and not (world.volume / 'escape').exists()
    world.assert_no_stage()


def _regular(name, data, pax=None):
    info = tarfile.TarInfo(name)
    info.size = len(data)
    if pax:
        info.pax_headers = dict(pax)
    return info, data


def _special_layer(kind):
    """A layer whose headers `tar_gz` cannot make: links, devices, a name twice, a pax size record."""
    entries = [_regular(name, data) for name, data in database_members('trivy-db', 'a').items()]   # trivy.db, metadata
    if kind == 'hardlink':
        link = tarfile.TarInfo('metadata.json')
        link.type, link.linkname = tarfile.LNKTYPE, 'trivy.db'
        entries[1] = (link, b'')
    elif kind == 'device':
        device = tarfile.TarInfo('trivy.db')
        device.type, device.devmajor, device.devminor = tarfile.CHRTYPE, 1, 3
        entries[0] = (device, b'')
    elif kind == 'twice':
        entries.append(_regular('trivy.db', b'the second copy wins ' * 10))
    elif kind == 'twice with ./':
        entries.append(_regular('./trivy.db', b'the second copy wins ' * 10))
    elif kind == 'negative size':
        # tarfile reads this member as an empty regular file of size -1000: it once passed the "empty" check and
        # lowered the running total below MAX_EXTRACTED_BYTES.
        entries[0] = _regular('trivy.db', b'abc', {'GNU.sparse.realsize': '-1000'})
    elif kind == 'sparse size':
        entries[0] = _regular('trivy.db', b'abc', {'GNU.sparse.realsize': str(10 ** 6)})
    buffer = io.BytesIO()
    with gzip.GzipFile(fileobj=buffer, mode='wb', mtime=0) as compressed:
        with tarfile.open(fileobj=compressed, mode='w', format=tarfile.PAX_FORMAT) as archive:
            for info, data in entries:
                archive.addfile(info, io.BytesIO(data) if data else None)
    return buffer.getvalue()


@pytest.mark.parametrize('kind', ['hardlink', 'device', 'twice', 'twice with ./', 'negative size', 'sparse size'])
def test_a_layer_with_links_devices_a_name_twice_or_a_made_up_size_is_refused(world, monkeypatch, kind):
    trivy_package(world, db={'layer': _special_layer(kind)})
    code, err = world.run()
    assert code == 1, err
    message = world.status()['components']['trivy-db']['message']
    assert world.status()['components']['trivy-db']['result'] == 'failed' and 'nothing of' in message
    if kind == 'negative size':
        assert 'sparse file or with a size that is not one' in message
    assert world.generations('trivy-db') == [] and not os.path.lexists(world.volume / 'trivy' / 'db')
    assert world.status()['components']['trivy-java-db']['result'] == 'updated'
    world.assert_no_stage()


@pytest.mark.parametrize('tampered', [False, True])
def test_a_broken_layer_download_is_resumed_and_the_whole_layer_is_hashed(world, monkeypatch, tampered):
    calls = unpacked(monkeypatch)
    db, _ = trivy_package(world)
    data = db['layer']
    assert len(data) > 41
    if tampered:
        # The first 40 bytes, the ones before the break, are the image's; what the resumed request brings is not.
        world.front.put(db['layer_path'], data[:-1] + bytes([data[-1] ^ 1]))
    world.front.rule(db['layer_path'], drop_after=40)
    code, err = world.run()
    resumed = world.front.requests_for(db['layer_path'])
    assert len(resumed) == 2 and resumed[1].headers.get('range') == 'bytes=40-'
    assert resumed[1].headers['authorization'] == f'Bearer {OCI_TOKEN}'
    if tampered:
        assert code == 1 and 'is not the one the manifest names' in err
        assert [call[2] for call in calls] == ['trivy-java-db']
        assert world.generations('trivy-db') == []
    else:
        assert code == 0, err
        assert (world.live('trivy-db') / 'trivy.db').read_bytes() == database_members('trivy-db', 'a')['trivy.db']
    world.assert_no_stage()


def test_a_layer_that_unpacks_to_too_much_is_refused(world, monkeypatch):
    trivy_package(world)
    monkeypatch.setattr(sdu, 'MAX_EXTRACTED_BYTES', 100)
    code, err = world.run()
    assert code == 1 and 'unpacks to more than 100 bytes' in err
    assert world.generations('trivy-db') == []
    world.assert_no_stage()


@pytest.mark.parametrize('damage, message', [
    ({'layers': []}, 'one layer'),
    ({'layers': [{'mediaType': 'x'}, {'mediaType': 'y'}]}, 'one layer'),
    ({'media_type': 'application/vnd.oci.image.layer.v1.tar+gzip'}, 'layer of a usable digest and size'),
    ({'size': 10 ** 13}, 'layer of a usable digest and size'),
    ({'size': 0}, 'layer of a usable digest and size'),
])
def test_an_image_manifest_that_is_not_one_trivy_layer_is_refused_before_the_layer(world, damage, message):
    trivy_package(world, db=damage)
    code, err = world.run()
    assert code == 1 and message in err
    assert not any('trivy-db/blobs' in path for path in world.front.paths() if path)
    assert world.generations('trivy-db') == []


@pytest.mark.parametrize('field, value, message', [
    ('repository', 'registry.example/aquasecurity/trivy-db', 'not a path on the registry front'),
    ('repository', 'aquasecurity/../trivy-db', 'not a path on the registry front'),
    ('repository', 'Aquasecurity/Trivy-DB', 'not a path on the registry front'),
    ('repository', None, 'not a path on the registry front'),
    ('tag', 'bad tag', 'not an OCI tag'),
    ('digest', 'sha256:xyz', 'not sha256:<64 hex>'),
    ('digest', 'sha1:' + '1' * 40, 'not sha256:<64 hex>'),
    ('created', 'yesterday', 'no usable created time'),
    ('created', '2099-01-01T00:00:00Z', 'no usable created time'),
    ('kind', 'full', 'not an OCI reference'),
])
def test_a_malformed_section_fails_before_any_request_to_the_front(world, field, value, message):
    db = image(world.front, 'trivy-db', 'a')
    java = image(world.front, 'trivy-java-db', 'a')
    section = trivy_section(db, java)
    section[field] = value
    if field != 'kind':
        section['java'][field] = value                       # the Java database's entry is as wrong, so no step pulls
    world.publish(with_trivy(snapshot(), section))
    code, err = world.run()
    assert code == 1 and message in err
    assert world.status()['components']['trivy-db']['result'] == 'failed'
    assert world.front.paths() == []
    assert world.status()['components']['osv']['result'] == 'updated'


def test_a_section_without_the_java_entry_fails_that_step_only(world):
    db = image(world.front, 'trivy-db', 'a')
    section = trivy_section(db, image(world.front, 'trivy-java-db', 'a'))
    del section['java']
    world.publish(with_trivy(snapshot(), section))
    code, err = world.run()
    assert code == 1 and 'has no java entry' in err
    status = world.status()['components']
    assert status['trivy-db']['result'] == 'updated' and status['trivy-java-db']['result'] == 'failed'


@pytest.mark.parametrize('status', [401, 402])
def test_a_refused_login_stops_every_further_request_to_the_front(world, status):
    trivy_package(world)
    world.front.answer('token', status, times=None, body=b'{"status": "inactive"}')
    code, err = world.run()
    assert code == 1
    assert world.front.paths() == ['token']                  # one request; the Java database made none
    assert 'no further request is made in this run' in err
    components = world.status()['components']
    assert components['trivy-db']['result'] == components['trivy-java-db']['result'] == 'failed'
    assert components['osv']['result'] == 'updated'
    world.assert_no_secret()


def test_a_wrong_licence_key_gets_a_401_from_the_token_endpoint_and_nothing_else(world):
    trivy_package(world)
    world.front.username = 'someone-else'                    # the front takes another login than the one sent
    code, err = world.run()
    assert code == 1
    assert world.front.paths() == ['token']


def test_a_token_that_expires_during_the_run_is_replaced_once(world):
    db, _ = trivy_package(world)
    world.front.answer(db['layer_path'], 401, times=1)       # the token the manifest used is no longer accepted
    code, err = world.run()
    assert code == 0, err
    assert world.front.calls('token').count('token') == 3     # trivy-db, again for it, trivy-java-db
    assert 'asking for a new one' in err
    assert world.front.calls('blobs').count(db['layer_path']) == 2
    assert world.waits.count(5) >= 1                          # the retry waited its backoff (patched, so no real wait)
    assert world.status()['components']['trivy-db']['result'] == 'updated'
    world.assert_no_secret(OCI_TOKEN)


def test_a_new_token_that_is_refused_ends_the_runs_requests(world):
    db, _ = trivy_package(world)
    world.front.answer(db['layer_path'], 401, times=2)
    code, err = world.run()
    assert code == 1
    assert 'did not accept the licence key (HTTP 401)' in err
    assert world.front.calls('blobs') == [db['layer_path']] * 2        # the refresh was tried once, then no more
    assert not any('trivy-java-db' in path for path in world.front.paths() if path)
    assert world.generations('trivy-db') == []


def test_a_redirect_from_the_front_is_never_followed(world):
    db, _ = trivy_package(world)
    world.front.redirect(db['layer_path'], world.server.url + 'elsewhere', times=None)
    code, err = world.run()
    assert code == 1 and 'answered a redirect (HTTP 302)' in err
    assert 'elsewhere' not in world.server.paths() and world.generations('trivy-db') == []


def test_an_older_database_is_refused_unless_allowed(world):
    trivy_package(world, 'b', sequence=2, created=CREATED_NEWER)
    assert world.run()[0] == 0
    live = world.link('trivy-db')
    trivy_package(world, 'a', sequence=3, created=CREATED)
    code, err = world.run()
    assert code == 1 and 'would roll the database back' in err
    assert world.link('trivy-db') == live
    code, err = world.run('--allow-older')
    assert code == 0, err
    assert world.link('trivy-db') != live and world.status()['components']['trivy-db']['source']['created'] == CREATED


def test_a_drifting_live_database_is_not_replaced_by_an_older_image_unless_allowed(world):
    trivy_package(world, 'b', sequence=2, created=CREATED_NEWER)
    assert world.run()[0] == 0
    live = world.link('trivy-db')
    with open(world.live('trivy-db') / 'trivy.db', 'ab') as handle:
        handle.write(b'tampered')
    trivy_package(world, 'a', sequence=3, created=CREATED)
    before = len(world.front.seen)
    code, err = world.run()
    assert code == 1 and 'would roll the database back' in err and 'DRIFT generation trivy-db/' in err
    assert world.link('trivy-db') == live and len(world.generations('trivy-db')) == 1
    assert not any('trivy-db/' in (seen.path or '') for seen in world.front.seen[before:])   # refused before any request
    code, err = world.run('--allow-older')
    assert code == 1 and 'DRIFT generation trivy-db/' in err           # the drift is still reported, as on any rebuild
    assert world.status()['components']['trivy-db']['result'] == 'updated'
    assert world.link('trivy-db') != live and world.status()['components']['trivy-db']['source']['created'] == CREATED
    assert (world.live('trivy-db') / 'trivy.db').read_bytes() == database_members('trivy-db', 'a')['trivy.db']


@pytest.fixture
def ticking(monkeypatch):
    """A clock that moves two seconds on every reading, so two runs never make generations with the same stamp (the ids
    of a day's two runs differ by a day; here they would differ by the digest's hex, which does not sort by age)."""
    base, count = datetime.now(timezone.utc).replace(microsecond=0), itertools.count()
    monkeypatch.setattr(sdu, '_now', lambda: base + timedelta(seconds=2 * next(count)))


def test_a_digest_that_was_rolled_back_from_is_not_applied_again_until_the_feed_names_another(world, ticking):
    trivy_package(world, 'a', sequence=1)
    assert world.run()[0] == 0
    trivy_package(world, 'b', sequence=2, created=CREATED_NEWER)
    assert world.run()[0] == 0
    first = world.generations('trivy-db')[0]
    assert world.run('--rollback=trivy-db', update=False)[0] == 0
    assert world.link('trivy-db').endswith(first)
    # Sequence 3 is above the rollback's skip, but names the digest that was rolled back from.
    trivy_package(world, 'b', sequence=3, created=CREATED_NEWER)
    code, err = world.run()
    assert code == 0, err
    assert 'trivy-db: held:' in err and 'was rolled back from' in err
    assert world.link('trivy-db').endswith(first)
    trivy_package(world, 'c', sequence=4, created=f'{datetime.now(timezone.utc) - timedelta(hours=5):%Y-%m-%dT%H:%M:%SZ}')
    code, err = world.run()
    assert code == 0, err
    assert not world.link('trivy-db').endswith(first)
    assert 'rolled_back_from' not in world.status()['components']['trivy-db']


def test_a_live_trivy_generation_that_changed_fails_the_run_and_is_built_again(world):
    trivy_package(world)
    assert world.run()[0] == 0
    first = world.link('trivy-db')
    with open(world.live('trivy-db') / 'trivy.db', 'ab') as handle:
        handle.write(b'tampered')
    code, err = world.run()
    assert code == 1 and 'DRIFT generation trivy-db/' in err and 'trivy.db changed' in err
    assert world.link('trivy-db') != first
    assert (world.live('trivy-db') / 'trivy.db').read_bytes() == database_members('trivy-db', 'a')['trivy.db']


def test_a_trivy_link_that_is_a_real_directory_is_left_alone(world):
    trivy_package(world)
    (world.volume / 'trivy' / 'db').mkdir(parents=True)
    (world.volume / 'trivy' / 'db' / 'trivy.db').write_bytes(b'by hand')
    code, err = world.run()
    assert code == 1 and 'is not a generation link' in err
    assert (world.volume / 'trivy' / 'db' / 'trivy.db').read_bytes() == b'by hand'
    assert world.status()['components']['trivy-java-db']['result'] == 'updated'


# -- the registry settings ------------------------------------------------------------------------------------------------

@pytest.mark.parametrize('env, message', [
    ({'REGISTRY_FRONT': 'https://front.example/v2/'}, 'REGISTRY_FRONT must be a host'),
    ({'REGISTRY_FRONT': 'https://front.example/?x=1'}, 'REGISTRY_FRONT'),
    ({'REGISTRY_FRONT': 'http://front.example'}, 'REGISTRY_FRONT must use https'),
    ({'REGISTRY_FRONT': 'ftp://front.example'}, 'REGISTRY_FRONT must use https'),
    ({'REGISTRY_FRONT': 'user:pass@front.example'}, 'REGISTRY_FRONT must be a host'),
    ({'REGISTRY_USERNAME': 'a:b'}, 'REGISTRY_USERNAME is not a plain user name'),
])
def test_a_registry_setting_this_command_does_not_understand_refuses_the_run(world, env, message):
    trivy_package(world)
    code, err = world.run(env=env)
    assert code == 2 and message in err
    assert world.front.paths() == [] and world.server.paths() == []


def test_the_registry_front_is_the_feeds_host_unless_the_setting_names_another():
    assert sdu.registry_base_url('', 'https://feed.example/v1/') == 'https://feed.example/v2/'
    assert sdu.registry_base_url('', 'https://feed.example:8443/a/b/') == 'https://feed.example:8443/v2/'
    assert sdu.registry_base_url('front.example', 'https://feed.example/v1/') == 'https://front.example/v2/'
    assert sdu.registry_base_url('https://front.example:9443', 'https://feed.example/v1/') == \
        'https://front.example:9443/v2/'
    assert sdu.registry_base_url('http://127.0.0.1:5000', 'https://feed.example/v1/') == 'http://127.0.0.1:5000/v2/'


def test_a_registry_user_name_is_the_one_sent_and_is_masked(world):
    world.front.username = 'acme-corp'
    trivy_package(world)
    code, err = world.run(env={'REGISTRY_USERNAME': 'acme-corp'})
    assert code == 0, err
    login = [seen for seen in world.front.seen if seen.path == 'token'][0]
    assert login.headers['authorization'] == 'Basic ' + base64.b64encode(f'acme-corp:{KEY}'.encode()).decode()
    world.assert_no_secret(OCI_TOKEN, usernames=('licence', 'acme-corp'))


def test_the_docker_config_directory_is_accepted_and_left_empty(world):
    trivy_package(world)
    assert world.run()[0] == 0
    assert list(world.docker_dir.iterdir()) == []
    assert sdu.parse_args(['--volume=/db', f'--docker-config-dir={world.docker_dir}']).docker_config_dir


def test_the_registry_login_is_in_no_output_and_no_file_on_any_path(world, monkeypatch):
    trivy_package(world)
    assert world.run()[0] == 0
    # A failure that carries the secrets in its text, from the token endpoint's answer and from the transport.
    trivy_package(world, 'b', sequence=2, created=CREATED_NEWER)
    basic = base64.b64encode(f'licence:{KEY}'.encode()).decode()

    def leaky(self, repository, digest):
        raise ValueError(f'GET failed with Authorization: Basic {basic} then Bearer {OCI_TOKEN} for {KEY}')
    real = sdu.OciClient.fetch_manifest
    monkeypatch.setattr(sdu.OciClient, 'fetch_manifest', leaky)
    code, err = world.run()
    assert code == 1 and 'unexpected error: ValueError' in err and '[REDACTED]' in err
    monkeypatch.setattr(sdu.OciClient, 'fetch_manifest', real)
    # The token endpoint answers 402 with the key echoed in the body: the body is never read into a message.
    world.front.answer('token', 402, times=None, body=f'{{"reason": "{KEY} {OCI_TOKEN}"}}'.encode())
    world.front.rotate()
    code, err = world.run()
    assert code == 1
    world.assert_no_secret(OCI_TOKEN, OCI_TOKEN_2)
    messages = json.dumps(world.status()) + (world.volume / '.state' / 'history.jsonl').read_text()
    assert OCI_TOKEN not in messages and KEY not in messages and basic not in messages


def test_switches_off_make_no_request_and_need_no_key(world):
    world.key_file.unlink()
    code, err = world.run(env={'UPDATE_OSV': '0', 'UPDATE_TRIVY': '0', 'UPDATE_MAVEN': '0'})
    assert code == 0, err
    assert world.server.paths() == []
    assert {entry['result'] for entry in world.status()['components'].values()} == {'disabled'}


@pytest.mark.parametrize('env, message', [
    ({'UPDATE_OSV': 'maybe'}, 'UPDATE_OSV is'),
    ({'KEEP_GENERATIONS': '1'}, 'KEEP_GENERATIONS is'),
    ({'MIN_GENERATION_AGE_HOURS': '1'}, 'MIN_GENERATION_AGE_HOURS is'),
    ({'OSV_ECOSYSTEMS': 'npm,../etc'}, 'OSV_ECOSYSTEMS names'),
    ({'FEED_URL': 'http://feed.example/v1/'}, 'FEED_URL must use https'),
    ({'FEED_URL': ''}, 'FEED_URL is not a usable https address'),
])
def test_a_setting_this_command_does_not_understand_refuses_the_run(world, env, message):
    world.publish(snapshot())
    code, err = world.run(env=env)
    assert code == 2 and message in err
    assert world.server.paths() == []


def test_a_placeholder_public_key_or_a_bad_key_file_refuses_the_run(world):
    world.publish(snapshot())
    world.pub.write_text('REPLACE_ME_FEED_PUBLIC_KEY_FILE_CONTENTS\n')
    code, err = world.run()
    assert code == 2 and 'does the ConfigMap still hold its placeholder' in err
    world.pub.write_text(world.signer.public_key_file())
    world.key_file.write_text('not a key!\n')
    code, err = world.run()
    assert code == 2 and 'does not hold a key in the form of a bearer token' in err
    assert 'not a key!' not in err
    assert world.server.paths() == []


def test_another_run_holding_the_lock_means_nothing_is_done(world):
    world.publish(snapshot())
    (world.volume / '.lock').mkdir()
    with open(world.volume / '.lock' / 'updater.lock', 'a+') as held:
        fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
        code, err = world.run()
    assert code == 0 and 'another run holds the lock' in err
    assert world.server.paths() == [] and not os.path.lexists(world.volume / 'osv')


def test_without_flock_the_lease_directory_is_the_lock(world, monkeypatch):
    world.publish(snapshot())

    def no_flock(*args):
        raise OSError(errno.ENOLCK, 'No locks available')
    monkeypatch.setattr(sdu.fcntl, 'flock', no_flock)
    code, err = world.run()
    assert code == 0, err
    assert 'taking the lease directory instead' in err
    assert not (world.volume / '.lock' / 'lease').exists()   # released at the end
    lease = world.volume / '.lock' / 'lease'
    lease.mkdir()
    (lease / 'heartbeat').touch()
    code, err = world.run()
    assert code == 0 and 'another run holds the lock' in err


# -- rollback -------------------------------------------------------------------------------------------------------------

def _two_generations(world):
    world.publish(snapshot(1))
    assert world.run()[0] == 0
    first = world.link().rsplit('/', 1)[1]
    world.publish(snapshot(2, maven=[rec('GHSA-ssss-ssss-ssss')]))
    assert world.run()[0] == 0
    return first, world.link().rsplit('/', 1)[1]


def test_rollback_restores_the_previous_generation_and_updates_wait_for_a_newer_package(world):
    first, second = _two_generations(world)
    world.env.pop('FEED_URL')                                 # the rollback Job has no ConfigMap and no key
    code, err = world.run('--rollback=osv', update=False, env={'FEED_URL': None})
    assert code == 0, err
    assert world.link() == f'gen/osv/{first}'
    entry = world.status()['components']['osv']
    assert entry['result'] == 'rolled_back' and entry['skip_through_sequence'] == 2
    assert world.history()[-1] == {**world.history()[-1], 'event': 'rollback', 'from': second, 'to': first}
    world.env['FEED_URL'] = world.server.url
    code, err = world.run()
    assert code == 0 and 'osv: held: sequence 2 is not above 2' in err
    assert world.link() == f'gen/osv/{first}'
    world.publish(snapshot(3, maven=[rec('GHSA-tttt-tttt-tttt')]))
    code, err = world.run()
    assert code == 0, err
    assert world.link().endswith('-3') and 'skip_through_sequence' not in world.status()['components']['osv']


def test_rollback_to_a_named_generation_and_the_refusals(world):
    first, second = _two_generations(world)
    assert world.run('--rollback=osv', f'--to={first}', update=False)[0] == 0
    assert world.run('--rollback=osv', f'--to={second}', update=False)[0] == 0
    assert world.link() == f'gen/osv/{second}'
    code, err = world.run('--rollback=osv', '--to=20200101T000000Z-9', update=False)
    assert code == 1 and 'has no generation 20200101T000000Z-9' in err
    unfinished = world.volume / 'gen' / 'osv' / '20200101T000000Z-8'
    unfinished.mkdir()
    code, err = world.run('--rollback=osv', f'--to={unfinished.name}', update=False)
    assert code == 1 and 'never finished' in err
    with open(world.volume / 'gen' / 'osv' / first / 'osv-scalibr' / 'npm' / 'all.zip', 'ab') as handle:
        handle.write(b'x')
    code, err = world.run('--rollback=osv', f'--to={first}', update=False)
    assert code == 1 and 'osv-scalibr/npm/all.zip changed' in err
    assert world.link() == f'gen/osv/{second}'
    with pytest.raises(SystemExit):
        world.run('--rollback=nope', update=False)


# -- retention --------------------------------------------------------------------------------------------------------------

def _fake_generation(volume, stamp):
    path = volume / 'gen' / 'osv' / f'{stamp:%Y%m%dT%H%M%SZ}-0'
    path.mkdir(parents=True)
    (path / 'file').write_text('x')
    return path.name


def test_retention_keeps_recent_and_recently_replaced_generations(world):
    world.publish(snapshot())
    assert world.run()[0] == 0
    now = sdu._now()
    volume, settings = sdu.Volume(world.volume), sdu.read_settings({})
    old = [_fake_generation(world.volume, now - timedelta(days=days)) for days in (10, 9, 8)]
    recent = _fake_generation(world.volume, now - timedelta(hours=1))
    plan = {generation: deletable for generation, _, deletable in sdu.retention_plan(volume, 'osv', settings, now)}
    assert plan == {old[0]: True, old[1]: True, old[2]: False, recent: False, world.live().name: False}
    code, err = world.run()
    assert code == 0, err
    assert old[0] not in world.generations() and old[1] not in world.generations() and old[2] in world.generations()
    world.assert_no_stage()


def test_retention_never_deletes_what_was_replaced_less_than_the_minimum_age_ago(world):
    world.publish(snapshot())
    assert world.run()[0] == 0
    now = sdu._now()
    volume, settings = sdu.Volume(world.volume), sdu.read_settings({})
    for hours in (120, 3, 2, 1):
        _fake_generation(world.volume, now - timedelta(hours=hours))
    newer = _fake_generation(world.volume, now + timedelta(hours=1))          # rolled back from: kept
    plan = sdu.retention_plan(volume, 'osv', settings, now)
    assert not any(deletable for _, _, deletable in plan)
    assert (newer, False, False) in plan


# -- Dependency-Check (the stand-in builds the database) ---------------------------------------------------------------------


# -- the licence key ------------------------------------------------------------------------------------------------------

def test_the_licence_key_is_in_no_output_and_no_file(world, monkeypatch):
    base = snapshot()
    world.publish(base)
    assert world.run()[0] == 0
    world.publish(delta(base))
    world.server.answer('latest/manifest.json', 503)
    assert world.run()[0] == 0
    trivy_package(world, sequence=7, as_of=f'{datetime.now(timezone.utc) - timedelta(hours=2):%Y-%m-%dT%H:%M:%S}.500000Z')
    assert world.run()[0] == 0
    assert world.run('--rollback=osv', update=False)[0] == 0
    # An error nobody wrote, whose text carries the key, is scrubbed on its way to the log and to status.json.
    real = sdu.FeedClient.fetch_small

    def leaky(self, path, limit):
        raise ValueError(f'request failed with Authorization: Bearer {KEY}')
    monkeypatch.setattr(sdu.FeedClient, 'fetch_small', leaky)
    code, err = world.run()
    assert code == 1 and 'unexpected error: ValueError' in err
    monkeypatch.setattr(sdu.FeedClient, 'fetch_small', real)
    assert any('[REDACTED]' in entry['message'] for entry in world.status()['components'].values())
    world.assert_no_secret()


def test_scrub_masks_the_key_its_basic_form_and_a_login_in_a_url():
    sdu.remember_secret('k8s1-secret-key-value')
    text = sdu.scrub('Bearer k8s1-secret-key-value / ' + base64.b64encode(b'licence:k8s1-secret-key-value').decode()
                     + ' via http://user:pass@proxy:3128')
    assert 'k8s1-secret-key-value' not in text and 'pass@' not in text and text.count('[REDACTED]') == 3


# -- the image, the dispatcher, depcheck-update ---------------------------------------------------------------------------


def test_the_dockerfile_installs_the_updater_and_its_modules():
    dockerfile = (RUNNER_DIR / 'Dockerfile').read_text()
    assert 'COPY scanner_data_update.py /opt/scan-runner/scanner_data_update.py' in dockerfile
    assert 'COPY vendor/ /opt/scan-runner/vendor/' in dockerfile
    assert "from scripts.intel_feed import export_scanner_db, sign" in dockerfile
    assert os.path.realpath(sdu.EXPORT_SCRIPT) == os.path.realpath(
        RUNNER_DIR / 'vendor' / 'scripts' / 'intel_feed' / 'export_scanner_db.py')
    assert 'cryptography==' in (RUNNER_DIR / 'semgrep-requirements.txt').read_text()


def test_runner_dispatches_scanner_data_update(tmp_path, monkeypatch):
    volume = tmp_path / 'db'
    volume.mkdir()
    for name in SETTING_VARIABLES:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv('UPDATE_OSV', '0')
    monkeypatch.setenv('UPDATE_TRIVY', '0')
    monkeypatch.setattr(sys, 'argv', ['runner.py', 'scanner-data-update', f'--volume={volume}'])
    assert runner.main() == 0
    assert (volume / '.state' / 'status.json').is_file()
    monkeypatch.setattr(sys, 'argv', ['runner.py', 'no-such-command'])
    with pytest.raises(SystemExit, match='scanner-data-update'):
        runner.main()


def test_depcheck_update_refuses_to_build_through_a_generation_link(tmp_path):
    generation = tmp_path / 'gen' / 'depcheck' / '20261016T054700Z-1'
    (generation / 'feed').mkdir(parents=True)
    os.symlink('gen/depcheck/20261016T054700Z-1', tmp_path / 'depcheck')
    with pytest.raises(runner.DepcheckRefused, match='generation link that scanner-data-update manages'):
        runner.depcheck_check_volume(str(tmp_path))


# -- the feed client's own HTTP rules (README section 3.4: three attempts, Retry-After, no request after a 401/402 or the
# run's deadline). Driven straight through FeedClient against the local feed service; `world.waits` records the sleeps. ----

def _client(world, *, run_seconds=3600, clock=None):
    return sdu.FeedClient(world.server.url, KEY, run_seconds=run_seconds, clock=clock)


def _http_date(seconds_ahead):
    return format_datetime(datetime.now(timezone.utc) + timedelta(seconds=seconds_ahead), usegmt=True)


def test_retry_after_is_read_as_seconds_or_as_an_http_date_and_anything_else_is_ignored():
    assert sdu._retry_after({'Retry-After': '45'}) == 45.0
    assert sdu._retry_after({'Retry-After': ' 7 '}) == 7.0
    assert sdu._retry_after({'Retry-After': '0'}) == 0.0
    ahead = sdu._retry_after({'Retry-After': _http_date(90)})
    assert 80 < ahead <= 90
    assert sdu._retry_after({'Retry-After': 'Wed, 21 Oct 2015 07:28:00 GMT'}) == 0.0      # a date in the past: no wait
    for garbage in ('soon', '-5', '1.5', '12 seconds', 'Wed, 99 Foo 2015 99:99:99 GMT', '', '   '):
        assert sdu._retry_after({'Retry-After': garbage}) is None, garbage
    assert sdu._retry_after({}) is None
    assert sdu._retry_after(None) is None


def test_a_retry_after_in_seconds_sets_the_wait_when_it_is_longer_than_the_backoff(world):
    world.server.put('latest/manifest.json', b'{}')
    world.server.answer('latest/manifest.json', 503, headers={'Retry-After': '45'})
    assert _client(world).fetch_small('latest/manifest.json', 1024) == b'{}'
    assert world.waits == [45.0]
    assert world.server.paths() == ['latest/manifest.json'] * 2


def test_a_retry_after_shorter_than_the_backoff_does_not_shorten_it(world):
    world.server.put('latest/manifest.json', b'{}')
    world.server.answer('latest/manifest.json', 503, headers={'Retry-After': '1'})
    assert _client(world).fetch_small('latest/manifest.json', 1024) == b'{}'
    assert world.waits == [sdu.BACKOFF[0]]


def test_a_retry_after_http_date_sets_the_wait_and_one_in_the_past_falls_back_to_the_backoff(world):
    world.server.put('latest/manifest.json', b'{}')
    world.server.answer('latest/manifest.json', 503, headers={'Retry-After': _http_date(90)})
    assert _client(world).fetch_small('latest/manifest.json', 1024) == b'{}'
    assert len(world.waits) == 1 and 80 < world.waits[0] <= 90
    world.waits.clear()
    world.server.answer('latest/manifest.json', 503, headers={'Retry-After': 'Wed, 21 Oct 2015 07:28:00 GMT'})
    assert _client(world).fetch_small('latest/manifest.json', 1024) == b'{}'
    assert world.waits == [sdu.BACKOFF[0]]


def test_a_garbage_retry_after_is_ignored_and_the_backoff_applies(world):
    world.server.put('latest/manifest.json', b'{}')
    world.server.answer('latest/manifest.json', 503, headers={'Retry-After': 'soon'})
    assert _client(world).fetch_small('latest/manifest.json', 1024) == b'{}'
    assert world.waits == [sdu.BACKOFF[0]]


def test_a_retry_after_over_the_cap_gives_up_at_once_without_sleeping_or_asking_again(world):
    world.server.answer('latest/manifest.json', 503, times=None,
                        headers={'Retry-After': str(sdu.RETRY_AFTER_MAX + 1)})
    with pytest.raises(sdu.FeedError, match=r'GET latest/manifest.json: HTTP 503'):
        _client(world).fetch_small('latest/manifest.json', 1024)
    assert world.waits == []
    assert world.server.paths() == ['latest/manifest.json']           # one request, no second attempt


def test_a_retry_after_at_the_cap_is_still_honoured(world):
    world.server.put('latest/manifest.json', b'{}')
    world.server.answer('latest/manifest.json', 429, headers={'Retry-After': str(sdu.RETRY_AFTER_MAX)})
    assert _client(world).fetch_small('latest/manifest.json', 1024) == b'{}'
    assert world.waits == [float(sdu.RETRY_AFTER_MAX)]


@pytest.mark.parametrize('status', [408, 429, 500, 503])
def test_a_transient_status_is_tried_again_and_then_succeeds(world, status):
    world.server.put('latest/manifest.json', b'{}')
    world.server.answer('latest/manifest.json', status)
    assert _client(world).fetch_small('latest/manifest.json', 1024) == b'{}'
    assert world.waits == [sdu.BACKOFF[0]]
    assert world.server.paths() == ['latest/manifest.json'] * 2


@pytest.mark.parametrize('status', [408, 429, 503])
def test_a_transient_status_that_stays_makes_exactly_three_attempts(world, status):
    world.server.answer('latest/manifest.json', status, times=None)
    with pytest.raises(sdu.FeedError, match=f'GET latest/manifest.json: HTTP {status}'):
        _client(world).fetch_small('latest/manifest.json', 1024)
    assert sdu.ATTEMPTS == 3
    assert world.server.paths() == ['latest/manifest.json'] * sdu.ATTEMPTS
    assert world.waits == list(sdu.BACKOFF)


def test_a_backoff_that_would_pass_the_run_deadline_is_not_slept_and_not_followed_by_a_request(world):
    now = [1000.0]
    world.server.answer('latest/manifest.json', 503, times=None)
    client = _client(world, run_seconds=sdu.BACKOFF[0] - 1, clock=lambda: now[0])
    with pytest.raises(sdu.FeedError, match='HTTP 503'):
        client.fetch_small('latest/manifest.json', 1024)
    assert world.waits == [] and world.server.paths() == ['latest/manifest.json']


def test_no_request_is_made_once_the_run_deadline_has_passed(world):
    now = [1000.0]
    client = _client(world, run_seconds=60, clock=lambda: now[0])
    world.server.put('latest/manifest.json', b'{}')
    assert client.fetch_small('latest/manifest.json', 1024) == b'{}'
    now[0] += 61
    with pytest.raises(sdu.FeedError, match='was not made: the run is past FETCH_DEADLINE_MINUTES'):
        client.fetch_small('latest/manifest.json', 1024)
    assert world.server.paths() == ['latest/manifest.json'] and client.requests == 1


@pytest.mark.parametrize('status, text', [(404, 'not found (HTTP 404)'), (410, 'not found (HTTP 410)')])
def test_a_404_or_410_is_a_not_found_that_is_not_retried(world, status, text):
    if status == 410:
        world.server.answer('latest/manifest.json', 410, times=None)
    with pytest.raises(sdu.FeedError, match=re.escape(f'GET latest/manifest.json: {text}')):
        _client(world).fetch_small('latest/manifest.json', 1024)         # an unpublished path is the server's own 404
    assert world.waits == [] and world.server.paths() == ['latest/manifest.json']


def test_any_other_client_error_is_named_by_its_status_and_not_retried(world):
    world.server.answer('latest/manifest.json', 403, times=None)
    with pytest.raises(sdu.FeedError, match=r'GET latest/manifest.json: HTTP 403$'):
        _client(world).fetch_small('latest/manifest.json', 1024)
    assert world.waits == [] and world.server.paths() == ['latest/manifest.json']


@pytest.mark.parametrize('status', [201, 204, 206])
def test_a_success_status_the_feed_never_sends_is_refused_and_not_retried(world, status):
    world.server.answer('latest/manifest.json', status, times=None)
    with pytest.raises(sdu.FeedError,
                       match=f'the feed service answered HTTP {status}, which it never sends here'):
        _client(world).fetch_small('latest/manifest.json', 1024)         # 206 without a Range request is one of them
    assert world.waits == [] and world.server.paths() == ['latest/manifest.json']


@pytest.mark.parametrize('licence_inactive, text', [(False, 'did not accept the licence key (HTTP 401)'),
                                                    (True, 'licence is not active (HTTP 402)')])
def test_after_a_401_or_402_no_further_request_is_made_by_the_client(world, licence_inactive, text):
    client = _client(world)
    if licence_inactive:
        world.server.licence_inactive()
    else:
        client = sdu.FeedClient(world.server.url, 'wrong-key-0123456789', run_seconds=3600)
    with pytest.raises(sdu.FeedError, match=re.escape(text)):
        client.fetch_small('latest/manifest.json', 1024)
    assert client.stopped is not None and world.server.paths() == ['latest/manifest.json']
    for path in ('latest/manifest.json.minisig', 'licence', 'blobs/sha256/' + '0' * 64):
        with pytest.raises(sdu.FeedError, match='was not made'):
            client.fetch_small(path, 1024)
    assert world.server.paths() == ['latest/manifest.json'] and client.requests == 1 and world.waits == []


def test_a_402_stops_every_request_of_the_run(world):
    world.publish(snapshot())
    world.server.licence_inactive()
    code, err = world.run()
    assert code == 1
    assert world.server.paths() == ['latest/manifest.json']             # not the signature, not a retry
    assert 'the feed service says the licence is not active (HTTP 402)' in err
    assert world.waits == [] and world.blob_requests() == []
    world.assert_no_secret()


def test_a_manifest_over_its_limit_by_content_length_is_refused_without_a_retry(world):
    world.server.put('latest/manifest.json', b'x' * (sdu.MAX_MANIFEST_BYTES + 1))
    with pytest.raises(sdu.FeedError, match=f'GET latest/manifest.json: larger than {sdu.MAX_MANIFEST_BYTES} bytes'):
        _client(world).fetch_small('latest/manifest.json', sdu.MAX_MANIFEST_BYTES)
    assert world.waits == [] and world.server.paths() == ['latest/manifest.json']


def test_a_chunked_manifest_with_no_content_length_is_cut_off_at_its_limit(world):
    world.server.put('latest/manifest.json', b'x' * (sdu.MAX_MANIFEST_BYTES + 1))
    world.server.rule('latest/manifest.json', times=None, chunked=True)
    with pytest.raises(sdu.FeedError, match=f'GET latest/manifest.json: larger than {sdu.MAX_MANIFEST_BYTES} bytes'):
        _client(world).fetch_small('latest/manifest.json', sdu.MAX_MANIFEST_BYTES)
    assert world.waits == [] and world.server.paths() == ['latest/manifest.json']


def test_a_manifest_of_exactly_its_limit_is_read_with_or_without_a_content_length(world):
    body = b'x' * sdu.MAX_MANIFEST_BYTES
    world.server.put('latest/manifest.json', body)
    assert _client(world).fetch_small('latest/manifest.json', sdu.MAX_MANIFEST_BYTES) == body
    world.server.rule('latest/manifest.json', times=1, chunked=True)
    assert _client(world).fetch_small('latest/manifest.json', sdu.MAX_MANIFEST_BYTES) == body
    assert world.waits == []


def test_an_oversized_manifest_fails_the_run_before_its_signature_or_any_blob(world):
    world.server.put('latest/manifest.json', b'x' * (sdu.MAX_MANIFEST_BYTES + 1))
    code, err = world.run()
    assert code == 1
    assert f'larger than {sdu.MAX_MANIFEST_BYTES} bytes' in err
    assert world.server.paths() == ['latest/manifest.json']
    assert world.waits == [] and not os.path.lexists(world.volume / 'osv') and world.generations() == []
    world.assert_no_stage()


# -- RUNNER-01 part 2.4: `--every`, the Grype link, and the refusal without keys ---------------------------------------------

@pytest.mark.parametrize('text, seconds', [('60', 60), ('60s', 60), ('1m', 60), ('90m', 5400), ('6h', 21600),
                                           ('1d', 86400), ('7d', 604800), ('168h', 604800), ('6H', 21600)])
def test_every_takes_a_whole_number_and_a_unit_from_a_minute_to_a_week(text, seconds):
    assert sdu.parse_args(['--volume=/db', f'--every={text}']).every == seconds


@pytest.mark.parametrize('text', ['', '0', '59', '59s', '8d', '169h', '1.5h', '-1h', '6 h', '6w', 'h', '6hh', '1e3',
                                  '1000000d', 'x' * 400])
def test_every_refuses_what_is_not_an_interval_from_a_minute_to_a_week(text, capsys):
    with pytest.raises(SystemExit) as stopped:
        sdu.parse_args(['--volume=/db', f'--every={text}'])
    assert stopped.value.code == 2
    assert 'is not an interval' in capsys.readouterr().err


def test_every_is_for_an_update_not_a_rollback(capsys):
    with pytest.raises(SystemExit) as stopped:
        sdu.parse_args(['--volume=/db', '--every=6h', '--rollback=osv'])
    assert stopped.value.code == 2
    assert '--every is for an update' in capsys.readouterr().err
    assert sdu.parse_args(['--volume=/db']).every is None


def _stopping_after(monkeypatch, stop, codes):
    """`run_once` answers `codes` in turn and sets `stop` once they are used up (no real update, no real waiting)."""
    runs = []
    answers = iter(codes)

    def fake(args):
        runs.append(args)
        code = next(answers)
        if not codes[len(runs):]:
            stop.set()
        return code

    monkeypatch.setattr(sdu, 'run_once', fake)
    return runs


def test_every_runs_again_after_a_failure_and_ends_when_it_is_told_to(monkeypatch):
    import threading
    stop = threading.Event()
    waited = []
    real_wait = stop.wait
    stop.wait = lambda seconds: waited.append(seconds) or real_wait(0)       # never longer than a poll
    runs = _stopping_after(monkeypatch, stop, [sdu.EXIT_OK, sdu.EXIT_FAILED, sdu.EXIT_OK])
    args = sdu.parse_args(['--volume=/db', '--every=2h'])
    assert sdu.run_every(args, stop=stop, install_handlers=False) == sdu.EXIT_OK
    assert len(runs) == 3 and waited == [7200, 7200]                          # the last run ended it: no wait after it


def test_every_ends_at_once_on_a_refused_invocation(monkeypatch):
    import threading
    stop = threading.Event()
    runs = _stopping_after(monkeypatch, stop, [sdu.EXIT_REFUSED, sdu.EXIT_OK])
    args = sdu.parse_args(['--volume=/db', '--every=1h'])
    assert sdu.run_every(args, stop=stop, install_handlers=False) == sdu.EXIT_REFUSED
    assert len(runs) == 1 and not stop.is_set()


def test_every_that_is_already_stopped_runs_nothing(monkeypatch):
    import threading
    stop = threading.Event()
    stop.set()
    runs = _stopping_after(monkeypatch, stop, [sdu.EXIT_OK])
    assert sdu.run_every(sdu.parse_args(['--volume=/db', '--every=1h']), stop=stop,
                         install_handlers=False) == sdu.EXIT_OK
    assert runs == []


def test_main_without_every_runs_once_and_with_it_loops(monkeypatch):
    calls = []
    monkeypatch.setattr(sdu, 'run_once', lambda args: calls.append('once') or sdu.EXIT_OK)
    monkeypatch.setattr(sdu, 'run_every', lambda args, **kwargs: calls.append(('every', args.every)) or sdu.EXIT_OK)
    assert sdu.main(['--volume=/db']) == sdu.EXIT_OK
    assert sdu.main(['--volume=/db', '--every=30m']) == sdu.EXIT_OK
    assert calls == ['once', ('every', 1800)]


def test_every_with_no_keys_is_refused_with_the_existing_sentence_and_the_loop_does_not_start(world):
    """The Compose file passes `--licence-key-file=` and `--feed-public-key=` empty when its variables are unset."""
    code, err = world.run('--every=1h', update=False)
    assert code == 2
    assert '--licence-key-file and --feed-public-key are required while a feed step is on' in err
    code, err = world.run('--every=1h', '--licence-key-file=', '--feed-public-key=', update=False)
    assert code == 2
    assert '--licence-key-file and --feed-public-key are required while a feed step is on' in err
    assert world.server.paths() == []


def test_the_grype_link_is_the_runners_own_and_an_update_never_touches_it(world):
    """The runner's refresher (`datacache.py`) makes `grype` in the updater's layout; the updater's loops go by
    COMPONENTS, which does not name it."""
    assert sdu.LINKS['grype'] == 'grype' and 'grype' not in sdu.COMPONENTS
    world.publish(snapshot())
    volume = sdu.Volume(str(world.volume))
    volume.check()
    stage = world.volume / '.stage' / 'seed'
    stage.mkdir(parents=True)
    (stage / 'grype').mkdir()
    (stage / 'grype' / 'vulnerability.db').write_text('grype')
    generation = volume.promote('grype', str(stage / 'grype'), 'seed', {'tool': 'grype'})
    volume.swap('grype', generation, 'seed')
    before = (os.readlink(world.volume / 'grype'), sorted(os.listdir(world.volume / 'gen' / 'grype')))
    code, err = world.run()
    assert code == 0, err
    assert (os.readlink(world.volume / 'grype'), sorted(os.listdir(world.volume / 'gen' / 'grype'))) == before
    assert world.generations('osv')
