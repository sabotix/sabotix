"""ADV-15 step (b): the content index package fills the local index, so the check answers without internet.

Checked here:
- the package's version lists and path lists are loaded; its snapshot names the source (`feed:<snapshot>`);
- with the package alone and every download refused, the ADV-13 research pairs give the research's outcome and the
  same compared version, and the evidence names the package as the source of all three lists;
- a stored `ok` index is kept (unchanged, or a conflict when the package differs); a failed read is replaced;
- a stored version list comes before a registry even when downloads are allowed;
- malformed lines are skipped and counted; a file that is not a package is refused before anything is written;
- the Advisory tab loads it (admin, audited) and shows the index; migration 180 runs again safely.
"""
import glob
import gzip
import io
import json
import os
import zipfile
from unittest import mock

from tests.test_adv_13_content_check import EXAMPLES, FIXTURES, _DbCase, _paths, _versions, acs


def _refuse(*_args, **_kwargs):
    raise AssertionError('downloaded without an allowed route')


def _gz_lines(records):
    return gzip.compress(''.join(json.dumps(r) + '\n' for r in records).encode())


def _fixture_records():
    """(versions records, paths records) per ecosystem, from the ADV-13 fixture files."""
    versions, paths = {}, {}
    for path in sorted(glob.glob(os.path.join(FIXTURES, '*.versions.json'))):
        ecosystem, rest = os.path.basename(path)[:-len('.versions.json')].split('__', 1)
        package = rest.replace('__', ':') if ecosystem == 'maven' else rest
        versions.setdefault(ecosystem, []).append({'package': package, 'versions': json.load(open(path)),
                                                   'as_of': '2026-09-29T00:00:00Z'})
    for path in sorted(glob.glob(os.path.join(FIXTURES, '*.paths.gz'))):
        parts = os.path.basename(path)[:-len('.paths.gz')].split('__')
        ecosystem, version = parts[0], parts[-1]
        package = ':'.join(parts[1:-1]) if ecosystem == 'maven' else parts[1]
        text = gzip.decompress(open(path, 'rb').read()).decode()
        record = {'package': package, 'version': version, 'paths': text.split('\n') if text else []}
        if ecosystem == 'maven' and not record['paths']:
            # ADV-16 round three: the research read these jars whole (metadata only), which a builder says so.
            record['resources'] = False
        paths.setdefault(ecosystem, []).append(record)
    return versions, paths


def _package(versions=None, paths=None, *, snapshot='2026-09-30', extra=None):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, 'w') as archive:
        if snapshot:
            archive.writestr('content-index/manifest.json', json.dumps({'snapshot': snapshot}))
        for ecosystem, records in (versions or {}).items():
            archive.writestr(f'content-index/versions/{ecosystem}.jsonl.gz', _gz_lines(records))
        for ecosystem, records in (paths or {}).items():
            archive.writestr(f'content-index/paths/{ecosystem}.jsonl.gz', _gz_lines(records))
        for name, data in (extra or {}).items():
            archive.writestr(name, data)
    buffer.seek(0)
    return buffer


class _PackageCase(_DbCase):

    def setUp(self):
        super().setUp()
        from models.native import NativeArtifactContentIndex, NativePackageVersions
        self.db.session.query(NativeArtifactContentIndex).delete()
        self.db.session.query(NativePackageVersions).delete()
        self.db.session.commit()

    def _load(self, package, **kwargs):
        from services.content_index_package_service import ingest_content_index
        return ingest_content_index(self.db.session, package, **kwargs)

    def _local(self):
        return acs.ContentContext(session=self.db.session, catalog=None)


class LoadTestCase(_PackageCase):

    def test_the_package_fills_the_index_and_names_its_snapshot(self):
        from models.native import NativeArtifactContentIndex, NativePackageVersions
        versions, paths = _fixture_records()
        stats = self._load(_package(versions, paths))
        expected_paths = sum(len(v) for v in paths.values())
        self.assertEqual((stats['versions'], stats['paths_added'], stats['rejected']),
                         (sum(len(v) for v in versions.values()), expected_paths, 0))
        self.assertEqual(stats['source'], 'feed:2026-09-30')
        row = (self.db.session.query(NativeArtifactContentIndex)
               .filter_by(artifact='org.apache.tomcat:tomcat-catalina', version='10.1.16').one())
        self.assertEqual((row.status, row.source), ('ok', 'feed:2026-09-30'))
        self.assertEqual(acs.unpack_paths(row.paths_gz), _paths('maven', 'org.apache.tomcat:tomcat-catalina', '10.1.16'))
        listed = (self.db.session.query(NativePackageVersions)
                  .filter_by(ecosystem='pypi', package='litellm').one())
        self.assertEqual(listed.versions, _versions('pypi', 'litellm'))

    def test_without_a_manifest_the_file_name_is_the_snapshot(self):
        stats = self._load(_package({'maven': [{'package': 'g:a', 'versions': ['1.0']}]}, snapshot=None),
                           filename='content-index-2026-10-01.zip')
        self.assertEqual(stats['source'], 'feed:content-index-2026-10-01')


class OfflineCheckTestCase(_PackageCase):

    def test_the_research_pairs_give_their_outcome_from_the_package_alone(self):
        versions, paths = _fixture_records()
        self._load(_package(versions, paths))
        with mock.patch.dict(acs._FETCHERS, {e: _refuse for e in acs.SUPPORTED_ECOSYSTEMS}), \
                mock.patch.dict(acs._VERSION_LISTERS, {e: _refuse for e in acs.SUPPORTED_ECOSYSTEMS}):
            for ex in EXAMPLES:
                with self.subTest(finding=ex['finding_package'], advisory=ex['advisory_package']):
                    evidence = acs.check_pair(self._local(), ex['ecosystem'], ex['finding_package'],
                                              ex['finding_version'], ex['advisory_package'],
                                              ex['vulnerable_version_ranges'])
                    if ex['expected_outcome'] == acs.NO_CODE:
                        self.assertEqual(evidence['outcome'], acs.NO_CODE)
                        continue
                    if _versions(ex['ecosystem'], ex['advisory_package']) is None:
                        # The fixtures carry no version list for this advisory package: nothing local answers.
                        self.assertEqual((evidence['outcome'], evidence.get('reason')), (acs.UNAVAILABLE, 'no_index'))
                        continue
                    self.assertEqual(evidence['outcome'], ex['expected_outcome'])
                    self.assertEqual(evidence['advisory_version'], ex['advisory_version_chosen'])
                    self.assertEqual({evidence['finding_source'], evidence['advisory_source'],
                                      evidence['versions_source']}, {'feed:2026-09-30'})

    def test_a_finding_closes_on_the_package_alone(self):
        versions, paths = _fixture_records()
        self._load(_package(versions, paths))
        finding = self._finding('io.netty', 'netty-codec-mqtt', '4.1.132.Final', cve='CVE-2026-45674')
        self._verdict(finding, [('io.netty:netty-resolver-dns', '< 4.1.135.Final')], verdict='mismatch')
        with mock.patch.dict(acs._FETCHERS, {'maven': _refuse}), mock.patch.dict(acs._VERSION_LISTERS,
                                                                                {'maven': _refuse}):
            acs.record_content_results(self.db.session, [finding.id], ctx=self._local())
        from models.native import NativeFindingAdvisoryVerdict
        self.assertEqual(self.db.session.get(NativeFindingAdvisoryVerdict, finding.id).content_result, acs.ABSENT)

    def test_a_stored_version_list_comes_before_a_registry(self):
        self._load(_package({'maven': [{'package': 'org.example:lib', 'versions': ['1.0', '1.1']}]}))
        ctx = acs.ContentContext(session=self.db.session, catalog=None, allow_public=True)
        with mock.patch.dict(acs._VERSION_LISTERS, {'maven': _refuse}):
            self.assertEqual(acs.available_versions(ctx, 'maven', 'org.example:lib'), ['1.0', '1.1'])
        self.assertEqual(ctx.sources[('maven', 'org.example:lib')], 'feed:2026-09-30')


class StoredRowsTestCase(_PackageCase):

    def _row(self, status, paths=None, source='public'):
        from models.native import NativeArtifactContentIndex
        row = NativeArtifactContentIndex(ecosystem='maven', artifact='org.example:lib', version='1.0', status=status,
                                         source=source, fetched_at=acs._now(),
                                         paths_gz=acs.pack_paths(paths) if paths is not None else None,
                                         entry_count=len(paths) if paths is not None else None)
        self.db.session.add(row)
        self.db.session.commit()
        return row

    def _line(self, paths, sha256=None):
        record = {'package': 'org.example:lib', 'version': '1.0', 'paths': paths}
        if sha256:
            record['sha256'] = sha256
        return _package(paths={'maven': [record]})

    def test_a_failed_read_is_replaced(self):
        row = self._row('not_found')
        stats = self._load(self._line(['a/B.class']))
        self.db.session.refresh(row)
        self.assertEqual((stats['paths_replaced'], row.status, row.source), (1, 'ok', 'feed:2026-09-30'))

    def test_an_identical_ok_row_is_kept_and_gets_the_digest(self):
        row = self._row('ok', {'a/B.class'})
        stats = self._load(self._line(['a/B.class'], sha256='a' * 64))
        self.db.session.refresh(row)
        self.assertEqual((stats['paths_unchanged'], row.source, row.sha256), (1, 'public', 'a' * 64))

    def test_a_different_ok_row_is_a_conflict_and_stays(self):
        row = self._row('ok', {'a/B.class'})
        stats = self._load(self._line(['a/C.class']))
        self.db.session.refresh(row)
        self.assertEqual(stats['paths_conflict'], 1)
        self.assertEqual((acs.unpack_paths(row.paths_gz), row.source), ({'a/B.class'}, 'public'))


class MalformedTestCase(_PackageCase):

    def test_bad_lines_are_skipped_and_counted(self):
        from models.native import NativeArtifactContentIndex
        lines = b'\n'.join([b'not json', b'[1]', json.dumps({'package': 'no-colon', 'version': '1', 'paths': []}).encode(),
                            json.dumps({'package': 'g:a', 'version': '1', 'paths': 'x'}).encode(),
                            json.dumps({'package': 'g:a', 'version': '1', 'paths': ['x'], 'sha256': 'zz'}).encode(),
                            json.dumps({'package': 'g:a', 'version': '1', 'paths': ['x']}).encode()]) + b'\n'
        stats = self._load(_package(extra={'content-index/paths/maven.jsonl': lines}))
        self.assertEqual((stats['rejected'], stats['paths_added']), (5, 1))
        self.assertEqual(len(stats['rejections']), 5)
        self.assertEqual(self.db.session.query(NativeArtifactContentIndex).count(), 1)

    def test_a_file_that_is_not_a_package_is_refused(self):
        from utils.errors import AdminInputError
        with self.assertRaises(AdminInputError):
            self._load(io.BytesIO(b'not a zip'))
        with self.assertRaises(AdminInputError):
            self._load(_package(snapshot='x'))                       # no versions or paths members

    def test_a_member_too_large_unpacked_is_refused_before_anything_is_written(self):
        from models.native import NativePackageVersions
        from services import content_index_package_service as svc
        from utils.errors import AdminInputError
        with mock.patch.object(svc, 'MAX_MEMBER_BYTES', 10), self.assertRaises(AdminInputError):
            self._load(_package({'maven': [{'package': 'g:a', 'versions': ['1.0', '2.0']}]}))
        self.assertEqual(self.db.session.query(NativePackageVersions).count(), 0)


class PageTestCase(_PackageCase):

    def _client(self, role):
        from models import User
        uid = f'adv15-{role}'
        if self.db.session.get(User, uid) is None:
            user = User(id=uid, name=uid, email=f'{uid}@example.com')
            user.role = role
            self.db.session.add(user)
            self.db.session.commit()
        self.app.config['WTF_CSRF_ENABLED'] = False
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = uid
            sess['_fresh'] = True
        return client

    def test_an_admin_loads_it_and_the_tab_shows_the_index(self):
        from models import AuditLog
        response = self._client('admin').post(
            '/config/advisory/content-index', content_type='multipart/form-data',
            data={'content_index_file': (_package({'maven': [{'package': 'g:a', 'versions': ['1.0']}]}),
                                         'content-index.zip')})
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.headers['Location'].endswith('/config/settings/advisory#content-index'))
        self.assertTrue(self.db.session.query(AuditLog).filter_by(action='advisory_content_index_upload').count())
        html = self._client('admin').get('/config/settings/advisory').get_data(as_text=True)
        self.assertIn('data-content-index-counts', html)
        self.assertIn('data-content-index-last', html)

    def test_a_developer_cannot_load_it(self):
        from models.native import NativePackageVersions
        response = self._client('user').post(
            '/config/advisory/content-index', content_type='multipart/form-data',
            data={'content_index_file': (_package({'maven': [{'package': 'g:a', 'versions': ['1.0']}]}),
                                         'content-index.zip')})
        self.assertNotEqual(response.status_code, 200)
        self.assertEqual(self.db.session.query(NativePackageVersions).count(), 0)


class Migration180TestCase(_PackageCase):

    def test_it_runs_again_safely(self):
        from services.migration_service import _migrate_180_create_package_versions
        _migrate_180_create_package_versions(self.app)
        _migrate_180_create_package_versions(self.app)
