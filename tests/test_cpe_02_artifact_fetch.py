"""CPE-02 part 5 — reading releases into `n_artifact_release_digest` through the content check's routing.

Plan: internal plan CPE-02, §2 (3), K6 = a and Parça 5. No network: `http_get` and the
version listers of `advisory_content_service` are replaced by a fake registry that answers by URL suffix; the
artifacts are built in memory (`tests/test_cpe_02_artifact_digest.py`).
"""
import hashlib
import json
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services import advisory_content_service as acs  # noqa: E402
from services import cpe_artifact_service as cas  # noqa: E402
from services.integrations import netcheck  # noqa: E402
from tests import pg_support  # noqa: E402
from tests.test_cpe_02_artifact_digest import jar, module, pom, wheel  # noqa: E402

PKG = 'org.example:lib'
FOLDER = 'org/example/lib/1.0/lib-1.0'


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def registry(routes):
    """An `http_get` stand-in: the first route whose key ends the URL answers; anything else is 404."""
    calls = []

    def get(url, *, target=None, max_bytes, accept=None):
        calls.append({'url': url, 'target': target})
        for suffix, answer in routes.items():
            if url.endswith(suffix):
                return answer
        return 'not_found', None
    get.calls = calls
    return get


class _Catalog:
    """A registry catalog with one profile for every package of one ecosystem."""

    def __init__(self, ecosystem, base_url):
        from services.package_registry_service import RegistryTarget
        self.ecosystem = ecosystem
        self.target = RegistryTarget(profile_id=1, name='mirror', ecosystem=ecosystem, protocol=ecosystem,
                                     base_url=base_url, headers={}, auth=None, verify_tls=True, timeout=10)

    def resolve(self, ecosystem, package):
        return [self.target] if ecosystem == self.ecosystem else []


class _FetchCase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        os.environ['DISABLE_SCHEDULER'] = '1'
        pg_support.reset_schema()
        from app import create_app
        from services.migration_service import run_migrations
        cls.app = create_app()
        cls.app.config['TESTING'] = True
        with cls.app.app_context():
            run_migrations(cls.app)

    def setUp(self):
        # Every name resolves to a public address, so no test depends on DNS.
        resolver = mock.patch.object(netcheck.socket, 'getaddrinfo',
                                     return_value=[(2, 1, 6, '', ('93.184.216.34', 443))])
        resolver.start()
        self.addCleanup(resolver.stop)
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.addCleanup(self.ctx.pop)
        from models import db
        from models.native import NativeArtifactReleaseDigest, NativePackageVersions
        self.db = db
        self.addCleanup(db.session.remove)
        db.session.query(NativeArtifactReleaseDigest).delete()
        db.session.query(NativePackageVersions).delete()
        db.session.commit()

    def store(self, *, public=True, catalog=None, fetch=True, now=None, **kwargs):
        ctx = acs.ContentContext(session=self.db.session, catalog=catalog, allow_public=public)
        return cas.ReleaseStore(self.db.session, ctx, fetch=fetch, now=now, **kwargs)

    def rows(self):
        from models.native import NativeArtifactReleaseDigest
        self.db.session.expire_all()
        return {(r.ecosystem, r.artifact, r.version): r for r in self.db.session.query(NativeArtifactReleaseDigest)}


class MavenTestCase(_FetchCase):

    def _routes(self):
        return {f'{FOLDER}.jar': ('ok', jar('1.0')), f'{FOLDER}.pom': ('ok', pom('1.0')),
                f'{FOLDER}.module': ('ok', module())}

    def test_a_release_is_read_once_and_kept_for_good(self):
        get = registry(self._routes())
        with mock.patch.object(acs, 'http_get', get):
            view = self.store().digest('maven', PKG, '1.0')
            self.db.session.commit()
            self.assertEqual([c['url'].rsplit('/', 1)[-1] for c in get.calls],
                             ['lib-1.0.jar', 'lib-1.0.pom', 'lib-1.0.module'])
            self.assertTrue(get.calls[0]['url'].startswith(acs.PUBLIC_MAVEN))
            later = self.store(now=_now() + timedelta(days=400)).digest('maven', PKG, '1.0')
        self.assertEqual(len(get.calls), 3, 'a Maven ok row is never read again')
        self.assertEqual((view['status'], later['status']), ('ok', 'ok'))
        row = self.rows()[('maven', PKG, '1.0')]
        self.assertEqual(row.artifact_sha1, hashlib.sha1(jar('1.0')).hexdigest())
        self.assertEqual(row.artifact_sha256, hashlib.sha256(jar('1.0')).hexdigest())
        self.assertEqual((row.deps_observable, row.source, row.entry_count), (True, 'public', 3))
        self.assertEqual(row.dependencies['module'], ['org.apache.httpcomponents:httpclient:4.5.14'])
        self.assertEqual(view['entries'], cas.unpack_entries(row.entries_gz))

    def test_a_failed_read_is_tried_again_after_retry_after(self):
        get = registry({})
        with mock.patch.object(acs, 'http_get', get):
            self.assertEqual(self.store().digest('maven', PKG, '1.0')['status'], 'not_found')
            self.store(now=_now() + timedelta(days=6)).digest('maven', PKG, '1.0')
            self.assertEqual(len(get.calls), 1)
            self.store(now=_now() + cas.RETRY_AFTER + timedelta(hours=1)).digest('maven', PKG, '1.0')
        self.assertEqual(len(get.calls), 2)

    def test_a_registry_profile_is_used_before_the_public_registry(self):
        routes = {k: v for k, v in self._routes().items()}
        get = registry(routes)
        with mock.patch.object(acs, 'http_get', get):
            view = self.store(public=False, catalog=_Catalog('maven', 'https://nexus.example.test/maven2/')) \
                .digest('maven', PKG, '1.0')
        self.assertTrue(all(c['url'].startswith('https://nexus.example.test/maven2/') for c in get.calls))
        self.assertTrue(all(c['target'].name == 'mirror' for c in get.calls))
        self.assertEqual(view['source'], 'mirror')

    def test_without_a_route_nothing_is_read_or_recorded(self):
        get = registry(self._routes())
        with mock.patch.object(acs, 'http_get', get):
            store = self.store(public=False)
            self.assertIsNone(store.digest('maven', PKG, '1.0'))
        self.assertEqual((get.calls, self.rows(), store.stats['unrouted']), ([], {}, 1))

    def test_evaluation_never_reads(self):
        get = registry(self._routes())
        with mock.patch.object(acs, 'http_get', get):
            self.assertIsNone(self.store(fetch=False).digest('maven', PKG, '1.0'))
        self.assertEqual(get.calls, [])

    def test_the_size_cap_and_the_budget(self):
        get = registry({f'{FOLDER}.jar': ('too_large', None), 'lib-2.0.jar': ('ok', jar('2.0'))})
        with mock.patch.object(acs, 'http_get', get):
            store = self.store(max_fetches=1)
            self.assertEqual(store.digest('maven', PKG, '1.0')['status'], 'too_large')
            self.assertIsNone(store.digest('maven', PKG, '2.0'))
        self.assertEqual(store.stats['budget_spent'], 1)
        self.assertEqual(self.rows()[('maven', PKG, '1.0')].entries_gz, None, 'nothing of a too large jar is kept')

    def _requested(self, version):
        """The URLs `fetch_maven` asks for (jar, POM, module) for `version`, relative to the public base."""
        get = registry({f'lib-{version}.jar': ('ok', jar(version)), f'lib-{version}.pom': ('ok', pom(version)),
                        f'lib-{version}.module': ('ok', module())})
        with mock.patch.object(acs, 'http_get', get):
            cas.fetch_maven(acs.ContentContext(session=None, catalog=None, allow_public=True, max_bytes=1000),
                            PKG, version)
        return [c['url'][len(acs.PUBLIC_MAVEN) + 1:] for c in get.calls]

    def test_a_release_version_is_its_own_folder(self):
        self.assertEqual(self._requested('1.0'), [f'{FOLDER}.jar', f'{FOLDER}.pom', f'{FOLDER}.module'])

    def test_a_timestamped_snapshot_is_read_from_the_snapshot_folder(self):
        folder = 'org/example/lib/1.0.0-SNAPSHOT/lib-1.0.0-20261009.141244-222'
        self.assertEqual(self._requested('1.0.0-20261009.141244-222'),
                         [f'{folder}.jar', f'{folder}.pom', f'{folder}.module'])

    def test_a_plain_snapshot_version_is_unchanged(self):
        folder = 'org/example/lib/1.0.0-SNAPSHOT/lib-1.0.0-SNAPSHOT'
        self.assertEqual(self._requested('1.0.0-SNAPSHOT'), [f'{folder}.jar', f'{folder}.pom', f'{folder}.module'])

    def test_a_version_that_only_looks_like_a_timestamp_is_unchanged(self):
        for version in ('1.0.0-20261009', '1.0.0-20261009.141244', '1.0.0-2026100.141244-222'):
            folder = f'org/example/lib/{version}/lib-{version}'
            self.assertEqual(self._requested(version), [f'{folder}.jar', f'{folder}.pom', f'{folder}.module'], version)

    def test_a_jar_that_is_not_a_zip(self):
        get = registry({f'{FOLDER}.jar': ('ok', b'not a zip'), f'{FOLDER}.pom': ('ok', pom('1.0'))})
        with mock.patch.object(acs, 'http_get', get):
            self.assertEqual(self.store().digest('maven', PKG, '1.0')['status'], 'error')


class PypiTestCase(_FetchCase):

    def _release(self, files, info=None):
        body = {'info': info or {'project_urls': {'Source': 'https://github.com/minio/minio-py'}},
                'urls': [{'filename': name, 'url': f'https://files.example.test/{name}',
                          'digests': {'sha256': hashlib.sha256(data).hexdigest() if data else '0' * 64}}
                         for name, data in files]}
        routes = {'/pypi/minio/7.2.20/json': ('ok', json.dumps(body).encode())}
        routes.update({f'/{name}': ('ok', data) for name, data in files if data})
        return registry(routes)

    def test_one_pure_wheel_is_read_and_its_metadata_kept(self):
        data = wheel('minio', '7.2.20')
        get = self._release([('minio-7.2.20-py3-none-any.whl', data), ('minio-7.2.20.tar.gz', None)])
        with mock.patch.object(acs, 'http_get', get):
            view = self.store().digest('pypi', 'minio', '7.2.20')
        self.assertEqual(view['status'], 'ok')
        self.assertEqual(view['sha256'], hashlib.sha256(data).hexdigest())
        self.assertEqual(view['repos'], [{'repo': 'github.com/minio/minio-py', 'basis': 'pypi_project_urls'}])
        self.assertEqual([d['kind'] for d in view['distributions']], ['wheel_pure', 'sdist'])
        self.assertTrue(view['payload']['clean'])

    def test_a_platform_wheel_makes_the_release_multiple_distributions_without_a_download(self):
        get = self._release([('minio-7.2.20-py3-none-any.whl', wheel('minio', '7.2.20')),
                             ('minio-7.2.20-cp312-cp312-manylinux_2_17_x86_64.whl', b'x')])
        with mock.patch.object(acs, 'http_get', get):
            view = self.store().digest('pypi', 'minio', '7.2.20')
        self.assertEqual(view['status'], 'multiple_distributions')
        self.assertEqual([c['url'].rsplit('/', 1)[-1] for c in get.calls], ['json'])
        self.assertFalse(view['payload']['clean'])

    def test_a_pypi_release_is_never_kept_for_good(self):
        """Wheels are uploaded to a release after it was published: an ok row is read again after RETRY_AFTER."""
        get = self._release([('minio-7.2.20-py3-none-any.whl', wheel('minio', '7.2.20'))])
        with mock.patch.object(acs, 'http_get', get):
            self.store().digest('pypi', 'minio', '7.2.20')
            first = len(get.calls)
            self.store(now=_now() + timedelta(days=3)).digest('pypi', 'minio', '7.2.20')
            self.assertEqual(len(get.calls), first)
            self.store(now=_now() + cas.RETRY_AFTER + timedelta(hours=1)).digest('pypi', 'minio', '7.2.20')
        self.assertEqual(len(get.calls), 2 * first)
        self.assertIsNotNone(self.rows()[('pypi', 'minio', '7.2.20')].fetched_at)

    def test_a_wheel_whose_digest_differs_from_the_registrys_is_refused(self):
        name = 'minio-7.2.20-py3-none-any.whl'
        body = {'info': {}, 'urls': [{'filename': name, 'url': f'https://files.example.test/{name}',
                                      'digests': {'sha256': '0' * 64}}]}
        get = registry({'/pypi/minio/7.2.20/json': ('ok', json.dumps(body).encode()),
                        f'/{name}': ('ok', wheel('minio', '7.2.20'))})
        with mock.patch.object(acs, 'http_get', get):
            view = self.store().digest('pypi', 'minio', '7.2.20')
        self.assertEqual(view['status'], 'error')

    def test_sdist_only(self):
        get = self._release([('minio-7.2.20.tar.gz', None)])
        with mock.patch.object(acs, 'http_get', get):
            self.assertEqual(self.store().digest('pypi', 'minio', '7.2.20')['status'], 'no_wheel')


class RegistryReadFailureTestCase(_FetchCase):
    """A profile PyPI index that answers 401 is stored as `release error: HTTP 401` and counted as `HTTP 401`."""

    def test_a_profile_pypi_index_answering_401_is_counted_as_http_401(self):
        get = registry({'/minio/': ('error', 'HTTP 401')})
        store = self.store(public=False, catalog=_Catalog('pypi', 'https://pypi.example.test/simple/'))
        with mock.patch.object(acs, 'http_get', get):
            view = store.digest('pypi', 'minio', '7.2.20')
            self.db.session.commit()
        self.assertEqual(view['status'], 'error')
        row = self.rows()[('pypi', 'minio', '7.2.20')]
        self.assertEqual((row.status, row.source, row.error), ('error', 'mirror', 'release error: HTTP 401'))
        self.assertEqual((store.stats['fetch_failed'], store.stats['fetch_failed_kinds']), (1, {'HTTP 401': 1}))

    def test_a_profile_pypi_index_that_timed_out_is_a_read_error(self):
        get = registry({'/minio/': ('error', 'ConnectTimeout')})
        store = self.store(public=False, catalog=_Catalog('pypi', 'https://pypi.example.test/simple/'))
        with mock.patch.object(acs, 'http_get', get):
            store.digest('pypi', 'minio', '7.2.20')
            self.db.session.commit()
        row = self.rows()[('pypi', 'minio', '7.2.20')]
        self.assertEqual(row.error, 'release error')
        self.assertEqual(store.stats['fetch_failed_kinds'], {'read error': 1})

    def test_an_npm_package_document_that_is_not_json_is_a_read_error(self):
        # Round 4 S7: a 200 answer that is not JSON is not "the version is not in it" (a deterministic answer).
        ctx = acs.ContentContext(session=None, catalog=None, allow_public=True, max_bytes=1000)
        with mock.patch.object(acs, '_npm_document_read', return_value=(cas.OK, None, None, None)):
            fields = cas.fetch_npm(ctx, 'left-pad', '1.3.0')
        self.assertEqual((fields['status'], fields['error']), (cas.ERROR, 'package document unreadable'))
        self.assertEqual(cas.read_failure_kind(fields), 'read error')
        with mock.patch.object(acs, '_npm_document_read', return_value=(cas.NOT_FOUND, None, None, None)):
            self.assertEqual(cas.fetch_npm(ctx, 'left-pad', '1.3.0')['status'], cas.NOT_FOUND)

    def test_a_maven_jar_failure_keeps_only_fixed_text_too(self):
        for answer, error in ((('error', 'HTTP 401'), 'jar error: HTTP 401'), (('error', 'ConnectionError'), 'jar error')):
            with self.subTest(error=error):
                self.assertEqual(self._maven(answer)['error'], error)

    def _maven(self, answer):
        with mock.patch.object(acs, 'http_get', registry({'.jar': answer})):
            return cas.fetch_maven(acs.ContentContext(session=None, catalog=None, allow_public=True, max_bytes=1000),
                                   PKG, '1.0')


class VersionListTestCase(_FetchCase):

    def test_the_content_index_packages_list_comes_first(self):
        from models.native import NativePackageVersions
        self.db.session.add(NativePackageVersions(ecosystem='maven', package=PKG, versions=['1.0', '1.1'],
                                                  source='feed:7'))
        self.db.session.commit()
        lister = mock.Mock(return_value=['9.9'])
        with mock.patch.dict(acs._VERSION_LISTERS, {'maven': lister}):
            self.assertEqual(self.store().versions('maven', PKG), ['1.0', '1.1'])
        lister.assert_not_called()

    def test_otherwise_the_registrys_list_is_kept_and_read_again_after_retry_after(self):
        lister = mock.Mock(return_value=['1.0', '1.1'])
        with mock.patch.dict(acs._VERSION_LISTERS, {'maven': lister}):
            self.assertEqual(self.store().versions('maven', PKG), ['1.0', '1.1'])
            self.assertEqual(self.store(fetch=False).versions('maven', PKG), ['1.0', '1.1'])
            self.store(now=_now() + cas.RETRY_AFTER + timedelta(hours=1)).versions('maven', PKG)
        self.assertEqual(lister.call_count, 2)
        self.assertEqual(self.rows()[('maven', PKG, cas.VERSION_LIST)].versions, ['1.0', '1.1'])

    def test_an_unreadable_list_is_unknown_not_empty(self):
        with mock.patch.dict(acs._VERSION_LISTERS, {'maven': mock.Mock(return_value=None)}):
            self.assertIsNone(self.store().versions('maven', PKG))
        self.assertEqual(self.rows()[('maven', PKG, cas.VERSION_LIST)].status, 'error')


if __name__ == '__main__':
    unittest.main()
