"""MS-PUBLIC-01 part A: a public repository on github.com or gitlab.com is queued without a connection (token).

What this file pins (plan sections 3.1 to 3.5 and 6, part A acceptance):

* with `MANUAL_SCAN_PUBLIC_CLONE_ENABLED` off (the default) every refusal is today's, readiness included;
* with it on: a listed host without a connection queues a job that froze `clone_anonymous`, read through the anonymous
  client only (a caller's client is never used), with `clone=anonymous` in the audit detail; a saved connection, even a
  disabled one, a legacy one that reads repositories and a host outside the list keep today's refusals;
* the anonymous connection reaches no caller that does not pass `allow_public` (`by_host`, `all_connections`,
  `for_uri`, the DAST routing sources, a plain `resolve_scm_target`);
* 404 and a redirect are S5, a rate limit S6, no answer the no-answer sentence: no job, and nothing of the host's answer
  in the sentence; Dependency-Check is S8 before any request;
* the anonymous HTTP client sends no credential header and follows no redirect; readiness and the Connected features
  row.

No request leaves the test: `connections.public_scan_http` and `connections.public_scan_address_check` are replaced.
"""
import os
import sys
from contextlib import contextmanager
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import requests

from models import AuditLog, SystemSetting, db
from models.manual_scan import ManualScanJob
from services import manual_scan_scm_service as scm
from services import manual_scan_service as ms
from services.integrations import connections
from services.integrations import errors as integration_errors
from services.integrations.http import IntegrationRequestError
from tests.manual_scan_test_utils import FakeK8sTransport, ManualScanTestBase

SHA = 'b' * 40
GITHUB_URI = 'https://github.com/OWASP/NodeGoat'
GITLAB_URI = 'https://gitlab.com/group/sub/project'
PUBLIC_ON = {'MANUAL_SCAN_PUBLIC_CLONE_ENABLED': 'true'}
#: Text a host could send that must never reach a sentence a person reads.
HOST_TEXT = 'remote-says-this-repository-is-secret'


class FakeResponse:
    def __init__(self, status, *, text='', body=None, headers=None):
        self.status_code = status
        self.text = text
        self._body = body
        self.headers = dict(headers or {})

    def json(self):
        if self._body is None:
            raise ValueError('no json')
        return self._body

    def close(self):
        pass


class FakeHttp:
    """Stands in for the anonymous `IntegrationHttp`: answers from `answer(method, path, kwargs)`, notes each call."""

    def __init__(self, answer):
        self.answer = answer
        self.calls = []
        self.key = 'public:test'
        self.rate_limit = {}
        self.closed = False

    def request(self, method, path, **kwargs):
        self.calls.append((method, path, kwargs))
        return self.answer(method, path, kwargs)

    def get(self, path, **kwargs):
        return self.request('GET', path, **kwargs)

    def close(self):
        self.closed = True


def github_answers(method, path, kwargs):
    if '/commits/' in path:
        return FakeResponse(200, text=SHA)
    if '/git/trees/' in path:
        return FakeResponse(200, body={'tree': [{'path': 'package-lock.json', 'type': 'blob'},
                                                 {'path': 'app/server.js', 'type': 'blob'}], 'truncated': False})
    return FakeResponse(404, text=HOST_TEXT)


def gitlab_answers(method, path, kwargs):
    if path.endswith('/repository/commits'):
        return FakeResponse(200, body=[{'id': SHA}])
    if path.endswith('/repository/tree'):
        return FakeResponse(200, body=[{'path': 'package-lock.json', 'type': 'blob'}])
    return FakeResponse(404, text=HOST_TEXT)


def refusing(status, headers=None):
    def answer(method, path, kwargs):
        return FakeResponse(status, text=HOST_TEXT, headers=headers)
    return answer


def no_answer(method, path, kwargs):
    raise IntegrationRequestError(integration_errors.IntegrationFailure('no answer (reference x).'))


class _Base(ManualScanTestBase):

    def setUp(self):
        super().setUp()
        self.enable_manual_scans()
        self._reset_pacing()
        self.clients = []
        self.made = []

    def tearDown(self):
        self._reset_pacing()
        super().tearDown()

    @staticmethod
    def _reset_pacing():
        from services.integrations.scm.github import reset_pacing
        reset_pacing()

    def address(self, uri):
        self.environment.source_code_management_uri = uri
        db.session.commit()

    @contextmanager
    def host(self, answer, *, address_ok=True):
        """The anonymous client answers with `answer`; the address check says `address_ok`."""
        def make(connection):
            self.made.append(connection)
            self.clients.append(FakeHttp(answer))
            return self.clients[-1]
        check = SimpleNamespace(ok=address_ok, reason=None if address_ok else 'resolves_to_blocked')
        with patch.object(connections, 'public_scan_http', side_effect=make), \
                patch.object(connections, 'public_scan_address_check', return_value=check):
            yield

    def requests_sent(self):
        return [call for client in self.clients for call in client.calls]

    def saved_connection(self, provider, host, *, enabled=True, scm_enabled=True):
        from models.native import NativeIntegrationConnection
        row = NativeIntegrationConnection(
            provider=provider, edition='cloud', name=f'{provider} {host}', web_url=f'https://{host}', host=host,
            api_url='https://api.github.com' if provider == 'github' else f'https://{host}/api/v4',
            auth_kind='pat' if provider == 'github' else 'private_token', enabled=enabled, scm_enabled=scm_enabled,
            issues_enabled=False)
        db.session.add(row)
        db.session.flush()
        row.secret_setting_key = f'INTEGRATION_CONNECTION_{row.id}_SECRET'
        db.session.add(SystemSetting(key=row.secret_setting_key, value='ghp_' + 'c' * 36, is_secret=True))
        db.session.commit()
        return row

    def jobs(self):
        db.session.expire_all()
        return db.session.query(ManualScanJob).all()


class SwitchOffTestCase(_Base):
    """The default: nothing changes, every sentence is today's."""

    def test_the_switch_is_registered_off_and_reads_off(self):
        from services.setting_registry import SETTINGS
        spec = SETTINGS['MANUAL_SCAN_PUBLIC_CLONE_ENABLED']
        self.assertEqual((spec.type, spec.default, spec.edit_role), ('bool', False, 'admin'))
        self.assertIsNone(db.session.get(SystemSetting, 'MANUAL_SCAN_PUBLIC_CLONE_ENABLED'))
        self.assertFalse(ms.get_settings().public_clone_enabled)

    def test_the_old_setting_name_opens_nothing(self):
        self.enable_manual_scans(MANUAL_SCAN_ALLOW_ANONYMOUS_CLONE='true')
        self.address(GITHUB_URI)
        with self.host(github_answers), self.assertRaises(ms.ScmTargetError) as caught:
            self.enqueue()
        self.assertEqual(caught.exception.msgid, 'There is no connection for %(host)s: add one in Integrations › '
                                                 'Connections before scanning its repositories.')
        self.assertEqual(self.requests_sent(), [])

    def test_a_listed_host_without_a_connection_is_refused_as_today(self):
        for uri in (GITHUB_URI, GITLAB_URI):
            with self.subTest(uri=uri):
                self.address(uri)
                with self.host(github_answers), self.assertRaises(ms.ScmTargetError) as caught:
                    self.enqueue()
                self.assertIn('There is no connection for', str(caught.exception))
                self.assertEqual(self.made, [])
        self.assertEqual(self.jobs(), [])

    def test_the_legacy_github_token_gives_todays_sentence(self):
        self.enable_manual_scans(GITHUB_API_TOKEN='ghp_' + 'd' * 36)
        self.address(GITHUB_URI)
        with self.host(github_answers), self.assertRaises(ms.ScmTargetError) as caught:
            self.enqueue()
        self.assertEqual(caught.exception.msgid, 'Scans on %(host)s need a connection that reads repositories: add '
                                                 'one in Integrations › Connections.')

    def test_readiness_is_todays(self):
        from services.scan_readiness_service import check_readiness
        self.address(GITHUB_URI)
        rows = {row['key']: row for row in check_readiness(
            db.session, environment=self.environment, settings=ms.get_settings(),
            client=self.k8s_client(FakeK8sTransport()))['checks']}
        self.assertEqual(rows['repository']['status'], 'blocked')
        self.assertIn('There is no connection for github.com', rows['repository']['detail'])


class QueueTestCase(_Base):

    def setUp(self):
        super().setUp()
        self.enable_manual_scans(**PUBLIC_ON)

    def test_github_without_a_connection_queues_a_tokenless_job(self):
        self.address(GITHUB_URI)
        with self.host(github_answers):
            job = self.enqueue(audit_action='manual_scan_enqueued', audit_actor=self.maintainer)
        self.assertTrue(job.config_snapshot[ms.CLONE_ANONYMOUS_KEY])
        self.assertTrue(ms.clone_is_anonymous(job))
        self.assertEqual((job.scm_host, job.scm_project_path, job.commit_sha), ('github.com', 'OWASP/NodeGoat', SHA))
        # The caller's own client (the test base passes one) is never asked for a public repository.
        self.assertEqual(self.gitlab.resolved, [])
        paths = [path for _, path, _ in self.requests_sent()]
        self.assertEqual(paths, ['/repos/OWASP/NodeGoat/commits/main', f'/repos/OWASP/NodeGoat/git/trees/{SHA}'])
        self.assertTrue(self.clients and all(client.closed for client in self.clients))
        self.assertIsInstance(self.made[0], connections.PublicScanConnection)
        detail = db.session.query(AuditLog).filter_by(action='manual_scan_enqueued').one().detail
        self.assertTrue(detail.endswith('; clone=anonymous'), detail)

    def test_gitlab_com_with_a_subgroup_queues_a_tokenless_job(self):
        self.address(GITLAB_URI)
        with self.host(gitlab_answers):
            job = self.enqueue()
        self.assertTrue(job.config_snapshot[ms.CLONE_ANONYMOUS_KEY])
        self.assertEqual(job.scm_project_path, 'group/sub/project')
        self.assertTrue(all(path.startswith('/projects/group%2Fsub%2Fproject/') for _, path, _ in self.requests_sent()))

    def test_a_saved_connection_keeps_todays_rules_even_when_disabled(self):
        self.address(GITHUB_URI)
        self.saved_connection('github', 'github.com', enabled=False)
        with self.host(github_answers), self.assertRaises(ms.ScmTargetError) as caught:
            self.enqueue()
        self.assertEqual(caught.exception.msgid,
                         'The connection for %(host)s is disabled (Integrations › Connections).')
        self.assertEqual(self.made, [])

    def test_a_saved_connection_without_scm_keeps_todays_rules(self):
        self.address(GITHUB_URI)
        self.saved_connection('github', 'github.com', scm_enabled=False)
        with self.host(github_answers), self.assertRaises(ms.ScmTargetError):
            self.enqueue()
        self.assertEqual(self.made, [])

    def test_a_legacy_gitlab_on_gitlab_com_is_a_connection(self):
        self.enable_manual_scans(GITLAB_URL='https://gitlab.com', **PUBLIC_ON)
        self.address(GITLAB_URI)
        target = ms.resolve_scm_target(self.environment, settings=ms.get_settings(), allow_public=True)
        self.assertNotIn(ms.TARGET_ANONYMOUS_KEY, target)

    def test_the_issues_only_legacy_github_token_does_not_stand_in_the_way(self):
        self.enable_manual_scans(GITHUB_API_TOKEN='ghp_' + 'd' * 36, **PUBLIC_ON)
        self.address(GITHUB_URI)
        target = ms.resolve_scm_target(self.environment, settings=ms.get_settings(), allow_public=True)
        self.assertTrue(target[ms.TARGET_ANONYMOUS_KEY])

    def test_a_host_outside_the_list_is_refused_as_today(self):
        for uri in ('https://bitbucket.org/team/repo', 'https://codeberg.org/team/repo',
                    'https://gitlab.example.org/team/repo', 'https://api.github.com/team/repo'):
            with self.subTest(uri=uri):
                self.address(uri)
                with self.assertRaises(ms.ScmTargetError) as caught:
                    ms.resolve_scm_target(self.environment, settings=ms.get_settings(), allow_public=True)
                self.assertIn('There is no connection for', str(caught.exception))

    def test_another_port_and_plain_http_are_refused(self):
        self.address('https://github.com:8443/OWASP/NodeGoat')
        with self.assertRaises(ms.ScmTargetError) as caught:
            ms.resolve_scm_target(self.environment, settings=ms.get_settings(), allow_public=True)
        self.assertIn('port 8443', str(caught.exception))
        self.address('http://github.com/OWASP/NodeGoat')
        with self.assertRaises(ms.ScmTargetError):
            ms.resolve_scm_target(self.environment, settings=ms.get_settings(), allow_public=True)

    def test_a_github_page_address_is_refused(self):
        self.address('https://github.com/OWASP/NodeGoat/tree/master')
        with self.assertRaises(ms.ScmTargetError):
            ms.resolve_scm_target(self.environment, settings=ms.get_settings(), allow_public=True)


class OtherCallersTestCase(_Base):
    """Only the three named callers see the anonymous connection."""

    def setUp(self):
        super().setUp()
        self.enable_manual_scans(**PUBLIC_ON)
        self.address(GITHUB_URI)

    def test_a_plain_resolution_keeps_todays_refusal(self):
        with self.assertRaises(ms.ScmTargetError) as caught:
            ms.resolve_scm_target(self.environment, settings=ms.get_settings())
        self.assertIn('There is no connection for github.com', str(caught.exception))

    def test_the_connection_lookups_never_return_it(self):
        self.assertIsNone(connections.by_host('github.com'))
        self.assertIsNone(connections.by_host('gitlab.com'))
        self.assertIsNone(connections.for_uri(GITHUB_URI))
        for connection in connections.all_connections() + connections.enabled('scm'):
            self.assertNotIsInstance(connection, connections.PublicScanConnection)

    def test_the_dast_routing_sources_still_need_a_connection(self):
        from services import dast_route_sources
        with self.assertRaises(dast_route_sources.DastRouteSourceError):
            dast_route_sources.resolve_project_repository(self.project)

    def test_the_anonymous_connection_has_no_credential(self):
        connection = connections.public_scan_connection('www.github.com')
        self.assertEqual((connection.host, connection.auth_kind, connection.legacy), ('github.com', 'none', False))
        self.assertIsNone(connections.secret_of(connection))
        self.assertEqual(connection.key, 'public:github.com')
        self.assertIsNone(connections.public_scan_connection('bitbucket.org'))


class RefusalTestCase(_Base):
    """S5, S6, no answer and S8: no job, and none of the host's text in the sentence."""

    def setUp(self):
        super().setUp()
        self.enable_manual_scans(**PUBLIC_ON)
        self.address(GITHUB_URI)

    def refused(self, answer, **host):
        with self.host(answer, **host), self.assertRaises(ms.ManualScanError) as caught:
            self.enqueue()
        self.assertNotIn(HOST_TEXT, str(caught.exception))
        self.assertNotIn(HOST_TEXT, caught.exception.user_message())
        self.assertEqual(self.jobs(), [])
        return caught.exception

    def test_a_missing_or_private_repository_is_s5(self):
        for status in (404, 401, 403, 301, 302):
            with self.subTest(status=status):
                self._reset_pacing()
                self.assertEqual(self.refused(refusing(status)).msgid, scm.PUBLIC_REPOSITORY_NOT_SHOWN)

    def test_a_rate_limit_is_s6(self):
        cases = ((429, {'Retry-After': '30'}), (403, {'X-RateLimit-Remaining': '0'}))
        for status, headers in cases:
            with self.subTest(status=status):
                self._reset_pacing()
                self.assertEqual(self.refused(refusing(status, headers)).msgid, scm.PUBLIC_RATE_LIMITED)

    def test_a_cool_down_refuses_before_any_request(self):
        self.refused(refusing(403, {'X-RateLimit-Remaining': '0'}))
        self.clients, self.made = [], []
        with self.host(github_answers), self.assertRaises(ms.ManualScanError) as caught:
            self.enqueue()
        self.assertEqual(caught.exception.msgid, scm.PUBLIC_RATE_LIMITED)
        self.assertEqual((self.requests_sent(), self.made), ([], []))

    def test_gitlab_rate_limit_is_s6(self):
        self.address(GITLAB_URI)
        self.assertEqual(self.refused(refusing(429, {'RateLimit-Remaining': '0'})).msgid, scm.PUBLIC_RATE_LIMITED)

    def test_no_answer_and_a_refused_address(self):
        self.assertEqual(self.refused(no_answer).msgid, scm.PUBLIC_NO_ANSWER)
        exc = self.refused(github_answers, address_ok=False)
        self.assertEqual(exc.msgid, scm.PUBLIC_NO_ANSWER)
        self.assertEqual(len(self.made), 1)                  # the refused address made no client

    def test_a_refused_tree_is_a_refusal_not_an_empty_scope(self):
        def answer(method, path, kwargs):
            return FakeResponse(200, text=SHA) if '/commits/' in path else FakeResponse(404, text=HOST_TEXT)
        self.assertEqual(self.refused(answer).msgid, scm.PUBLIC_REPOSITORY_NOT_SHOWN)

    # -- review finding 8: a GitLab listing refused after its first page ---------------------------------------------

    @staticmethod
    def gitlab_tree(later, *, unknown=()):
        """gitlab.com answers: the commit, a full first page of every directory (100 blobs), then `later(page)` for the
        pages after it; a directory in `unknown` is 404 from its first page."""
        def answer(method, path, kwargs):
            if path.endswith('/repository/commits'):
                return FakeResponse(200, body=[{'id': SHA}])
            params = kwargs.get('params') or {}
            folder = params.get('path') or ''
            if folder in unknown:
                return FakeResponse(404, text=HOST_TEXT)
            if params.get('page') == 1:
                prefix = f'{folder}/' if folder else ''
                return FakeResponse(200, body=[{'path': f'{prefix}file-{n}.txt', 'type': 'blob'} for n in range(100)])
            return later(params.get('page'))
        return answer

    def test_a_gitlab_page_refused_after_the_first_is_a_refusal_not_a_cut_listing(self):
        self.address(GITLAB_URI)
        for status in (301, 403, 404, 500):
            with self.subTest(status=status):
                answer = self.gitlab_tree(lambda page, status=status: FakeResponse(status, text=HOST_TEXT))
                self.assertEqual(self.refused(answer).msgid, scm.PUBLIC_REPOSITORY_NOT_SHOWN)

    def test_a_gitlab_rate_limit_after_the_first_page_is_s6(self):
        self.address(GITLAB_URI)
        answer = self.gitlab_tree(lambda page: FakeResponse(429, text=HOST_TEXT, headers={'Retry-After': '30'}))
        self.assertEqual(self.refused(answer).msgid, scm.PUBLIC_RATE_LIMITED)

    def test_a_scope_directory_gitlab_does_not_know_is_empty_and_never_a_refusal(self):
        """The one answer from 300 up that is no refusal, alone and next to a listing cut at the page cap."""
        last = FakeResponse(200, body=[{'path': 'app/last.txt', 'type': 'blob'}])
        with self.host(self.gitlab_tree(lambda page: last, unknown={'gone'})):
            client = scm.PublicScmClient('gitlab.com')
            self.assertEqual(client.list_repository_tree('group/app', SHA, scope_paths=['gone']), ([], False))
            paths, truncated = client.list_repository_tree('group/app', SHA, scope_paths=['gone', 'app'])
            self.assertEqual((len(paths), truncated), (101, False))
            # The page cap (the `gone` request and one page of `app`) cuts the walk: a cut listing, not a refusal.
            paths, truncated = client.list_repository_tree('group/app', SHA, scope_paths=['gone', 'app'], max_pages=2)
            self.assertEqual((len(paths), truncated), (100, True))

    def test_an_unknown_directory_after_a_refused_page_is_still_a_refusal(self):
        """`path=<directory>` makes only the 404 of a first page harmless, not a refusal next to it."""
        with self.host(self.gitlab_tree(lambda page: FakeResponse(403, text=HOST_TEXT), unknown={'gone'})):
            client = scm.PublicScmClient('gitlab.com')
            with self.assertRaises(scm.ScmLookupError) as caught:
                client.list_repository_tree('group/app', SHA, scope_paths=['gone', 'app'])
        self.assertEqual(caught.exception.msgid, scm.PUBLIC_REPOSITORY_NOT_SHOWN)
        self.assertNotIn(HOST_TEXT, caught.exception.user_message())

    def test_dependency_check_is_s8_before_any_request(self):
        self.enable_manual_scans(MANUAL_SCAN_SCANNERS='Trivy,Dependency-Check', MANUAL_SCAN_BUILD_SCA_ENABLED='true',
                                 **PUBLIC_ON)
        with self.host(github_answers), self.assertRaises(ms.ManualScanConflict) as caught:
            self.enqueue(scanners=['Dependency-Check'])
        self.assertEqual(caught.exception.msgid, ms.PUBLIC_CLONE_NO_BUILD)
        self.assertEqual(caught.exception.params, {'host': 'github.com'})
        self.assertEqual(self.made, [])
        self.assertEqual(self.jobs(), [])


class ClientTestCase(_Base):
    """The anonymous client is the guarded one, without a credential."""

    def test_no_credential_header_and_no_redirect(self):
        for host in ('github.com', 'gitlab.com'):
            with self.subTest(host=host):
                connection = connections.public_scan_connection(host)
                http = connections.public_scan_http(connection)
                try:
                    prepared = requests.Request('GET', f'{http.api_url}/x').prepare()
                    prepared = http._session.auth(prepared)
                    for header in ('Authorization', 'PRIVATE-TOKEN'):
                        self.assertNotIn(header, prepared.headers)
                    self.assertEqual(http._session.max_redirects, 0)
                    self.assertEqual(http.retries, 0)
                    self.assertTrue(http.api_url.startswith('https://'))
                finally:
                    http.close()

    def test_only_the_anonymous_connection_gets_a_tokenless_client(self):
        legacy = connections.legacy_gitlab_connection('https://gitlab.com')
        with self.assertRaises(ValueError):
            connections.public_scan_http(legacy)

    def test_the_address_check_is_netchecks(self):
        connection = connections.public_scan_connection('github.com')

        def private(host, port, proto=None):
            return [(None, None, None, None, ('169.254.169.254', port))]
        check = connections.public_scan_address_check(connection, resolver=private)
        self.assertFalse(check.ok)


class PagesTestCase(_Base):

    def setUp(self):
        super().setUp()
        self.enable_manual_scans(**PUBLIC_ON)
        self.address(GITHUB_URI)

    def test_readiness_says_public_and_not_needed(self):
        from services.scan_readiness_service import check_readiness
        rows = {row['key']: row for row in check_readiness(
            db.session, environment=self.environment, settings=ms.get_settings(),
            client=self.k8s_client(FakeK8sTransport()))['checks']}
        self.assertEqual((rows['repository']['status'], rows['clone_credential']['status']), ('ready', 'ready'))
        self.assertEqual(rows['repository']['detail'], 'Public repository on github.com: it is scanned without a '
                                                       'token.')
        self.assertEqual(rows['clone_credential']['detail'],
                         'Not needed: the repository is cloned without a credential.')

    def test_the_preview_reads_without_a_token(self):
        from routes import manual_scans
        with self.host(github_answers):
            snapshot = manual_scans._manifest_preview(self.environment, 'main', '', ms.get_settings())
        self.assertEqual(snapshot['commit_sha'], SHA)
        self.assertEqual(self.gitlab.resolved, [])

    def test_the_connected_features_row(self):
        from services.outbound_registry import BY_KEY, OFF, ON, evaluate
        from services.settings_service import SettingsService
        path = BY_KEY['public_repositories']
        self.assertEqual(path.callers, ('services/integrations/http.py:IntegrationHttp._new_session',))
        self.assertEqual(path.enables, ('MANUAL_SCAN_PUBLIC_CLONE_ENABLED',))
        (row,) = evaluate(SettingsService(), keys=['public_repositories'])
        self.assertEqual(row['state'], ON)
        self.enable_manual_scans(MANUAL_SCAN_PUBLIC_CLONE_ENABLED='false')
        (row,) = evaluate(SettingsService(), keys=['public_repositories'])
        self.assertEqual(row['state'], OFF)
