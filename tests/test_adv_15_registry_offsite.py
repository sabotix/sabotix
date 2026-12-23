"""A registry profile's answer must not choose where the profile's credential goes (review F3, 2026-10-09).

A packument's `dist.tarball`, a PyPI simple index link and a redirect's `Location` are URLs written by the registry.
`http_get` and `http_exists` send the profile's headers and `auth` only to the profile's own scheme, host and port, and
only after `netcheck` has judged the host; anything else is `(error, offsite)` and no request is made. Requests without
a profile (the public registries) are as they were. No network and no database: `requests` is replaced by a fake that
records every request, and name resolution by a fixed answer.
"""
import io
import json
import os
import sys
import tarfile
import unittest
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from services import advisory_content_service as acs  # noqa: E402
from services import cpe_artifact_service as cas  # noqa: E402
from services.integrations import netcheck  # noqa: E402
from services.package_registry_service import RegistryTarget  # noqa: E402
from tests.test_cpe_02_artifact_digest import wheel  # noqa: E402

BASE = 'https://nexus.corp.example/repository/npm'
SECRET = {'Authorization': 'Bearer corp-secret'}
OFFSITE_URLS = (
    'https://registry.npmjs.org/left-pad/-/left-pad-1.0.0.tgz',
    'http://169.254.169.254/latest/meta-data/iam/security-credentials/',
    'http://nexus.corp.example/repository/npm/left-pad/-/left-pad-1.0.0.tgz',          # another scheme
    'https://nexus.corp.example:8443/repository/npm/left-pad/-/left-pad-1.0.0.tgz',    # another port
    'https://nexus.corp.example.evil.example/left-pad/-/left-pad-1.0.0.tgz',           # a longer name
    'https://user:pw@nexus.corp.example/repository/npm/left-pad/-/left-pad-1.0.0.tgz',  # user information
    'ftp://nexus.corp.example/left-pad.tgz',
)


def _tarball():
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode='w:gz') as archive:
        data = b'module.exports = 1;\n'
        info = tarfile.TarInfo('package/index.js')
        info.size, info.mode = len(data), 0o644
        archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


class _Response:
    def __init__(self, status=200, body=b'', headers=None):
        self.status_code, self._body, self.headers = status, body, dict(headers or {})
        self.closed = False

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def close(self):
        self.closed = True

    def iter_content(self, size):
        for i in range(0, len(self._body), size):
            yield self._body[i:i + size]


class _Network:
    """`requests.get`/`head` stand-ins. `routes` maps a URL to a response (or a callable); anything else is 404.
    `seen` holds (method, url, headers, auth, allow_redirects) of every request that was made."""

    def __init__(self, routes):
        self.routes, self.seen = routes, []

    def _answer(self, method, url, **kwargs):
        self.seen.append((method, url, dict(kwargs.get('headers') or {}), kwargs.get('auth'),
                          kwargs.get('allow_redirects')))
        answer = self.routes.get((method, url), self.routes.get(url))
        return answer() if callable(answer) else (answer or _Response(404))

    def get(self, url, **kwargs):
        return self._answer('GET', url, **kwargs)

    def head(self, url, **kwargs):
        return self._answer('HEAD', url, **kwargs)

    def patch(self):
        return mock.patch.multiple(acs.requests, get=self.get, head=self.head)

    def credentialed(self):
        return [s for s in self.seen if s[2].get('Authorization') or s[3]]


def _target(base=BASE, ecosystem='npm', auth=None):
    return RegistryTarget(profile_id=1, name='corp', ecosystem=ecosystem, protocol=ecosystem, base_url=base,
                          headers=dict(SECRET), auth=auth, verify_tls=True, timeout=10)


def _ctx(target):
    return acs.ContentContext(session=None, catalog=SimpleNamespace(resolve=lambda ecosystem, package: [target]))


class _Case(unittest.TestCase):

    def setUp(self):
        # Every name resolves to a public address, so no test depends on DNS.
        resolver = mock.patch.object(netcheck.socket, 'getaddrinfo',
                                     return_value=[(2, 1, 6, '', ('93.184.216.34', 443))])
        resolver.start()
        self.addCleanup(resolver.stop)


class NpmTarballTestCase(_Case):

    def _packument(self, tarball):
        return json.dumps({'versions': {'1.0.0': {'dist': {'tarball': tarball}}}}).encode()

    def _fetch(self, tarball, extra=None, fetcher=acs.fetch_npm_paths):
        target = _target()
        routes = {f'{BASE}/left-pad': _Response(200, self._packument(tarball)), **(extra or {})}
        network = _Network(routes)
        with network.patch():
            result = fetcher(_ctx(target), 'left-pad', '1.0.0')
        return network, result

    def test_a_tarball_url_outside_the_profile_is_refused_and_nothing_is_sent(self):
        for tarball in OFFSITE_URLS:
            with self.subTest(tarball=tarball):
                network, result = self._fetch(tarball)
                self.assertEqual(result, ('error', None, 'corp', 'offsite'))
                self.assertEqual([s[1] for s in network.seen], [f'{BASE}/left-pad'], 'only the profile was asked')

    def test_the_profile_credential_goes_to_the_profile_only(self):
        for tarball in OFFSITE_URLS:
            with self.subTest(tarball=tarball):
                network, _ = self._fetch(tarball)
                for _, url, headers, _, _ in network.seen:
                    self.assertTrue(url.startswith(BASE), url)
                self.assertTrue(all(s[1].startswith(BASE) for s in network.credentialed()))

    def test_a_tarball_on_the_profile_host_is_read_with_the_credential(self):
        tarball = f'{BASE}/left-pad/-/left-pad-1.0.0.tgz'
        network, result = self._fetch(tarball, {tarball: _Response(200, _tarball())})
        self.assertEqual(result[0], 'ok')
        self.assertEqual(result[1], {'package/index.js'})
        sent = [s for s in network.seen if s[1] == tarball]
        self.assertEqual(sent[0][2].get('Authorization'), 'Bearer corp-secret')

    def test_the_default_port_written_out_is_the_same_origin(self):
        tarball = 'https://NEXUS.corp.example.:443/repository/npm/left-pad/-/left-pad-1.0.0.tgz'
        network, result = self._fetch(tarball, {tarball: _Response(200, _tarball())})
        self.assertEqual(result[0], 'ok')

    def test_a_redirect_to_another_host_is_not_followed(self):
        tarball = f'{BASE}/left-pad/-/left-pad-1.0.0.tgz'
        for location in ('https://registry.npmjs.org/left-pad.tgz', 'http://169.254.169.254/latest/meta-data/'):
            with self.subTest(location=location):
                network, result = self._fetch(tarball, {tarball: _Response(302, headers={'Location': location})})
                self.assertEqual(result, ('error', None, 'corp', 'offsite'))
                self.assertNotIn(location, [s[1] for s in network.seen])
                self.assertTrue(all(s[4] is False for s in network.seen), 'redirects are never followed by requests')

    def test_a_redirect_inside_the_profile_is_followed_with_the_credential(self):
        tarball = f'{BASE}/left-pad/-/left-pad-1.0.0.tgz'
        moved = f'{BASE}/blobs/left-pad-1.0.0.tgz'
        network, result = self._fetch(tarball, {tarball: _Response(301, headers={'Location': '/repository/npm/blobs/left-pad-1.0.0.tgz'}),
                                                moved: _Response(200, _tarball())})
        self.assertEqual(result[0], 'ok')
        self.assertEqual([s[1] for s in network.seen][-2:], [tarball, moved])
        self.assertTrue(all(s[2].get('Authorization') for s in network.seen))

    def test_a_redirect_loop_ends(self):
        tarball = f'{BASE}/left-pad/-/left-pad-1.0.0.tgz'
        network, result = self._fetch(tarball, {tarball: lambda: _Response(302, headers={'Location': tarball})})
        self.assertEqual(result[0], 'error')
        self.assertLessEqual(len(network.seen), 1 + acs._MAX_REDIRECTS + 1)

    def test_a_profile_host_that_resolves_to_a_blocked_address_is_not_requested_at_all(self):
        network = _Network({})
        with network.patch(), mock.patch.object(netcheck.socket, 'getaddrinfo',
                                                return_value=[(2, 1, 6, '', ('169.254.169.254', 443))]):
            status, body = acs.http_get(f'{BASE}/left-pad', target=_target(), max_bytes=1000)
        self.assertEqual((status, body), ('error', 'offsite'))
        self.assertEqual(network.seen, [])

    def test_a_literal_metadata_profile_host_is_not_requested_either(self):
        network = _Network({})
        target = _target(base='http://169.254.169.254/repo')
        with network.patch():
            self.assertEqual(acs.http_get('http://169.254.169.254/repo/x', target=target, max_bytes=1000),
                             ('error', 'offsite'))
            self.assertIsNone(acs.http_exists('http://169.254.169.254/repo/x.zip', target=target))
        self.assertEqual(network.seen, [])

    def test_basic_auth_is_not_sent_off_site_either(self):
        target = _target(auth=('user', 'secret'))
        network = _Network({})
        with network.patch():
            self.assertEqual(acs.http_get(OFFSITE_URLS[0], target=target, max_bytes=1000), ('error', 'offsite'))
        self.assertEqual(network.credentialed(), [])


class PublicRequestTestCase(_Case):
    """Without a profile: any URL, no name resolution, and a redirect is followed only within the request's own origin
    (ADV-15-F1 review O-1, `_open_public`)."""

    def test_a_public_request_follows_redirects_and_is_not_judged_by_origin(self):
        network = _Network({'https://repo1.maven.org/a.jar': _Response(200, b'abc')})
        with network.patch(), mock.patch.object(netcheck.socket, 'getaddrinfo',
                                                side_effect=AssertionError('no name resolution for a public request')):
            self.assertEqual(acs.http_get('https://repo1.maven.org/a.jar', max_bytes=10), ('ok', b'abc'))
        self.assertIs(network.seen[0][4], False, 'redirects are judged by _open_public, not followed by requests')

    def test_a_public_head_follows_a_redirect_only_within_its_origin(self):
        network = _Network({'https://repo1.maven.org/a.zip': _Response(302, headers={'Location': '/b.zip'}),
                            'https://repo1.maven.org/b.zip': _Response(200)})
        with network.patch():
            self.assertTrue(acs.http_exists('https://repo1.maven.org/a.zip'))
        self.assertEqual([s[1] for s in network.seen], ['https://repo1.maven.org/a.zip', 'https://repo1.maven.org/b.zip'])
        self.assertIs(network.seen[0][4], False)
        network = _Network({'https://repo1.maven.org/a.zip': _Response(302, headers={'Location': 'https://evil.example/a.zip'})})
        with network.patch():
            self.assertIsNone(acs.http_exists('https://repo1.maven.org/a.zip'))
        self.assertEqual([s[1] for s in network.seen], ['https://repo1.maven.org/a.zip'])


class HttpExistsTestCase(_Case):

    def test_an_offsite_url_is_no_answer_and_sends_nothing(self):
        network = _Network({})
        with network.patch():
            for url in OFFSITE_URLS:
                with self.subTest(url=url):
                    self.assertIsNone(acs.http_exists(url, target=_target()))
        self.assertEqual(network.seen, [])

    def test_a_url_of_the_profile_is_asked_with_the_credential(self):
        url = f'{BASE}/x.zip'
        network = _Network({url: _Response(200)})
        with network.patch():
            self.assertTrue(acs.http_exists(url, target=_target()))
        self.assertEqual(network.seen[0][2].get('Authorization'), 'Bearer corp-secret')
        self.assertIs(network.seen[0][4], False)

    def test_a_redirect_to_another_host_is_not_followed(self):
        url = f'{BASE}/x.zip'
        network = _Network({url: _Response(302, headers={'Location': 'https://registry.npmjs.org/x.zip'})})
        with network.patch():
            self.assertIsNone(acs.http_exists(url, target=_target()))
        self.assertEqual([s[1] for s in network.seen], [url])

    def test_the_get_fallback_after_a_refused_head_is_judged_the_same_way(self):
        url = f'{BASE}/x.zip'
        network = _Network({('HEAD', url): _Response(405),
                            ('GET', url): _Response(302, headers={'Location': 'https://registry.npmjs.org/x.zip'})})
        with network.patch():
            self.assertIsNone(acs.http_exists(url, target=_target()))
        self.assertEqual([(s[0], s[1]) for s in network.seen], [('HEAD', url), ('GET', url)])


class PypiTestCase(_Case):
    BASE = 'https://nexus.corp.example/repository/pypi/simple'

    def _target(self):
        return _target(base=self.BASE, ecosystem='pypi')

    def _index(self, *hrefs):
        return ''.join(f'<a href="{h}">x</a>' for h in hrefs).encode()

    def test_a_simple_link_on_another_host_is_refused_by_the_content_check(self):
        for href in ('https://files.pythonhosted.org/packages/x/leftpad-1.0-py3-none-any.whl',
                     'http://169.254.169.254/leftpad-1.0-py3-none-any.whl'):
            with self.subTest(href=href):
                network = _Network({f'{self.BASE}/leftpad/': _Response(200, self._index(href))})
                with network.patch():
                    result = acs.fetch_pypi_paths(_ctx(self._target()), 'leftpad', '1.0')
                self.assertEqual(result, ('error', None, 'corp', 'offsite'))
                self.assertEqual([s[1] for s in network.seen], [f'{self.BASE}/leftpad/'])

    def test_a_relative_simple_link_is_read_with_the_credential(self):
        archive = f'{self.BASE}/leftpad/leftpad-1.0-py3-none-any.whl'
        network = _Network({f'{self.BASE}/leftpad/': _Response(200, self._index('leftpad-1.0-py3-none-any.whl#sha256=ab')),
                            archive: _Response(200, wheel('leftpad', '1.0'))})
        with network.patch():
            status, paths, _, _ = acs.fetch_pypi_paths(_ctx(self._target()), 'leftpad', '1.0')
        self.assertEqual(status, 'ok')
        self.assertIn('leftpad/api.py', paths)
        self.assertTrue(all(s[2].get('Authorization') for s in network.seen))

    def test_the_cpe_artifact_path_refuses_the_same_links(self):
        href = 'https://files.pythonhosted.org/packages/x/leftpad-1.0-py3-none-any.whl'
        network = _Network({f'{self.BASE}/leftpad/': _Response(200, self._index(href))})
        with network.patch():
            row = cas.fetch_pypi(_ctx(self._target()), 'leftpad', '1.0')
        self.assertEqual(row['status'], 'error')
        self.assertIn('offsite', row['error'])
        self.assertEqual([s[1] for s in network.seen], [f'{self.BASE}/leftpad/'])
        self.assertEqual([s for s in network.credentialed() if not s[1].startswith(self.BASE)], [])


class CpeNpmTestCase(_Case):

    def _document(self, tarball):
        return json.dumps({'versions': {'1.0.0': {'dist': {'tarball': tarball}}}}).encode()

    def test_the_cpe_artifact_path_refuses_an_offsite_tarball(self):
        for tarball in OFFSITE_URLS[:2]:
            with self.subTest(tarball=tarball):
                network = _Network({f'{BASE}/left-pad': _Response(200, self._document(tarball))})
                with network.patch():
                    row = cas.fetch_npm(_ctx(_target()), 'left-pad', '1.0.0')
                self.assertEqual(row['status'], 'error')
                self.assertIn('offsite', row['error'])
                self.assertEqual([s[1] for s in network.seen], [f'{BASE}/left-pad'])

    def test_the_cpe_artifact_path_reads_a_tarball_on_the_profile(self):
        tarball = f'{BASE}/left-pad/-/left-pad-1.0.0.tgz'
        network = _Network({f'{BASE}/left-pad': _Response(200, self._document(tarball)),
                            tarball: _Response(200, _tarball())})
        with network.patch():
            row = cas.fetch_npm(_ctx(_target()), 'left-pad', '1.0.0')
        self.assertNotEqual(row['status'], 'error', row)
        self.assertEqual(network.seen[-1][2].get('Authorization'), 'Bearer corp-secret')

    def test_the_cpe_artifact_path_does_not_follow_a_redirect_off_site(self):
        tarball = f'{BASE}/left-pad/-/left-pad-1.0.0.tgz'
        network = _Network({f'{BASE}/left-pad': _Response(200, self._document(tarball)),
                            tarball: _Response(302, headers={'Location': 'https://registry.npmjs.org/x.tgz'})})
        with network.patch():
            row = cas.fetch_npm(_ctx(_target()), 'left-pad', '1.0.0')
        self.assertEqual(row['status'], 'error')
        self.assertNotIn('https://registry.npmjs.org/x.tgz', [s[1] for s in network.seen])


def _raises(exc):
    def answer():
        raise exc
    return answer


class CpeReadFailureTextTestCase(_Case):
    """A failed PyPI or npm read keeps the short HTTP text `http_get` answers, in the shape Maven has (`jar error: HTTP 401`)
    and nothing else: no response content, URL or exception text (2026-10-17)."""

    PYPI = 'https://nexus.corp.example/repository/pypi/simple'
    INDEX = f'{PYPI}/leftpad/'
    TARBALL = f'{BASE}/left-pad/-/left-pad-1.0.0.tgz'
    DOCUMENT = json.dumps({'versions': {'1.0.0': {'dist': {'tarball': TARBALL}}}}).encode()
    SECRET_BODY = b'secret response content https://private.example/token'

    def _pypi(self, answer):
        network = _Network({self.INDEX: answer})
        with network.patch():
            row = cas.fetch_pypi(_ctx(_target(base=self.PYPI, ecosystem='pypi')), 'leftpad', '1.0')
        return row

    def test_a_profile_index_answering_401_stores_http_401(self):
        row = self._pypi(_Response(401, self.SECRET_BODY))
        self.assertEqual((row['status'], row['error']), ('error', 'release error: HTTP 401'))
        self.assertEqual(cas.read_failure_kind(row), 'HTTP 401')

    def test_a_profile_index_answering_500_stores_http_500(self):
        row = self._pypi(_Response(500, self.SECRET_BODY))
        self.assertEqual(row['error'], 'release error: HTTP 500')

    def test_a_profile_index_that_is_missing_is_not_found_with_no_text(self):
        row = self._pypi(_Response(404))
        self.assertEqual((row['status'], row['error']), ('not_found', 'release not_found'))

    def test_a_timeout_or_connection_error_stores_no_response_text(self):
        for exc in (acs.requests.ConnectTimeout('timed out https://private.example/x'),
                    acs.requests.ConnectionError('refused https://private.example/x')):
            with self.subTest(exc=type(exc).__name__):
                row = self._pypi(_raises(exc))
                self.assertEqual((row['status'], row['error']), ('error', 'release error'))
                self.assertEqual(cas.read_failure_kind(row), 'read error')

    def test_a_wheel_answering_403_stores_http_403(self):
        wheel_url = f'{self.PYPI}/leftpad/leftpad-1.0-py3-none-any.whl'
        index = ('<a href="leftpad-1.0-py3-none-any.whl">x</a>').encode()
        network = _Network({self.INDEX: _Response(200, index), wheel_url: _Response(403, self.SECRET_BODY)})
        with network.patch():
            row = cas.fetch_pypi(_ctx(_target(base=self.PYPI, ecosystem='pypi')), 'leftpad', '1.0')
        self.assertEqual((row['status'], row['error']), ('error', 'wheel error: HTTP 403'))
        self.assertEqual(cas.read_failure_kind(row), 'HTTP 403')

    def test_an_offsite_wheel_link_keeps_offsite_as_before(self):
        index = b'<a href="https://files.pythonhosted.org/leftpad-1.0-py3-none-any.whl">x</a>'
        network = _Network({self.INDEX: _Response(200, index)})
        with network.patch():
            row = cas.fetch_pypi(_ctx(_target(base=self.PYPI, ecosystem='pypi')), 'leftpad', '1.0')
        self.assertEqual(row['error'], 'wheel error: offsite')

    def test_an_npm_tarball_answering_403_stores_http_403(self):
        network = _Network({f'{BASE}/left-pad': _Response(200, self.DOCUMENT),
                            self.TARBALL: _Response(403, self.SECRET_BODY)})
        with network.patch():
            row = cas.fetch_npm(_ctx(_target()), 'left-pad', '1.0.0')
        self.assertEqual((row['status'], row['error']), ('error', 'tarball error: HTTP 403'))
        self.assertEqual(cas.read_failure_kind(row), 'HTTP 403')

    def test_an_npm_tarball_answering_404_is_not_found_with_no_text(self):
        network = _Network({f'{BASE}/left-pad': _Response(200, self.DOCUMENT)})
        with network.patch():
            row = cas.fetch_npm(_ctx(_target()), 'left-pad', '1.0.0')
        self.assertEqual((row['status'], row['error']), ('not_found', 'tarball not_found'))

    def test_an_npm_tarball_timeout_stores_no_response_text(self):
        network = _Network({f'{BASE}/left-pad': _Response(200, self.DOCUMENT),
                            self.TARBALL: _raises(acs.requests.ReadTimeout('timed out https://private.example/x'))})
        with network.patch():
            row = cas.fetch_npm(_ctx(_target()), 'left-pad', '1.0.0')
        self.assertEqual((row['status'], row['error']), ('error', 'tarball error'))

    def test_an_npm_package_document_answering_401_is_a_failed_read(self):
        network = _Network({f'{BASE}/left-pad': _Response(401, self.SECRET_BODY)})
        with network.patch():
            row = cas.fetch_npm(_ctx(_target()), 'left-pad', '1.0.0')
        self.assertEqual((row['status'], row['error']), ('error', 'package document error: HTTP 401'))
        self.assertEqual(cas.read_failure_kind(row), 'HTTP 401')

    def test_an_npm_package_document_that_is_missing_still_says_the_version_is_not_in_it(self):
        network = _Network({})
        with network.patch():
            row = cas.fetch_npm(_ctx(_target()), 'left-pad', '1.0.0')
        self.assertEqual((row['status'], row['error']), ('not_found', 'version not in the package document'))

    def test_failure_note_passes_only_fixed_text(self):
        self.assertEqual(acs.failure_note('HTTP 401'), 'HTTP 401')
        self.assertEqual(acs.failure_note(acs.OFFSITE), acs.OFFSITE)
        for body in (None, b'HTTP 401', 'ConnectTimeout', 'HTTP 4011', 'HTTP 40', 'x HTTP 401', 'HTTP 401 body', ''):
            self.assertIsNone(acs.failure_note(body), body)


class CheckHostTestCase(unittest.TestCase):

    def test_check_host_is_the_host_half_of_the_address_check(self):
        self.assertFalse(netcheck.check_host('169.254.169.254').ok)
        self.assertFalse(netcheck.check_host('localhost').ok)
        self.assertFalse(netcheck.check_host('127.1').ok)
        self.assertTrue(netcheck.check_host('10.1.2.3').ok)
        self.assertFalse(netcheck.check_host('internal.example',
                                             resolver=lambda *a, **k: [(2, 1, 6, '', ('127.0.0.1', 0))]).ok)

    def test_the_resolution_is_asked_on_the_port_the_address_will_use(self):
        """0.8.7 train merge: check_host takes no scheme; without a port it resolves on 443, and check_admin_address
        passes the scheme's default (80 only for an allowed http address, RPT-03's time stamp server)."""
        asked = []

        def resolver(host, port, **kwargs):
            asked.append(port)
            return [(2, 1, 6, '', ('10.1.2.3', port))]

        self.assertTrue(netcheck.check_host('registry.example', resolver=resolver).ok)
        self.assertTrue(netcheck.check_admin_address('http://tsa.example/tsa', allow_http=True, resolver=resolver).ok)
        self.assertTrue(netcheck.check_admin_address('https://tsa.example/tsa', resolver=resolver).ok)
        self.assertTrue(netcheck.check_admin_address('https://tsa.example:8443/tsa', resolver=resolver).ok)
        self.assertEqual(asked, [443, 80, 443, 8443])


if __name__ == '__main__':
    unittest.main()
