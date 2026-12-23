"""LOGIN-05: the sign-in probe (services/login_probe.py) and the post-deploy smoke script
(scripts/login_smoke_check.py).

Nothing here talks to a network: `FakeHttp` answers as a Keycloak realm with brokered identity providers and as the
dashboard's /auth/login would, by URL, and records every request so the tests can check that no redirect is followed
and every request has the probe's timeout. Plan: internal plan LOGIN-05.
"""
import importlib.util
import io
import os
import sys
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timezone
from urllib.parse import parse_qs, urlencode, urlsplit

import requests
from requests.structures import CaseInsensitiveDict

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from services import login_probe as probe  # noqa: E402

ISSUER = 'https://sso.example/auth/realms/acme'
AUTH = ISSUER + '/protocol/openid-connect/auth'
IDP_AUTHORIZE = 'https://idp.example/oauth/authorize'
APP = 'https://dash.example'
CALLBACK = APP + '/auth/callback'

#: The provider button of the stock keycloak.v2 theme (production, 2026-10-05, evaluation probe 3).
STOCK_BUTTON = ('<div id="kc-social-providers" class="pf-v5-c-login__main-footer-band"><ul class="pf-v5-c-login__'
                'main-footer-links"><li><a id="social-{alias}" class="pf-v5-c-button pf-m-secondary pf-m-block" '
                'type="button" href="/auth/realms/acme/broker/{alias}/login?client_id=dash&amp;tab_id=x&amp;'
                'session_code=y"><span class="pf-v5-c-button__text">{alias}</span></a></li></ul></div>')
#: The repo's own theme (keycloak-theme/, parent keycloak.v2): the same social-providers.ftl inside its wrapper.
REPO_THEME_BUTTON = ('<div class="secops-idp-only"><div id="kc-social-providers"><a id="social-{alias}" '
                     'class="pf-v5-c-button pf-m-secondary" href="/auth/realms/acme/broker/{alias}/login?client_id='
                     'dash&amp;tab_id=x"><span>{alias}</span></a></div></div>')
FORM = '<form id="kc-form-login"><input name="username"><input name="password" type="password"></form>'


class FakeResponse:
    def __init__(self, status, headers=None, text='', body=None):
        self.status_code = status
        self.headers = CaseInsensitiveDict(headers or {})
        self.text = text
        self._body = body

    def json(self):
        if self._body is None:
            raise ValueError('not JSON')
        return self._body


class FakeHttp:
    """GET and POST by URL (without its query) to a handler; every request is recorded."""

    def __init__(self):
        self.routes = {}
        self.calls = []
        self.cookies = requests.cookies.RequestsCookieJar()

    def route(self, method, url, handler):
        self.routes[(method, url)] = handler

    def _call(self, method, url, params=None, data=None, allow_redirects=True, timeout=None, verify=True,
              headers=None):
        parts = urlsplit(url)
        query = {k: v[0] for k, v in parse_qs(parts.query, keep_blank_values=True).items()}
        query.update(params or {})
        base = f'{parts.scheme}://{parts.netloc}{parts.path}'
        self.calls.append({'method': method, 'url': base, 'params': query, 'data': data,
                           'allow_redirects': allow_redirects, 'timeout': timeout, 'headers': headers or {}})
        handler = self.routes.get((method, base))
        if handler is None:
            raise requests.ConnectionError(f'no route to {base}')
        return handler(query, data or {}, headers or {})

    def get(self, url, **kwargs):
        return self._call('GET', url, **kwargs)

    def post(self, url, **kwargs):
        return self._call('POST', url, **kwargs)

    def hosts(self):
        return {urlsplit(call['url']).hostname for call in self.calls}


def keycloak(http, providers=('gitlab',), button=STOCK_BUTTON, discovery=None, broker=None, empty_hint=None,
             no_hint=None):
    """A realm: a hint naming one of `providers` (case-sensitive) redirects to its broker, which hands over to the
    identity provider; no hint, an empty one or an unknown one shows the page with a button per provider."""
    meta = {'issuer': ISSUER, 'authorization_endpoint': AUTH,
            'end_session_endpoint': ISSUER + '/protocol/openid-connect/logout'}
    if discovery is not None:
        meta = discovery(meta)
    http.route('GET', ISSUER + '/.well-known/openid-configuration',
               lambda q, d, h: meta if isinstance(meta, FakeResponse) else FakeResponse(200, body=meta))

    def page():
        buttons = ''.join(button.format(alias=alias) for alias in providers)
        return FakeResponse(200, text=f'<html class="login-pf"><body>{FORM}{buttons}</body></html>')

    def auth(q, d, h):
        if q.get('redirect_uri') != CALLBACK:
            return FakeResponse(400, text='Invalid parameter: redirect_uri')
        hint = q.get('kc_idp_hint')
        if hint is None and no_hint is not None:
            return no_hint
        if hint == '' and empty_hint is not None:
            return empty_hint
        if hint and hint in providers:
            return FakeResponse(303, {'Location': f'{ISSUER}/broker/{hint}/login?session_code=s&client_id=dash'})
        return page()
    http.route('GET', AUTH, auth)
    for alias in providers:
        http.route('GET', f'{ISSUER}/broker/{alias}/login',
                   broker or (lambda q, d, h: FakeResponse(303, {'Location': IDP_AUTHORIZE + '?client_id=kc'})))
    return http


def target(alias='gitlab'):
    return probe.ProbeTarget(issuer=ISSUER, client_id='dash', redirect_uri=CALLBACK, alias=alias)


class ProbeTestCase(unittest.TestCase):

    def run_probe(self, http, alias='gitlab'):
        result = probe.run_probe(target(alias), http=http, now=datetime(2026, 10, 5, 9, 12, tzinfo=timezone.utc))
        self.assertTrue(all(call['allow_redirects'] is False for call in http.calls), 'no redirect is followed')
        self.assertTrue(all(call['timeout'] == probe.LOGIN_PROBE_TIMEOUT_SECONDS for call in http.calls))
        self.assertNotIn('idp.example', http.hosts(), 'the identity provider is never asked')
        return result

    def test_a_healthy_realm_passes_every_step(self):
        http = keycloak(FakeHttp())
        result = self.run_probe(http)
        self.assertTrue(result.ok, result.failures)
        self.assertEqual((result.failures, result.warnings, result.skipped), ([], [], []))
        self.assertEqual(result.checked_at, datetime(2026, 10, 5, 9, 12, tzinfo=timezone.utc))
        self.assertEqual(result.alias, 'gitlab')
        hinted = [c for c in http.calls if c['url'] == AUTH and c['params'].get('kc_idp_hint') == 'gitlab']
        self.assertEqual(len(hinted), 1)
        params = hinted[0]['params']
        self.assertEqual({k: params[k] for k in ('client_id', 'redirect_uri', 'response_type', 'scope')},
                         {'client_id': 'dash', 'redirect_uri': CALLBACK, 'response_type': 'code', 'scope': 'openid'})
        self.assertGreaterEqual(len(params['state']), 16)
        self.assertNotIn('login_hint', params)
        # (a) discovery, (b) hint, (c) broker, (d) no hint, (e) empty hint.
        self.assertEqual(len(http.calls), 5)

    def test_the_repo_theme_button_counts_as_shown(self):
        result = self.run_probe(keycloak(FakeHttp(), button=REPO_THEME_BUTTON))
        self.assertEqual((result.ok, result.warnings), (True, []))

    def test_alias_drift_is_a_failure_that_says_continue_shows_the_keycloak_page(self):
        # Renamed, disabled or a different case: Keycloak answers 200 with its form and no message (probes 2 and 7).
        for providers in (('GitLab',), ('gitlab-old',), ()):
            with self.subTest(providers=providers):
                result = self.run_probe(keycloak(FakeHttp(), providers=providers))
                self.assertFalse(result.ok)
                self.assertEqual(len(result.failures), 1, result.failures)
                self.assertIn("alias 'gitlab'", result.failures[0])
                self.assertIn('Keycloak page', result.failures[0])
                # The page has no button for it either: a warning, not a second failure.
                self.assertEqual(len(result.warnings), 1)
                self.assertIn('no button', result.warnings[0])

    def test_an_unregistered_callback_is_named(self):
        bad = probe.ProbeTarget(issuer=ISSUER, client_id='dash', redirect_uri=APP + '/elsewhere', alias='gitlab')
        result = probe.run_probe(bad, http=keycloak(FakeHttp()))
        self.assertFalse(result.ok)
        self.assertTrue(any('redirect_uri' in f and 'HTTP 400' in f for f in result.failures), result.failures)

    def test_a_hint_redirected_somewhere_else_fails(self):
        http = keycloak(FakeHttp())
        http.route('GET', AUTH, lambda q, d, h: FakeResponse(
            303, {'Location': ISSUER + '/login-actions/authenticate?x=1'}) if q.get('kc_idp_hint') else
            FakeResponse(200, text=STOCK_BUTTON.format(alias='gitlab')))
        result = self.run_probe(http)
        self.assertFalse(result.ok)
        self.assertIn('/login-actions/authenticate', result.failures[0])
        self.assertNotIn('x=1', result.failures[0], 'no query string (session codes) in a message')

    def test_a_broker_that_does_not_hand_over_fails(self):
        cases = {
            'error page': FakeResponse(200, text='<p>Unexpected error when authenticating with identity provider</p>'),
            'back to keycloak': FakeResponse(303, {'Location': ISSUER + '/login-actions/first-broker-login'}),
            'no location': FakeResponse(303),
        }
        for name, answer in cases.items():
            with self.subTest(name):
                result = self.run_probe(keycloak(FakeHttp(), broker=lambda q, d, h, a=answer: a))
                self.assertFalse(result.ok)
                self.assertEqual(len(result.failures), 1, result.failures)
                self.assertIn('broker', result.failures[0])

    def test_a_hidden_button_is_a_warning_not_a_failure(self):
        result = self.run_probe(keycloak(FakeHttp(), button=''))
        self.assertTrue(result.ok)
        self.assertEqual(len(result.warnings), 1)
        self.assertIn("no button for 'gitlab'", result.warnings[0])

    def test_a_page_redirected_without_a_hint_is_a_warning(self):
        # A Keycloak-side Identity Provider Redirector default: Continue still works; "Other" depends on the empty
        # hint, which step (e) checks.
        redirect = FakeResponse(303, {'Location': ISSUER + '/broker/gitlab/login?session_code=s'})
        result = self.run_probe(keycloak(FakeHttp(), no_hint=redirect))
        self.assertTrue(result.ok, result.failures)
        self.assertEqual(len(result.warnings), 1)
        self.assertIn('without a hint', result.warnings[0])

    def test_the_page_without_a_hint_failing_is_a_failure(self):
        result = self.run_probe(keycloak(FakeHttp(), no_hint=FakeResponse(500)))
        self.assertFalse(result.ok)
        self.assertIn('HTTP 500', result.failures[0])

    def test_an_empty_hint_that_redirects_fails(self):
        redirect = FakeResponse(303, {'Location': ISSUER + '/broker/gitlab/login?session_code=s'})
        result = self.run_probe(keycloak(FakeHttp(), empty_hint=redirect))
        self.assertFalse(result.ok)
        self.assertEqual(len(result.failures), 1)
        self.assertIn('empty kc_idp_hint', result.failures[0])

    def test_without_an_alias_only_discovery_and_the_empty_hint_run(self):
        http = keycloak(FakeHttp())
        result = self.run_probe(http, alias=None)
        self.assertTrue(result.ok)
        self.assertEqual(result.alias, None)
        self.assertEqual(len(result.skipped), 1)
        self.assertIn('No identity provider alias', result.skipped[0])
        self.assertEqual([(c['url'], c['params'].get('kc_idp_hint')) for c in http.calls],
                         [(ISSUER + '/.well-known/openid-configuration', None), (AUTH, '')])

    def test_discovery_failures(self):
        cases = {
            'HTTP 503': lambda m: FakeResponse(503),
            'not JSON': lambda m: FakeResponse(200, text='<html>'),
            'issuer': lambda m: dict(m, issuer='https://other.example/realms/acme'),
            'end_session_endpoint': lambda m: {k: v for k, v in m.items() if k != 'end_session_endpoint'},
        }
        for needle, discovery in cases.items():
            with self.subTest(needle):
                result = self.run_probe(keycloak(FakeHttp(), discovery=discovery))
                self.assertFalse(result.ok)
                self.assertIn(needle, result.failures[0])

    def test_no_authorization_endpoint_stops_the_probe_after_discovery(self):
        http = keycloak(FakeHttp(), discovery=lambda m: {k: v for k, v in m.items()
                                                          if k != 'authorization_endpoint'})
        result = self.run_probe(http)
        self.assertFalse(result.ok)
        self.assertEqual(len(http.calls), 1)
        self.assertIn('authorization_endpoint', result.failures[0])

    def test_an_unreachable_keycloak_is_one_failure_with_the_error_class(self):
        result = self.run_probe(FakeHttp())
        self.assertEqual(len(result.failures), 1)
        self.assertIn('ConnectionError', result.failures[0])
        self.assertNotIn('no route to', result.failures[0], "the exception's text is not quoted")

    def test_the_result_survives_a_round_trip(self):
        result = self.run_probe(keycloak(FakeHttp(), providers=('GitLab',)))
        again = probe.ProbeResult.from_dict(result.to_dict())
        self.assertEqual(again, result)
        self.assertIsNone(probe.ProbeResult.from_dict({'checked_at': 'garbage'}))
        self.assertIsNone(probe.ProbeResult.from_dict(None))

    def test_the_issuer_is_the_configured_url_and_realm(self):
        self.assertEqual(probe.issuer_of('https://sso.example/auth/', 'acme'), ISSUER)


# --- the smoke script -------------------------------------------------------------------------------------------

LOGIN_PAGE = ('<form method="post" action="/auth/login"><input type="hidden" name="csrf_token" value="tok-123">'
              '<button type="submit">Continue</button><button type="submit" name="other" value="1">Other</button>'
              '</form>')


def dashboard(http, page=LOGIN_PAGE, cache_control='no-store', continue_extra=None, other_hint=None,
              continue_hint='gitlab'):
    """/auth/login as the app draws it, and Continue as it posts: a 302 to the authorization endpoint.
    `other_hint` is what "Other sign-in options" sends: None (absent, before LOGIN-04) or a value."""
    http.route('GET', APP + '/auth/login',
               lambda q, d, h: FakeResponse(200, {'Cache-Control': cache_control} if cache_control else {}, page))

    def start(q, d, h):
        if d.get('csrf_token') != 'tok-123' or h.get('Referer') != APP + '/auth/login':
            return FakeResponse(400, text='The CSRF token is missing.')
        params = {'response_type': 'code', 'client_id': 'dash', 'redirect_uri': CALLBACK, 'scope': 'openid',
                  'state': 'st'}
        if d.get('other') == '1':
            if other_hint is not None:
                params['kc_idp_hint'] = other_hint
        else:
            if continue_hint is not None:
                params['kc_idp_hint'] = continue_hint
            params.update(continue_extra or {})
        return FakeResponse(302, {'Location': AUTH + '?' + urlencode(params)})
    http.route('POST', APP + '/auth/login', start)
    return http


def load_script():
    spec = importlib.util.spec_from_file_location('login_smoke_check',
                                                  os.path.join(ROOT, 'scripts', 'login_smoke_check.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class SmokeScriptTestCase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.script = load_script()

    def run_script(self, argv, http):
        out = io.StringIO()
        with redirect_stdout(out):
            code = self.script.main(argv, http=http)
        return code, out.getvalue()

    def healthy(self, **app):
        return dashboard(keycloak(FakeHttp()), **app)

    def test_a_healthy_install_exits_0(self):
        for other_hint in (None, ''):     # before LOGIN-04 (absent) and after (empty)
            with self.subTest(other_hint=other_hint):
                code, out = self.run_script([APP, '--alias', 'gitlab', '--press-continue'],
                                            self.healthy(other_hint=other_hint))
                self.assertEqual(code, 0, out)
                self.assertNotIn('FAIL', out)

    def test_without_press_continue_nothing_is_posted(self):
        http = self.healthy()
        code, out = self.run_script([APP, '--alias', 'gitlab', '--issuer', ISSUER, '--client-id', 'dash'], http)
        self.assertEqual(code, 0, out)
        self.assertEqual([c for c in http.calls if c['method'] == 'POST'], [])

    def test_other_must_not_carry_the_alias(self):
        code, out = self.run_script([APP, '--alias', 'gitlab', '--press-continue'], self.healthy(other_hint='gitlab'))
        self.assertEqual(code, 1)
        fails = [line for line in out.splitlines() if line.startswith('FAIL')]
        self.assertEqual(len(fails), 1, out)
        self.assertIn('other=1', fails[0])

    def test_one_line_per_failed_assertion(self):
        page = LOGIN_PAGE + '<input name="email"><input name="password">'
        code, out = self.run_script([APP, '--alias', 'gitlab', '--press-continue'],
                                    self.healthy(page=page, cache_control=None,
                                                 continue_extra={'login_hint': 'a@b.c'}))
        self.assertEqual(code, 1)
        fails = [line for line in out.splitlines() if line.startswith('FAIL')]
        self.assertEqual(len(fails), 4, out)
        joined = '\n'.join(fails)
        for needle in ('Cache-Control', 'name="email"', 'name="password"', 'login_hint'):
            self.assertIn(needle, joined)

    def test_continue_without_the_expected_alias_fails(self):
        code, out = self.run_script([APP, '--alias', 'gitlab', '--press-continue'],
                                    self.healthy(continue_hint=None))
        self.assertEqual(code, 1)
        self.assertIn('kc_idp_hint', out)

    def test_alias_drift_fails_the_script(self):
        http = dashboard(keycloak(FakeHttp(), providers=('GitLab',)))
        code, out = self.run_script([APP, '--alias', 'gitlab', '--press-continue'], http)
        self.assertEqual(code, 1)
        self.assertIn('Keycloak page', out)

    def test_a_missing_csrf_field_fails_and_continue_is_not_pressed(self):
        http = self.healthy(page='<form></form>')
        code, out = self.run_script([APP, '--alias', 'gitlab', '--press-continue', '--issuer', ISSUER,
                                     '--client-id', 'dash'], http)
        self.assertEqual(code, 1)
        self.assertIn('csrf_token', out)
        self.assertEqual([c for c in http.calls if c['method'] == 'POST'], [])

    def test_usage_errors_exit_2(self):
        for argv in ([], ['not-a-url'], [APP, '--alias', 'bad alias!'], [APP, '--alias', 'gitlab']):
            with self.subTest(argv=argv):
                err = io.StringIO()
                from contextlib import redirect_stderr
                with redirect_stderr(err):
                    code, _out = self.run_script(argv, FakeHttp())
                self.assertEqual(code, 2)


if __name__ == '__main__':
    unittest.main()
