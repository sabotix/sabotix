"""PROD-05 part B (K18 b): an installation without a valid licence opens only the licence page.

Checked here, on a migrated schema with licences signed by a key made in the test:

- **nothing changes with the flag unset**: no state of the licence closes a page, and the gate is not even asked;
- the matrix: every licence state that is not `active` x every role sends a page to the licence page (the path kept as
  `next`), a person who is not signed in to the sign-in, and an `active` licence opens everything;
- the licence page: an administrator or security administrator reads the state and installs a licence (the `next`
  stays local, a refusal is a fixed sentence, a valid licence opens the installation and writes its audit row); every
  other role gets an information page with no form, and a 403 on the upload;
- machines (the REST APIs) get a JSON 403 with the state and a fixed sentence, and nothing is imported; the manual scan
  callback reaches its own credential check (401 without one; the dead_letter path is tests/test_prod_05_followups.py);
  the webhook intake answers the same 404 as every closed hook (INTG-09), locked or unreadable, and its view
  is never reached;
- a licence that cannot be read is a 503, never "no licence" and never open; with no trusted key the gate stays open;
- the exempt endpoints (health, static, the sign-in, the language switch, the old licence form) pass;
- a sweep over the URL map, for several locked states and once without a sign-in: every endpoint that is not exempt is
  closed and none answers 200, so a route added later is closed by default;
- the scheduler: a locked installation returns before a job takes its claim, the exempt jobs run, every job in
  `app.py` goes through the wrapper, and the intel chain runs its first step only.
"""
import io
import os
import re
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services import intel_chain_service, licence_gate, licence_service as ls
from services.schedule import TIMETABLE
from tests.intel_feed_support import FeedSigner, LicenceBuilder
from tests.prod_05_support import EXPIRED, MANAGERS, ORDINARY_PAGE, ROLES, STATES, Prod05Case
from tests.prod_05_support import now as datetime_now

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _licence_location(response):
    return response.headers.get('Location', '')


def _where(response):
    """(path, next) of a redirect, whatever way the query string is encoded."""
    from urllib.parse import parse_qs, urlsplit
    parts = urlsplit(_licence_location(response))
    return parts.path, parse_qs(parts.query).get('next', [None])[0]


class FlagUnsetTestCase(Prod05Case):
    """The flag is the customer chart's; ours is unset, and nothing about a licence may change what our pages do."""

    def test_no_state_closes_a_page_and_the_gate_is_not_asked(self):
        for state in STATES:
            self.put_in_state(state)
            for role in ROLES:
                with self.subTest(state=state, role=role):
                    client = self.client_for(role)
                    with mock.patch.object(licence_gate, 'locked', side_effect=AssertionError('asked')) as asked:
                        response = client.get(ORDINARY_PAGE)
                    self.assertEqual(response.status_code, 200)
                    asked.assert_not_called()

    def test_a_flag_that_means_off_is_off(self):
        self.put_in_state('expired')
        for value in ('', '0', 'false', 'off', 'no'):
            with self.subTest(value=value):
                self.flag(value)
                self.assertEqual(self.client_for('user').get(ORDINARY_PAGE).status_code, 200)

    def test_machines_and_jobs_are_not_held_back(self):
        self.put_in_state('not_installed')
        response = self.anonymous().post('/api/v3/import-scan/')
        self.assertNotEqual(response.get_json(silent=True) and response.get_json().get('error'), 'licence_not_valid')
        ran = []
        licence_gate.gated_job(self.app, 'take_snapshot_job', lambda: ran.append(1))()
        self.assertEqual(ran, [1])

    def test_the_licence_page_is_there_but_the_gate_is_not_involved(self):
        self.put_in_state('expired')
        self.assertEqual(self.client_for('admin').get('/licence/').status_code, 200)


class MatrixTestCase(Prod05Case):

    def test_a_locked_installation_sends_every_signed_in_role_to_the_licence_page(self):
        self.flag()
        for state in STATES:
            self.put_in_state(state)
            for role in ROLES:
                with self.subTest(state=state, role=role):
                    response = self.client_for(role).get(ORDINARY_PAGE)
                    self.assertEqual(response.status_code, 302)
                    self.assertEqual(_where(response), ('/licence/', ORDINARY_PAGE))

    def test_the_query_string_is_kept_in_next(self):
        self.flag()
        self.put_in_state('expired')
        response = self.client_for('admin').get('/findings?severity=Critical')
        self.assertEqual(_where(response), ('/licence/', '/findings?severity=Critical'))

    def test_a_post_is_sent_to_the_licence_page_without_a_next(self):
        self.flag()
        self.put_in_state('expired')
        response = self.client_for('admin').post('/config/products', data={'action': 'create', 'name': 'x'})
        self.assertEqual(response.status_code, 302)
        self.assertEqual(_where(response), ('/licence/', None))

    def test_a_person_who_is_not_signed_in_goes_to_the_sign_in(self):
        self.flag()
        for state in STATES:
            self.put_in_state(state)
            with self.subTest(state=state):
                response = self.anonymous().get(ORDINARY_PAGE)
                self.assertEqual(response.status_code, 302)
                self.assertIn('/auth/login', _licence_location(response))

    def test_an_active_licence_opens_everything(self):
        self.flag()
        self.put_in_state('active')
        for role in ROLES:
            with self.subTest(role=role):
                self.assertEqual(self.client_for(role).get(ORDINARY_PAGE).status_code, 200)

    def test_the_gate_reads_the_state_on_every_request(self):
        self.flag()
        self.put_in_state('active')
        client = self.client_for('admin')
        self.assertEqual(client.get(ORDINARY_PAGE).status_code, 200)
        self.put_in_state('expired')
        self.assertEqual(client.get(ORDINARY_PAGE).status_code, 302)
        self.install()
        self.assertEqual(client.get(ORDINARY_PAGE).status_code, 200)

    def test_no_trusted_key_leaves_the_gate_open(self):
        self.flag()
        self.put_in_state('not_installed')
        with mock.patch('services.licence_keys.LICENCE_KEYS', ()), self.assertLogs(licence_gate.logger, 'ERROR'):
            self.assertIsNone(licence_gate.locked(self.db.session))
            self.assertEqual(self.client_for('user').get(ORDINARY_PAGE).status_code, 200)

    def test_a_licence_that_cannot_be_read_is_a_503_and_opens_nothing(self):
        self.flag()
        client = self.client_for('admin')
        with mock.patch.object(ls, 'licence_status', side_effect=RuntimeError('database down')), \
                self.assertLogs(licence_gate.logger, 'ERROR'):
            page = client.get(ORDINARY_PAGE)
            api = self.anonymous().get('/api/v3/openapi.json')
        self.assertEqual(page.status_code, 503)
        self.assertNotIn('database down', page.get_data(as_text=True))
        self.assertEqual(api.status_code, 503)
        self.assertEqual(api.get_json()['error'], 'licence_check_unavailable')


class LicencePageTestCase(Prod05Case):

    def setUp(self):
        super().setUp()
        self.flag()

    def test_an_administrator_reads_the_state_and_gets_the_upload_form(self):
        for state, headline in (('not_installed', 'No licence is installed'), ('expired', 'The licence has expired'),
                                ('not_yet_valid', 'The licence is not valid yet'),
                                ('invalid', 'The installed licence is not valid'),
                                ('inactive', 'The licence is not active')):
            self.put_in_state(state)
            for role in MANAGERS:
                with self.subTest(state=state, role=role):
                    response = self.client_for(role).get('/licence/')
                    html = response.get_data(as_text=True)
                    self.assertEqual(response.status_code, 200)
                    self.assertIn(headline, html)
                    self.assertIn('name="licence_file"', html)
                    self.assertIn('action="/licence/upload"', html)

    def test_other_roles_get_an_information_page_without_a_form(self):
        self.put_in_state('expired')
        for role in ('po', 'user'):
            with self.subTest(role=role):
                response = self.client_for(role).get('/licence/')
                html = response.get_data(as_text=True)
                self.assertEqual(response.status_code, 403)
                self.assertNotIn('licence_file', html)
                self.assertNotIn('/licence/upload', html)
                self.assertIn('administrator', html)

    def test_when_the_licence_is_active_only_managers_open_the_page(self):
        self.put_in_state('active', kind='trial', limits={'projects': 3})
        self.assertEqual(self.client_for('admin').get('/licence/').status_code, 200)
        self.assertEqual(self.client_for('user').get('/licence/').status_code, 403)

    def test_the_page_needs_a_sign_in(self):
        self.put_in_state('expired')
        response = self.anonymous().get('/licence/')
        self.assertEqual(response.status_code, 302)
        self.assertIn('/auth/login', _licence_location(response))

    def test_a_trial_says_so(self):
        self.put_in_state('active', kind='trial', limits={'projects': 3})
        html = self.client_for('admin').get('/licence/').get_data(as_text=True)
        self.assertIn('Trial licence', html)
        self.store(LicenceBuilder(kind='trial', **EXPIRED))
        html = self.client_for('admin').get('/licence/').get_data(as_text=True)
        self.assertIn('The trial has ended', html)

    def test_a_licence_that_cannot_be_read_gives_the_503_page(self):
        client = self.client_for('admin')
        with mock.patch.object(ls, 'licence_status', side_effect=RuntimeError('x')), \
                self.assertLogs('routes.licence', 'ERROR'):
            self.assertEqual(client.get('/licence/').status_code, 503)

    # -- installing ---------------------------------------------------------------------------------------------------

    def upload(self, client, data, *, next_path=None, name='licence.json'):
        form = {'licence_file': (io.BytesIO(data), name)}
        if next_path is not None:
            form['next'] = next_path
        return client.post('/licence/upload', data=form, content_type='multipart/form-data')

    def test_a_valid_licence_opens_the_installation_and_goes_on_to_next(self):
        self.put_in_state('not_installed')
        client = self.client_for('admin')
        response = self.upload(client, LicenceBuilder().file(self.licence_signer), next_path='/profile/')
        self.assertEqual(response.status_code, 302)
        self.assertEqual(_licence_location(response), '/profile/')
        self.assertEqual(ls.licence_status(self.db.session)['status'], ls.ACTIVE)
        self.assertEqual(client.get(ORDINARY_PAGE).status_code, 200)
        rows = self.audits('intel_licence_installed')
        self.assertEqual(len(rows), 1)

    def test_a_security_administrator_may_install_too(self):
        self.put_in_state('expired')
        response = self.upload(self.client_for('sec_admin'), LicenceBuilder().file(self.licence_signer))
        self.assertEqual(response.status_code, 302)
        self.assertEqual(ls.licence_status(self.db.session)['status'], ls.ACTIVE)

    def test_a_next_that_leaves_the_application_is_dropped(self):
        for hostile in ('//evil.example', '/\\evil.example', 'https://evil.example/', 'javascript:alert(1)'):
            with self.subTest(next=hostile):
                self.put_in_state('not_installed')
                response = self.upload(self.client_for('admin'), LicenceBuilder().file(self.licence_signer),
                                       next_path=hostile)
                self.assertEqual(response.status_code, 302)
                self.assertNotIn('evil', _licence_location(response))
                self.assertNotIn('javascript', _licence_location(response))

    def test_a_refused_file_is_a_fixed_sentence_and_the_installation_stays_locked(self):
        self.put_in_state('not_installed')
        client = self.client_for('admin')
        for data, name in ((b'garbage-12345', 'x.json'),
                           (LicenceBuilder().file(FeedSigner()), 'wrong-key.json'),
                           (LicenceBuilder(**{'not_after': LicenceBuilder().not_before.replace(year=2025)}).file(
                               self.licence_signer), 'expired.json')):
            with self.subTest(name=name):
                response = self.upload(client, data, next_path='/profile/', name=name)
                self.assertEqual(response.status_code, 302)
                self.assertEqual(_where(response), ('/licence/', '/profile/'))
                with client.session_transaction() as sess:
                    flashes = [item for item in sess.get('_flashes', [])]
                self.assertTrue(flashes and flashes[-1][0] == 'danger')
                self.assertNotIn('garbage-12345', flashes[-1][1])
                self.assertEqual(ls.licence_status(self.db.session)['status'], ls.NOT_INSTALLED)

    def test_no_file_and_an_oversized_file(self):
        self.put_in_state('not_installed')
        client = self.client_for('admin')
        response = client.post('/licence/upload', data={}, content_type='multipart/form-data')
        self.assertEqual(response.status_code, 302)
        response = self.upload(client, b'x' * (ls.MAX_FILE_BYTES + 1))
        self.assertEqual(response.status_code, 302)
        self.assertEqual(ls.licence_status(self.db.session)['status'], ls.NOT_INSTALLED)

    def test_the_same_licence_twice_changes_nothing(self):
        self.put_in_state('not_installed')
        client = self.client_for('admin')
        data = LicenceBuilder().file(self.licence_signer)
        self.upload(client, data)
        self.upload(client, data)
        self.assertEqual(len(self.audits('intel_licence_installed')), 1)

    def test_other_roles_cannot_upload(self):
        self.put_in_state('not_installed')
        for role in ('po', 'user'):
            with self.subTest(role=role):
                response = self.upload(self.client_for(role), LicenceBuilder().file(self.licence_signer))
                self.assertEqual(response.status_code, 403)
                self.assertEqual(ls.licence_status(self.db.session)['status'], ls.NOT_INSTALLED)

    def test_the_upload_needs_a_sign_in(self):
        self.put_in_state('not_installed')
        response = self.upload(self.anonymous(), LicenceBuilder().file(self.licence_signer))
        self.assertEqual(response.status_code, 302)
        self.assertEqual(ls.licence_status(self.db.session)['status'], ls.NOT_INSTALLED)

    def test_the_old_licence_form_still_works_while_locked(self):
        self.put_in_state('not_installed')
        client = self.client_for('admin')
        response = client.post('/config/vuln-intel/licence', data={
            'licence_file': (io.BytesIO(LicenceBuilder().file(self.licence_signer)), 'licence.json')},
            content_type='multipart/form-data')
        self.assertEqual(response.status_code, 302)
        self.assertNotIn('/licence/', _licence_location(response).split('#')[0].split('/config')[0] + 'x')
        self.assertEqual(ls.licence_status(self.db.session)['status'], ls.ACTIVE)


class MachineTestCase(Prod05Case):

    def setUp(self):
        super().setUp()
        self.flag()

    def assertLocked(self, response, state):
        self.assertEqual(response.status_code, 403)
        body = response.get_json()
        self.assertEqual(body['error'], 'licence_not_valid')
        self.assertEqual(body['reason'], state)
        self.assertTrue(body['message'])
        self.assertNotIn(LicenceBuilder().licence_id, str(body))
        return body

    def test_every_machine_entrance_answers_a_json_403(self):
        from models.native import NativeProduct, NativeProject
        before = (self.db.session.query(NativeProduct).count(), self.db.session.query(NativeProject).count())
        for state in STATES:
            self.put_in_state(state)
            for method, path in (('POST', '/api/v3/import-scan/'), ('POST', '/api/v2/import-scan/'),
                                 ('GET', '/api/v1/findings'), ('GET', '/api/v3/openapi.json')):
                with self.subTest(state=state, method=method, path=path):
                    response = self.anonymous().open(path, method=method)
                    if response.status_code == 404 and path.startswith('/api/v1'):
                        continue                                     # no such address in this version
                    self.assertLocked(response, state)
            with self.subTest(state=state, path='callback'):
                # Review L1: the callback checks its credential before the licence; without one it is the view's own
                # 401, as on an open installation, and says nothing of the licence.
                response = self.anonymous().post('/api/manual-scans/1/tasks/1/reports')
                self.assertEqual(response.status_code, 401)
                self.assertNotIn('licence', response.get_data(as_text=True))
        self.db.session.expire_all()
        self.assertEqual(before, (self.db.session.query(NativeProduct).count(),
                                  self.db.session.query(NativeProject).count()))

    def _webhook(self):
        """A delivery to a hook whose view would accept it: the intake switch on and a connection found. The gate must
        answer before the view, so `connection_for` is never asked."""
        from services.integrations.webhooks import service as webhooks
        with mock.patch.object(webhooks, 'inbound_enabled', return_value=True), \
                mock.patch.object(webhooks, 'connection_for') as connection_for:
            response = self.anonymous().post('/integrations/webhooks/abcdef', data=b'{}',
                                             content_type='application/json')
        connection_for.assert_not_called()
        return response

    def _closed_hook_answer(self):
        """What a closed hook answers with the flag unset: the intake switch is off in the tests."""
        os.environ.pop(ls.REQUIRED_ENV, None)
        try:
            response = self.anonymous().post('/integrations/webhooks/abcdef', data=b'{}',
                                             content_type='application/json')
        finally:
            self.flag()
        self.assertEqual(response.status_code, 404)
        return response.get_json()

    def test_the_webhook_intake_answers_the_same_404_as_a_closed_hook(self):
        """PROD-05 review M1: INTG-09's rule that every closed path answers the same 404 holds while locked, so an
        outsider cannot read the licence state (or that the installation is locked) from the intake."""
        closed = self._closed_hook_answer()
        self.assertEqual(closed, {'status': 'not_found'})
        for state in STATES:
            self.put_in_state(state)
            with self.subTest(state=state):
                response = self._webhook()
                self.assertEqual(response.status_code, 404)
                self.assertEqual(response.get_json(), closed)
                self.assertNotIn('licence', response.get_data(as_text=True))

    def test_the_webhook_intake_answers_404_when_the_licence_cannot_be_read(self):
        closed = self._closed_hook_answer()
        with mock.patch.object(ls, 'licence_status', side_effect=RuntimeError('database down')), \
                self.assertLogs(licence_gate.logger, 'ERROR'):
            response = self._webhook()
        self.assertEqual(response.status_code, 404)
        self.assertEqual(response.get_json(), closed)

    def test_an_active_licence_lets_the_webhook_reach_its_view(self):
        self.put_in_state('active')
        from services.integrations.webhooks import service as webhooks
        with mock.patch.object(webhooks, 'inbound_enabled', return_value=True), \
                mock.patch.object(webhooks, 'connection_for', return_value=None) as connection_for:
            response = self.anonymous().post('/integrations/webhooks/abcdef', data=b'{}',
                                             content_type='application/json')
        connection_for.assert_called_once_with('abcdef')
        self.assertEqual(response.status_code, 404)

    def test_a_signed_in_person_calling_the_api_gets_the_json_too(self):
        self.put_in_state('expired')
        response = self.client_for('admin').get('/api/v3/openapi.json')
        self.assertLocked(response, 'expired')

    def test_a_trial_that_ended_does_not_name_its_kind_to_a_machine(self):
        """PROD-05 R-Q6 (reviewer default): the body names the state, not the licence's kind."""
        self.put_in_state('not_installed')
        self.store(LicenceBuilder(kind='trial', **EXPIRED))
        body = self.assertLocked(self.anonymous().get('/api/v3/openapi.json'), 'expired')
        self.assertNotIn('kind', body)

    def test_an_active_licence_leaves_the_machines_alone(self):
        self.put_in_state('active')
        response = self.anonymous().get('/api/v3/openapi.json')
        self.assertNotEqual((response.get_json(silent=True) or {}).get('error'), 'licence_not_valid')


class ExemptTestCase(Prod05Case):

    def test_probes_static_and_sign_in_pass_a_locked_installation(self):
        self.flag()
        self.put_in_state('expired')
        client = self.anonymous()
        for path in ('/health', '/static/css/licence.css'):
            with self.subTest(path=path):
                response = client.get(path)
                self.assertNotEqual(response.status_code, 302, path)
                self.assertNotEqual(response.status_code, 403, path)
        login = client.get('/auth/login')
        self.assertEqual(login.status_code, 200)

    def test_the_language_switch_passes(self):
        self.flag()
        self.put_in_state('expired')
        response = self.client_for('user').post('/preferences/locale', data={'locale': 'tr'})
        self.assertNotIn('/licence/', _licence_location(response))

    def test_the_exempt_lists_name_real_things(self):
        endpoints = {rule.endpoint for rule in self.app.url_map.iter_rules()}
        for endpoint in (licence_gate.EXEMPT_ENDPOINTS | licence_gate.MACHINE_ENDPOINTS
                         | licence_gate.CLOSED_AS_NOT_FOUND | licence_gate.CHECKED_BY_VIEW):
            self.assertIn(endpoint, endpoints, endpoint)
        blueprints = {endpoint.split('.')[0] for endpoint in endpoints if '.' in endpoint}
        for blueprint in licence_gate.EXEMPT_BLUEPRINTS:
            self.assertIn(blueprint, blueprints, blueprint)


class UrlMapSweepTestCase(Prod05Case):
    """Default deny: every address of the application except the listed ones is closed to a locked installation, so a
    route someone adds next year is closed until someone lists it on purpose. Plan section 8.8 asks for every state and
    every role; the roles are `MatrixTestCase`'s on a sample of pages, so the sweep takes one signed-in role and the
    states that lock differently (review L4), and once a caller who is not signed in."""

    @staticmethod
    def _sample(rule):
        values = {}
        for argument in rule.arguments - set(rule.defaults or ()):
            converter = rule._converters.get(argument)
            name = type(converter).__name__
            values[argument] = 1 if name == 'IntegerConverter' else ('x/y' if name == 'PathConverter' else 'x')
        return rule.build(values, append_unknown=False)[1]

    def _closed(self, rule, response, *, signed_in):
        """Whether `response` is the gate's answer (or, for the endpoints that are their own gate, the view's refusal)."""
        status = response.status_code
        location = _licence_location(response)
        if status == 302 and location.startswith('/licence/'):
            return True
        if not signed_in and status == 302 and '/auth/login' in location:
            return True
        if status == 403 and (response.get_json(silent=True) or {}).get('error') == 'licence_not_valid':
            return True
        if rule.endpoint in licence_gate.CLOSED_AS_NOT_FOUND:
            return status == 404 and response.get_json(silent=True) == {'status': 'not_found'}
        if rule.endpoint in licence_gate.CHECKED_BY_VIEW:
            return status == 401                     # its credential check, before the licence (review L1)
        return False

    def _sweep(self, client_for, *, signed_in=True):
        """Every rule x method through `client_for()`. Returns (endpoints that passed, closed count, 200 answers of
        endpoints that are not exempt)."""
        passed, closed, opened = set(), 0, set()
        for rule in self.app.url_map.iter_rules():
            for method in sorted(rule.methods - {'HEAD', 'OPTIONS'}):
                try:
                    path = self._sample(rule)
                except Exception:
                    continue
                response = client_for().open(path, method=method)
                if self._closed(rule, response, signed_in=signed_in):
                    closed += 1
                    continue
                passed.add(rule.endpoint)
                if response.status_code == 200:
                    opened.add(rule.endpoint)
        return passed, closed, opened

    def _assert_closed(self, client_for, *, signed_in=True):
        passed, closed, opened = self._sweep(client_for, signed_in=signed_in)
        exempt = licence_gate.EXEMPT_ENDPOINTS | {endpoint for endpoint in passed
                                                  if endpoint.split('.')[0] in licence_gate.EXEMPT_BLUEPRINTS}
        self.assertEqual(sorted(passed - exempt), [], 'endpoints a locked installation could still reach')
        self.assertEqual(sorted(opened - exempt), [], 'endpoints that answered 200 while locked')
        self.assertGreater(closed, 300)

    def _locked_in(self, state):
        self.flag()
        if state == 'clock_rollback':
            from datetime import timedelta
            from models import SystemSetting
            self.put_in_state('active')
            self.addCleanup(self._drop_trusted_time)
            ls.note_trusted_time(datetime_now() + timedelta(days=3))
            current = ls.licence_status(self.db.session)
            self.assertEqual((current['status'], current['reason']), (ls.INVALID, ls.CLOCK_ROLLBACK))
            self.assertIsNotNone(self.db.session.get(SystemSetting, ls.TRUSTED_TIME_KEY))
        else:
            self.put_in_state(state)

    def _drop_trusted_time(self):
        from models import SystemSetting
        self.db.session.rollback()
        self.db.session.query(SystemSetting).filter_by(key=ls.TRUSTED_TIME_KEY).delete()
        self.db.session.commit()
        ls.invalidate_cache()

    def test_every_endpoint_that_is_not_exempt_is_closed(self):
        self._locked_in('expired')
        self._assert_closed(lambda: self.client_for('admin'))

    def test_the_sweep_holds_with_no_licence_installed(self):
        self._locked_in('not_installed')
        self._assert_closed(lambda: self.client_for('admin'))

    def test_the_sweep_holds_for_a_licence_that_no_longer_verifies(self):
        self._locked_in('invalid')
        self._assert_closed(lambda: self.client_for('admin'))

    def test_the_sweep_holds_for_a_clock_behind_the_trusted_time(self):
        self._locked_in('clock_rollback')
        self._assert_closed(lambda: self.client_for('admin'))

    def test_the_sweep_holds_for_a_caller_who_is_not_signed_in(self):
        """Expected: the sign-in redirect for pages, the JSON 403 for machines, the webhook's same 404, the callback's
        401; never a 200 outside the exempt endpoints."""
        self._locked_in('expired')
        self._assert_closed(self.anonymous, signed_in=False)


class SchedulerTestCase(Prod05Case):

    def run_job(self, job_id='some_job'):
        ran = []
        licence_gate.gated_job(self.app, job_id, lambda: ran.append(1) or 'done')()
        return ran

    def test_a_locked_installation_runs_no_job_and_takes_no_claim(self):
        from datetime import date
        from models import ScheduledJobClaim
        from services.job_claim_service import claim_date
        self.flag()
        self.put_in_state('expired')
        taken = []

        def job():
            from models import db
            taken.append(claim_date(db.session, 'prod05_probe', date(2030, 1, 1)))

        licence_gate.gated_job(self.app, 'some_job', job)()
        self.assertEqual(taken, [])
        self.assertEqual(self.db.session.query(ScheduledJobClaim).filter_by(job_name='prod05_probe').count(), 0)

    def test_the_job_runs_the_same_day_once_a_licence_is_installed(self):
        self.flag()
        self.put_in_state('expired')
        self.assertEqual(self.run_job(), [])
        self.install()
        self.assertEqual(self.run_job(), [1])

    def test_every_locked_state_holds_jobs_back(self):
        self.flag()
        for state in STATES:
            with self.subTest(state=state):
                self.put_in_state(state)
                self.assertEqual(self.run_job(), [])

    def test_an_active_licence_and_an_unset_flag_run_jobs(self):
        self.put_in_state('expired')
        self.assertEqual(self.run_job(), [1])                          # flag unset
        self.flag()
        self.put_in_state('active')
        self.assertEqual(self.run_job(), [1])

    def test_a_licence_that_cannot_be_read_holds_jobs_back(self):
        self.flag()
        with mock.patch.object(ls, 'licence_status', side_effect=RuntimeError('down')), \
                self.assertLogs(licence_gate.logger, 'ERROR'):
            self.assertEqual(self.run_job(), [])

    def test_the_exempt_jobs_are_the_function_itself_and_run_locked(self):
        self.flag()
        self.put_in_state('expired')
        for job_id in licence_gate.LICENCE_EXEMPT_JOBS:
            with self.subTest(job=job_id):
                function = lambda: 'ran'                                   # noqa: E731
                self.assertIs(licence_gate.gated_job(self.app, job_id, function), function)

    def test_the_exempt_jobs_are_in_the_timetable_and_the_app(self):
        source = open(os.path.join(ROOT, 'app.py'), encoding='utf-8').read()
        registered = set(re.findall(r"@_task\('([a-z_]+)'\)", source))
        self.assertTrue(registered)
        self.assertEqual(sorted(registered - set(TIMETABLE)), [])
        self.assertEqual(sorted(set(licence_gate.LICENCE_EXEMPT_JOBS) - registered), [])
        for reason in licence_gate.LICENCE_EXEMPT_JOBS.values():
            self.assertTrue(reason.strip())

    def test_every_job_goes_through_the_wrapper(self):
        source = open(os.path.join(ROOT, 'app.py'), encoding='utf-8').read()
        self.assertEqual(source.count('scheduler.task('), 1, 'a job registered outside _task would skip the gate')
        self.assertIn('register(licence_gate.gated_job(app, job_id, function))', source)
        for path in ('services', 'routes'):
            for name in os.listdir(os.path.join(ROOT, path)):
                if name.endswith('.py') and name != 'schedule.py':
                    text = open(os.path.join(ROOT, path, name), encoding='utf-8').read()
                    self.assertNotIn('scheduler.task(', text, name)
                    self.assertNotIn('.add_job(', text, name)

    def _chain(self):
        ran = []
        steps = tuple((name, (lambda app, n=name: ran.append(n))) for name in intel_chain_service.INTEL_CHAIN_STEPS)
        with mock.patch.object(intel_chain_service, '_steps', return_value=steps):
            intel_chain_service.run_intel_chain(self.app)
        return ran

    def test_the_intel_chain_runs_its_first_step_only_while_locked(self):
        self.flag()
        self.put_in_state('expired')
        self.assertEqual(self._chain(), ['intel_feed_fetch'])
        self.assertEqual(intel_chain_service.INTEL_CHAIN_STEPS[0], 'intel_feed_fetch')

    def test_the_intel_chain_runs_whole_when_open(self):
        self.assertEqual(self._chain(), list(intel_chain_service.INTEL_CHAIN_STEPS))          # flag unset
        self.flag()
        self.put_in_state('active')
        self.assertEqual(self._chain(), list(intel_chain_service.INTEL_CHAIN_STEPS))


if __name__ == '__main__':
    unittest.main()
