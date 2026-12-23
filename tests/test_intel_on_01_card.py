"""INTEL-ON-01 part C: the card on the three pages and `POST /config/setup/threat-intel`.

Run with `vm_pytest.sh --guard-lite <wt> intel-on-01 tests/test_intel_on_01_decision.py
tests/test_intel_on_01_first_fetch.py tests/test_intel_on_01_card.py -q -n 2`.

What this file pins (plan section 5, part C):

* an admin and a security admin see the card on the Projects page, the setup checklist and Vuln intelligence; nobody
  else does, and their POST is refused, as is the shared demo account's and one without a CSRF token;
* the hosts and ecosystems are the current settings', never a credential; the page says what is not included;
* after "on": loaded, downloading, failed or not finished per source, a failure naming the host and linking to the page
  with its Fetch now button, never an exception's text; gone when both steps have succeeded, and after a week;
* a setting that cannot be read: the pages answer, without the card.
"""
import os
import re
import sys
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests.test_intel_on_01_decision import ADVISORY, DECISION, FETCH, START, IntelCase

PAGES = ('/', '/config/setup', '/config/vuln-intel')
ANSWER = '/config/setup/threat-intel'
CARD = re.compile(r'data-intel-question="(ask|status)"')
STATUS = re.compile(r'data-intel-source="([a-z]+)" data-intel-source-status="([a-z]+)"')
HOST = re.compile(r'data-intel-host>([^<]*)<')
FETCH_NOW = re.compile(r'<a href="([^"]+)"[^>]*data-intel-fetch-now')
ADVISORY_PAGE = '/config/settings/advisory#registry-advisory-advisory-data'


class PageCase(IntelCase):

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.app.config.update(SESSION_PROTECTION=None)

    def client(self, role=None):
        from flask_babel import refresh
        refresh()
        client = self.app.test_client()
        if role:
            with client.session_transaction() as sess:
                sess['_user_id'] = f'onb01-{role}'
                sess['_fresh'] = True
        return client

    def get(self, path='/config/setup', role='admin'):
        response = self.client(role).get(path)
        self.assertEqual(response.status_code, 200, f'{role} {path}')
        return response.get_data(as_text=True)

    def post(self, choice, role='admin'):
        return self.client(role).post(ANSWER, data={'choice': choice},
                                      headers={'Referer': 'http://localhost/config/setup'})


class AskTest(PageCase):

    def test_staff_see_the_question_on_the_three_pages(self):
        for role in ('admin', 'sec_admin'):
            for path in PAGES:
                html = self.get(path, role)
                self.assertEqual(CARD.findall(html), ['ask'], f'{role} {path}')
                for said in ('Threat intelligence downloads', 'Turn on and download now', 'Keep off', 'Not included:',
                             'This installation has none of it yet'):
                    self.assertIn(said, html, f'{role} {path}')

    def test_no_other_role_sees_it_or_may_answer(self):
        for role in ('manager', 'po', 'user'):
            self.assertIsNone(CARD.search(self.get('/', role)), role)
            with mock.patch(START) as start:
                self.assertEqual(self.post('on', role).status_code, 403, role)
            start.assert_not_called()
        self.assertEqual(self.client().post(ANSWER, data={'choice': 'on'}).status_code, 302)
        self.assertEqual((self.value(FETCH), self.value(ADVISORY), self.row(DECISION)), ('false', 'false', None))

    def test_the_shared_demo_account_neither_sees_it_nor_answers(self):
        with mock.patch.dict(os.environ, {'DEMO_SHARED_ACCOUNT': 'onb01-admin@example.com'}), \
                mock.patch(START) as start:
            self.assertIsNone(CARD.search(self.get('/', 'admin')))
            self.assertIn(self.post('on', 'admin').status_code, (303, 403))
        start.assert_not_called()
        self.assertEqual((self.value(FETCH), self.row(DECISION)), ('false', None))

    def test_a_post_without_a_csrf_token_is_refused(self):
        with mock.patch.dict(self.app.config, {'WTF_CSRF_ENABLED': True}):
            self.assertEqual(self.post('on').status_code, 400)
        self.assertIsNone(self.row(DECISION))

    def test_the_hosts_and_ecosystems_are_the_current_settings(self):
        html = self.get()
        self.assertEqual(HOST.findall(html), ['epss.empiricalsecurity.com', 'www.cisa.gov',
                                              'osv-vulnerabilities.storage.googleapis.com'])
        self.assertIn('about 310 MB together', html)
        self.setting('VULN_INTEL_KEV_URL', 'https://mirror:hidden-password@mirror.example.com:8443/kev.json')
        self.setting('VULN_INTEL_ADVISORY_ECOSYSTEMS', 'npm,pypi')
        html = self.get()
        self.assertEqual(HOST.findall(html)[1], 'mirror.example.com:8443')
        self.assertNotIn('hidden-password', html)
        self.assertIn('One archive per ecosystem (npm, PyPI)', html)
        self.assertNotIn('310 MB', html)

    def test_it_says_what_was_loaded_before(self):
        from models.native import NativeVulnIntelIngestLog
        self.db.session.add(NativeVulnIntelIngestLog(source='epss', mode='manual', record_count=7))
        self.db.session.commit()
        html = self.get()
        self.assertIn('Uploaded by hand:', html)
        self.assertNotIn('This installation has none of it yet', html)

    def test_it_is_in_turkish_for_a_turkish_reader(self):
        user = self.user('admin')
        user.locale = 'tr'
        self.db.session.commit()
        try:
            html = self.get()
        finally:
            self.user('admin').locale = 'en'
            self.db.session.commit()
        for said in ('Zafiyet istihbaratı indirmeleri', 'Aç ve şimdi indir', 'Kapalı kalsın'):
            self.assertIn(said, html)

    def test_the_checklist_item_points_to_the_question(self):
        self.assertIn('until you answer the question at the top of this page', self.get())
        self.setting(DECISION, 'off')
        html = self.get()
        self.assertNotIn('answer the question at the top', html)
        self.assertIn('until you turn them on or upload the files', html)

    def test_a_setting_that_cannot_be_read_leaves_the_pages_without_the_card(self):
        from services.settings_service import SettingUnreadable
        with mock.patch('services.intel_onboarding_service._decision', side_effect=SettingUnreadable('secret text')):
            for path in PAGES:
                html = self.get(path)
                self.assertIsNone(CARD.search(html), path)
                self.assertNotIn('secret text', html)


class AnswerRouteTest(PageCase):

    def test_on_goes_back_to_the_page_and_shows_the_download(self):
        with mock.patch(START) as start:
            response = self.post('on')
        start.assert_called_once()
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.headers['Location'].endswith('/config/setup'), response.headers['Location'])
        self.assertEqual(self.value(DECISION), 'on')
        html = self.get()
        self.assertEqual(CARD.findall(html), ['status'])
        self.assertEqual(STATUS.findall(html), [('epss', 'downloading'), ('kev', 'downloading'),
                                                ('osv', 'downloading')])

    def test_off_removes_the_card_and_changes_no_switch(self):
        with mock.patch(START) as start:
            self.assertEqual(self.post('off').status_code, 302)
        start.assert_not_called()
        self.assertEqual((self.value(FETCH), self.value(ADVISORY), self.value(DECISION)), ('false', 'false', 'off'))
        for path in PAGES:
            self.assertIsNone(CARD.search(self.get(path)), path)

    def test_another_site_is_not_redirected_to(self):
        with mock.patch(START):
            response = self.client('admin').post(ANSWER, data={'choice': 'off'},
                                                 headers={'Referer': 'https://evil.example.net/x'})
        self.assertNotIn('evil.example.net', response.headers['Location'])

    def test_an_unknown_choice_is_a_bad_request(self):
        self.assertEqual(self.post('maybe').status_code, 400)
        self.assertIsNone(self.row(DECISION))

    def test_a_failed_save_shows_no_exception_text_and_keeps_the_question(self):
        with mock.patch('utils.audit.commit_audited_transaction', side_effect=RuntimeError('SECRET-EXCEPTION')):
            response = self.client('admin').post(ANSWER, data={'choice': 'on'}, follow_redirects=True)
        html = response.get_data(as_text=True)
        self.assertNotIn('SECRET-EXCEPTION', html)
        self.assertIn('Your answer could not be saved. Nothing was changed.', html)
        self.assertEqual((self.value(FETCH), self.row(DECISION)), ('false', None))


class StatusTest(PageCase):
    """The answer is two days old, so a run can be any age since without crossing the day of the answer."""

    def setUp(self):
        super().setUp()
        self.setting(FETCH, 'true')
        self.setting(ADVISORY, 'true')
        self.setting(DECISION, 'on')
        self.decided(timedelta(days=2))

    def decided(self, ago):
        from models import SystemSetting
        self.db.session.get(SystemSetting, DECISION).updated_at = datetime.now(timezone.utc) - ago
        self.db.session.commit()

    def run_of(self, job, status, ago=timedelta(minutes=5), error=None):
        from models.dashboard import ScheduledJobRun
        self.db.session.add(ScheduledJobRun(job_name=job, status=status, error=error,
                                            started_at=datetime.now(timezone.utc) - ago))
        self.db.session.commit()

    def load(self, source, count):
        from models.native import NativeVulnIntelIngestLog
        self.db.session.add(NativeVulnIntelIngestLog(source=source, mode='auto', record_count=count))
        self.db.session.commit()

    def test_downloading_then_loaded_per_source(self):
        self.run_of('vuln_intel_fetch', 'running')
        self.load('epss', 1234)
        self.run_of('advisory_intel_fetch', 'running')
        self.load('advisory', 10)
        html = self.get()
        self.assertEqual(STATUS.findall(html), [('epss', 'loaded'), ('kev', 'downloading'), ('osv', 'downloading')])
        self.assertIn('1234 records', html)

    def test_the_advisory_count_is_every_ecosystem_of_the_run(self):
        self.run_of('advisory_intel_fetch', 'success')
        self.load('advisory', 10)
        self.load('advisory', 32)
        html = self.get()
        self.assertEqual(dict(STATUS.findall(html))['osv'], 'loaded')
        self.assertIn('42 records', html)

    def test_a_failure_names_the_host_and_links_to_that_sources_fetch_now(self):
        self.run_of('vuln_intel_fetch', 'failed', error='SECRET-EXCEPTION')
        self.run_of('advisory_intel_fetch', 'partial', error='SECRET-EXCEPTION')
        html = self.get()
        self.assertEqual(STATUS.findall(html), [('epss', 'failed'), ('kev', 'failed'), ('osv', 'failed')])
        for host in ('epss.empiricalsecurity.com', 'www.cisa.gov', 'osv-vulnerabilities.storage.googleapis.com'):
            self.assertIn(f'The download from {host} failed.', html)
        self.assertEqual(FETCH_NOW.findall(html), ['/config/vuln-intel', '/config/vuln-intel', ADVISORY_PAGE])
        self.assertNotIn('SECRET-EXCEPTION', html)

    def test_a_download_a_restart_cut_off_is_said_not_to_have_finished(self):
        self.run_of('vuln_intel_fetch', 'running', ago=timedelta(hours=2))
        html = self.get()
        self.assertEqual(STATUS.findall(html), [('epss', 'unfinished'), ('kev', 'unfinished'), ('osv', 'missing')])
        self.assertIn('started and did not finish', html)

    def test_it_goes_when_both_steps_have_succeeded(self):
        self.run_of('vuln_intel_fetch', 'success')
        self.assertIsNotNone(CARD.search(self.get()))
        self.run_of('advisory_intel_fetch', 'success')
        for path in PAGES:
            self.assertIsNone(CARD.search(self.get(path)), path)

    def test_a_switch_turned_off_again_is_not_waited_for(self):
        self.run_of('vuln_intel_fetch', 'success')
        self.setting(ADVISORY, 'false')
        self.assertIsNone(CARD.search(self.get()))

    def test_it_goes_after_a_week_in_any_case(self):
        self.decided(timedelta(days=8))
        self.assertIsNone(CARD.search(self.get()))


if __name__ == '__main__':
    unittest.main()
