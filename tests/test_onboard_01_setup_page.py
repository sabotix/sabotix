"""ONBOARD-01 part A: the setup checklist page, its sidebar item and the two actions of the card (routes/setup.py).

Run with `vm_pytest.sh --guard-lite <wt> onboard01-a tests/test_onboard_01_checklist.py
tests/test_onboard_01_setup_page.py -q -n 2`.

What this file pins (plan section 2.1, part A acceptance 3, 4, 8, 9):

* `GET /config/setup` answers 200 to an admin and a sec_admin and 403 to a user, a project owner and a manager; a
  signed-out request is sent to sign in; the page draws the fifteen items in three groups;
* a sec_admin is drawn no link to a page only an administrator opens (Connections, Runners, Instance branding) and
  reads "An administrator sets this up." instead;
* the page answers 200 with every HTTP client made to fail, and with a reader that raises: that item says "Cannot be
  read" and the exception's text is not in the answer;
* the sidebar item is in Administration for admin and sec_admin and for nobody else;
* "Do not show this card" and "Show the card again": POST only, refused without a CSRF token, refused (403, nothing
  stored) for every other role, redirected to the page the form was on and never to another site; the restore button
  is drawn only for the person who dismissed the card;
* the card partial draws nothing for None, and a link and a CSRF form otherwise.
"""
import os
import re
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests.test_onboard_01_checklist import ORDER, ChecklistCase

PAGE = '/config/setup'
DISMISS = '/config/setup/card/dismiss'
RESTORE = '/config/setup/card/restore'
ITEM = re.compile(r'data-setup-item="([a-z_]+)" data-setup-status="([a-z_]+)"')
ITEM_BLOCK = re.compile(r'<li[^>]*data-setup-item="([a-z_]+)"[^>]*>(.*?)</li>', re.S)
LINK = re.compile(r'<a href="([^"]+)"[^>]*data-setup-link')
CARD = "{% import 'setup/_card.html' as setup_ui %}{{ setup_ui.setup_card(card) }}"


class SetupPageCase(ChecklistCase):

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

    def page(self, role='admin'):
        response = self.client(role).get(PAGE)
        self.assertEqual(response.status_code, 200)
        return response.get_data(as_text=True)

    def url(self, endpoint, **values):
        from flask import url_for
        with self.app.test_request_context('/'):
            return url_for(endpoint, **values)

    def hint_rows(self):
        from models.dashboard import UserHint
        self.db.session.expire_all()
        return [(row.user_id, row.hint_key, row.dismissed) for row in self.db.session.query(UserHint).all()]


class PageTest(SetupPageCase):

    def test_admin_and_sec_admin_open_the_page_and_nobody_else_does(self):
        for role in ('admin', 'sec_admin'):
            html = self.page(role)
            self.assertIn('Setup checklist', html)
            self.assertEqual([key for key, _status in ITEM.findall(html)], ORDER, role)
            for label in ('To see your first findings', 'Recommended', 'Optional'):
                self.assertIn(label, html)
            self.assertIn('No step is forced, and no step blocks another.', html)
        for role in ('manager', 'po', 'user'):
            response = self.client(role).get(PAGE)
            self.assertEqual(response.status_code, 403, role)
            self.assertNotIn('data-setup-checklist', response.get_data(as_text=True))
        signed_out = self.client().get(PAGE)
        self.assertEqual(signed_out.status_code, 302)
        self.assertNotIn('data-setup-checklist', signed_out.get_data(as_text=True))

    def test_the_page_says_what_is_open_and_what_is_done_from_the_data(self):
        states = dict(ITEM.findall(self.page()))
        self.assertEqual((states['dashboard_url'], states['first_project'], states['first_scan']),
                         ('todo', 'todo', 'todo'))
        self.assertEqual(states['ai_review'], 'not_set')
        self.assertEqual((states['policy'], states['branding']), ('info', 'info'))
        self.address()
        self.scan_result(self.project())
        html = self.page()
        states = dict(ITEM.findall(html))
        self.assertEqual((states['dashboard_url'], states['first_project'], states['first_scan']),
                         ('done', 'done', 'done'))
        self.assertIn('Links in e-mails and issues use https://dash.onb01.example.', html)
        blocks = dict(ITEM_BLOCK.findall(html))
        self.assertIn('Done', blocks['first_project'])
        # AI review is optional: its row never says "To do", and says that everything works without it.
        self.assertNotIn('To do', blocks['ai_review'])
        self.assertIn('Not set up', blocks['ai_review'])
        self.assertIn('Every other part of the dashboard works without it.', blocks['ai_review'])
        # An item without a state draws no state chip.
        self.assertNotIn('class="chip', blocks['policy'])
        self.assertNotIn('class="chip', blocks['branding'])

    def test_a_sec_admin_is_drawn_no_link_to_an_administrators_page(self):
        admin_only = [self.url('integration_connections.list_connections'), self.url('scan_runners.list_runners'),
                      self.url('config.settings', category='branding')]
        admin_html, sec_html = self.page('admin'), self.page('sec_admin')
        admin_links, sec_links = LINK.findall(admin_html), LINK.findall(sec_html)
        for href in admin_only:
            self.assertIn(href, admin_links)
            self.assertNotIn(href, sec_links)
            self.assertNotIn(f'href="{href}"', sec_html)
        self.assertNotIn('An administrator sets this up.', admin_html)
        blocks = dict(ITEM_BLOCK.findall(sec_html))
        for key in ('dashboard_url', 'source_code', 'mail', 'issue_tracker', 'branding'):
            self.assertIn('An administrator sets this up.', blocks[key], key)
        for key in ('first_project', 'first_scan', 'run_scan', 'threat_intel', 'ci_token', 'ai_review', 'siem'):
            self.assertNotIn('An administrator sets this up.', blocks[key], key)
        # Every link a role is drawn opens for that role.
        for role, links in (('admin', admin_links), ('sec_admin', sec_links)):
            self.assertGreater(len(links), 10)
            for href in dict.fromkeys(links):
                with self.subTest(role=role, href=href):
                    self.assertEqual(self.client(role).get(href).status_code, 200)

    def test_the_page_opens_while_no_other_host_can_be_reached(self):
        import requests
        outbound = AssertionError('the setup checklist made an outbound request')
        with mock.patch.object(requests.sessions.Session, 'request', side_effect=outbound) as http, \
                mock.patch('urllib.request.urlopen', side_effect=outbound) as urlopen:
            html = self.page()
        http.assert_not_called()
        urlopen.assert_not_called()
        self.assertNotIn('data-setup-status="unknown"', html)

    def test_a_reader_that_raises_is_one_row_that_cannot_be_read(self):
        from services import setup_checklist
        text = 'boom-onb01-page-secret'
        with mock.patch.object(setup_checklist, '_read_mail', side_effect=RuntimeError(text)):
            html = self.page()
        states = dict(ITEM.findall(html))
        self.assertEqual(states['mail'], 'unknown')
        self.assertEqual([key for key, status in states.items() if status == 'unknown'], ['mail'])
        self.assertIn('Cannot be read', dict(ITEM_BLOCK.findall(html))['mail'])
        self.assertNotIn(text, html)
        self.assertNotIn('RuntimeError', html)

    def test_the_sidebar_item_is_for_admin_and_sec_admin(self):
        link = f'href="{PAGE}"'
        for role in ('admin', 'sec_admin'):
            self.assertIn(link, self.page(role))
        neutral = self.url('data_sources.index')
        for role in ('manager', 'po', 'user'):
            response = self.client(role).get(neutral)
            self.assertEqual(response.status_code, 200)
            html = response.get_data(as_text=True)
            self.assertNotIn(link, html, role)
            self.assertNotIn('Setup checklist', html, role)


class CardActionsTest(SetupPageCase):

    def test_do_not_show_and_show_again(self):
        from services import setup_checklist
        self.assertNotIn('data-setup-card-restore', self.page())
        response = self.client('admin').post(DISMISS, headers={'Referer': 'http://localhost/products?x=1'})
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.headers['Location'], '/products?x=1')
        self.assertEqual(self.hint_rows(), [('onb01-admin', 'setup-card', True)])
        self.assertIsNone(setup_checklist.card(self.db.session, self.user('admin')))
        # The button is for the person who dismissed the card, and for nobody else.
        self.assertIn('data-setup-card-restore', self.page('admin'))
        self.assertNotIn('data-setup-card-restore', self.page('sec_admin'))
        response = self.client('admin').post(RESTORE)
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.headers['Location'], PAGE)
        self.assertEqual(self.hint_rows(), [])
        self.assertIsNotNone(setup_checklist.card(self.db.session, self.user('admin')))

    def test_the_answer_never_goes_to_another_site(self):
        home = self.url('dashboard.index')
        for referer in ('https://evil.example/x', 'http://localhost.evil.example/', '//evil.example', None):
            headers = {'Referer': referer} if referer else {}
            response = self.client('sec_admin').post(DISMISS, headers=headers)
            self.assertEqual(response.status_code, 302, referer)
            self.assertEqual(response.headers['Location'], home, referer)

    def test_both_actions_need_a_csrf_token(self):
        self.app.config['WTF_CSRF_ENABLED'] = True
        try:
            for path in (DISMISS, RESTORE):
                self.assertEqual(self.client('admin').post(path).status_code, 400, path)
        finally:
            self.app.config['WTF_CSRF_ENABLED'] = False
        self.assertEqual(self.hint_rows(), [])

    def test_both_actions_are_post_only_and_for_admin_and_sec_admin_only(self):
        from models.dashboard import AuditLog
        for path in (DISMISS, RESTORE):
            self.assertEqual(self.client('admin').get(path).status_code, 405, path)
            for role in ('manager', 'po', 'user'):
                self.assertEqual(self.client(role).post(path).status_code, 403, f'{role} {path}')
            self.assertEqual(self.client().post(path).status_code, 302, path)
        self.assertEqual(self.hint_rows(), [])
        # A personal preference, like dismissing a hint: no audit row when it is stored or removed.
        self.db.session.expire_all()
        audit_before = self.db.session.query(AuditLog).count()
        self.assertEqual(self.client('sec_admin').post(DISMISS).status_code, 302)
        self.assertEqual(self.hint_rows(), [('onb01-sec_admin', 'setup-card', True)])
        self.assertEqual(self.client('sec_admin').post(RESTORE).status_code, 302)
        self.assertEqual(self.hint_rows(), [])
        self.assertEqual(self.db.session.query(AuditLog).count(), audit_before)


class CardPartialTest(SetupPageCase):

    def render(self, card):
        from flask import render_template_string
        with self.app.test_request_context('/'):
            return render_template_string(CARD, card=card)

    def test_none_draws_nothing_at_all(self):
        self.assertEqual(self.render(None).strip(), '')

    def test_the_card_names_the_count_links_to_the_page_and_carries_a_csrf_form(self):
        from services import setup_checklist
        self.address()
        html = self.render(setup_checklist.card(self.db.session, self.user('admin')))
        self.assertIn('data-setup-card', html)
        self.assertIn('First findings: 1 of 3 steps done', html)
        self.assertIn(f'href="{PAGE}"', html)
        self.assertIn('Open the setup checklist', html)
        self.assertRegex(html, rf'<form method="post" action="{DISMISS}"[^>]*>\s*<input type="hidden" '
                               r'name="csrf_token" value="[^"]+">')
        self.assertIn('Do not show this card', html)
        self.assertNotIn('<script', html)
        self.assertIsNone(re.search(r'\son[a-z]+=', html))
        # What a page that includes it gets for a role the card is not for.
        self.assertEqual(self.render(setup_checklist.card(self.db.session, self.user('user'))).strip(), '')


if __name__ == '__main__':
    unittest.main()
