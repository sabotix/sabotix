"""A Report menu in the project header, and the two dedup settings nothing reads.

* The header's Report menu (Generate report, Project report, Compare, Schedule report) shows to whoever has
  `project_caps.scan_report` (admin, sec_admin, the project's owners) and to nobody else; its four links are the
  ones the Environments card used to carry, and the Environments card keeps only the per-Environment Generate report.
* The header's Scan menu (Run scan, Schedule scan, Scan definitions, Upload health) holds every scan action of the
  project; its manual scan item reads "Schedule scan".
* `dedup_delete_enabled` and `dedup_max_duplicates` have no input in the three templates, and saving a form
  without them leaves the stored values alone.

PostgreSQL (`pg_support`), the real app. The world is the one the RPT-01 route tests build (an owner, an admin,
a maintainer and a viewer on one project with two environments).
"""
import html
import os
import re
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests.test_rpt_01_scan_report_routes import _Base as _World  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _template(name):
    with open(os.path.join(ROOT, 'templates', name), encoding='utf-8') as handle:
        return handle.read()


def _menu(body):
    """The Report menu's markup, or '' when the page has none."""
    start = body.find('data-project-report-menu')
    if start < 0:
        return ''
    return body[start:body.index('</ul>', start)]


class ReportMenuTest(_World):

    def urls(self, environment_id=None):
        from flask import url_for
        kw = {'environment_id': environment_id} if environment_id else {}
        with self.app.test_request_context():
            return {
                'generate': html.escape(url_for('reports.scan_report_new', project_id=self.p1, **kw)),
                'project': html.escape(url_for('reports.scan_project_report_new', project_id=self.p1)),
                'compare': html.escape(url_for('reports.scan_report_delta_new', project_id=self.p1, **kw)),
                'schedule': html.escape(url_for('reports.scan_report_schedule_new', project_id=self.p1, **kw)),
            }

    def page(self, uid, query=''):
        response = self.client_as(uid).get(f'/project/{self.p1}{query}')
        self.assertEqual(response.status_code, 200)
        return response.get_data(as_text=True)

    def test_the_menu_shows_to_an_owner_and_an_admin_and_to_nobody_else(self):
        for uid, shown in (('rpt-owner', True), ('rpt-admin', True), ('rpt-secadmin', True),
                           ('rpt-maint', False), ('rpt-dev', False), ('rpt-viewer', False)):
            with self.subTest(user=uid):
                body = self.page(uid)
                self.assertEqual('data-project-report-menu' in body, shown)
                self.assertEqual('data-report-menu-schedule' in body, shown)

    def test_the_menu_holds_the_four_links(self):
        menu = _menu(self.page('rpt-owner'))
        urls = self.urls()
        for key, marker in (('generate', 'data-report-menu-generate'), ('project', 'data-report-menu-project'),
                            ('compare', 'data-report-menu-compare'), ('schedule', 'data-report-menu-schedule')):
            with self.subTest(link=key):
                self.assertRegex(menu, r'<a href="%s"[^>]*%s' % (re.escape(urls[key]), marker))
        self.assertIn('Schedule report', menu)
        self.assertIn('Project report', menu)
        self.assertIn('Compare', menu)

    def test_the_links_follow_the_selected_environment_like_the_card_button(self):
        body = self.page('rpt-owner', f'?environment_id={self.e1}')
        menu = _menu(body)
        urls = self.urls(self.e1)
        self.assertNotEqual(urls['generate'], self.urls()['generate'])
        for key in ('generate', 'compare', 'schedule'):
            with self.subTest(link=key):
                self.assertIn(f'href="{urls[key]}"', menu)
        # The card's per-Environment button is the same address as the menu's first item.
        card = re.search(r'<a href="([^"]+)"[^>]*data-scan-report-entry', body)
        self.assertIsNotNone(card)
        self.assertEqual(card.group(1), urls['generate'])

    def test_the_environments_card_keeps_only_the_generate_button(self):
        body = self.page('rpt-owner')
        self.assertIn('data-scan-report-entry', body)
        for marker in ('data-scan-project-report-entry', 'data-scan-report-schedule-entry', 'data-scan-delta-entry'):
            self.assertNotIn(marker, body)

    def test_the_card_button_still_hides_from_a_maintainer(self):
        self.assertNotIn('data-scan-report-entry', self.page('rpt-maint'))

    def test_the_manual_scan_button_says_schedule_scan(self):
        from services.action_capability_service import ActionCapabilityService
        with patch.object(ActionCapabilityService, 'can_project_run_scan', return_value=True):
            body = self.page('rpt-admin')
        with self.app.test_request_context():
            from flask import url_for
            schedules = html.escape(url_for('manual_scans.schedules', project_id=self.p1))
        anchor = body[body.index(f'href="{schedules}"'):]
        anchor = anchor[:anchor.index('</a>')]
        self.assertIn('Schedule scan', anchor)
        self.assertNotRegex(anchor, r'>\s*Schedule\s*$')


def _scan_menu(body):
    """The Scan menu's markup, or '' when the page has none."""
    start = body.find('data-project-scan-menu')
    if start < 0:
        return ''
    return body[start:body.index('</ul>', start)]


class ScanMenuTest(_World):
    """The header's Scan menu: one dropdown like the Report menu, for everyone, each item on its own condition."""

    def page(self, uid, query=''):
        response = self.client_as(uid).get(f'/project/{self.p1}{query}')
        self.assertEqual(response.status_code, 200)
        return response.get_data(as_text=True)

    def run_page(self, uid, query='', can_run=True):
        from services.action_capability_service import ActionCapabilityService
        with patch.object(ActionCapabilityService, 'can_project_run_scan', return_value=can_run):
            return self.page(uid, query)

    def test_the_menu_shows_to_everyone_and_is_built_as_a_dropdown(self):
        for uid in ('rpt-owner', 'rpt-admin', 'rpt-maint', 'rpt-viewer'):
            with self.subTest(user=uid):
                body = self.run_page(uid, can_run=False)
                menu = _scan_menu(body)
                self.assertTrue(menu)
                self.assertIn('dropdown-menu-end', menu)
                head = body[body.index('data-project-scan-menu'):][:600]
                self.assertIn('data-bs-toggle="dropdown"', head)
                self.assertIn('aria-haspopup="true"', head)
                self.assertIn('Run, schedule and configure the scans of this Project', head)

    def test_the_toggle_is_primary_only_for_someone_who_can_run_scans(self):
        can = self.run_page('rpt-admin', can_run=True)
        cannot = self.run_page('rpt-viewer', can_run=False)
        self.assertIn('btn-primary', can[can.index('data-project-scan-menu'):][:300])
        self.assertNotIn('btn-primary', cannot[cannot.index('data-project-scan-menu'):][:300])
        self.assertIn('btn-outline-secondary', cannot[cannot.index('data-project-scan-menu'):][:300])

    def test_run_and_schedule_follow_the_run_capability_and_the_rest_do_not(self):
        runner = _scan_menu(self.run_page('rpt-admin', can_run=True))
        reader = _scan_menu(self.run_page('rpt-viewer', can_run=False))
        for marker in ('data-project-run-scan-link', 'data-project-schedule-scan-link'):
            self.assertIn(marker, runner)
            self.assertNotIn(marker, reader)
        for marker in ('data-project-scan-definitions-link', 'data-project-upload-health-link'):
            self.assertIn(marker, runner)
            self.assertIn(marker, reader)

    def test_the_items_come_in_order_with_a_divider_before_upload_health(self):
        menu = _scan_menu(self.run_page('rpt-admin', can_run=True))
        order = [menu.index(m) for m in ('data-project-run-scan-link', 'data-project-schedule-scan-link',
                                         'data-project-scan-definitions-link', 'dropdown-divider',
                                         'data-project-upload-health-link')]
        self.assertEqual(order, sorted(order))
        for label in ('Run scan', 'Schedule scan', 'Scan definitions', 'Upload health'):
            self.assertIn(label, menu)

    def test_upload_health_left_the_more_menu(self):
        body = self.run_page('rpt-admin', can_run=True)
        more = body[body.index('data-project-more-actions'):]
        more = more[:more.index('</ul>')]
        self.assertNotIn('data-project-upload-health-link', more)
        self.assertEqual(body.count('data-project-upload-health-link'), 1)

    def test_the_selected_environment_carries_over_to_run_scan_and_upload_health(self):
        from flask import url_for
        body = self.run_page('rpt-admin', f'?environment_id={self.e1}', can_run=True)
        menu = _scan_menu(body)
        with self.app.test_request_context():
            run = html.escape(url_for('manual_scans.run_scan_form', project_id=self.p1, environment_id=self.e1))
            health = html.escape(url_for('ci_upload_health.project_uploads', project_id=self.p1, environment_id=self.e1))
        self.assertIn(f'href="{run}"', menu)
        self.assertIn(f'href="{health}"', menu)


class DedupFieldsGoneTest(_World):

    NAMES = ('dedup_delete_enabled', 'dedup_max_duplicates')

    def test_the_three_templates_have_no_such_input(self):
        for name in ('config/products.html', 'product_detail.html', 'project.html'):
            src = _template(name)
            for field in self.NAMES:
                with self.subTest(template=name, field=field):
                    self.assertNotIn(field, src)
            self.assertNotIn('dedupDeleteWrapper', src)
        products = _template('config/products.html')
        self.assertNotIn('data-dedup-delete', products)
        self.assertNotIn('data-dedup-max', products)

    def test_the_rendered_project_page_has_no_such_input(self):
        body = self.client_as('rpt-admin').get(f'/project/{self.p1}').get_data(as_text=True)
        self.assertIn('name="dedup_scope"', body)
        for field in self.NAMES:
            self.assertNotIn(field, body)

    def test_the_products_page_has_no_such_input(self):
        body = self.client_as('rpt-admin').get('/config/products').get_data(as_text=True)
        self.assertIn('name="dedup_scope"', body)
        for field in self.NAMES:
            self.assertNotIn(field, body)

    def _store(self):
        from models import db
        from models.native import NativeProject
        project = db.session.get(NativeProject, self.p1)
        project.dedup_delete_enabled = True
        project.dedup_max_duplicates = 7
        db.session.commit()
        db.session.expire_all()

    def _stored(self):
        from models import db
        from models.native import NativeProject
        db.session.expire_all()
        project = db.session.get(NativeProject, self.p1)
        return project.dedup_delete_enabled, project.dedup_max_duplicates, project.dedup_scope

    def test_saving_the_project_settings_without_them_keeps_the_stored_values(self):
        with self.app.app_context():
            self._store()
            res = self.client_as('rpt-admin').post(f'/project/{self.p1}/settings', data={
                'dedup_enabled': 'on', 'dedup_scope': 'product'})
            self.assertEqual(res.status_code, 302)
            self.assertEqual(self._stored(), (True, 7, 'product'))

    def test_saving_the_project_form_in_the_config_page_without_them_keeps_the_stored_values(self):
        with self.app.app_context():
            self._store()
            res = self.client_as('rpt-admin').post('/config/products', data={
                'action': 'edit', 'id': str(self.p1), 'name': 'rpt-project-one', 'dedup_enabled': '1',
                'dedup_scope': 'product'}, follow_redirects=True)
            self.assertIn('updated successfully', res.get_data(as_text=True))
            self.assertEqual(self._stored(), (True, 7, 'product'))

    def test_a_posted_value_is_ignored(self):
        with self.app.app_context():
            self._store()
            self.client_as('rpt-admin').post('/config/products', data={
                'action': 'edit', 'id': str(self.p1), 'name': 'rpt-project-one', 'dedup_scope': 'environment',
                'dedup_max_duplicates': '99', 'dedup_delete_enabled': '0'})
            self.assertEqual(self._stored(), (True, 7, 'environment'))


if __name__ == '__main__':
    unittest.main()
