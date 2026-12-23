"""RUNNER-01 F10: Settings, Scans has a ZAP box, and a save never drops a scanner name the page did not draw.

* the page draws one box per repository scanner and ZAP on its own line, all posting `MANUAL_SCAN_SCANNERS`;
* saving with ZAP checked or unchecked writes the list and the audit row names the change (old -> new);
* a name the page has no box for (stored by `flask scan-runner create --add-scans` or by hand) stays in the list;
* in `direct` mode ZAP in the list changes nothing about repository scans (an enabled DAST scanner is never a default of
  one); it is the second half of the DAST gate.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ["FLASK_SECRET_KEY"] = "test-secret"

from tests import pg_support

KEY = 'MANUAL_SCAN_SCANNERS'
BOX = f'id="input-{KEY}-dast"'


class ScannersBoxTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        from models import db, User
        self.app = create_app()
        self.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False, SESSION_PROTECTION=None)
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db
        admin = User(id='f10-admin', name='Admin', email='admin@f10.test')
        admin.role = 'admin'
        admin.locale = 'en'
        db.session.add(admin)
        db.session.commit()
        with self.client.session_transaction() as sess:
            sess['_user_id'] = 'f10-admin'
            sess['_fresh'] = True

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def store(self, value):
        self.app.config['SETTINGS_SERVICE'].set(KEY, value)

    def stored(self):
        from models import SystemSetting
        self.db.session.expire_all()
        row = self.db.session.get(SystemSetting, KEY)
        return None if row is None else row.value

    def audits(self):
        from models import AuditLog
        self.db.session.expire_all()
        return [row.detail for row in self.db.session.query(AuditLog).filter_by(action='settings_update')
                .order_by(AuditLog.id).all() if KEY in (row.detail or '')]

    def save(self, *checked):
        response = self.client.post('/config/settings/update', data={'active_category': 'scans', KEY: list(checked)})
        self.assertEqual(response.status_code, 302)

    def page(self):
        response = self.client.get('/config/settings/scans')
        self.assertEqual(response.status_code, 200)
        return response.get_data(as_text=True)

    # -- the box ---------------------------------------------------------------------------------------------------

    def test_the_page_draws_a_zap_box_that_follows_the_stored_list(self):
        self.store('Trivy')
        html = self.page()
        self.assertIn(BOX, html)
        at = html.index(BOX)
        self.assertIn('name="MANUAL_SCAN_SCANNERS"', html[at - 120:at])
        self.assertIn('value="ZAP"', html[at:at + 120])
        self.assertNotIn('checked', html[at:at + 250])
        self.assertIn('ZAP (DAST)', html)
        self.store('Trivy,ZAP')
        html = self.page()
        self.assertIn('checked', html[html.index(BOX):html.index(BOX) + 250])
        # A repository scanner's box is still drawn, one per scanner.
        for scanner in ('Trivy', 'Semgrep', 'OSV-Scanner', 'Syft', 'Dependency-Check', 'Trivy Image', 'Gitleaks',
                        'Grype'):
            self.assertIn(f'value="{scanner}"', html)

    # -- the save --------------------------------------------------------------------------------------------------

    def test_checking_zap_adds_it_and_the_audit_row_names_the_change(self):
        self.store('Trivy')
        self.save('Trivy', 'ZAP')
        self.assertEqual(self.stored(), 'Trivy,ZAP')
        audits = self.audits()
        self.assertEqual(len(audits), 1)
        self.assertIn(f'{KEY}: Trivy → Trivy,ZAP', audits[0])

    def test_unchecking_zap_removes_it_and_the_audit_row_names_the_change(self):
        self.store('Trivy,ZAP')
        self.save('Trivy')
        self.assertEqual(self.stored(), 'Trivy')
        self.assertIn(f'{KEY}: Trivy,ZAP → Trivy', self.audits()[0])

    def test_a_save_that_changes_nothing_keeps_zap_and_writes_no_audit_row(self):
        self.store('Trivy,ZAP')
        self.save('Trivy', 'ZAP')
        self.assertEqual(self.stored(), 'Trivy,ZAP')
        self.assertEqual(self.audits(), [])

    def test_a_name_the_page_has_no_box_for_stays_as_it_was(self):
        self.store('Trivy,Custom Scanner')
        self.save('Trivy')                                   # nothing changed: the unseen name is not a change
        self.assertEqual(self.stored(), 'Trivy,Custom Scanner')
        self.assertEqual(self.audits(), [])
        self.save('Trivy', 'Semgrep')
        self.assertEqual(self.stored(), 'Trivy,Semgrep,Custom Scanner')
        self.assertIn(f'{KEY}: Trivy,Custom Scanner → Trivy,Semgrep,Custom Scanner', self.audits()[0])
        self.save('Trivy')                                   # a drawn box is unchecked, the unseen name still stays
        self.assertEqual(self.stored(), 'Trivy,Custom Scanner')

    def test_the_names_kept_are_those_not_drawn_in_stored_order_without_repeats(self):
        from routes.config import _scanner_names_kept
        self.assertEqual(_scanner_names_kept('Trivy, ZAP ,b,a,b,Grype,'), ['b', 'a'])
        self.assertEqual(_scanner_names_kept(''), [])
        self.assertEqual(_scanner_names_kept(None), [])

    # -- direct mode -----------------------------------------------------------------------------------------------

    def test_zap_in_the_list_is_no_default_of_a_repository_scan(self):
        from services import manual_scan_service as ms
        from services.k8s_scan_job_service import DAST_SCANNERS
        self.store('Trivy')
        before = ms.get_settings(self.app)
        self.assertEqual(before.dispatch_mode, ms.DISPATCH_MODE_DIRECT)
        self.save('Trivy', 'ZAP')
        after = ms.get_settings(self.app)
        self.assertEqual(after.dispatch_mode, ms.DISPATCH_MODE_DIRECT)
        self.assertIn('ZAP', after.scanners)
        self.assertEqual([name for name in after.scanners if name not in DAST_SCANNERS], ['Trivy'])
