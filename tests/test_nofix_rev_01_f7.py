"""NOFIX-REV-01-F7 and F9: the automatic no-fix acceptance says the rule that decides, under its new name.

Owner decision (internal plan, NOFIX-REV-01 Q-B): the feature is "Awaiting-fix acceptance"
("Düzeltme bekleyen kabul"), its badge "Awaiting fix" ("Düzeltme bekleniyor"). Only text people read changed:
  * the monitoring page, the finding and project pages, the e-mails and the review-case labels use the new name;
  * the Risk acceptances list identifies an automatic acceptance by `origin`, never by its stored name;
  * a new acceptance is stored under the new name, with a proof that states the rule; an old row keeps its name;
  * Turkish renders the new words, and the old name is gone from the pages.
"""
import os
import sys
import unittest
from datetime import date, datetime, timezone
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from models.dashboard import AuditLog, SystemSetting, User  # noqa: E402
from models.native import (  # noqa: E402
    NativeEnvironment,
    NativeFinding,
    NativeNoFixAutoRA,
    NativeProduct,
    NativeProject,
    NativeRiskAcceptance,
    NativeRiskAcceptanceFinding,
    NativeScanTool,
    NativeTest,
)
from services.findings_service import FindingsService  # noqa: E402
from tests import pg_support  # noqa: E402

OLD_NAMES = ('No-fix auto-RA', 'No-Fix Auto-RA', 'No-Fix auto-RA', 'Auto RA', 'No Fix Available')


def _now():
    return datetime.now(timezone.utc)


class AwaitingFixNamesTestCase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        os.environ["DISABLE_SCHEDULER"] = "1"
        os.environ["VALKEY_URL"] = ""
        os.environ["REDIS_URL"] = ""
        os.environ["CACHE_REDIS_URL"] = ""
        from app import create_app
        cls.app = create_app()
        cls.app.config["TESTING"] = True
        cls.app.config["WTF_CSRF_ENABLED"] = False
        cls.client = cls.app.test_client()
        cls.ctx = cls.app.app_context()
        cls.ctx.push()
        from models import db as _db
        cls.db = _db
        pt = NativeProduct(name="Type F7")
        cls.db.session.add(pt); cls.db.session.flush()
        prod = NativeProject(name="Prod F7", prod_type_id=pt.id)
        cls.db.session.add(prod); cls.db.session.flush()
        cls.project = prod
        env = NativeEnvironment(name="dev", product_id=prod.id)
        cls.db.session.add(env); cls.db.session.flush()
        tool = NativeScanTool(name="Trivy Scan F7")
        cls.db.session.add(tool); cls.db.session.flush()
        cls.test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
        cls.db.session.add(cls.test); cls.db.session.flush()
        for uid, locale in (('admin_f7', None), ('admin_f7_tr', 'tr')):
            user = User(id=uid, name=uid, email=f'{uid}@test.com')
            user.role = 'admin'
            user.locale = locale
            cls.db.session.add(user)
        cls.db.session.commit()
        cls.dojo_service = FindingsService(cls.db.session)

    @classmethod
    def tearDownClass(cls):
        cls.db.session.remove()
        cls.ctx.pop()

    def setUp(self):
        patches = [
            patch('services.advisory_evidence_service.collect_advisory_evidence'),
            patch('services.no_fix_auto_ra_service._get_product_contacts', new=lambda *a, **k: []),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    def tearDown(self):
        self.db.session.rollback()
        self.db.session.query(AuditLog).delete()
        self.db.session.query(NativeNoFixAutoRA).delete()
        self.db.session.query(NativeRiskAcceptanceFinding).delete()
        self.db.session.query(NativeRiskAcceptance).delete()
        self.db.session.query(NativeFinding).delete()
        self.db.session.query(SystemSetting).filter(
            SystemSetting.key.like('NO_FIX_%')).delete(synchronize_session=False)
        self.db.session.commit()

    # -- helpers ---------------------------------------------------------------------------------------------

    def _login(self, uid='admin_f7'):
        # Flask-Babel keeps the first request's language on `g`, and this class keeps one app context.
        from flask_babel import refresh
        refresh()
        with self.client.session_transaction() as sess:
            sess["_user_id"] = uid
            sess["_fresh"] = True

    def _finding(self, package='test-pkg', **kwargs):
        defaults = {
            'test_id': self.test.id, 'title': f'Vulnerability in {package}', 'severity': 'High', 'active': True,
            'component_name': package, 'component_version': '1.0.0', 'tags': ['sca'], 'mitigation': '',
            'risk_level': 'high', 'cve': 'CVE-2024-0001', 'date': date.today(),
        }
        defaults.update(kwargs)
        f = NativeFinding(**defaults)
        self.db.session.add(f)
        self.db.session.commit()
        return f

    def _accepted(self, package, name, origin):
        f = self._finding(package, active=False, risk_accepted=True)
        ra = NativeRiskAcceptance(name=name, proof='x', status='approved', approved_at=_now(), origin=origin)
        self.db.session.add(ra); self.db.session.flush()
        self.db.session.add(NativeRiskAcceptanceFinding(risk_acceptance_id=ra.id, finding_id=f.id))
        self.db.session.commit()
        return f, ra

    def _body(self, path, uid='admin_f7'):
        self._login(uid)
        response = self.client.get(path)
        self.assertEqual(response.status_code, 200, path)
        return response.get_data(as_text=True)

    def _switch(self, value):
        from services.settings_service import SettingsService
        SettingsService(self.app).set('NO_FIX_AUTO_RA_ENABLED', value)

    # -- the monitoring page ---------------------------------------------------------------------------------

    def test_the_page_carries_the_new_name_and_not_the_old_ones(self):
        self._switch('true')
        body = self._body('/config/no-fix-auto-ra')
        self.assertIn('Awaiting-fix acceptances', body)
        self.assertIn('Awaiting fix', body)
        self.assertIn('Awaiting a decision', body)
        for old in OLD_NAMES + ('Auto-Accepted',):
            self.assertNotIn(old, body, old)

    def test_the_off_state_names_the_feature_by_its_new_name(self):
        self._switch('false')
        body = self._body('/config/no-fix-auto-ra')
        self.assertIn('Awaiting-fix acceptance is switched off', body)
        self.assertNotIn('No-fix auto-RA is switched off', body)

    def test_the_page_lists_what_is_awaiting_a_fix(self):
        f, ra = self._accepted('lodash', 'Awaiting-fix acceptance (lodash)', 'no_fix')
        self.db.session.add(NativeNoFixAutoRA(
            finding_id=f.id, ecosystem='npm', package_name='lodash', installed_version='4.17.21', status='active',
            risk_acceptance_id=ra.id, outcome='confirmed_no_fix', last_checked_at=_now()))
        self.db.session.commit()
        self._switch('true')
        body = self._body('/config/no-fix-auto-ra')
        self.assertIn('Findings awaiting a fix', body)
        self.assertIn('lodash', body)
        self.assertNotIn('No active auto-accepted findings found.', body)

    def test_the_sidebar_label_is_the_new_name(self):
        self._switch('true')
        body = self._body('/config/no-fix-auto-ra')
        self.assertIn('Awaiting-fix acceptances', body)
        self.assertNotIn('No-fix auto-RA', body)

    def test_the_review_case_labels_are_the_new_name(self):
        from services.review_case_service import (
            CASE_TYPE_LABELS, TYPE_NO_FIX_STALE_EVIDENCE, TYPE_NO_FIX_UNDECIDED)
        self.assertEqual(str(CASE_TYPE_LABELS[TYPE_NO_FIX_STALE_EVIDENCE]), 'Awaiting-fix evidence is stale')
        self.assertEqual(str(CASE_TYPE_LABELS[TYPE_NO_FIX_UNDECIDED]), 'Awaiting-fix check could not decide')

    # -- the Risk acceptances list ---------------------------------------------------------------------------

    def test_the_ra_list_recognises_an_automatic_acceptance_by_origin_not_by_name(self):
        self._accepted('new-name', 'Awaiting-fix acceptance (new-name)', 'no_fix')
        self._accepted('old-name', 'Auto: No Fix Available (old-name)', 'no_fix')
        self._accepted('look-alike', 'Auto: No Fix Available (look-alike)', 'human')
        body = self._body('/risk-acceptances/?status=approved')
        self.assertIn('Awaiting-fix acceptance (new-name)', body)
        self.assertIn('Auto: No Fix Available (old-name)', body)
        # Both automatic rows show the last verification (here: none yet) where a person's acceptance shows its expiry; a person's
        # acceptance that merely carries the old name does not.
        new_row = body.split('Awaiting-fix acceptance (new-name)')[1].split('</tr>')[0]
        self.assertIn('Not verified yet', new_row)
        old_row = body.split('Auto: No Fix Available (old-name)')[1].split('</tr>')[0]
        self.assertIn('Not verified yet', old_row)
        human_row = body.split('Auto: No Fix Available (look-alike)')[1].split('</tr>')[0]
        self.assertNotIn('Not verified yet', human_row)

    # -- a new acceptance is stored under the new name -------------------------------------------------------

    def test_a_new_acceptance_gets_the_new_name_and_a_proof_that_states_the_rule(self):
        from services.no_fix_auto_ra_service import create_no_fix_risk_acceptance
        f = self._finding('reportlab')
        row = NativeNoFixAutoRA(finding_id=f.id, ecosystem='pypi', package_name='reportlab',
                                installed_version='4.5.1', status='pending')
        self.db.session.add(row)
        self.db.session.commit()
        ra = create_no_fix_risk_acceptance(self.db.session, row, self.dojo_service)
        self.assertIsNotNone(ra)
        self.assertEqual(ra.name, 'Awaiting-fix acceptance (reportlab)')
        self.assertEqual(ra.origin, 'no_fix')
        self.assertIn('an advisory covers', ra.proof)
        self.assertIn('names no patched version', ra.proof)
        self.assertIn('pypi lists no newer release', ra.proof)
        self.assertNotIn('no version newer than', ra.proof)
        audit = self.db.session.query(AuditLog).filter_by(action='auto_risk_accept', target_id=str(ra.id)).one()
        self.assertEqual(audit.user_name, 'Awaiting-fix acceptance')
        self.assertIn('Awaiting-fix acceptance created for finding', audit.detail)

    def test_an_old_row_keeps_its_stored_name(self):
        f, ra = self._accepted('left-pad', 'Auto: No Fix Available (left-pad)', 'no_fix')
        self.db.session.expire_all()
        self.assertEqual(self.db.session.get(NativeRiskAcceptance, ra.id).name, 'Auto: No Fix Available (left-pad)')

    # -- the texts say the rule ------------------------------------------------------------------------------

    def test_the_finding_page_help_says_the_rule_that_decides(self):
        f, ra = self._accepted('lodash', 'Awaiting-fix acceptance (lodash)', 'no_fix')
        self.db.session.add(NativeNoFixAutoRA(
            finding_id=f.id, ecosystem='npm', package_name='lodash', installed_version='4.17.21', status='active',
            risk_acceptance_id=ra.id, outcome='confirmed_no_fix', last_checked_at=_now()))
        self.db.session.commit()
        body = self._body(f'/finding/{f.id}')
        self.assertIn('Awaiting fix (4.17.21)', body)
        self.assertIn('names no patched version', body)
        self.assertIn('A newer release alone does not reopen it', body)
        for old in OLD_NAMES:
            self.assertNotIn(old, body, old)

    def test_the_project_page_chip_and_help_use_the_new_name(self):
        f, ra = self._accepted('lodash', 'Awaiting-fix acceptance (lodash)', 'no_fix')
        self.db.session.add(NativeNoFixAutoRA(
            finding_id=f.id, ecosystem='npm', package_name='lodash', installed_version='4.17.21', status='active',
            risk_acceptance_id=ra.id, outcome='confirmed_no_fix', last_checked_at=_now()))
        self.db.session.commit()
        body = self._body(f'/project/{self.project.id}')
        self.assertIn('Awaiting-fix acceptance', body)
        self.assertIn('a fix the advisory names is published', body)
        for old in OLD_NAMES:
            self.assertNotIn(old, body, old)

    def test_the_digest_says_the_rule_and_the_subject_uses_the_new_name(self):
        from flask import render_template
        with self.app.test_request_context('/'):
            html = render_template(
                'email/no_fix_digest.html', product_name='P', product_id=1, reopened=[],
                accepted=[{'finding_id': 1, 'title': 't', 'severity': 'High', 'package_name': 'x',
                           'installed_version': '1', 'ecosystem': 'npm'}],
                users=[{'email': 'po@test.com'}], dashboard_url='https://x')
        self.assertIn('Awaiting-fix acceptance daily digest', html)
        self.assertIn('names no patched version', html)
        self.assertNotIn('No newer version exists upstream', html)
        self.assertNotIn('No-Fix', html)

    def test_the_settings_say_what_the_switch_does(self):
        from services.setting_registry import spec_for
        spec = spec_for('NO_FIX_AUTO_RA_ENABLED')
        self.assertEqual(str(spec.label), 'Awaiting-fix acceptance')
        self.assertIn('names no patched version', str(spec.help))
        self.assertEqual(spec.group, ('threat-intel', 'No-Fix'))   # the group is an identifier: its anchor stays

    def test_identifiers_did_not_move(self):
        from services.no_fix_auto_ra_service import RA_ORIGIN_NO_FIX
        self.assertEqual(RA_ORIGIN_NO_FIX, 'no_fix')
        self.assertTrue(any(rule.rule == '/config/no-fix-auto-ra' for rule in self.app.url_map.iter_rules()))
        self.assertIn('config.no_fix_auto_ra_dashboard', self.app.view_functions)

    # -- Turkish ---------------------------------------------------------------------------------------------

    def test_turkish_renders_the_new_name(self):
        self._switch('true')
        body = self._body('/config/no-fix-auto-ra', uid='admin_f7_tr')
        self.assertIn('Düzeltme bekleyen kabuller', body)
        self.assertIn('Düzeltme bekleniyor', body)
        for old in ('Düzeltmesiz otomatik risk kabulü', 'Otomatik kabul edildi', 'Düzeltmesiz sağlığı'):
            self.assertNotIn(old, body, old)

    def test_turkish_finding_page_names_the_rule(self):
        f, ra = self._accepted('lodash', 'Awaiting-fix acceptance (lodash)', 'no_fix')
        self.db.session.add(NativeNoFixAutoRA(
            finding_id=f.id, ecosystem='npm', package_name='lodash', installed_version='4.17.21', status='active',
            risk_acceptance_id=ra.id, outcome='confirmed_no_fix', last_checked_at=_now()))
        self.db.session.commit()
        body = self._body(f'/finding/{f.id}', uid='admin_f7_tr')
        self.assertIn('Düzeltme bekleniyor (4.17.21)', body)
        self.assertNotIn('Otomatik risk kabulü: düzeltme yok', body)

    def test_the_catalogue_holds_the_glossary_words(self):
        from flask_babel import force_locale, gettext
        with self.app.test_request_context('/'), force_locale('tr'):
            self.assertEqual(gettext('Awaiting-fix acceptance'), 'Düzeltme bekleyen kabul')
            self.assertEqual(gettext('Awaiting-fix acceptances'), 'Düzeltme bekleyen kabuller')
            self.assertEqual(gettext('Awaiting fix'), 'Düzeltme bekleniyor')


if __name__ == '__main__':
    unittest.main()
