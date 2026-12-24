"""ADV-09 — "Relocated risk" is the same CVE; an "Agree" that would leave the CVE on no finding is refused.

Finding 168366 (litellm-proxy-extras, CVE-2026-59822) listed three litellm findings as relocated risk, two of
them other CVEs. Where no finding on the advisory's package carries the CVE and that package is in the test at
an affected version, the mismatch finding is the CVE's only record: agreeing must keep it open.
"""
import json
import unittest
from datetime import date

from sqlalchemy import text

from app import create_app
from models import db, User
from models.dashboard import AuditLog
from models.native import (
    NativeAdvisoryIntel, NativeAppUser, NativeEnvironment, NativeFinding, NativeFindingAdvisoryVerdict,
    NativeProduct, NativeProject, NativeProjectMember, NativeScanTool, NativeTest,
)
from services.advisory_verdict_service import (
    evaluate_single_finding, fp_agreement_blocker, recompute_advisory_verdicts,
)
from services.migration_service import run_migrations
from tests import pg_support

CVE = 'CVE-2026-59822'
OTHER_CVE = 'CVE-2026-49468'


class RelocatedRiskSameCveTestCase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        cls.app = create_app()
        cls.app.config['TESTING'] = True
        cls.app.config['WTF_CSRF_ENABLED'] = False
        with cls.app.app_context():
            run_migrations(cls.app)
            dev = User(id='dev09', name='Dev 09', email='dev09@example.com')
            dev.role = 'user'
            db.session.add(dev)
            db.session.flush()
            db.session.add(NativeAppUser(email=dev.email, first_name=dev.name, last_name='', username=dev.id))
            portfolio = NativeProduct(name='fabrikam-adv09')
            db.session.add(portfolio)
            db.session.flush()
            project = NativeProject(name='fabrikam-backend-adv09', prod_type_id=portfolio.id)
            db.session.add(project)
            db.session.flush()
            db.session.add(NativeProjectMember(product_id=project.id, user_id='dev09', access_level='developer'))
            env = NativeEnvironment(name='Tag Release', product_id=project.id)
            tool = NativeScanTool(name='Dependency Check ADV09')
            db.session.add_all([env, tool])
            db.session.flush()
            test = NativeTest(title='SCA', environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
            db.session.add(test)
            db.session.commit()
            cls.test_id = test.id
            cls.project_id = project.id
            db.session.remove()

    def setUp(self):
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        with self.client.session_transaction() as sess:
            sess['_user_id'] = 'dev09'
            sess['_fresh'] = True

    def tearDown(self):
        db.session.rollback()
        for table in ('n_note', 'n_finding_advisory_verdict', 'n_false_positive_finding', 'n_false_positive',
                      'n_finding_lifecycle_event', 'n_finding_observation', 'n_no_fix_auto_ra', 'n_review_case',
                      'n_risk_acceptance_finding', 'finding_classification', 'issue_link', 'ai_review_job',
                      'ai_review', 'n_finding', 'n_advisory_intel', 'scheduled_job_claim', 'audit_log'):
            db.session.execute(text(f'DELETE FROM {table}'))
        db.session.commit()
        db.session.remove()
        self.ctx.pop()

    # -- helpers -------------------------------------------------------------

    def _finding(self, name, version, cve, **state):
        f = NativeFinding(
            title=f'{name}:{version} - {cve}', severity='High', active=True, mitigated=None, false_p=False,
            duplicate=False, out_of_scope=False, risk_accepted=False, component_name=name,
            component_version=version, cve=cve, file_path='requirements.txt', test_id=self.test_id,
            date=date.today())
        for key, value in state.items():
            setattr(f, key, value)
        db.session.add(f)
        db.session.flush()
        return f

    def _advisory(self, cve=CVE, package='litellm', fixed='1.84.0', version_range=None,
                  advisory_id='GHSA-7488-6r32-c95q'):
        db.session.add(NativeAdvisoryIntel(advisory_id=advisory_id, cve=cve, ecosystem='pypi', package_name=package,
                                           first_patched_version=fixed, vulnerable_version_range=version_range,
                                           source='osv'))
        db.session.flush()

    def _status(self, finding):
        return evaluate_single_finding(finding, db.session)

    # -- the verdict ---------------------------------------------------------

    def test_relocated_risk_is_only_the_same_cve(self):
        proxy = self._finding('litellm-proxy-extras', '0.4.26', CVE)
        same = self._finding('litellm', '1.83.14', CVE)
        self._finding('litellm', '1.83.14', OTHER_CVE)
        self._advisory()
        db.session.commit()
        res = self._status(proxy)
        self.assertEqual(res['verdict'], 'mismatch')
        self.assertEqual(res['relocated_to_finding_ids'], [same.id])
        self.assertEqual(res['named_package_status']['state'], 'relocated')
        self.assertIsNone(fp_agreement_blocker(res['named_package_status']))

    def test_named_package_with_only_other_cves_at_an_affected_version_blocks_agreement(self):
        proxy = self._finding('litellm-proxy-extras', '0.4.26', CVE)
        self._finding('litellm', '1.83.14', OTHER_CVE)
        self._advisory()
        db.session.commit()
        res = self._status(proxy)
        status = res['named_package_status']
        self.assertEqual(res['relocated_to_finding_ids'], [])
        self.assertEqual(status['state'], 'affected_untracked')
        self.assertEqual(status['packages'][0]['version'], '1.83.14')
        self.assertIs(status['packages'][0]['affected'], True)
        self.assertEqual(status['packages'][0]['fixed_in'], ['1.84.0'])
        reason = fp_agreement_blocker(status)
        self.assertIn('litellm 1.83.14', reason)
        self.assertIn('only record', reason)

    def test_patched_named_package_does_not_block(self):
        proxy = self._finding('litellm-proxy-extras', '0.4.26', CVE)
        self._finding('litellm', '1.84.2', OTHER_CVE)
        self._advisory()
        db.session.commit()
        status = self._status(proxy)['named_package_status']
        self.assertEqual(status['state'], 'patched')
        self.assertIsNone(fp_agreement_blocker(status))

    def test_no_fixed_version_cannot_rule_the_package_out(self):
        proxy = self._finding('litellm-proxy-extras', '0.4.26', CVE)
        self._finding('litellm', '1.83.14', OTHER_CVE)
        self._advisory(fixed=None)
        db.session.commit()
        status = self._status(proxy)['named_package_status']
        self.assertEqual(status['state'], 'unknown')
        self.assertIsNotNone(fp_agreement_blocker(status))

    def test_version_range_is_evaluated(self):
        proxy = self._finding('litellm-proxy-extras', '0.4.26', CVE)
        other = self._finding('litellm', '1.4.0', OTHER_CVE)
        self._advisory(fixed=None, version_range='>= 1.0.0, < 1.5.0')
        db.session.commit()
        self.assertEqual(self._status(proxy)['named_package_status']['state'], 'affected_untracked')
        other.component_version = '1.5.0'
        db.session.commit()
        self.assertEqual(self._status(proxy)['named_package_status']['state'], 'patched')

    def test_absent_named_package_keeps_todays_behaviour(self):
        proxy = self._finding('litellm-proxy-extras', '0.4.26', CVE)
        self._advisory()
        db.session.commit()
        status = self._status(proxy)['named_package_status']
        self.assertEqual(status['state'], 'absent')
        self.assertIsNone(fp_agreement_blocker(status))

    def test_same_cve_closed_on_the_named_package_is_decided_elsewhere(self):
        proxy = self._finding('litellm-proxy-extras', '0.4.26', CVE)
        closed = self._finding('litellm', '1.83.14', CVE, false_p=True, active=False)
        self._advisory()
        db.session.commit()
        res = self._status(proxy)
        self.assertEqual(res['relocated_to_finding_ids'], [])
        self.assertEqual(res['named_package_status']['state'], 'decided_elsewhere')
        self.assertEqual(res['named_package_status']['finding_ids'], [closed.id])
        self.assertIsNone(fp_agreement_blocker(res['named_package_status']))

    def test_recompute_stores_the_status_and_keeps_the_decision(self):
        proxy = self._finding('litellm-proxy-extras', '0.4.26', CVE)
        self._finding('litellm', '1.83.14', OTHER_CVE)
        self._advisory()
        db.session.commit()
        recompute_advisory_verdicts(session=db.session)
        row = db.session.get(NativeFindingAdvisoryVerdict, proxy.id)
        self.assertEqual(row.relocated_to_finding_ids, [])
        self.assertEqual(row.named_package_status['state'], 'affected_untracked')
        row.human_action = 'agree_kept_open'
        db.session.commit()
        recompute_advisory_verdicts(session=db.session, finding_ids=[proxy.id])
        db.session.expire_all()
        self.assertEqual(db.session.get(NativeFindingAdvisoryVerdict, proxy.id).human_action, 'agree_kept_open')

    # -- the page, the triage route and bulk ---------------------------------

    def _blocked_case(self):
        proxy = self._finding('litellm-proxy-extras', '0.4.26', CVE)
        other = self._finding('litellm', '1.83.14', OTHER_CVE)
        self._advisory()
        db.session.commit()
        recompute_advisory_verdicts(session=db.session)
        return proxy, other

    def test_page_offers_keep_open_and_lists_no_other_cve(self):
        proxy, other = self._blocked_case()
        html = self.client.get(f'/finding/{proxy.id}').get_data(as_text=True)
        # FP-DECISION-CARD-01: the decision card withholds "Mark false positive" and offers "Valid — keep open".
        self.assertIn('Valid — keep open', html)
        self.assertNotIn('data-fpdc-mark', html)
        self.assertIn('data-fpdc-blocker', html)
        self.assertIn("This finding is the CVE's only record here.", html)
        self.assertNotIn(f'/finding/{other.id}"', html)

    def test_page_lists_the_same_cve_finding_with_its_cve(self):
        proxy = self._finding('litellm-proxy-extras', '0.4.26', CVE)
        same = self._finding('litellm', '1.83.14', CVE)
        other = self._finding('litellm', '1.83.14', OTHER_CVE)
        self._advisory()
        db.session.commit()
        recompute_advisory_verdicts(session=db.session)
        html = self.client.get(f'/finding/{proxy.id}').get_data(as_text=True)
        self.assertIn(f'/finding/{same.id}"', html)
        self.assertNotIn(f'/finding/{other.id}"', html)
        self.assertIn('data-fpdc-mark', html)       # FP-DECISION-CARD-01: the decision card's "Mark false positive"

    def test_row_written_before_adv09_is_read_live(self):
        """A stored list from the old rule (other CVEs, no status) is not shown as relocated risk."""
        proxy = self._finding('litellm-proxy-extras', '0.4.26', CVE)
        other = self._finding('litellm', '1.83.14', OTHER_CVE)
        self._advisory()
        db.session.add(NativeFindingAdvisoryVerdict(
            finding_id=proxy.id, ecosystem='pypi', package_name='litellm-proxy-extras', cve=CVE,
            verdict='mismatch', advisory_ids=['GHSA-7488-6r32-c95q'],
            advisory_packages=[{'name': 'litellm', 'ecosystem': 'pypi'}], relocated_to_finding_ids=[other.id]))
        db.session.commit()
        html = self.client.get(f'/finding/{proxy.id}').get_data(as_text=True)
        self.assertNotIn(f'/finding/{other.id}"', html)
        # FP-DECISION-CARD-01: the decision card withholds "Mark false positive" (the live status blocks it).
        self.assertIn('Valid — keep open', html)
        self.assertNotIn('data-fpdc-mark', html)
        resp = self.client.post(f'/finding/{proxy.id}/advisory-verdict/triage',
                                data={'action': 'agree', 'notes': 'misattributed'})
        self.assertEqual(resp.status_code, 302)
        db.session.expire_all()
        self.assertFalse(db.session.get(NativeFinding, proxy.id).false_p)

    def test_server_refuses_agree_and_records_keep_open(self):
        proxy, _ = self._blocked_case()
        self.client.post(f'/finding/{proxy.id}/advisory-verdict/triage',
                         data={'action': 'agree', 'notes': 'litellm owns this CVE'})
        db.session.expire_all()
        self.assertFalse(db.session.get(NativeFinding, proxy.id).false_p)
        self.assertIsNone(db.session.get(NativeFindingAdvisoryVerdict, proxy.id).human_action)

        self.client.post(f'/finding/{proxy.id}/advisory-verdict/triage',
                         data={'action': 'agree_keep_open', 'notes': 'litellm owns this CVE'})
        db.session.expire_all()
        finding = db.session.get(NativeFinding, proxy.id)
        row = db.session.get(NativeFindingAdvisoryVerdict, proxy.id)
        self.assertTrue(finding.active)
        self.assertFalse(finding.false_p)
        self.assertEqual(row.human_action, 'agree_kept_open')
        self.assertEqual(row.human_action_notes, 'litellm owns this CVE')
        actions = [a.action for a in db.session.query(AuditLog).all()]
        self.assertIn('advisory_verdict_agree_keep_open', actions)
        html = self.client.get(f'/finding/{proxy.id}').get_data(as_text=True)
        self.assertIn('kept the finding open', html)

    def test_agree_still_marks_false_positive_when_the_risk_is_relocated(self):
        proxy = self._finding('litellm-proxy-extras', '0.4.26', CVE)
        self._finding('litellm', '1.83.14', CVE)
        self._advisory()
        db.session.commit()
        recompute_advisory_verdicts(session=db.session)
        self.client.post(f'/finding/{proxy.id}/advisory-verdict/triage',
                         data={'action': 'agree', 'notes': 'litellm carries it'})
        db.session.expire_all()
        self.assertTrue(db.session.get(NativeFinding, proxy.id).false_p)
        self.assertEqual(db.session.get(NativeFindingAdvisoryVerdict, proxy.id).human_action, 'dismiss_fp')

    def test_capability_names_the_reason(self):
        from services.action_capability_service import ActionCapabilityService
        proxy, _ = self._blocked_case()
        caps = ActionCapabilityService.get_finding_capabilities(db.session, db.session.get(User, 'dev09'), proxy)
        self.assertTrue(caps['triage_advisory_verdict'].allowed)
        self.assertFalse(caps['agree_advisory_fp'].allowed)
        self.assertEqual(caps['agree_advisory_fp'].reason_code, 'risk_would_be_untracked')

    def test_bulk_false_positive_keeps_the_only_record_open(self):
        blocked, _ = self._blocked_case()
        free = self._finding('langchain-text-splitters', '0.0.1', 'CVE-2026-44843')
        self._advisory(cve='CVE-2026-44843', package='langchain-core', fixed='0.3.81',
                       advisory_id='GHSA-pjwx-r37v-7724')
        db.session.commit()
        recompute_advisory_verdicts(session=db.session)
        resp = self.client.post('/projects/bulk', data={
            'action': 'false_p', 'finding_ids': json.dumps([blocked.id, free.id]),
            'note': 'Component name misattributed by scanner', 'project_id': str(self.project_id),
        }, follow_redirects=True)
        self.assertIn('Kept 1 finding open', resp.get_data(as_text=True))   # I18N-06: ngettext, singular
        db.session.expire_all()
        self.assertFalse(db.session.get(NativeFinding, blocked.id).false_p)
        self.assertTrue(db.session.get(NativeFinding, free.id).false_p)

    def test_keep_open_decision_blocks_source_suppression(self):
        from services.suppression_service import get_pypi_mismatch_rules_for_project
        proxy, _ = self._blocked_case()
        self.assertEqual(len(get_pypi_mismatch_rules_for_project(self.project_id, session=db.session)), 1)
        row = db.session.get(NativeFindingAdvisoryVerdict, proxy.id)
        row.human_action = 'agree_kept_open'
        db.session.commit()
        self.assertEqual(get_pypi_mismatch_rules_for_project(self.project_id, session=db.session), [])

    def test_migration_133_runs_again(self):
        from services.migration_service import _migrate_133_add_advisory_named_package_status
        _migrate_133_add_advisory_named_package_status(self.app)
        _migrate_133_add_advisory_named_package_status(self.app)
        cols = {r[0] for r in db.session.execute(text(
            "SELECT column_name FROM information_schema.columns WHERE table_name = 'n_finding_advisory_verdict'"))}
        self.assertIn('named_package_status', cols)


if __name__ == '__main__':
    unittest.main()
