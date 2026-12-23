"""CPE-02 part 11: a package-level confirmation stops the existing automation too, and only narrows it.

A Dependency-Check finding whose CVE a package-level match confirms for its own package (an OSS Index claim in the
report, or a package-matching scanner reporting the CVE for the same package in the same project) is not closed by
ADV-13's content dismissal (`dismissal_blocker`) nor by the AI automatic false positive (`get_auto_fp_gate_status`).
Both refuse it last, as `package_confirmed`, so no earlier refusal changes its reason. Anything without the
`dependency-check` tag, or without either signal, is decided exactly as before.
"""
import ast
import inspect
import json
import os
import sys
import unittest
from datetime import date, datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests import pg_support

CVE = 'CVE-2026-94398'
PACKAGE = 'org.elasticsearch.client:elasticsearch-rest-client'
DC_TAGS = ['dependency-check', 'sca', 'ecosystem:maven', 'purl-namespace:org.elasticsearch.client']
CLAIM = {'type': 'maven', 'name': 'org.elasticsearch.client/elasticsearch-rest-client'}


class _DbCase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        from app import create_app
        from services.migration_service import run_migrations
        cls.app = create_app()
        cls.app.config['TESTING'] = True
        with cls.app.app_context():
            run_migrations(cls.app)

    def setUp(self):
        from models import db
        from models.native import NativeEnvironment, NativeProduct, NativeProject, NativeScanTool, NativeTest
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.addCleanup(self.ctx.pop)
        self.addCleanup(db.session.remove)
        self.db = db
        name = self._testMethodName
        product = NativeProduct(name=f'cpe02pc-{name}')
        db.session.add(product)
        db.session.flush()
        project = NativeProject(name=f'cpe02pc-{name}', prod_type_id=product.id)
        stranger = NativeProject(name=f'cpe02pc-stranger-{name}', prod_type_id=product.id)
        db.session.add_all([project, stranger])
        db.session.flush()
        env = NativeEnvironment(name='Tag Release', product_id=project.id)
        other_env = NativeEnvironment(name='Dev', product_id=project.id)
        stranger_env = NativeEnvironment(name='Tag Release', product_id=stranger.id)
        tool = NativeScanTool(name=f'scanner-{name}')
        db.session.add_all([env, other_env, stranger_env, tool])
        db.session.flush()
        self.tests = {key: NativeTest(title=key, environment_id=e.id, scan_tool_id=tool.id, scan_date=date.today())
                      for key, e in (('dc', env), ('other', other_env), ('stranger', stranger_env))}
        db.session.add_all(self.tests.values())
        db.session.commit()
        # Each test method has its own projects; the dry run reads every open finding, so earlier ones are closed.
        from models.native import NativeFinding
        db.session.query(NativeFinding).update({'active': False}, synchronize_session=False)
        db.session.commit()

    def _finding(self, *, tags=None, test='dc', component='elasticsearch-rest-client', evidence=None, **kw):
        from models.native import NativeFinding
        values = dict(title=f'{CVE} in {component}', severity='Medium', active=True, verified=False, false_p=False,
                      duplicate=False, out_of_scope=False, risk_accepted=False, component_name=component,
                      component_version='8.18.8', cve=CVE, file_path=f'{component}-8.18.8.jar',
                      test_id=self.tests[test].id, date=date.today(), risk_level='medium',
                      tags=list(DC_TAGS if tags is None else tags), scanner_evidence=evidence)
        values.update(kw)
        finding = NativeFinding(**values)
        self.db.session.add(finding)
        self.db.session.flush()
        return finding

    def _verdict(self, finding, *, verdict='mismatch', package=PACKAGE, content_result='absent'):
        from models.native import NativeFindingAdvisoryVerdict
        row = NativeFindingAdvisoryVerdict(
            finding_id=finding.id, ecosystem='maven', package_name=package, cve=CVE, verdict=verdict,
            advisory_ids=['GHSA-test-only'], content_result=content_result,
            advisory_data_as_of=datetime.now(timezone.utc).replace(tzinfo=None),
            advisory_packages=[{'ecosystem': 'Maven', 'canonical_ecosystem': 'maven',
                                'name': 'org.elasticsearch:elasticsearch', 'vulnerable_version_range': '< 8.19.22'}])
        self.db.session.add(row)
        self.db.session.commit()
        return row

    def _confirming_scanner(self, *, tag='trivy', test='other', package=PACKAGE, **kw):
        """Another scanner's finding of the same CVE and package (its verdict row carries the canonical package)."""
        sibling = self._finding(tags=[tag, 'sca', 'ecosystem:maven'], test=test, **kw)
        self._verdict(sibling, verdict='match', package=package, content_result=None)
        return sibling


class ConfirmationTest(_DbCase):

    def _signals(self, finding):
        from services.cpe_package_confirmation import package_confirmation
        return package_confirmation(self.db.session, finding)

    def test_an_ossindex_claim_confirms(self):
        self.assertEqual(self._signals(self._finding(evidence={'v': 1, 'ossindex_claim': CLAIM})), ['ossindex_claim'])
        self.assertEqual(self._signals(self._finding(evidence={'v': 1, 'ossindex_other': [CLAIM]})), [])

    def test_a_package_matching_scanner_in_the_project_confirms(self):
        finding = self._finding()
        self.assertEqual(self._signals(finding), [])
        self._confirming_scanner()
        self.assertEqual(self._signals(finding), ['package_scanner_confirms'])

    def test_both_in_order(self):
        finding = self._finding(evidence={'v': 1, 'ossindex_claim': CLAIM})
        self._confirming_scanner(tag='osv')
        self.assertEqual(self._signals(finding), ['ossindex_claim', 'package_scanner_confirms'])

    def test_what_does_not_confirm(self):
        finding = self._finding()
        cases = {
            'another project': dict(test='stranger'),
            'another package': dict(package='org.elasticsearch:elasticsearch', component='elasticsearch'),
            'a closed finding': dict(false_p=True, active=False),
            'a mitigated finding': dict(mitigated=datetime(2026, 9, 1), active=False),
            'Grype (matches by CPE too)': dict(tag='grype'),
            'another Dependency-Check row': dict(tag='dependency-check'),
        }
        for label, kw in cases.items():
            with self.subTest(label):
                sibling = self._confirming_scanner(**kw)
                self.assertEqual(self._signals(finding), [])
                self.db.session.delete(sibling)
                self.db.session.commit()

    def test_only_a_dependency_check_finding_is_confirmed(self):
        trivy = self._finding(tags=['trivy', 'sca', 'ecosystem:maven'], evidence={'v': 1, 'ossindex_claim': CLAIM})
        self._confirming_scanner(tag='osv')
        self.assertEqual(self._signals(trivy), [])

    def test_the_cpe_check_reads_the_same_rule(self):
        from services import cpe_check_service
        source = inspect.getsource(cpe_check_service.Gatherer._scanner_confirms)
        called = {n.func.id for n in ast.walk(ast.parse(source.strip().replace('\n    ', '\n')))
                  if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)}
        self.assertEqual(called, {'scanner_confirms'})


class DismissalBlockerTest(_DbCase):

    def _blocker(self, finding, verdict):
        from services import advisory_content_service as acs
        return acs.dismissal_blocker(self.db.session, finding, verdict)

    def test_a_confirmed_finding_is_not_dismissed(self):
        finding = self._finding()
        verdict = self._verdict(finding)
        self.assertIsNone(self._blocker(finding, verdict), 'the baseline closes')
        self._confirming_scanner()
        self.assertEqual(self._blocker(finding, verdict), 'package_confirmed')

    def test_an_ossindex_claim_holds_it_too(self):
        finding = self._finding(evidence={'v': 1, 'ossindex_claim': CLAIM})
        self.assertEqual(self._blocker(finding, self._verdict(finding)), 'package_confirmed')

    def test_last_an_earlier_reason_is_kept(self):
        from services import advisory_content_service as acs
        for kw, expected in (({'risk_level': 'urgent'}, 'urgent'), ({'active': False, 'false_p': True},
                                                                      acs.BLOCK_NOT_OPEN)):
            with self.subTest(expected):
                finding = self._finding(evidence={'v': 1, 'ossindex_claim': CLAIM}, **kw)
                blocker = self._blocker(finding, self._verdict(finding))
                self.assertNotEqual(blocker, 'package_confirmed')
                self.assertIn(expected, blocker)

    def test_a_finding_of_another_scanner_is_decided_as_before(self):
        finding = self._finding(tags=['trivy', 'sca', 'ecosystem:maven'])
        verdict = self._verdict(finding)
        self._confirming_scanner(tag='osv')
        self.assertIsNone(self._blocker(finding, verdict))

    def test_the_dry_run_counts_it_and_the_closing_pass_holds_it(self):
        from services import advisory_content_service as acs
        open_one = self._finding()
        self._verdict(open_one)
        held = self._finding(evidence={'v': 1, 'ossindex_claim': CLAIM})
        self._verdict(held)
        summary = acs.dry_run_summary(self.db.session)
        self.assertEqual(summary['left_to_people'].get('package_confirmed'), 1)
        self.assertEqual(summary['would_close'], 1)

        self.app.config['SETTINGS_SERVICE'].set('ADV_CONTENT_AUTO_DISMISS_ENABLED', '1')
        self.addCleanup(self.app.config['SETTINGS_SERVICE'].set, 'ADV_CONTENT_AUTO_DISMISS_ENABLED', '0')
        stats = acs.apply_content_dismissals(self.db.session, [open_one.id, held.id],
                                             settings=self.app.config['SETTINGS_SERVICE'])
        self.assertEqual(stats['blocked'].get('package_confirmed'), 1)
        self.assertEqual(stats['dismissed'], 1)
        from models.native import NativeFinding
        self.db.session.expire_all()
        self.assertFalse(self.db.session.get(NativeFinding, held.id).false_p)
        self.assertTrue(self.db.session.get(NativeFinding, open_one.id).false_p)


class AutoFpGateTest(_DbCase):

    def setUp(self):
        super().setUp()
        self.settings = self.app.config['SETTINGS_SERVICE']
        for key, value in (('AI_FP_AUTO_APPLY_ENABLED', '1'), ('AI_FP_CONFIDENCE_THRESHOLD', '0.95'),
                           ('AI_FP_MIN_ASSESSED_SAMPLES', '0'), ('AI_FP_MIN_PRECISION', '0')):
            self.settings.set(key, value)

    def _gate(self, finding):
        from models.dashboard import AIReview
        from services.ai_review_service import get_auto_fp_gate_status
        self._verdict(finding)
        review = AIReview(finding_id=finding.id, status_type='AUTO_TRIAGE', user_email='system@ai-review',
                          user_name='AI-Review-Bot', verdict='flagged', assessment='false_positive', confidence=0.99,
                          evidence_quality='authoritative', reason_code='advisory_package_mismatch',
                          missing_evidence_json='[]', parse_mode='strict_json', machine_verified=True,
                          prompt_version='structured-v3', model_used='model-a',
                          evidence_json=json.dumps({'advisory': None}), created_at=datetime.now(timezone.utc))
        self.db.session.add(review)
        self.db.session.commit()
        return get_auto_fp_gate_status(review, finding, self.settings)

    def test_a_confirmed_finding_is_refused_last(self):
        self.assertTrue(self._gate(self._finding())['eligible'], 'the baseline passes')
        gate = self._gate(self._finding(evidence={'v': 1, 'ossindex_claim': CLAIM}))
        self.assertEqual((gate['eligible'], gate['reason_code']), (False, 'package_confirmed'))
        self.assertIn('ossindex_claim', gate['reason'])

    def test_an_earlier_refusal_keeps_its_reason(self):
        gate = self._gate(self._finding(evidence={'v': 1, 'ossindex_claim': CLAIM}, severity='Critical'))
        self.assertEqual(gate['reason_code'], 'critical')

    def test_a_finding_of_another_scanner_passes_as_before(self):
        finding = self._finding(tags=['trivy', 'sca', 'ecosystem:maven'], evidence={'v': 1, 'ossindex_claim': CLAIM})
        self.assertTrue(self._gate(finding)['eligible'])

    def test_retro_names_the_reason_in_both_languages(self):
        from flask_babel import force_locale
        from services.retro_ai_fp import REASON_LABELS
        with self.app.test_request_context(), force_locale('en'):
            self.assertEqual(str(REASON_LABELS['package_confirmed']),
                             'A package-level match confirms the CVE for this package')
        with self.app.test_request_context(), force_locale('tr'):
            self.assertEqual(str(REASON_LABELS['package_confirmed']),
                             "Paket düzeyinde bir eşleşme CVE'yi bu paket için doğruluyor")


if __name__ == '__main__':
    unittest.main()
