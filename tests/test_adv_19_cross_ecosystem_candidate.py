"""ADV-19 K2 — a CVE whose local advisories name packages of other ecosystems only is a mismatch *candidate*.

Plan: internal plan ADV-19 (goal 1, K2: "show it; a person closes") and
internal plan CPE-02 (the 2026-10-05 note on finding 239336). The judge keeps the verdict
`no_local_advisory` and writes the candidate into the row's ADV-09 status (`reason='cross_ecosystem'`, the named
packages' ecosystems, and the ADV-09 state computed per named ecosystem with the same rules). Nothing closes by itself:
the content check, the AI FP gate and every other automatic path see exactly what they saw before. A person agrees
(the shared `mark_false_positive` path, audited) or disagrees (recorded, a note required), once.
"""
import json
import os
import sys
import unittest
from datetime import date, datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from sqlalchemy import text  # noqa: E402

from tests import pg_support  # noqa: E402

CVE = 'CVE-2023-44487'          # the HTTP/2 rapid reset: Go, Maven and Swift rows, no PyPI row (finding 239336)
OTHER_CVE = 'CVE-2015-2575'
GO_GRPC = 'google.golang.org/grpc'
MAVEN_GRPC = 'io.grpc:grpc-core'
SWIFT_NIO = 'github.com/apple/swift-nio-http2'


class Adv19Case(unittest.TestCase):
    """One schema per class: an admin, a developer on the project, a user with no access; one project with one
    Dependency-Check test (and a second test); helpers that write findings and advisory rows."""

    @classmethod
    def setUpClass(cls):
        os.environ['DISABLE_SCHEDULER'] = '1'
        pg_support.reset_schema()
        from app import create_app
        from services.migration_service import run_migrations
        cls.app = create_app()
        cls.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)
        with cls.app.app_context():
            run_migrations(cls.app)
            from models import NativeAppUser, User, db
            from models.native import (NativeEnvironment, NativeProduct, NativeProject, NativeProjectMember,
                                       NativeScanTool, NativeTest)
            for uid, role in (('adv19-admin', 'admin'), ('adv19-dev', 'user'), ('adv19-out', 'user')):
                user = User(id=uid, name=uid, email=f'{uid}@example.com')
                user.role = role
                db.session.add(user)
                db.session.add(NativeAppUser(email=user.email, first_name=uid, last_name='', username=uid))
            portfolio = NativeProduct(name='adv19-portfolio')
            db.session.add(portfolio)
            db.session.flush()
            project = NativeProject(name='adv19-project', prod_type_id=portfolio.id)
            db.session.add(project)
            db.session.flush()
            db.session.add(NativeProjectMember(product_id=project.id, user_id='adv19-dev', access_level='developer'))
            env = NativeEnvironment(name='Tag Release', product_id=project.id)
            tool = NativeScanTool(name='Dependency Check ADV19')
            db.session.add_all([env, tool])
            db.session.flush()
            test = NativeTest(title='DC', environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
            test2 = NativeTest(title='DC 2', environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
            db.session.add_all([test, test2])
            db.session.commit()
            cls.project_id, cls.env_id, cls.test_id, cls.test2_id = project.id, env.id, test.id, test2.id
            db.session.remove()

    def setUp(self):
        from models import db
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db
        self.settings = self.app.config['SETTINGS_SERVICE']
        self.client = self.app.test_client()

    def tearDown(self):
        self.db.session.rollback()
        self.db.session.execute(text('TRUNCATE n_finding, n_advisory_intel, audit_log, ai_review, '
                                     'n_advisory_content_run, scheduled_job_claim CASCADE'))
        self.db.session.commit()
        for key in ('CPE_CHECK_ENABLED', 'ADV_CONTENT_CHECK_ENABLED', 'ADV_CONTENT_AUTO_DISMISS_ENABLED',
                    'AI_FP_AUTO_APPLY_ENABLED'):
            self.settings.set(key, 'false')
        self.db.session.remove()
        self.ctx.pop()

    # -- rows --
    def finding(self, cve=CVE, *, component='googleapis-common-protos', version='1.56.4', ecosystem='pypi',
                test_id=None, open_=True, file_path='requirements.txt', severity='High', **state):
        from models.native import NativeFinding
        tags = ['dependency-check', 'sca', f'ecosystem:{ecosystem}']
        finding = NativeFinding(title=f'{component}:{version} - {cve}', severity=severity, active=open_,
                                false_p=not open_, duplicate=False, out_of_scope=False, risk_accepted=False,
                                cve=cve, component_name=component, component_version=version,
                                test_id=test_id or self.test_id, tags=tags, date=date.today(), file_path=file_path)
        for key, value in state.items():
            setattr(finding, key, value)
        self.db.session.add(finding)
        self.db.session.flush()
        return finding

    def advisory(self, ecosystem, package, *, cve=CVE, advisory_id='GHSA-qppj-fm5r-hxr3', fixed=None,
                 version_range=None):
        from models.native import NativeAdvisoryIntel
        self.db.session.add(NativeAdvisoryIntel(advisory_id=advisory_id, cve=cve, ecosystem=ecosystem,
                                                package_name=package, first_patched_version=fixed,
                                                vulnerable_version_range=version_range, source='osv'))
        self.db.session.flush()

    def cross_ecosystem_rows(self):
        self.advisory('Go', GO_GRPC, fixed='1.58.3')
        self.advisory('Maven', MAVEN_GRPC, fixed='1.53.0', version_range='< 1.53.0')
        self.advisory('SwiftURL', SWIFT_NIO, fixed='1.28.0')

    def evaluate(self, finding):
        from services.advisory_verdict_service import evaluate_single_finding
        return evaluate_single_finding(finding, self.db.session)

    def store(self, *findings):
        from services.advisory_verdict_service import recompute_advisory_verdicts
        self.db.session.commit()
        recompute_advisory_verdicts(session=self.db.session, finding_ids=[f.id for f in findings])
        self.db.session.expire_all()

    def verdict(self, finding_id):
        from models.native import NativeFindingAdvisoryVerdict
        self.db.session.expire_all()
        return self.db.session.query(NativeFindingAdvisoryVerdict).filter_by(finding_id=finding_id).one()

    def state(self, finding_id):
        from models.native import NativeFinding
        self.db.session.expire_all()
        f = self.db.session.get(NativeFinding, finding_id)
        return f.false_p, f.active

    # -- requests --
    def login(self, uid='adv19-dev'):
        from flask_babel import refresh
        refresh()
        self.client = self.app.test_client()
        with self.client.session_transaction() as sess:
            sess['_user_id'] = uid
            sess['_fresh'] = True
        return self.client

    def page(self, finding_id, uid='adv19-dev'):
        response = self.login(uid).get(f'/finding/{finding_id}')
        self.assertEqual(response.status_code, 200)
        return response.get_data(as_text=True)

    def post(self, finding_id, uid='adv19-dev', **form):
        return self.login(uid).post(f'/finding/{finding_id}/advisory-verdict/cross-ecosystem', data=form)

    def audits(self, action):
        from models.dashboard import AuditLog
        self.db.session.expire_all()
        return self.db.session.query(AuditLog).filter_by(action=action).order_by(AuditLog.id).all()


# -- the judge -----------------------------------------------------------------------------------------------------------

class JudgeTestCase(Adv19Case):

    def test_a_cve_named_only_in_other_ecosystems_is_a_candidate_on_a_no_local_advisory_verdict(self):
        from services.advisory_verdict_service import CROSS_ECOSYSTEM, cross_ecosystem_candidate
        self.cross_ecosystem_rows()
        res = self.evaluate(self.finding())
        self.assertEqual(res['verdict'], 'no_local_advisory')
        status = res['named_package_status']
        self.assertEqual(status['reason'], CROSS_ECOSYSTEM)
        self.assertEqual(status['state'], 'absent')
        self.assertEqual(status['cve'], CVE)
        self.assertEqual(status['ecosystems'], ['go', 'maven', 'swifturl'])
        self.assertEqual(status['packages'], [])
        self.assertEqual(status['finding_ids'], [])
        self.assertEqual(res['relocated_to_finding_ids'], [])
        # The evidence is the advisory rows themselves, with their ecosystems.
        named = {(p['canonical_ecosystem'], p['name']) for p in res['advisory_packages']}
        self.assertEqual(named, {('go', GO_GRPC), ('maven', MAVEN_GRPC), ('swifturl', SWIFT_NIO)})
        self.assertEqual(cross_ecosystem_candidate(res), status)

    def test_the_candidate_is_not_a_mismatch_and_a_mismatch_is_not_a_candidate(self):
        from services.advisory_verdict_service import cross_ecosystem_candidate
        self.advisory('PyPI', 'grpcio', cve=OTHER_CVE, fixed='1.60.0')
        res = self.evaluate(self.finding(cve=OTHER_CVE))
        self.assertEqual(res['verdict'], 'mismatch')
        self.assertNotIn('reason', res['named_package_status'])
        self.assertIsNone(cross_ecosystem_candidate(res))

    def test_a_same_ecosystem_row_decides_even_when_other_ecosystems_are_named_too(self):
        from services.advisory_verdict_service import cross_ecosystem_candidate
        self.cross_ecosystem_rows()
        self.advisory('PyPI', 'googleapis-common-protos', fixed='1.57.0')
        res = self.evaluate(self.finding())
        self.assertEqual(res['verdict'], 'match')
        self.assertIsNone(res['named_package_status'])
        self.assertIsNone(cross_ecosystem_candidate(res))

    def test_no_advisory_at_all_stays_exactly_as_before(self):
        from services.advisory_verdict_service import cross_ecosystem_candidate
        res = self.evaluate(self.finding())
        self.assertEqual(res['verdict'], 'no_local_advisory')
        self.assertIsNone(res['named_package_status'])
        self.assertEqual(res['advisory_packages'], [])
        self.assertIsNone(cross_ecosystem_candidate(res))

    def test_the_named_package_status_follows_adv_09_across_ecosystems(self):
        from services.advisory_verdict_service import blocks_fp_agreement, fp_agreement_blocker
        self.cross_ecosystem_rows()
        pypi = self.finding()
        # The Maven package the advisory names is in the same test, at an affected version, with no finding of this
        # CVE: the PyPI finding is the CVE's only record here (affected_untracked), so agreeing must keep it open.
        maven = self.finding(cve=OTHER_CVE, component=MAVEN_GRPC, version='1.50.0', ecosystem='maven',
                             file_path='app/lib/grpc-core-1.50.0.jar')
        res = self.evaluate(pypi)
        status = res['named_package_status']
        self.assertEqual(status['state'], 'affected_untracked')
        self.assertEqual(status['packages'], [{'ecosystem': 'maven', 'name': MAVEN_GRPC, 'version': '1.50.0',
                                               'affected': True, 'fixed_in': ['1.53.0'],
                                               'finding_ids': [maven.id]}])
        self.assertTrue(blocks_fp_agreement(status))
        self.assertIn(MAVEN_GRPC, fp_agreement_blocker(status))
        # Once an open finding on that package carries the CVE, the risk is relocated, and agreeing may close.
        carrier = self.finding(cve=CVE, component=MAVEN_GRPC, version='1.50.0', ecosystem='maven',
                               file_path='app/lib/grpc-core-1.50.0.jar')
        res = self.evaluate(pypi)
        self.assertEqual(res['named_package_status']['state'], 'relocated')
        self.assertEqual(res['relocated_to_finding_ids'], [carrier.id])
        self.assertFalse(blocks_fp_agreement(res['named_package_status']))
        # Closed, the carrier makes it decided elsewhere.
        carrier.active = False
        carrier.false_p = True
        self.db.session.flush()
        res = self.evaluate(pypi)
        self.assertEqual(res['named_package_status']['state'], 'decided_elsewhere')
        self.assertEqual(res['named_package_status']['finding_ids'], [carrier.id])

    def test_a_patched_named_package_in_the_test_is_patched(self):
        self.cross_ecosystem_rows()
        pypi = self.finding()
        self.finding(cve=OTHER_CVE, component=MAVEN_GRPC, version='1.60.0', ecosystem='maven',
                     file_path='app/lib/grpc-core-1.60.0.jar')
        self.assertEqual(self.evaluate(pypi)['named_package_status']['state'], 'patched')

    def test_the_recompute_stores_the_candidate_and_keeps_a_persons_answer(self):
        from services.advisory_verdict_service import (
            CROSS_ECOSYSTEM, cross_ecosystem_candidate, recompute_advisory_verdicts, record_cross_ecosystem_answer,
        )
        self.cross_ecosystem_rows()
        pypi = self.finding()
        plain = self.finding(cve='CVE-2026-10001', component='requests', version='2.0.0')
        self.db.session.commit()
        stats = recompute_advisory_verdicts(session=self.db.session, finding_ids=[pypi.id, plain.id])
        self.assertEqual(stats['no_local_advisory'], 2)
        self.assertEqual(stats['cross_ecosystem_candidates'], 1)
        row = self.verdict(pypi.id)
        self.assertEqual(row.verdict, 'no_local_advisory')
        self.assertEqual(row.named_package_status['reason'], CROSS_ECOSYSTEM)
        self.assertEqual(cross_ecosystem_candidate(row), row.named_package_status)
        self.assertIsNone(self.verdict(plain.id).named_package_status)
        self.assertTrue(record_cross_ecosystem_answer(self.db.session, pypi.id, 'disagree', actor_id='adv19-dev',
                                                      notes='the client library is affected too'))
        self.db.session.commit()
        recompute_advisory_verdicts(session=self.db.session, finding_ids=[pypi.id])
        row = self.verdict(pypi.id)
        self.assertEqual(row.human_action, 'cross_ecosystem_disagree')
        self.assertEqual(row.human_action_notes, 'the client library is affected too')

    def test_every_other_class_is_unchanged(self):
        """The ADV-08 method, on a fixture set: one finding per verdict class, evaluated with the new judge, must give
        exactly the pre-change result (verdict, packages, ids, and a null ADV-09 status outside mismatch). Only the
        cross-ecosystem finding gains a status. The git before/after run is internal review evidence ADV-19."""
        from services.advisory_verdict_service import cross_ecosystem_candidate
        self.cross_ecosystem_rows()
        self.advisory('PyPI', 'litellm', cve='CVE-2026-59822', fixed='1.84.0', advisory_id='GHSA-7488-6r32-c95q')
        self.advisory('Maven', 'org.apache.tomcat:tomcat-coyote', cve='CVE-2026-20001', fixed='10.1.50',
                      advisory_id='GHSA-aaaa-bbbb-cccc')
        fixtures = {
            'cross_ecosystem': self.finding(),
            'match': self.finding(cve='CVE-2026-59822', component='litellm', version='1.80.0'),
            'mismatch': self.finding(cve='CVE-2026-59822', component='litellm-proxy-extras', version='0.1.0'),
            'undecided': self.finding(cve='CVE-2026-20001', component='org.apache.tomcat:tomcat-catalina',
                                      version='10.1.40', ecosystem='maven', file_path='app/lib/tomcat-catalina.jar'),
            'no_local_advisory': self.finding(cve='CVE-2026-10001', component='requests', version='2.0.0'),
            'insufficient_identity': self.finding(cve='', component='requests', version='2.0.0'),
        }
        os_finding = self.finding(cve='CVE-2026-30001', component='openssl', version='3.0.2', ecosystem='pypi')
        os_finding.tags = ['os-package', 'ecosystem:debian']
        self.db.session.flush()
        fixtures['no_advisory_source'] = os_finding
        results = {name: self.evaluate(f) for name, f in fixtures.items()}
        for name, res in results.items():
            with self.subTest(name):
                if name == 'cross_ecosystem':
                    self.assertEqual(res['verdict'], 'no_local_advisory')
                    self.assertIsNotNone(cross_ecosystem_candidate(res))
                    continue
                self.assertEqual(res['verdict'], name)
                self.assertIsNone(cross_ecosystem_candidate(res))
                if name == 'mismatch':
                    # The `match` finding carries the same CVE on the advisory's package in this test: ADV-09 says
                    # relocated, exactly as before, and the status keeps its four keys and no `ecosystem` per package.
                    self.assertEqual(res['named_package_status']['state'], 'relocated')
                    self.assertEqual(res['relocated_to_finding_ids'], [fixtures['match'].id])
                    self.assertEqual(set(res['named_package_status']), {'state', 'cve', 'packages', 'finding_ids'})
                    self.assertTrue(all('ecosystem' not in p for p in res['named_package_status']['packages']))
                else:
                    self.assertIsNone(res['named_package_status'])
                    self.assertEqual(res['relocated_to_finding_ids'], [])
        self.assertEqual(results['undecided']['advisory_ids'], ['GHSA-aaaa-bbbb-cccc'])
        self.assertEqual(results['no_local_advisory']['advisory_packages'], [])


# -- nothing closes by itself ------------------------------------------------------------------------------------------

class NoAutomationTestCase(Adv19Case):

    def setUp(self):
        super().setUp()
        self.cross_ecosystem_rows()
        self.pypi = self.finding()
        self.store(self.pypi)

    def test_the_content_check_and_its_dismissal_do_not_see_the_candidate(self):
        from services import advisory_content_service as acs
        self.settings.set('ADV_CONTENT_CHECK_ENABLED', 'true')
        self.settings.set('ADV_CONTENT_AUTO_DISMISS_ENABLED', 'true')
        stats = acs.record_content_results(self.db.session, [self.pypi.id], settings=self.settings)
        self.assertEqual(stats['checked'], 0)
        row = self.verdict(self.pypi.id)
        self.assertIsNone(row.content_result)
        self.assertEqual(acs.dismissal_blocker(self.db.session, self.pypi, row), acs.BLOCK_NOT_ABSENT)
        dismissed = acs.apply_content_dismissals(self.db.session, [self.pypi.id], settings=self.settings)
        self.assertEqual(dismissed.get('dismissed', 0), 0)
        self.assertEqual(self.state(self.pypi.id), (False, True))
        self.assertIsNone(self.verdict(self.pypi.id).auto_action)

    def test_the_ai_fp_gate_refuses_the_candidate_and_the_card_never_says_machine_verified(self):
        from models.dashboard import AIReview
        from services.ai_review_service import (
            ADVISORY_VERDICT_CHANGED, get_auto_fp_gate_status, machine_verified_now,
        )
        for key, value in (('AI_FP_AUTO_APPLY_ENABLED', '1'), ('AI_FP_CONFIDENCE_THRESHOLD', '0.95'),
                           ('AI_FP_MIN_ASSESSED_SAMPLES', '0'), ('AI_FP_MIN_PRECISION', '0')):
            self.settings.set(key, value)
        review = AIReview(finding_id=self.pypi.id, status_type='AUTO_TRIAGE', user_email='system@ai-review',
                          user_name='AI-Review-Bot', verdict='flagged', assessment='false_positive', confidence=0.99,
                          evidence_quality='authoritative', reason_code='advisory_package_mismatch',
                          missing_evidence_json='[]', parse_mode='strict_json', machine_verified=True,
                          prompt_version='structured-v2', model_used='model-a', reasoning='Go package, not PyPI.',
                          evidence_json=json.dumps({'advisory': None}), created_at=datetime.now(timezone.utc))
        self.db.session.add(review)
        self.db.session.commit()
        gate = get_auto_fp_gate_status(review, self.pypi, self.settings)
        self.assertFalse(gate['eligible'])
        self.assertEqual(gate['reason_code'], ADVISORY_VERDICT_CHANGED)
        row = self.verdict(self.pypi.id)
        self.assertFalse(machine_verified_now(review, row.verdict, row.content_result))
        self.assertEqual(self.state(self.pypi.id), (False, True))

    def test_the_candidate_card_shows_without_the_cpe_check_and_without_nvd_data(self):
        self.settings.set('CPE_CHECK_ENABLED', 'false')
        html = self.page(self.pypi.id)
        self.assertIn('id="crossEcosystemCard"', html)
        self.assertNotIn('id="cpeCheckCard"', html)
        self.assertIn('data-cross-ecosystem-state="absent"', html)
        self.assertIn(GO_GRPC, html)
        self.assertIn('Nothing closes automatically', html)


# -- the finding page and a person's answer ------------------------------------------------------------------------------

class FeedbackTestCase(Adv19Case):

    def setUp(self):
        super().setUp()
        self.cross_ecosystem_rows()
        self.pypi = self.finding()
        self.store(self.pypi)

    def test_the_card_offers_agree_and_disagree_to_a_developer_only(self):
        # FP-DECISION-CARD-01: the candidate is answered on the decision card (mark false positive, valid); its own
        # form is gone and "This check is wrong" posts the disagreement to this route.
        html = self.page(self.pypi.id)
        self.assertNotIn('id="crossEcosystemForm"', html)
        self.assertIn('id="fpDecisionForm"', html)
        self.assertIn('id="crossEcosystemCard"', html)
        self.assertIn('value="false_positive"', html)
        self.assertIn('value="valid"', html)
        self.assertIn(f'formaction="/finding/{self.pypi.id}/advisory-verdict/cross-ecosystem"', html)
        self.assertIn('value="disagree"', html)
        self.assertNotIn('value="agree_keep_open"', html)
        self.assertIn('Mismatch candidate', html)
        # A signed-in user without developer access may read the page; the form is not offered and the POST is refused.
        response = self.login('adv19-out').get(f'/finding/{self.pypi.id}')
        self.assertNotIn('crossEcosystemForm', response.get_data(as_text=True))
        self.assertNotIn('fpDecisionForm', response.get_data(as_text=True))
        response = self.post(self.pypi.id, uid='adv19-out', action='agree', notes='x')
        self.assertIn(response.status_code, (302, 403, 404))
        self.assertEqual(self.state(self.pypi.id), (False, True))
        self.assertIsNone(self.verdict(self.pypi.id).human_action)

    def test_agree_marks_false_positive_through_the_shared_path_and_records_the_answer(self):
        response = self.post(self.pypi.id, action='agree', notes='Go server package; this is the Python client')
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.state(self.pypi.id), (True, False))
        row = self.verdict(self.pypi.id)
        self.assertEqual(row.human_action, 'cross_ecosystem_agree_fp')
        self.assertEqual(row.human_action_by_id, 'adv19-dev')
        self.assertIsNotNone(row.human_action_at)
        self.assertIn('Python client', row.human_action_notes)
        self.assertIsNone(row.auto_action)
        audits = self.audits('mark_false_positive')
        self.assertEqual(len(audits), 1)
        self.assertIn('Cross-ecosystem', audits[0].detail)
        self.assertEqual(audits[0].actor_type, 'human')
        html = self.page(self.pypi.id)
        self.assertIn('data-cross-ecosystem-human="cross_ecosystem_agree_fp"', html)
        self.assertNotIn('id="crossEcosystemForm"', html)

    def test_disagree_needs_a_note_and_changes_no_state(self):
        self.post(self.pypi.id, action='disagree', notes='')
        self.assertIsNone(self.verdict(self.pypi.id).human_action)
        self.post(self.pypi.id, action='disagree', notes='The Python package bundles the Go binary.')
        row = self.verdict(self.pypi.id)
        self.assertEqual(row.human_action, 'cross_ecosystem_disagree')
        self.assertEqual(self.state(self.pypi.id), (False, True))
        self.assertEqual(len(self.audits('advisory_cross_ecosystem_disagree')), 1)
        self.assertEqual(self.audits('mark_false_positive'), [])
        # Once answered, a second answer is refused and the form is gone.
        self.post(self.pypi.id, action='agree', notes='second thoughts')
        self.assertEqual(self.verdict(self.pypi.id).human_action, 'cross_ecosystem_disagree')
        self.assertEqual(self.state(self.pypi.id), (False, True))
        self.assertNotIn('id="crossEcosystemForm"', self.page(self.pypi.id))

    def test_the_only_record_of_the_cve_is_kept_open_on_agree(self):
        self.finding(cve=OTHER_CVE, component=MAVEN_GRPC, version='1.50.0', ecosystem='maven',
                     file_path='app/lib/grpc-core-1.50.0.jar')
        self.store(self.pypi)
        self.assertEqual(self.verdict(self.pypi.id).named_package_status['state'], 'affected_untracked')
        html = self.page(self.pypi.id)
        # FP-DECISION-CARD-01 (owner decision Q2): the card withholds "Mark false positive", says why, and offers
        # "Valid — keep open", which records the agreement as agree_keep_open (tests/test_fpdc_02_route.py).
        self.assertNotIn('data-fpdc-mark', html)
        self.assertIn('data-fpdc-blocker', html)
        self.assertIn('value="valid"', html)
        self.assertNotIn('value="agree"', html)
        self.assertIn(MAVEN_GRPC, html)
        self.post(self.pypi.id, action='agree', notes='close it')
        self.assertEqual(self.state(self.pypi.id), (False, True))
        self.assertIsNone(self.verdict(self.pypi.id).human_action)
        self.post(self.pypi.id, action='agree_keep_open', notes='right, but the Maven side is unpatched')
        self.assertEqual(self.verdict(self.pypi.id).human_action, 'cross_ecosystem_agree_keep_open')
        self.assertEqual(self.state(self.pypi.id), (False, True))
        self.assertEqual(len(self.audits('advisory_cross_ecosystem_agree_keep_open')), 1)

    def test_a_false_positive_from_another_path_counts_as_agreement(self):
        response = self.login('adv19-dev').post(f'/finding/{self.pypi.id}/false-positive',
                                                data={'justification': 'Go server CVE', 'fp_name': 'x'})
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.state(self.pypi.id), (True, False))
        row = self.verdict(self.pypi.id)
        self.assertEqual(row.human_action, 'cross_ecosystem_agree_fp')
        self.assertEqual(row.human_action_by_id, 'adv19-dev')

    def test_a_stored_row_from_before_the_deploy_is_shown_and_decided_live(self):
        from models.native import NativeFindingAdvisoryVerdict
        self.db.session.query(NativeFindingAdvisoryVerdict).filter_by(finding_id=self.pypi.id).update(
            {'named_package_status': None, 'relocated_to_finding_ids': []})
        self.db.session.commit()
        html = self.page(self.pypi.id)
        self.assertIn('id="crossEcosystemCard"', html)
        self.assertIn('id="fpDecisionForm"', html)        # FP-DECISION-CARD-01: the card's form, not the candidate's
        self.post(self.pypi.id, action='agree', notes='Go server package')
        self.assertEqual(self.state(self.pypi.id), (True, False))
        self.assertEqual(self.verdict(self.pypi.id).human_action, 'cross_ecosystem_agree_fp')

    def test_the_workbench_filter_lists_candidates_only(self):
        from services.findings_service import FindingsService
        plain = self.finding(cve='CVE-2026-10001', component='requests', version='2.0.0')
        self.store(plain)
        rows, total = FindingsService(self.db.session).get_all_findings(
            page=1, per_page=100, return_total=True, product_id=self.project_id, active_only=True,
            advisory_verdict='cross_ecosystem_candidate')
        self.assertEqual(total, 1)
        self.assertEqual({r['id'] if isinstance(r, dict) else r.id for r in rows}, {self.pypi.id})
        response = self.login('adv19-admin').get('/findings?advisory_verdict=cross_ecosystem_candidate')
        self.assertEqual(response.status_code, 200)
        html = response.get_data(as_text=True)
        self.assertIn('Mismatch candidate', html)
        self.assertIn(f'/finding/{self.pypi.id}', html)
        self.assertNotIn(f'/finding/{plain.id}', html)


if __name__ == '__main__':
    unittest.main()
