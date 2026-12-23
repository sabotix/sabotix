"""A false positive is recorded on the bundle in force, and a finding the import closed is not announced as new.

Two defects the PARSE-08 follow-up found:

1. `mark_false_positive` looked the finding's bundle up again with `first()` over all its links. A finding someone
   closed and reopened also links the bundle that was withdrawn, and `first()` returned that one: the function renamed
   it and handed it back. The caller's name went onto the withdrawn decision, the live bundle kept "FP for Finding #N",
   and a caller that keeps the bundle's id (the scanner suppression trace, RETRO-01's `created_ref`) named a decision
   not in force, so the finding stayed closed when its reason went. Pinned here per caller kind: the AI auto-FP (the
   mutation the live path and RETRO-01 share, and RETRO-01's undo), ADV-13 (its own close, reopen and close again) and
   a person (the finding page's routes). The scanner suppression is pinned row by row against the set-based path in
   `tests/test_parse_08_suppression_bulk.py` (`WithdrawnBundleTest`).
2. A finding the import created and closed as a false positive in the same transaction (the scanner reported it
   suppressed) was announced as new: the scan email listed it. The notification's new list now follows the finding's
   state now; the import's counters and its observation ledger do not change.

PostgreSQL only.
"""
import io
import json
import os
import sys
import unittest
from datetime import date, datetime, timedelta, timezone
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from sqlalchemy import text

from tests import pg_support

PERSON = 'fpl-person'


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


class _Db(unittest.TestCase):
    """A schema per class; per test a project, environment, tool and test of its own, and a person (an admin)."""

    @classmethod
    def setUpClass(cls):
        os.environ['DISABLE_SCHEDULER'] = '1'
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config['TESTING'] = True
        cls.app.config['WTF_CSRF_ENABLED'] = False
        with cls.app.app_context():
            from services.migration_service import run_migrations
            run_migrations(cls.app)

    def setUp(self):
        from models import User, db
        from models.native import NativeEnvironment, NativeProduct, NativeProject, NativeScanTool, NativeTest
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db
        name = self._testMethodName
        portfolio = NativeProduct(name=f'fpl-{name}')
        db.session.add(portfolio)
        db.session.flush()
        self.project = NativeProject(name=f'fpl-project-{name}', prod_type_id=portfolio.id)
        db.session.add(self.project)
        db.session.flush()
        env = NativeEnvironment(name='Tag Release', product_id=self.project.id)
        tool = NativeScanTool(name=f'fpl-tool-{name}')
        db.session.add_all([env, tool])
        db.session.flush()
        self.test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today(),
                               commit_hash='0f1e2d3c4b5a')
        db.session.add(self.test)
        if db.session.get(User, PERSON) is None:
            person = User(id=PERSON, name='Reviewer', email='reviewer@example.test')
            person.role = 'admin'
            db.session.add(person)
        db.session.commit()

    def tearDown(self):
        self.db.session.rollback()
        self.db.session.remove()
        self.ctx.pop()

    # -- helpers ------------------------------------------------------------------------------------------------------

    def finding(self, **fields):
        from models.native import NativeFinding
        values = dict(test_id=self.test.id, title='An open finding', severity='High', date=date.today(), active=True,
                      false_p=False, duplicate=False, out_of_scope=False, risk_accepted=False, risk_level='medium',
                      file_path='pom.xml', line=1)
        values.update(fields)
        finding = NativeFinding(**values)
        self.db.session.add(finding)
        self.db.session.commit()
        return finding

    def person(self):
        from models import User
        from utils.audit import human_actor
        return human_actor(self.db.session.get(User, PERSON))

    def closed_and_reopened_by_a_person(self, finding, name='A person said so'):
        """`finding` as a person leaves it who marked it false positive and took that back: open, its bundle retired
        and still linked. Through the real transitions, each committed as its request commits. Returns the bundle id."""
        from services.false_positive_service import mark_false_positive
        from services.finding_state_service import transition_finding_status
        person = self.person()
        bundle = mark_false_positive(finding.id, actor=person, actor_email=person.email, actor_name=person.name,
                                     justification='Test code only.', fp_name=name, commit=False)
        self.assertIsNotNone(bundle)
        self.db.session.commit()
        bundle_id = bundle.id
        ok, error = transition_finding_status(self.db.session, finding.id, 'false_p', False, actor=person,
                                              actor_email=person.email, actor_name=person.name,
                                              reason='It is not test code after all.')
        self.assertTrue(ok, error)
        return bundle_id

    def bundles(self, finding):
        """Every bundle the finding links, oldest first, read again."""
        from models.native import NativeFalsePositive, NativeFalsePositiveFinding
        self.db.session.expire_all()
        return (self.db.session.query(NativeFalsePositive)
                .join(NativeFalsePositiveFinding,
                      NativeFalsePositiveFinding.false_positive_id == NativeFalsePositive.id)
                .filter(NativeFalsePositiveFinding.finding_id == finding.id)
                .order_by(NativeFalsePositive.id).all())

    def decision_ref(self, finding):
        """The bundle the finding's latest false-positive event says the decision was recorded on."""
        from models.native import NativeFindingLifecycleEvent as Event
        return (self.db.session.query(Event.decision_ref)
                .filter(Event.finding_id == finding.id, Event.event_type == 'false_positive')
                .order_by(Event.id.desc()).limit(1).scalar())

    def reload(self, finding):
        from models.native import NativeFinding
        self.db.session.expire_all()
        return self.db.session.get(NativeFinding, finding.id)


# ---------------------------------------------------------------------------------------------------------------------
# Defect 1, per caller kind
# ---------------------------------------------------------------------------------------------------------------------

class AiFalsePositiveTest(_Db):
    """The AI auto-FP. `_apply_auto_fp` is the one mutation behind the live path and RETRO-01; RETRO-01 keeps the id of
    the bundle it gets back as `created_ref`, and its undo withdraws exactly that bundle."""

    def setUp(self):
        super().setUp()
        settings = self.app.config['SETTINGS_SERVICE']
        for key, value in (('AI_FP_AUTO_APPLY_ENABLED', '1'), ('AI_FP_CONFIDENCE_THRESHOLD', '0.95'),
                           ('AI_FP_MIN_ASSESSED_SAMPLES', '0'), ('AI_FP_MIN_PRECISION', '0')):
            settings.set(key, value)
        # RETRO-01 looks at every finding with an Auto-Triage review: only this test's.
        with self.db.engine.begin() as conn:
            for table in ('retro_run_item', 'retro_run', 'ai_review_job', 'ai_review'):
                conn.execute(text(f'DELETE FROM {table}'))

    def review(self, finding):
        """A review that meets the automatic FP gate, with the job and evidence record RETRO-01 asks for."""
        from models.dashboard import AIReview
        from services import ai_review_jobs as jobs
        review = AIReview(finding_id=finding.id, status_type='AUTO_TRIAGE', user_email='system@ai-review',
                          verdict='flagged', assessment='false_positive', confidence=0.99,
                          evidence_quality='authoritative', reason_code='advisory_package_mismatch',
                          missing_evidence_json='[]', parse_mode='strict_json', machine_verified=True,
                          reasoning='The advisory names a different package.', model_used='model-a',
                          prompt_version='p1', created_at=_now() - timedelta(days=200))
        self.db.session.add(review)
        # ADV-22: the gate also needs today's verdict row to say mismatch.
        from models.native import NativeFindingAdvisoryVerdict
        if self.db.session.get(NativeFindingAdvisoryVerdict, finding.id) is None:
            self.db.session.add(NativeFindingAdvisoryVerdict(finding_id=finding.id, verdict='mismatch'))
        self.db.session.flush()
        jobs.enqueue(self.db.session, finding_id=finding.id, flow='AUTO_TRIAGE', review_id=review.id,
                     evidence_fingerprint=jobs.evidence_fingerprint(self.reload(finding)), commit=False)
        self.db.session.commit()
        return review

    def test_the_shared_mutation_hands_back_the_bundle_in_force_under_its_name(self):
        from services.ai_review_service import _apply_auto_fp
        finding = self.finding()
        withdrawn = self.closed_and_reopened_by_a_person(finding)
        review = self.review(finding)

        fp, _entry = _apply_auto_fp(self.db.session, None, self.reload(finding), review)
        fp_id = fp.id
        self.db.session.commit()

        old, live = self.bundles(finding)
        self.assertEqual((old.id, live.id), (withdrawn, fp_id), 'a new bundle, and it is the one handed back')
        self.assertEqual((live.name, live.retired_at), (f'Auto FP: Finding #{finding.id}', None))
        self.assertEqual(old.name, 'A person said so', 'the withdrawn decision is not renamed')
        self.assertIsNotNone(old.retired_at)
        self.assertEqual(self.decision_ref(finding), f'fp:{fp_id}')

    def test_a_retroactive_run_closes_a_finding_a_person_had_reopened_and_its_undo_reopens_it(self):
        from models import User
        from models.retro import RetroRun
        from services import retro_service
        finding = self.finding()
        withdrawn = self.closed_and_reopened_by_a_person(finding)
        # The person decided before the review started: RETRO-01 acts only on what nobody decided after it.
        self.db.session.execute(text('UPDATE n_finding_lifecycle_event SET created_at = :at WHERE finding_id = :id'),
                                {'at': _now() - timedelta(days=300), 'id': finding.id})
        self.db.session.commit()
        self.review(finding)
        admin = self.db.session.get(User, PERSON)

        run = retro_service.preview('ai_false_positive', admin)
        self.assertEqual(run.eligible_count, 1, run.reasons_json)
        retro_service.start_apply(run.id, admin, confirm_count=1)
        retro_service.execute_apply(self.app, run.id)
        self.db.session.expire_all()
        run = self.db.session.get(RetroRun, run.id)
        self.assertEqual(run.applied_count, 1)
        old, live = self.bundles(finding)
        self.assertEqual(run.items.one().created_ref, f'fp:{live.id}', 'the run keeps the bundle in force')
        self.assertEqual((old.id, old.name), (withdrawn, 'A person said so'))
        self.assertEqual(live.name, f'Auto FP: Finding #{finding.id}')

        retro_service.start_undo(run.id, admin)
        retro_service.execute_undo(self.app, run.id)
        self.db.session.expire_all()
        run = self.db.session.get(RetroRun, run.id)
        self.assertEqual((run.undone_count, run.undo_skipped_count), (1, 0),
                         'the undo finds its bundle in force: it is not skipped as "a person changed it"')
        finding = self.reload(finding)
        self.assertEqual((finding.false_p, finding.active), (False, True))
        self.assertTrue(all(bundle.retired_at is not None for bundle in self.bundles(finding)))


class AdvisoryContentTest(_Db):
    """ADV-13. A finding anyone else took out of a false positive is never closed by it again (`fp_ever_withdrawn`),
    so the withdrawn bundle it meets is its own: closed by the check, reopened by it when the check no longer held,
    closed again when it holds again."""

    def setUp(self):
        super().setUp()
        from services import advisory_content_service
        self.acs = advisory_content_service
        self.switch = patch.object(advisory_content_service, 'auto_dismiss_enabled', return_value=True)
        self.switch.start()

    def tearDown(self):
        self.switch.stop()
        super().tearDown()

    def verdict(self, finding):
        """The content check found none of the advisory package's code in the finding's artifact (ADV-13's fixture)."""
        from models.native import NativeFindingAdvisoryVerdict
        as_of = _now() - timedelta(days=1)
        self.db.session.add(NativeFindingAdvisoryVerdict(
            finding_id=finding.id, ecosystem='maven', package_name='io.netty:netty-codec-mqtt', cve=finding.cve,
            verdict='undecided', advisory_ids=['GHSA-test'],
            advisory_packages=[{'ecosystem': 'Maven', 'canonical_ecosystem': 'maven',
                                'name': 'io.netty:netty-resolver-dns', 'vulnerable_version_range': '< 4.1.135.Final'}],
            advisory_data_as_of=as_of, content_result=self.acs.ABSENT, content_checked_at=_now(),
            content_advisory_as_of=as_of,
            content_evidence=[{'advisory_package': 'io.netty:netty-resolver-dns', 'advisory_version': '4.1.132.Final',
                               'outcome': self.acs.DISJOINT, 'shared': 0, 'advisory_entries': 91,
                               'finding_entries': 64}]))
        self.db.session.commit()

    def content_result(self, finding, result):
        from models.native import NativeFindingAdvisoryVerdict
        self.db.session.get(NativeFindingAdvisoryVerdict, finding.id).content_result = result
        self.db.session.commit()

    def test_closed_reopened_and_closed_again_by_the_check_names_its_new_bundle_and_reopens_again(self):
        acs = self.acs
        finding = self.finding(title='netty-codec-mqtt - CVE-2026-45674', severity='Critical', risk_level='needs_action',
                               component_name='netty-codec-mqtt', component_version='4.1.132.Final',
                               cve='CVE-2026-45674', tags=['sca', 'ecosystem:maven', 'purl-namespace:io.netty'])
        self.verdict(finding)
        self.assertEqual(acs.apply_content_dismissals(self.db.session, [finding.id])['dismissed'], 1)
        self.content_result(finding, acs.CARRIES_CODE)
        self.assertEqual(acs.apply_content_reopens(self.db.session, [finding.id])['reopened'], 1)

        self.content_result(finding, acs.ABSENT)
        stats = acs.apply_content_dismissals(self.db.session, [finding.id])
        self.assertEqual(stats['dismissed'], 1, stats)
        first, second = self.bundles(finding)
        self.assertIsNotNone(first.retired_at)
        self.assertEqual((second.name, second.retired_at), (f'Advisory content check: Finding #{finding.id}', None),
                         'the bundle in force carries the name, not "FP for Finding #..."')
        self.assertEqual(self.decision_ref(finding), f'fp:{second.id}')

        self.content_result(finding, acs.CARRIES_CODE)
        self.assertEqual(acs.apply_content_reopens(self.db.session, [finding.id])['reopened'], 1)
        finding = self.reload(finding)
        self.assertEqual((finding.false_p, finding.active), (False, True))
        self.assertTrue(all(bundle.retired_at is not None for bundle in self.bundles(finding)))


class PersonTest(_Db):
    """A person on the finding page: mark it false positive, take it back, mark it again, take it back again."""

    def client(self):
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = PERSON
            sess['_fresh'] = True
        return client

    def test_marking_a_finding_again_names_the_new_bundle_and_leaves_the_withdrawn_one_as_it_was(self):
        finding = self.finding()
        client = self.client()

        def mark(name, why):
            response = client.post(f'/finding/{finding.id}/false-positive', data={'justification': why, 'fp_name': name})
            self.assertEqual(response.status_code, 302)

        def take_back():
            response = client.post(f'/finding/{finding.id}/status',
                                   data={'type': 'false_p', 'value': 'false', 'note': 'Reachable after all.'})
            self.assertEqual(response.status_code, 302)

        with patch('services.ai_review_service.should_trigger_ai_review', return_value=False):
            mark('First', 'Test code only.')
            take_back()
            mark('Second', 'Only called from a test fixture.')

        first, second = self.bundles(finding)
        self.assertEqual((first.name, second.name), ('First', 'Second'))
        self.assertIsNotNone(first.retired_at)
        self.assertIsNone(second.retired_at)
        self.assertIn('Only called from a test fixture.', second.justification)
        self.assertEqual(self.decision_ref(finding), f'fp:{second.id}')

        take_back()
        finding = self.reload(finding)
        self.assertEqual((finding.false_p, finding.active), (False, True))
        self.assertTrue(all(bundle.retired_at is not None for bundle in self.bundles(finding)))


# ---------------------------------------------------------------------------------------------------------------------
# Defect 2: what the scan notification announces as new
# ---------------------------------------------------------------------------------------------------------------------

class NewFindingNotificationTest(_Db):
    """An import of a SARIF report, and what the scan notification of it lists."""

    @staticmethod
    def result(index, suppressed=False):
        result = {
            'ruleId': 'rule.a', 'level': 'error', 'message': {'text': 'found'},
            'locations': [{'physicalLocation': {'artifactLocation': {'uri': f'src/f{index}.py'},
                                                'region': {'startLine': index, 'snippet': {'text': f'call_{index}()'}}}}],
        }
        if suppressed:
            result['suppressions'] = [{'kind': 'inSource', 'status': 'accepted', 'justification': 'Constant input.'}]
        return result

    def imported(self, *results):
        from services.import_service import ImportService
        report = json.dumps({'version': '2.1.0', 'runs': [{'tool': {'driver': {'name': 'Semgrep OSS', 'rules': []}},
                                                           'results': list(results)}]}).encode()
        name = f'notify-{self._testMethodName}'
        test_import = ImportService(self.db.session).reimport_scan(
            product_name=name, project_name=name, environment_name='main', scan_type='SARIF',
            file_obj=io.BytesIO(report), filename='semgrep.sarif', close_old_findings=True, build_id='1')
        self.db.session.commit()
        return test_import

    def details(self, test_import):
        from services.notification_service import NotificationService
        return NotificationService._gather_scan_details(
            self.db.session, [test_import.id], test_import.test.environment.product_id)

    def found(self, test_import, **flags):
        from models.native import NativeFinding
        return self.db.session.query(NativeFinding).filter_by(test_id=test_import.test_id, **flags).one()

    def test_a_result_that_arrives_suppressed_is_counted_but_not_announced(self):
        from models.native import NativeFindingObservation
        from services.notification_service import NotificationService
        test_import = self.imported(self.result(1), self.result(2, suppressed=True))
        open_one, closed_one = self.found(test_import, false_p=False), self.found(test_import, false_p=True)
        self.assertEqual(test_import.findings_new, 2, 'the counter says what the import saw')
        self.assertEqual(self.db.session.query(NativeFindingObservation.outcome)
                         .filter_by(test_import_id=test_import.id, finding_id=closed_one.id).scalar(), 'new',
                         'and so does the ledger')

        new, _, _ = NotificationService._observed_findings(self.db.session, test_import.id)
        self.assertEqual([f.id for f in new], [open_one.id])
        scan_list = self.details(test_import)
        (scan,) = scan_list
        self.assertEqual([d['id'] for d in scan['all_new']], [open_one.id])
        self.assertEqual([d['id'] for d in scan['findings']], [open_one.id], 'the email lists the open one only')
        self.assertEqual(scan['stats']['new'], 2, "the email's New tile is the import's counter")

    def test_a_scan_whose_only_new_result_arrived_suppressed_is_still_reported(self):
        """The chat message counts scans, not findings: it is unchanged."""
        test_import = self.imported(self.result(1, suppressed=True))
        (scan,) = self.details(test_import)
        self.assertEqual((scan['all_new'], scan['findings'], scan['stats']['new']), ([], [], 1))

    def test_one_a_person_reopened_before_the_notification_went_out_is_announced(self):
        """The list follows the finding's state when the notification is gathered, not when the import ended."""
        from services.finding_state_service import transition_finding_status
        test_import = self.imported(self.result(1, suppressed=True))
        finding = self.found(test_import, false_p=True)
        person = self.person()
        ok, error = transition_finding_status(self.db.session, finding.id, 'false_p', False, actor=person,
                                              actor_email=person.email, actor_name=person.name,
                                              reason='This one is real.')
        self.assertTrue(ok, error)
        (scan,) = self.details(test_import)
        self.assertEqual([d['id'] for d in scan['all_new']], [finding.id])


if __name__ == '__main__':
    unittest.main()
