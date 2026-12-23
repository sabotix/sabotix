"""One key for a false-positive re-review case, and sweeps that cannot starve.

1. Marking a false positive with a review date opened `fp_review_due:<finding>:<date>`; the nightly sweep looked for
   `fp_review_due:<finding>:fp:<bundle>:<date>`, found nothing and opened a second open case for the same decision on the
   due day. Resolving one left the finding under review. Both paths now write `fp:<bundle>:<date>`, and the sweep also
   recognises the old date-only key (production holds cases stored under it; they are not rewritten).
2. `sync_due_false_positive_reviews` and `sync_failed_ai_jobs` read the oldest rows first with a limit and no cursor,
   and rows that already had a case never left the query: after 500 of them no newer row was ever reached. Rows that
   have a case (open or resolved, either key format) are no longer candidates.

PostgreSQL only.
"""
import os
import sys
import unittest
from datetime import date, timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from sqlalchemy import text

from tests import pg_support

PERSON = 'fpk-person'
BULK = 501  # one more than the sweeps' SWEEP_BATCH_LIMIT (500)


class _Db(unittest.TestCase):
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
        with db.engine.begin() as conn:
            for table in ('n_review_case', 'n_false_positive_finding', 'n_false_positive', 'ai_review_job'):
                conn.execute(text(f'DELETE FROM {table}'))
        name = self._testMethodName
        portfolio = NativeProduct(name=f'fpk-{name}')
        db.session.add(portfolio)
        db.session.flush()
        self.project = NativeProject(name=f'fpk-project-{name}', prod_type_id=portfolio.id)
        db.session.add(self.project)
        db.session.flush()
        env = NativeEnvironment(name='Tag Release', product_id=self.project.id)
        tool = NativeScanTool(name=f'fpk-tool-{name}')
        db.session.add_all([env, tool])
        db.session.flush()
        self.test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today(),
                               commit_hash='0f1e2d3c4b5a')
        db.session.add(self.test)
        if db.session.get(User, PERSON) is None:
            person = User(id=PERSON, name='Reviewer', email='fpk-reviewer@example.test')
            person.role = 'admin'
            db.session.add(person)
        db.session.commit()

    def tearDown(self):
        self.db.session.rollback()
        self.db.session.remove()
        self.ctx.pop()

    # -- helpers ------------------------------------------------------------------------------------------------------

    def findings(self, count):
        from models.native import NativeFinding
        rows = [NativeFinding(test_id=self.test.id, title=f'Finding {i}', severity='High', date=date.today(),
                              active=True, false_p=False, duplicate=False, out_of_scope=False,
                              risk_accepted=False, risk_level='medium', file_path='app/db.py', line=i + 1)
                for i in range(count)]
        self.db.session.add_all(rows)
        self.db.session.commit()
        return rows

    def mark(self, finding, review_date):
        from models import User
        from services.false_positive_service import mark_false_positive
        from utils.audit import human_actor
        person = human_actor(self.db.session.get(User, PERSON))
        bundle = mark_false_positive(finding.id, actor=person, actor_email=person.email, actor_name=person.name,
                                     justification='Only reached with a constant.', fp_name='A person said so',
                                     review_date=review_date, commit=False)
        self.assertIsNotNone(bundle)
        bundle_id = bundle.id
        self.db.session.commit()
        return bundle_id

    def link_bundle(self, finding, review_date, name='FP'):
        """A bundle in force, linked, without going through the mark path (so no case exists yet)."""
        from models.native import NativeFalsePositive, NativeFalsePositiveFinding
        fp = NativeFalsePositive(name=name, justification='j', review_date=review_date)
        self.db.session.add(fp)
        self.db.session.flush()
        self.db.session.add(NativeFalsePositiveFinding(false_positive_id=fp.id, finding_id=finding.id))
        return fp

    def fp_cases(self, finding):
        from models.native import NativeReviewCase
        from services.review_case_service import TYPE_FP_REVIEW_DUE
        self.db.session.expire_all()
        return (self.db.session.query(NativeReviewCase)
                .filter(NativeReviewCase.finding_id == finding.id,
                        NativeReviewCase.case_type == TYPE_FP_REVIEW_DUE)
                .order_by(NativeReviewCase.id).all())

    def to_old_key(self, finding, due):
        """What production holds from before the change: the mark path's date-only key."""
        old_ref = due.isoformat()
        with self.db.engine.begin() as conn:
            conn.execute(text('UPDATE n_review_case SET source_ref = :ref, case_key = :key'),
                         {'ref': old_ref, 'key': f'fp_review_due:{finding.id}:{old_ref}'})
        return f'fp_review_due:{finding.id}:{old_ref}'

    def fp_sweep(self, today, **kwargs):
        from services.review_case_service import sync_due_false_positive_reviews
        return sync_due_false_positive_reviews(self.db.session, today=today, commit=True, **kwargs)

    def ai_sweep(self, **kwargs):
        from services.review_case_service import sync_failed_ai_jobs
        return sync_failed_ai_jobs(self.db.session, commit=True, **kwargs)


class FalsePositiveReviewKeyTest(_Db):
    def test_mark_then_sweep_on_the_due_day_is_one_case(self):
        finding = self.findings(1)[0]
        due = date.today() + timedelta(days=14)
        bundle_id = self.mark(finding, due)
        self.assertEqual([c.source_ref for c in self.fp_cases(finding)], [f'fp:{bundle_id}:{due.isoformat()}'])

        result = self.fp_sweep(due)

        self.assertEqual((result['due'], result['cases']), (0, 0))
        cases = self.fp_cases(finding)
        self.assertEqual(len(cases), 1)
        self.assertEqual(cases[0].case_key, f'fp_review_due:{finding.id}:fp:{bundle_id}:{due.isoformat()}')

    def test_a_case_stored_under_the_old_date_only_key_is_not_doubled(self):
        finding = self.findings(1)[0]
        due = date.today() + timedelta(days=14)
        self.mark(finding, due)
        old_key = self.to_old_key(finding, due)

        result = self.fp_sweep(due)

        self.assertEqual((result['due'], result['cases']), (0, 0))
        self.assertEqual([c.case_key for c in self.fp_cases(finding)], [old_key])

    def test_a_resolved_old_key_case_is_not_reopened_by_the_sweep(self):
        from services.review_case_service import resolve_case
        finding = self.findings(1)[0]
        due = date.today() + timedelta(days=14)
        self.mark(finding, due)
        self.to_old_key(finding, due)
        resolve_case(self.db.session, self.fp_cases(finding)[0].id, resolution='reviewed', commit=True)

        self.fp_sweep(due)

        self.assertEqual(len(self.fp_cases(finding)), 1)

    def test_marking_again_with_the_same_date_after_an_old_key_case_opens_nothing_new(self):
        finding = self.findings(1)[0]
        due = date.today() + timedelta(days=14)
        self.mark(finding, due)
        self.to_old_key(finding, due)

        # `mark_false_positive` refuses a finding that is already one; the status transition is the path that
        # reuses the bundle in force and re-registers its review case.
        from models import User
        from services.finding_state_service import transition_finding_status
        from utils.audit import human_actor
        person = human_actor(self.db.session.get(User, PERSON))
        ok, error = transition_finding_status(self.db.session, finding.id, 'false_p', True, actor=person,
                                              actor_email=person.email, actor_name=person.name,
                                              reason='Still a false positive.', review_date=due)
        self.assertTrue(ok, error)

        self.assertEqual(len(self.fp_cases(finding)), 1)

    def test_a_decision_without_a_case_still_gets_one_from_the_sweep(self):
        finding = self.findings(1)[0]
        fp = self.link_bundle(finding, date.today() - timedelta(days=1))
        self.db.session.commit()

        result = self.fp_sweep(date.today())

        self.assertEqual((result['due'], result['cases']), (1, 1))
        self.assertEqual([c.source_ref for c in self.fp_cases(finding)],
                         [f'fp:{fp.id}:{fp.review_date.isoformat()}'])


class SweepsDoNotStarveTest(_Db):
    def test_501_cased_false_positives_do_not_hide_a_new_due_one(self):
        rows = self.findings(BULK + 1)
        old_day = date.today() - timedelta(days=30)
        for finding in rows[:BULK]:
            self.link_bundle(finding, old_day)
        self.db.session.commit()
        self.assertEqual(self.fp_sweep(date.today(), limit=BULK + 5)['cases'], BULK)

        newest = rows[BULK]
        self.link_bundle(newest, date.today())
        self.db.session.commit()
        result = self.fp_sweep(date.today())

        self.assertEqual((result['due'], result['cases']), (1, 1))
        self.assertEqual(len(self.fp_cases(newest)), 1)

    def test_501_cased_dead_letter_jobs_do_not_hide_a_new_job(self):
        from models.dashboard import AIReviewJob
        from models.native import NativeReviewCase
        finding = self.findings(1)[0]
        self.db.session.add_all([
            AIReviewJob(finding_id=finding.id, flow='false_p', decision_ref='fp:1', evidence_fingerprint=f'e{i}',
                        status=AIReviewJob.STATUS_DEAD_LETTER, attempts=3, last_error='provider 500')
            for i in range(BULK)])
        self.db.session.commit()
        self.assertEqual(self.ai_sweep(limit=BULK + 5)['cases'], BULK)

        fresh = AIReviewJob(finding_id=finding.id, flow='false_p', decision_ref='fp:1',
                            evidence_fingerprint='fresh', status=AIReviewJob.STATUS_DEAD_LETTER,
                            attempts=3, last_error='provider 500')
        self.db.session.add(fresh)
        self.db.session.commit()
        result = self.ai_sweep()

        self.assertEqual((result['jobs'], result['cases']), (1, 1))
        self.assertEqual(self.db.session.query(NativeReviewCase).filter(
            NativeReviewCase.source_ref == f'job:{fresh.id}').count(), 1)

    def test_a_dead_letter_job_of_a_deleted_finding_does_not_use_up_the_slice(self):
        from models.dashboard import AIReviewJob
        finding = self.findings(1)[0]
        orphan = AIReviewJob(finding_id=2_000_000_000, flow='false_p', decision_ref='fp:1',
                             evidence_fingerprint='orphan', status=AIReviewJob.STATUS_DEAD_LETTER, attempts=3)
        live = AIReviewJob(finding_id=finding.id, flow='false_p', decision_ref='fp:1',
                           evidence_fingerprint='live', status=AIReviewJob.STATUS_DEAD_LETTER, attempts=3)
        self.db.session.add(orphan)
        self.db.session.flush()
        self.db.session.add(live)
        self.db.session.commit()

        result = self.ai_sweep(limit=1)

        self.assertEqual((result['jobs'], result['cases']), (1, 1))


if __name__ == '__main__':
    unittest.main()
