"""Readers of false-positive bundles that took a withdrawn (retired) bundle for a decision in force.

fb6f3a7 gave the transition and `mark_false_positive` one lookup for the bundle in force
(`finding_state_service.false_positive_bundle_in_force`). Other readers still counted every link, and a retired bundle
stays linked: it is the record of who withdrew the decision, when and why. Retired bundles exist wherever a person
reopened a false positive.

1. The re-review sweep (`review_case_service.sync_due_false_positive_reviews`) opened a case for a withdrawn decision
   once its review date passed, and withdrawn decisions used up its bounded slice.
2. The AI review of a person's false positive (`ai_review_service`): the snapshot of the decision under review, the
   check that it still stands and the question of what else keeps the finding closed all counted retired links, and
   the reversal unlinked a retired bundle and deleted it once it was empty, losing the record of the withdrawal.
3. Removing a finding from a withdrawn bundle (`finding_state_service.remove_finding_from_false_positive`) deleted a
   link of that record and wrote a lifecycle event for a decision no longer in force. Withdrawing the bundle a second
   time was already refused.

PostgreSQL only.
"""
import os
import sys
import unittest
from datetime import date, timedelta
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from sqlalchemy import text

from tests import pg_support

PERSON = 'fpc-person'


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
        portfolio = NativeProduct(name=f'fpc-{name}')
        db.session.add(portfolio)
        db.session.flush()
        self.project = NativeProject(name=f'fpc-project-{name}', prod_type_id=portfolio.id)
        db.session.add(self.project)
        db.session.flush()
        env = NativeEnvironment(name='Tag Release', product_id=self.project.id)
        tool = NativeScanTool(name=f'fpc-tool-{name}')
        db.session.add_all([env, tool])
        db.session.flush()
        # An immutable scanned commit: an AI review does not overturn a decision on code read from a moving branch.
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
                      file_path='app/db.py', line=12)
        values.update(fields)
        finding = NativeFinding(**values)
        self.db.session.add(finding)
        self.db.session.commit()
        return finding

    def person(self):
        from models import User
        from utils.audit import human_actor
        return human_actor(self.db.session.get(User, PERSON))

    def mark(self, finding, name, review_date=None):
        """A person marks the finding false positive, as the finding page does. Returns the bundle id."""
        from services.false_positive_service import mark_false_positive
        person = self.person()
        bundle = mark_false_positive(finding.id, actor=person, actor_email=person.email, actor_name=person.name,
                                     justification='Only reached with a constant.', fp_name=name,
                                     review_date=review_date, commit=False)
        self.assertIsNotNone(bundle)
        bundle_id = bundle.id
        self.db.session.commit()
        return bundle_id

    def take_back(self, finding):
        """The person withdraws the false positive (the status toggle): its bundle is retired and stays linked."""
        from services.finding_state_service import transition_finding_status
        person = self.person()
        ok, error = transition_finding_status(self.db.session, finding.id, 'false_p', False, actor=person,
                                              actor_email=person.email, actor_name=person.name,
                                              reason='It is reachable after all.')
        self.assertTrue(ok, error)

    def closed_and_reopened(self, finding, review_date=None):
        """Marked false positive and taken back. Returns the id of the withdrawn bundle."""
        bundle_id = self.mark(finding, 'A person said so', review_date=review_date)
        self.take_back(finding)
        self.assertIsNotNone(self.bundle(bundle_id).retired_at)
        return bundle_id

    def bundle(self, bundle_id):
        from models.native import NativeFalsePositive
        self.db.session.expire_all()
        return self.db.session.get(NativeFalsePositive, bundle_id)

    def linked(self, finding):
        """{bundle id: whether it is retired} for every bundle the finding links."""
        from models.native import NativeFalsePositive, NativeFalsePositiveFinding
        self.db.session.expire_all()
        rows = (self.db.session.query(NativeFalsePositive.id, NativeFalsePositive.retired_at)
                .join(NativeFalsePositiveFinding,
                      NativeFalsePositiveFinding.false_positive_id == NativeFalsePositive.id)
                .filter(NativeFalsePositiveFinding.finding_id == finding.id))
        return {bundle_id: retired_at is not None for bundle_id, retired_at in rows}

    def reload(self, finding):
        from models.native import NativeFinding
        self.db.session.expire_all()
        return self.db.session.get(NativeFinding, finding.id)


# ---------------------------------------------------------------------------------------------------------------------
# 1. The re-review sweep
# ---------------------------------------------------------------------------------------------------------------------

class ReviewDueSweepTest(_Db):
    """`sync_due_false_positive_reviews`: only a bundle in force is due for re-review."""

    def setUp(self):
        super().setUp()
        # The sweep reads every due bundle in the schema: only this test's.
        with self.db.engine.begin() as conn:
            for table in ('n_review_case', 'n_false_positive_finding', 'n_false_positive'):
                conn.execute(text(f'DELETE FROM {table}'))

    def sweep(self, today, **kwargs):
        from services.review_case_service import sync_due_false_positive_reviews
        # Marking with a review date opens the decision's case under the sweep's own key
        # (`fp:<bundle>:<date>`), and the sweep leaves a decision that has a case alone.
        # These tests are about what the sweep itself selects, so start it from no cases.
        with self.db.engine.begin() as conn:
            conn.execute(text('DELETE FROM n_review_case'))
        return sync_due_false_positive_reviews(self.db.session, today=today, commit=True, **kwargs)

    def sweep_cases(self, finding):
        """The source refs of the cases the sweep opened for the finding. Both the sweep and the mark
        name the bundle (`fp:<id>:<date>`); `sweep()` clears the cases first, so these are the sweep's."""
        from models.native import NativeReviewCase
        from services.review_case_service import TYPE_FP_REVIEW_DUE
        self.db.session.expire_all()
        return sorted(ref for (ref,) in self.db.session.query(NativeReviewCase.source_ref).filter(
            NativeReviewCase.finding_id == finding.id,
            NativeReviewCase.case_type == TYPE_FP_REVIEW_DUE,
            NativeReviewCase.source_ref.like('fp:%')))

    def test_a_withdrawn_decision_whose_review_date_passed_opens_no_case(self):
        finding = self.finding()
        due = date.today() + timedelta(days=7)
        withdrawn = self.closed_and_reopened(finding, review_date=due)
        self.assertEqual(self.bundle(withdrawn).review_date, due, 'the record keeps its review date')

        result = self.sweep(due + timedelta(days=1))

        self.assertEqual((result['due'], result['cases']), (0, 0))
        self.assertEqual(self.sweep_cases(finding), [])

    def test_a_finding_closed_again_is_due_for_the_bundle_in_force_only(self):
        finding = self.finding()
        self.closed_and_reopened(finding, review_date=date.today() + timedelta(days=3))
        due = date.today() + timedelta(days=10)
        live = self.mark(finding, 'Second look', review_date=due)

        result = self.sweep(due)

        self.assertEqual((result['due'], result['cases']), (1, 1))
        self.assertEqual(self.sweep_cases(finding), [f'fp:{live}:{due.isoformat()}'])

    def test_withdrawn_decisions_do_not_use_up_the_bounded_slice(self):
        """The sweep works through the oldest review dates first, a bounded slice at a time. Withdrawn decisions with
        older dates filled the slice, and the decision in force behind them never reached the queue."""
        reopened = self.finding(title='Reopened by a person')
        due = date.today() + timedelta(days=2)
        self.closed_and_reopened(reopened, review_date=due)
        finding = self.finding(title='Still a false positive')
        later = due + timedelta(days=5)
        live = self.mark(finding, 'In force', review_date=later)

        result = self.sweep(later, limit=1)

        self.assertEqual((result['due'], result['cases']), (1, 1))
        self.assertEqual(self.sweep_cases(finding), [f'fp:{live}:{later.isoformat()}'])
        self.assertEqual(self.sweep_cases(reopened), [])


# ---------------------------------------------------------------------------------------------------------------------
# 2. The AI review of a person's false positive
# ---------------------------------------------------------------------------------------------------------------------

class AiReviewReversalTest(_Db):
    """The review of a false positive reads the bundles in force (`_snapshot_decision`, `_reviewed_decision_still_stands`,
    `_remaining_false_positive`), and its reversal (`_revert_reviewed_decision`) never unlinks or deletes a withdrawn
    bundle. Otherwise the reversal is what it was: the reviewed bundle is unlinked, deleted once empty, and the finding
    reopens unless something else keeps it closed."""

    def setUp(self):
        super().setUp()
        self.patches = [patch('services.ai_review_service._send_result_email'),
                        patch('utils.async_sync.trigger_finding_sync')]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in self.patches:
            p.stop()
        super().tearDown()

    def snapshot(self, finding):
        from services.ai_review_service import _snapshot_decision
        return _snapshot_decision(finding.id, 'false_p')

    def overturn(self, finding, snapshot):
        """The model flags the decision it was shown; the person who made it is not a security admin. Returns whether
        the finding was reopened."""
        from services.ai_review_service import _handle_verdict
        reverted, overridden = _handle_verdict(
            self.app, self.app.config['DOJO_SERVICE'], finding.id, self.reload(finding), 'false_p', 'flagged',
            'The input reaches the query unescaped.', 'reviewer@example.test', 'Reviewer', self.project.name, False,
            reviewed_decision=snapshot)
        self.assertFalse(overridden)
        return reverted

    def last_note(self, finding):
        from models.native import NativeNote
        self.db.session.expire_all()
        return (self.db.session.query(NativeNote.entry).filter(NativeNote.finding_id == finding.id)
                .order_by(NativeNote.id.desc()).limit(1).scalar())

    def shared_bundle(self, *findings):
        """A second decision in force covering all of `findings` (a bundle made on the false-positive list)."""
        from models.native import NativeFalsePositive, NativeFalsePositiveFinding
        bundle = NativeFalsePositive(name='Shared decision', justification='The library only runs in tests.')
        self.db.session.add(bundle)
        self.db.session.flush()
        for finding in findings:
            self.db.session.add(NativeFalsePositiveFinding(false_positive_id=bundle.id, finding_id=finding.id))
        bundle_id = bundle.id
        self.db.session.commit()
        return bundle_id

    def test_the_decision_under_review_is_the_bundle_in_force(self):
        finding = self.finding()
        self.closed_and_reopened(finding)
        live = self.mark(finding, 'Second look')

        self.assertEqual(self.snapshot(finding)['fp_ids'], [live])

    def test_a_reversal_reopens_the_finding_and_keeps_the_withdrawn_bundle(self):
        finding = self.finding()
        withdrawn = self.closed_and_reopened(finding)
        live = self.mark(finding, 'Second look')
        snapshot = self.snapshot(finding)

        self.assertTrue(self.overturn(finding, snapshot))

        finding = self.reload(finding)
        self.assertEqual((finding.false_p, finding.active), (False, True))
        self.assertIsNone(self.bundle(live), 'the emptied bundle under review is deleted, as before')
        self.assertIsNotNone(self.bundle(withdrawn), 'the withdrawn decision is history and stays')
        self.assertEqual(self.linked(finding), {withdrawn: True}, 'still linked: the record of what it covered')
        self.assertIn('Decision OVERTURNED', self.last_note(finding))

    def test_a_false_positive_on_the_flag_alone_is_still_reverted_past_a_withdrawn_bundle(self):
        """A false positive set on the flag alone has no bundle, and its review reverts it. A bundle withdrawn earlier
        is not the decision under review, does not keep the finding closed, and is not deleted."""
        finding = self.finding()
        withdrawn = self.closed_and_reopened(finding)
        finding = self.reload(finding)
        finding.false_p, finding.active = True, False
        self.db.session.commit()
        snapshot = self.snapshot(finding)
        self.assertEqual(snapshot['fp_ids'], [])

        self.assertTrue(self.overturn(finding, snapshot))

        finding = self.reload(finding)
        self.assertEqual((finding.false_p, finding.active), (False, True))
        self.assertEqual(self.linked(finding), {withdrawn: True})

    def test_a_bundle_withdrawn_while_the_review_ran_is_neither_unlinked_nor_deleted(self):
        from services.finding_state_service import delete_false_positive_bundle
        finding = self.finding()
        other = self.finding(title='The same library elsewhere', false_p=True, active=False)
        own = self.mark(finding, 'Own decision')
        shared = self.shared_bundle(finding, other)
        snapshot = self.snapshot(finding)
        self.assertEqual(snapshot['fp_ids'], sorted([own, shared]))
        # While the model runs, a person withdraws the finding's own bundle. The shared one keeps it closed.
        person = self.person()
        ok, message = delete_false_positive_bundle(self.db.session, own, actor=person, actor_email=person.email,
                                                   actor_name=person.name, reason='Filed under the wrong decision.')
        self.assertTrue(ok, message)
        self.assertTrue(self.reload(finding).false_p)

        self.assertTrue(self.overturn(finding, snapshot), 'the shared decision the model saw still stood')

        finding = self.reload(finding)
        self.assertEqual((finding.false_p, finding.active), (False, True))
        self.assertIsNotNone(self.bundle(own), 'withdrawn during the review: its record stays')
        self.assertEqual(self.linked(finding), {own: True})
        self.assertEqual(self.linked(other), {shared: False}, "the other finding's decision is untouched")

    def test_a_decision_withdrawn_and_made_again_while_the_review_ran_is_left_alone(self):
        """The model judged the first decision. A person took it back and decided again while it ran; the new decision
        is not the one the model saw, and the withdrawn one no longer stands. Nothing is reverted, nothing unlinked."""
        finding = self.finding()
        first = self.mark(finding, 'First look')
        snapshot = self.snapshot(finding)
        self.take_back(finding)
        second = self.mark(finding, 'Second look')

        self.assertFalse(self.overturn(finding, snapshot))

        finding = self.reload(finding)
        self.assertEqual((finding.false_p, finding.active), (True, False))
        self.assertEqual(self.linked(finding), {first: True, second: False})
        self.assertIn('No Longer Applicable', self.last_note(finding),
                      'the note does not say a decision was reverted')

    def test_the_reversal_itself_never_unlinks_or_deletes_a_withdrawn_bundle(self):
        """Whatever it is handed: here a snapshot naming a bundle that has been withdrawn since."""
        from services.ai_review_service import _revert_reviewed_decision
        finding = self.finding()
        withdrawn = self.closed_and_reopened(finding)
        finding = self.reload(finding)
        finding.false_p, finding.active = True, False
        self.db.session.commit()

        reopened = _revert_reviewed_decision(None, finding.id, 'false_p', {'status_type': 'false_p',
                                                                           'fp_ids': [withdrawn]})

        self.assertTrue(reopened)
        self.assertEqual(self.linked(finding), {withdrawn: True})
        self.assertIsNotNone(self.bundle(withdrawn).retired_at)


# ---------------------------------------------------------------------------------------------------------------------
# 3. Removing a finding from a withdrawn bundle
# ---------------------------------------------------------------------------------------------------------------------

class WithdrawnBundleMembershipTest(_Db):
    """A withdrawn bundle's links are the record of what the decision covered. The list hides the remove button on
    one; the service refuses it, as it refuses withdrawing the bundle again."""

    def events(self, finding):
        from models.native import NativeFindingLifecycleEvent as Event
        self.db.session.expire_all()
        return [row for row in self.db.session.query(Event.id, Event.event_type)
                .filter(Event.finding_id == finding.id).order_by(Event.id)]

    def test_a_finding_is_not_removed_from_a_withdrawn_bundle(self):
        from services.finding_state_service import remove_finding_from_false_positive
        finding = self.finding()
        withdrawn = self.closed_and_reopened(finding)
        events = self.events(finding)
        person = self.person()

        ok, message = remove_finding_from_false_positive(self.db.session, withdrawn, finding.id, actor=person,
                                                         actor_email=person.email, actor_name=person.name)

        self.assertEqual((ok, message.code), (False, 'not_active'))
        self.assertEqual(self.linked(finding), {withdrawn: True})
        self.assertEqual(self.events(finding), events, 'no lifecycle event for a decision no longer in force')
        finding = self.reload(finding)
        self.assertEqual((finding.false_p, finding.active), (False, True))

    def test_a_list_page_opened_before_the_withdrawal_cannot_remove_it_either(self):
        finding = self.finding()
        withdrawn = self.closed_and_reopened(finding)
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = PERSON
            sess['_fresh'] = True

        response = client.post(f'/false-positives/{withdrawn}/remove-finding/{finding.id}')

        self.assertEqual(response.status_code, 302)
        with client.session_transaction() as sess:
            flashes = sess.get('_flashes', [])
        self.assertEqual(flashes, [('warning', f'False Positive bundle #{withdrawn} was already withdrawn.')])
        self.assertEqual(self.linked(finding), {withdrawn: True})


if __name__ == '__main__':
    unittest.main()
