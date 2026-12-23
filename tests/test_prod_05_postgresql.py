"""PROD-05: the two counters under genuinely concurrent transactions (several workers, several pods).

A single session cannot show a race, so each caller here is a thread with a session and a connection of its own, started
together behind a barrier: the AI review counter must give exactly `count` reviews to the callers and write one audit
row, and the Project ledger must hand out exactly `limit` slots. These are the guarantees `pg_advisory_xact_lock` and
`UPDATE ... WHERE used + 1 <= :limit` stand for; nothing in-process (a flag, a lock object) could provide them across
pods.

The R5 backfill (the first claim on an installation that already has Projects writes their slots) is under the same lock
as every other claim. `ProjectBackfillRaceTestCase` holds one claim open in this test's own session while a second
Project is created and claims in another connection, and checks that every Project ends with exactly one slot
(review 2026-10-14, section 6.5).
"""
import os
import sys
import threading
import time
import unittest

from sqlalchemy.orm import Session
from sqlalchemy import text

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services import licence_usage_service as usage
from tests.prod_05_support import Prod05Case

CALLERS = 16


class RaceCase(Prod05Case):

    def setUp(self):
        super().setUp()
        self.flag()
        self.db.session.execute(text('TRUNCATE n_product, n_product_type RESTART IDENTITY CASCADE'))
        self.db.session.commit()

    def race(self, work):
        """Run `work(index, session)` in CALLERS threads at once; the results (or the exception) in index order."""
        results = [None] * CALLERS
        barrier = threading.Barrier(CALLERS)

        def run(index):
            try:
                with self.app.app_context():
                    session = Session(self.db.engine)
                    try:
                        barrier.wait(timeout=30)
                        results[index] = work(index, session)
                    finally:
                        session.close()
            except Exception as exc:                                    # reported to the test, never swallowed
                results[index] = exc

        threads = [threading.Thread(target=run, args=(index,)) for index in range(CALLERS)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(60)
            self.assertFalse(thread.is_alive())
        return results


class ConcurrentCountersTestCase(RaceCase):

    def test_the_ai_review_limit_is_given_to_exactly_that_many_callers(self):
        limit = 5
        self.install(kind='trial', limits={'ai_reviews': {'count': limit, 'period': 'month'}})

        def work(_index, session):
            try:
                taken = usage.reserve_ai_review(session)
            except usage.AiReviewLimitReached:
                return 'refused'
            taken.confirm()
            return 'taken'

        results = self.race(work)
        self.assertEqual(sorted(set(map(str, results))), ['refused', 'taken'], results)
        self.assertEqual(results.count('taken'), limit)
        self.assertEqual(results.count('refused'), CALLERS - limit)
        used = self.db.session.execute(text("SELECT used FROM n_licence_usage WHERE meter = 'ai_reviews'")).scalar()
        self.assertEqual(used, limit)
        self.assertEqual(len(self.audits('licence_limit_reached')), 1, 'whoever sets limit_reached_at writes the row')

    def test_refunds_and_takes_together_never_exceed_the_limit(self):
        limit = 4
        self.install(kind='trial', limits={'ai_reviews': {'count': limit, 'period': 'month'}})
        confirmed = []

        def work(index, session):
            try:
                taken = usage.reserve_ai_review(session)
            except usage.AiReviewLimitReached:
                return 'refused'
            if index % 2:                                               # half the calls come back without a verdict
                taken.release()
                return 'given back'
            taken.confirm()
            confirmed.append(index)
            return 'taken'

        results = self.race(work)
        used = self.db.session.execute(text("SELECT used FROM n_licence_usage WHERE meter = 'ai_reviews'")).scalar()
        self.assertEqual(used, len(confirmed), results)
        self.assertLessEqual(len(confirmed), limit)
        self.assertTrue(all(isinstance(r, str) for r in results), results)

    def test_the_project_ledger_hands_out_exactly_the_limit(self):
        limit = 3
        self.install(kind='trial', limits={'projects': limit})
        from models.native import NativeProject

        def work(index, session):
            project = NativeProject(name=f'race-{index}')
            session.add(project)
            session.flush()
            try:
                usage.claim_project_slot(session, project)
            except usage.LicenceProjectLimit:
                session.rollback()
                return 'refused'
            session.commit()
            return 'created'

        results = self.race(work)
        self.assertEqual(sorted(set(map(str, results))), ['created', 'refused'], results)
        self.assertEqual(results.count('created'), limit)
        self.db.session.expire_all()
        self.assertEqual(self.db.session.query(NativeProject).count(), limit, 'a refused Project is not left behind')
        self.assertEqual(usage.project_quota(self.db.session).used, limit)


class ProjectBackfillRaceTestCase(RaceCase):
    """Review 2026-10-14, section 6.5: the R5 backfill against a Project creation, in two real connections.

    Two Projects exist from before the licence. One claim (the holder, the test's own session) takes the customer lock and
    stays open; a second Project is created and claims in another connection and a thread, and waits on the lock. The
    first claim on a non-empty installation is the one that backfills, whichever of the two gets the lock first, so the
    holder's outcome is varied: it commits, or rolls back. Whatever happens, every Project that exists ends with exactly
    one slot, none with two, and none without.
    """

    EXISTING = 2

    def setUp(self):
        super().setUp()
        from models.native import NativeProject
        self.engine = self.db.engine
        self.before = []
        for index in range(self.EXISTING):
            project = NativeProject(name=f'before-the-licence-{index}')
            self.db.session.add(project)
            self.db.session.flush()
            self.before.append(project.id)
        self.db.session.commit()

    def session(self):
        session = Session(self.engine)
        session.execute(text("SET statement_timeout = '30s'"))         # a lock that never comes fails the test, not hangs it
        session.commit()
        self.addCleanup(session.close)
        return session

    def new_project(self, session, name):
        from models.native import NativeProject
        project = NativeProject(name=name)
        session.add(project)
        session.flush()
        return project

    def claim_in_thread(self, name, outcome, pid):
        """A Project created and claimed in a connection of its own, on a thread; `outcome['result']` is what it did and
        `pid` receives the connection's backend pid once the Project is flushed (before the claim waits)."""
        def run():
            try:
                with self.app.app_context():
                    session = self.session()
                    project = self.new_project(session, name)
                    pid.append(session.execute(text('SELECT pg_backend_pid()')).scalar())
                    try:
                        usage.claim_project_slot(session, project)
                    except usage.LicenceProjectLimit:
                        session.rollback()
                        outcome['result'] = 'refused'
                        return
                    session.commit()
                    outcome['result'] = 'created'
            except Exception as exc:                                    # reported to the test, never swallowed
                outcome['result'] = exc
        thread = threading.Thread(target=run)
        thread.start()
        self.addCleanup(thread.join, 30)
        return thread

    def wait_until_waiting_for_the_lock(self, pid, timeout=20):
        deadline = time.monotonic() + timeout
        with self.engine.connect() as connection:
            while time.monotonic() < deadline:
                waiting = connection.execute(text(
                    "SELECT count(*) FROM pg_locks WHERE pid = :pid AND locktype = 'advisory' AND NOT granted"),
                    {'pid': pid[0]} if pid else {'pid': -1}).scalar()
                connection.rollback()
                if waiting:
                    return
                time.sleep(0.05)
        self.fail('the second claim never waited for the lock: it did not run behind the first')

    def overlap(self, *, holder_commits=True, limit=None):
        """The holder (this session) creates a Project and claims, then the waiter's thread creates one and claims behind
        it; the holder commits or rolls back; returns (waiter's outcome, holder's outcome)."""
        self.install(kind='trial', limits={'projects': 1000 if limit is None else limit})
        holder = self.session()
        mine = self.new_project(holder, 'holder')
        held = 'created'
        try:
            usage.claim_project_slot(holder, mine)
        except usage.LicenceProjectLimit:
            held = 'refused'
        outcome, pid = {}, []
        thread = self.claim_in_thread('waiter', outcome, pid)
        self.wait_until_waiting_for_the_lock(pid)
        self.assertNotIn('result', outcome, 'the waiter must still be waiting while the holder has not ended')
        if holder_commits and held == 'created':
            holder.commit()
        else:
            holder.rollback()
        thread.join(30)
        self.assertFalse(thread.is_alive())
        return outcome.get('result'), held

    def ledger(self):
        """(slots' project ids, Projects' ids) as the database holds them now."""
        from models.licence import LicenceProjectSlot
        from models.native import NativeProject
        self.db.session.rollback()
        slots = [row[0] for row in self.db.session.query(LicenceProjectSlot.project_id).order_by(
            LicenceProjectSlot.project_id)]
        projects = [row[0] for row in self.db.session.query(NativeProject.id).order_by(NativeProject.id)]
        return slots, projects

    def test_a_first_claim_and_a_creation_that_overlap_leave_one_slot_for_every_project(self):
        waiter, holder = self.overlap()
        self.assertEqual((waiter, holder), ('created', 'created'))
        slots, projects = self.ledger()
        self.assertEqual(len(projects), self.EXISTING + 2)
        self.assertEqual(slots, projects, 'one slot for each Project: no double count, none lost')
        self.assertEqual(usage.project_quota(self.db.session).used, self.EXISTING + 2)

    def test_a_first_claim_that_rolls_back_takes_its_backfill_with_it_and_the_next_claim_redoes_it(self):
        waiter, holder = self.overlap(holder_commits=False)
        self.assertEqual((waiter, holder), ('created', 'created'))
        slots, projects = self.ledger()
        self.assertEqual(len(projects), self.EXISTING + 1, 'the holder\'s Project went with its transaction')
        self.assertEqual(slots, projects, 'the earlier backfill left nothing behind; the waiter wrote all of it')

    def test_the_limit_counts_the_earlier_projects_once_when_the_two_overlap(self):
        # Two Projects exist and the licence allows three: the holder takes the third place, the waiter is refused.
        waiter, holder = self.overlap(limit=self.EXISTING + 1)
        self.assertEqual((waiter, holder), ('refused', 'created'))
        slots, projects = self.ledger()
        self.assertEqual(slots, projects)
        self.assertEqual(len(projects), self.EXISTING + 1)

    def test_a_refused_first_claim_leaves_the_place_to_the_next_creation(self):
        # The limit equals the Projects that exist: the holder is refused (and rolls back), so is the waiter, and the
        # installation keeps exactly what it had, every one of them with a slot.
        waiter, holder = self.overlap(limit=self.EXISTING)
        self.assertEqual((waiter, holder), ('refused', 'refused'))
        slots, projects = self.ledger()
        self.assertEqual(projects, self.before)
        self.assertEqual(slots, [], 'a refused claim rolls its backfill back with it; the next one writes it again')
        self.assertEqual(usage.project_quota(self.db.session).used, self.EXISTING, 'unledgered Projects still count')

    def test_many_creations_on_an_installation_that_has_projects_count_exactly(self):
        limit = self.EXISTING + 3
        self.install(kind='trial', limits={'projects': limit})

        def work(index, session):
            project = self.new_project(session, f'race-{index}')
            try:
                usage.claim_project_slot(session, project)
            except usage.LicenceProjectLimit:
                session.rollback()
                return 'refused'
            session.commit()
            return 'created'

        results = self.race(work)
        self.assertEqual(sorted(set(map(str, results))), ['created', 'refused'], results)
        self.assertEqual(results.count('created'), 3, 'the places the earlier Projects left, and no more')
        slots, projects = self.ledger()
        self.assertEqual(len(projects), limit)
        self.assertEqual(slots, projects, 'each Project holds exactly one slot')


if __name__ == '__main__':
    unittest.main()
