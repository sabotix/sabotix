"""INTG-02 part B, R2: the delivery job's pace and budget (`services/issue_delivery_service.py`).

gitlab.com allows 60 notes a minute, GitHub 80 content writes (plan section 7.9), and a bulk action or a reimport
that closes hundreds of linked findings used to send them all at once from as many threads. The delivery run
paces each tracker type's writes (`Pacer`, `PacedTracker`), keeps reads unpaced, and stops taking work after its
budget so a run ends before the next tick. Clock and sleep are fakes: no test here waits.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests.test_intg_02_outbox_delivery import FakeClock, RecordingTracker, _DeliveryCase


class PacerTest(unittest.TestCase):

    def pacer(self, limits=None):
        from services.issue_delivery_service import Pacer
        clock = FakeClock()
        return Pacer(limits, clock=clock, sleep=clock.sleep), clock

    def test_writes_to_one_tracker_are_a_second_apart_at_sixty_a_minute(self):
        pacer, clock = self.pacer()
        waited = [pacer.wait('gitlab') for _ in range(4)]
        self.assertEqual(waited, [0.0, 1.0, 1.0, 1.0])
        self.assertEqual(clock.sleeps, [1.0, 1.0, 1.0])
        self.assertEqual(clock.now, 1003.0)

    def test_a_write_after_a_pause_does_not_wait(self):
        pacer, clock = self.pacer()
        pacer.wait('gitlab')
        clock.now += 30
        self.assertEqual(pacer.wait('gitlab'), 0.0)
        self.assertEqual(pacer.wait('gitlab'), 1.0)

    def test_trackers_do_not_wait_for_each_other(self):
        pacer, clock = self.pacer()
        self.assertEqual((pacer.wait('gitlab'), pacer.wait('github'), pacer.wait('jira')), (0.0, 0.0, 0.0))
        self.assertEqual(clock.sleeps, [])

    def test_github_is_paced_at_eighty_and_an_unlisted_tracker_at_the_default(self):
        from services import issue_delivery_service as delivery
        pacer, _clock = self.pacer()
        self.assertEqual(pacer.interval('github'), 0.75)
        self.assertEqual(pacer.interval('jira'), 60.0 / delivery.DEFAULT_WRITES_PER_MINUTE)
        self.assertEqual(delivery.WRITES_PER_MINUTE['gitlab'], 60)
        self.assertEqual(delivery.WRITES_PER_MINUTE['github'], 80)

    def test_two_gitlab_connections_are_paced_apart_at_gitlabs_rate(self):
        """INTG-03 part C2: the key is the connection (`<type>#<id>`); two GitLab instances do not share a pace,
        each keeps GitLab's 60 a minute, and the legacy key (the bare type) is a connection of its own."""
        pacer, clock = self.pacer()
        self.assertEqual(pacer.interval('gitlab#7'), 1.0)
        self.assertEqual(pacer.interval('github#3'), 0.75)
        waited = [pacer.wait('gitlab#7'), pacer.wait('gitlab#8'), pacer.wait('gitlab'), pacer.wait('gitlab#7')]
        self.assertEqual(waited, [0.0, 0.0, 0.0, 1.0])
        self.assertEqual(clock.sleeps, [1.0])

    def test_a_paced_adapter_takes_its_connections_key(self):
        """Two keys that reach one connection (a link without a saved connection, and one naming the saved
        connection that took the legacy host) share the adapter's own pace."""
        from services.issue_delivery_service import PacedTracker
        pacer, clock = self.pacer()

        class OnConnection(RecordingTracker):
            connection_key = 'gitlab#7'
        legacy_link = PacedTracker(OnConnection(), 'gitlab', pacer)
        named_link = PacedTracker(OnConnection(), 'gitlab#7', pacer)
        legacy_link.close_issue('g/p', '1')
        named_link.close_issue('g/p', '2')
        self.assertEqual(clock.sleeps, [1.0])
        plain = PacedTracker(RecordingTracker(), 'github', pacer)      # a stand-in without a connection: its key
        plain.close_issue('o/r', '3')
        self.assertEqual(clock.sleeps, [1.0])

    def test_two_callers_get_consecutive_slots(self):
        """The slot is reserved under the lock and slept for outside it: two writers share the pace, never a slot."""
        import threading
        from services.issue_delivery_service import Pacer
        clock = FakeClock()
        slept = []
        lock = threading.Lock()

        def sleep(seconds):
            with lock:
                slept.append(round(seconds, 6))
        pacer = Pacer(clock=clock, sleep=sleep)
        threads = [threading.Thread(target=pacer.wait, args=('gitlab',)) for _ in range(3)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(5)
        # The first caller's slot is now (no sleep); the other two sleep for the slots after it.
        self.assertEqual(sorted(slept), [1.0, 2.0])


class PacedTrackerTest(unittest.TestCase):

    def paced(self):
        from services.issue_delivery_service import PacedTracker, Pacer
        clock = FakeClock()
        tracker = RecordingTracker()
        return PacedTracker(tracker, 'gitlab', Pacer(clock=clock, sleep=clock.sleep)), tracker, clock

    def test_writes_wait_and_reads_pass_through(self):
        paced, tracker, clock = self.paced()
        paced.close_issue('g/p', '1')
        paced.add_comment('g/p', '1', 'closed')
        paced.reopen_issue('g/p', '1')
        paced.update_issue_due_date('g/p', '1', '2026-12-31')
        paced.create_issue('g/p', 'T', 'B')
        self.assertEqual(clock.sleeps, [1.0, 1.0, 1.0, 1.0])
        self.assertEqual(tracker.names(), ['close_issue', 'add_comment', 'reopen_issue', 'update_issue_due_date',
                                           'create_issue'])
        # Reads and capabilities: no wait, the adapter's own answers.
        self.assertEqual(paced.find_issues_by_marker('g/p', 'secops-finding:1'), (False, 'not searchable'))
        self.assertEqual(paced.build_issue_url('g/p', '1'), 'https://gitlab.example/g/p/-/issues/1')
        self.assertEqual(paced.embed_marker('body', 'm'), 'body\n\n<!-- m -->')
        self.assertTrue(paced.SUPPORTS_DUE_DATE)
        self.assertFalse(paced.SUPPORTS_MARKER_LOOKUP)
        self.assertEqual(len(clock.sleeps), 4)

    def test_the_factory_builds_each_adapter_once_and_shares_the_process_pacer(self):
        from services.issue_delivery_service import PacedTracker, default_pacer, paced_tracker_factory
        built = []

        def get_tracker(tracker_type):
            built.append(tracker_type)
            return RecordingTracker()
        factory = paced_tracker_factory(get_tracker=get_tracker)
        first, again, other = factory('gitlab'), factory('gitlab'), factory('github')
        self.assertIs(first, again)
        self.assertIsNot(first, other)
        self.assertEqual(built, ['gitlab', 'github'])
        self.assertIsInstance(first, PacedTracker)
        self.assertIs(first._pacer, default_pacer())
        self.assertIs(default_pacer(), default_pacer())

    def test_a_factory_that_cannot_build_does_not_cache_the_failure(self):
        from services.issue_delivery_service import paced_tracker_factory
        answers = [RuntimeError('no token'), RecordingTracker()]

        def get_tracker(tracker_type):
            answer = answers.pop(0)
            if isinstance(answer, Exception):
                raise answer
            return answer
        factory = paced_tracker_factory(get_tracker=get_tracker)
        with self.assertRaises(RuntimeError):
            factory('gitlab')
        self.assertIsNotNone(factory('gitlab'))


class PacedRunTest(_DeliveryCase):

    def test_a_sync_paces_its_close_and_its_comment(self):
        from utils.async_sync import trigger_finding_sync
        fid = self.finding()
        self.link(fid)
        self.mitigate(fid)
        trigger_finding_sync(fid)
        self.deliver()
        self.assertEqual(self.tracker.names(), ['close_issue', 'add_comment'])
        self.assertEqual(self.clock.sleeps, [1.0])

    def test_a_bulk_creation_is_paced_across_findings(self):
        from services.issue_delivery_service import stage_issue_creations
        from utils.audit import human_actor
        findings = [self.finding(f'f{n}') for n in range(5)]
        stage_issue_creations(self.db.session, findings, 'grp/p', 'gitlab', '', actor=human_actor(self.admin))
        self.db.session.commit()

        counts = self.deliver()

        self.assertEqual(self.tracker.names(), ['create_issue'] * 5)
        self.assertEqual(self.clock.sleeps, [1.0] * 4)
        self.assertEqual(counts['created'], 5)
        self.assertEqual({row.status for row in self.rows()}, {'delivered'})

    def test_two_trackers_in_one_run_are_paced_apart(self):
        from utils.async_sync import trigger_finding_sync
        gitlab, jira = self.finding('gl'), self.finding('jira')
        self.link(gitlab)
        self.link(jira, tracker_type='jira', project_ref='SEC')
        for fid in (gitlab, jira):
            self.mitigate(fid)
            trigger_finding_sync(fid)
        self.deliver()
        # gitlab: close, comment (one wait); jira: close, comment (one wait): never a wait between the two trackers.
        self.assertEqual(self.tracker.names().count('close_issue'), 2)
        self.assertEqual(self.clock.sleeps, [1.0, 1.0])

    def test_a_run_ends_at_its_budget_under_pacing_and_the_rest_waits_for_the_next(self):
        from services.issue_delivery_service import stage_issue_creations
        from utils.audit import human_actor
        findings = [self.finding(f'f{n}') for n in range(5)]
        stage_issue_creations(self.db.session, findings, 'grp/p', 'gitlab', '', actor=human_actor(self.admin))
        self.db.session.commit()

        counts = self.deliver(budget_seconds=1.5)

        # Creations at t=0, 1 and 2 on the fake clock (the third starts at t=1, inside the budget, and waits for
        # its slot); the fourth would start after the budget, so it and the fifth are released.
        self.assertEqual(self.tracker.names(), ['create_issue'] * 3)
        self.assertEqual((counts['created'], counts['released']), (3, 2))
        self.assertEqual(sorted(row.status for row in self.rows()), ['delivered'] * 3 + ['pending'] * 2)

        counts = self.deliver(budget_seconds=60)
        self.assertEqual((counts['created'], counts['released']), (2, 0))
        self.assertEqual({row.status for row in self.rows()}, {'delivered'})

    def test_the_constants_are_the_trackers_documented_limits_and_the_tick(self):
        from services import issue_delivery_service as delivery, outbox_service, schedule
        # INTG-05 part C: Jira Cloud 60 a minute per connection (plan §3.4, D13); part D: Azure Boards 30 (§3.5).
        self.assertEqual(delivery.WRITES_PER_MINUTE, {'gitlab': 60, 'github': 80, 'jira': 60, 'azure_devops': 30})
        self.assertEqual(delivery.DEFAULT_WRITES_PER_MINUTE, 60)
        self.assertEqual(schedule.TIMETABLE['issue_delivery_job'].seconds, 60)
        self.assertLess(delivery.RUN_BUDGET_SECONDS, 60)
        self.assertLess(delivery.RUN_BUDGET_SECONDS, outbox_service.DEFAULT_LEASE_SECONDS)


if __name__ == '__main__':
    unittest.main()
