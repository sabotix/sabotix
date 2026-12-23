"""INTG-09 part D: what happens after a webhook is queued (plan §3.6 "İpucu → iş"), the scheduled job, the connection
page's Webhooks card, the Integrations list's Sync chip and the Connected features Inbound box.

- A webhook is a hint (D7): the dispatch finds the link the hint names and reads the issue from the tracker; what the
  body said is never written (the body says closed, the tracker says opened: `opened` is written, with
  `tracker_state_source = 'webhook'`). An unlinked issue is `ignored`; a tracker failure goes to the outbox's backoff;
  a spent hourly budget waits for the next hour; a push hint with manual scans off is delivered as ignored
  (part E's scans: tests/test_intg_09_scan_trigger.py).
- `webhook_dispatch_job`: every minute on the timetable, claimed per run, a heartbeat job in Job Health, with its
  runtime cap; two workers in one window run the dispatch once.
- Delivered rows are pruned with the issue destinations after 72 hours.
- The card: locked while the installation switch is off; URL, counters, last delivery and rejection when accepting.
"""
import json
import re
import threading
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from tests.intg09_webhook_support import (GITLAB_SIGNING_TOKEN, PROJECT, WebhookCase, gitlab_issue_body, gitlab_push_body,
                                          sign_gitlab)


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


class _DispatchCase(WebhookCase):

    def setUp(self):
        super().setUp()
        self.set_inbound(True)
        self.connection = self.gitlab_connection()
        self.secret, self.path = self.arm(self.connection, signing_token=GITLAB_SIGNING_TOKEN)

    def linked(self, title, *, number, state='opened', status='opened', project_ref=PROJECT):
        from models.dashboard import IssueLink
        fid = self.finding(title)
        self.link(fid, status=status, number=str(number), project_ref=project_ref)
        self.db.session.execute(self.db.update(IssueLink).where(IssueLink.finding_id == fid)
                                .values(connection_id=self.connection.id))
        self.db.session.commit()
        self.gitlab.issues[(project_ref, str(number))] = state
        return fid

    def deliver(self, body, *, webhook_id, event='Issue Hook'):
        response = self.post(self.path, body, sign_gitlab(body, GITLAB_SIGNING_TOKEN, webhook_id=webhook_id, event=event))
        self.assertEqual(response.status_code, 202, response.get_data(as_text=True))
        return response

    def dispatch(self, **kwargs):
        from services.integrations.webhooks.service import dispatch_webhook_events
        from services.job_health_service import JobOutcome
        outcome = JobOutcome()
        counts = dispatch_webhook_events(self.app, outcome=outcome, **kwargs)
        return counts, outcome

    def reads(self):
        return [r for r in self.gitlab.requests if r[0] == 'GET']


class DispatchTest(_DispatchCase):

    def test_the_issue_is_read_from_the_tracker_and_the_body_is_not_trusted(self):
        fid = self.linked('closed in the body, open on GitLab', number=142, state='opened')
        self.deliver(gitlab_issue_body(142, state='closed'), webhook_id='w-1')
        self.assertEqual(self.reads(), [], 'the request made no tracker call')
        counts, outcome = self.dispatch()
        self.assertEqual(counts['processed'], 1)
        self.assertEqual(len(self.reads()), 1)
        link = self.link_of(fid)
        self.assertEqual((link.tracker_state, link.tracker_state_source), ('opened', 'webhook'))
        self.assertIsNotNone(link.tracker_state_at)
        (row,) = self.hooks()
        self.assertEqual(row.status, 'delivered')
        connection = self.connection_row(self.connection.id)
        self.assertEqual((connection.webhook_last_outcome, connection.webhook_day_processed), ('processed', 1))
        self.assertIn('142', connection.webhook_last_detail)
        self.assertEqual(connection.poll_hour_requests, 1, 'the read counts against the hourly budget')
        self.assertEqual(outcome.succeeded, 1)
        from models.native import NativeFinding
        self.assertTrue(self.db.session.get(NativeFinding, fid).active, 'the finding is never changed (K8 a)')

    def test_a_closed_issue_is_read_as_closed_with_the_trackers_time(self):
        fid = self.linked('closed on GitLab', number=143, state='closed')
        self.deliver(gitlab_issue_body(143, state='opened'), webhook_id='w-2')
        self.dispatch()
        link = self.link_of(fid)
        self.assertEqual(link.tracker_state, 'closed')
        self.assertEqual(link.tracker_state_changed_at, datetime(2026, 10, 3, 14, 12))
        self.assertTrue(link.tracker_drift)

    def test_the_link_is_found_by_the_projects_id_too(self):
        from models.dashboard import IssueLink
        fid = self.linked('found by id', number=144, state='closed')
        self.db.session.execute(self.db.update(IssueLink).where(IssueLink.finding_id == fid)
                                .values(gitlab_project_id=77))
        self.db.session.commit()
        # The project was renamed on GitLab: the path in the body is new, its id is the one the link remembers.
        self.deliver(gitlab_issue_body(144, project='renamed/elsewhere', project_id=77), webhook_id='w-3')
        self.dispatch()
        self.assertEqual(self.link_of(fid).tracker_state, 'closed')

    def test_an_unlinked_issue_is_ignored_without_a_request(self):
        self.deliver(gitlab_issue_body(900), webhook_id='w-4')
        counts, outcome = self.dispatch()
        self.assertEqual((counts['ignored'], self.reads()), (1, []))
        (row,) = self.hooks()
        self.assertEqual(row.status, 'delivered')
        connection = self.connection_row(self.connection.id)
        self.assertEqual((connection.webhook_last_outcome, connection.webhook_day_ignored), ('ignored', 1))
        self.assertIn('unlinked', connection.webhook_last_detail)
        self.assertEqual(outcome.skipped, 1)

    def test_a_link_of_another_project_with_the_same_number_is_not_the_one(self):
        fid = self.linked('same iid, other project', number=142, state='closed', project_ref='other/app')
        self.deliver(gitlab_issue_body(142, project=PROJECT, project_id=78), webhook_id='w-5')
        counts, _outcome = self.dispatch()
        self.assertEqual(counts['ignored'], 1)
        self.assertIsNone(self.link_of(fid).tracker_state)

    def test_a_tracker_failure_goes_to_the_backoff(self):
        from tests.intg02c_support import FakeResponse
        fid = self.linked('tracker down', number=145)
        self.gitlab.answers[('GET', 'issue')] = FakeResponse(503, {'message': 'down'})
        self.deliver(gitlab_issue_body(145), webhook_id='w-6')
        counts, outcome = self.dispatch()
        self.assertEqual(counts['failed'], 1)
        (row,) = self.hooks()
        self.assertEqual((row.status, row.attempts), ('failed', 1))
        self.assertIsNotNone(row.next_attempt_at)
        self.assertIsNone(self.link_of(fid).tracker_state)
        self.assertEqual(outcome.failed, 1)
        self.assertNotIn('down', row.last_error or '', 'SEC-10: the provider\'s words stay in the log')

    def test_a_deleted_issue_orphans_the_link_and_is_delivered(self):
        from models.dashboard import LINK_ORPHANED
        fid = self.linked('gone on GitLab', number=146)
        del self.gitlab.issues[(PROJECT, '146')]
        self.deliver(gitlab_issue_body(146), webhook_id='w-7')
        counts, _outcome = self.dispatch()
        self.assertEqual(counts['processed'], 1)
        self.assertEqual(self.link_of(fid).link_state, LINK_ORPHANED)
        (row,) = self.hooks()
        self.assertEqual(row.status, 'delivered')

    def test_a_spent_hourly_budget_waits_for_the_next_hour(self):
        from services.tracker_poll_service import budget_for
        self.linked('budget', number=147)
        self.db.session.execute(self.db.update(type(self.connection)).where(type(self.connection).id == self.connection.id)
                                .values(poll_hour_started_at=_now() - timedelta(minutes=10),
                                        poll_hour_requests=budget_for('gitlab')))
        self.db.session.commit()
        self.deliver(gitlab_issue_body(147), webhook_id='w-8')
        counts, outcome = self.dispatch()
        self.assertEqual((counts['skipped'], self.reads()), (1, []))
        (row,) = self.hooks()
        self.assertEqual(row.status, 'failed')
        self.assertGreater(row.next_attempt_at, _now() + timedelta(minutes=40))
        self.assertEqual(outcome.skipped, 1)

    def test_a_push_hint_with_manual_scans_off_is_delivered_as_ignored(self):
        # Part E starts scans from push hints (tests/test_intg_09_scan_trigger.py); with MANUAL_SCAN_ENABLED off (its
        # default) the hint is acknowledged and nothing is queued.
        self.connection.webhook_scan_trigger = True
        self.db.session.commit()
        self.deliver(gitlab_push_body(), webhook_id='w-9', event='Push Hook')
        (row,) = self.hooks()
        self.assertEqual(row.event_type, 'webhook_push')
        counts, _outcome = self.dispatch()
        self.assertEqual((counts['ignored'], counts['scans_started']), (1, 0))
        self.assertEqual(self.hooks()[0].status, 'delivered')
        self.assertIn('MANUAL_SCAN_ENABLED', self.connection_row(self.connection.id).webhook_last_detail)

    def test_a_connection_turned_off_meanwhile_delivers_nothing(self):
        self.linked('switched off', number=148, state='closed')
        self.deliver(gitlab_issue_body(148), webhook_id='w-10')
        self.connection.webhook_enabled = False
        self.db.session.commit()
        counts, _outcome = self.dispatch()
        self.assertEqual((counts['ignored'], self.reads()), (1, []))
        self.assertEqual(self.hooks()[0].status, 'delivered')

    def test_the_run_stops_at_its_budget_and_leaves_the_rest_for_the_next_tick(self):
        for n in (150, 151, 152):
            self.linked(f'budgeted {n}', number=n, state='closed')
            self.deliver(gitlab_issue_body(n), webhook_id=f'w-{n}')
        # The clock: the run's deadline, the loop, the first row's check, the read's own deadline and its one
        # request stay at 0; from then on the budget is over.
        import itertools
        ticks = itertools.chain([0.0] * 5, itertools.repeat(100.0))
        counts, _outcome = self.dispatch(clock=lambda: next(ticks), budget_seconds=10)
        self.assertEqual(counts['processed'], 1)
        statuses = sorted(r.status for r in self.hooks())
        self.assertEqual(statuses, ['delivered', 'pending', 'pending'])
        counts, _outcome = self.dispatch()
        self.assertEqual(counts['processed'], 2)

    def test_delivered_rows_are_pruned_with_the_issue_destinations(self):
        from services.issue_delivery_service import DELIVERED_RETENTION_HOURS, prune_delivered_issue_obligations
        self.deliver(gitlab_issue_body(901), webhook_id='w-11')
        self.dispatch()
        self.assertEqual(DELIVERED_RETENTION_HOURS, 72)
        self.assertEqual(prune_delivered_issue_obligations(self.db.session), 0)
        later = _now() + timedelta(hours=73)
        self.assertEqual(prune_delivered_issue_obligations(self.db.session, now=later), 1)
        self.assertEqual(self.hooks(), [])

    def test_day_counters_reset_with_the_utc_day(self):
        from models.native import NativeIntegrationConnection as C
        self.db.session.execute(self.db.update(C).where(C.id == self.connection.id).values(
            webhook_day_started_at=_now() - timedelta(days=1), webhook_day_processed=38, webhook_day_ignored=412,
            webhook_day_rejected=3))
        self.db.session.commit()
        self.deliver(gitlab_issue_body(902), webhook_id='w-12')
        self.dispatch()
        connection = self.connection_row(self.connection.id)
        self.assertEqual((connection.webhook_day_processed, connection.webhook_day_ignored,
                          connection.webhook_day_rejected), (0, 1, 0))
        self.assertEqual(connection.webhook_day_started_at.date(), datetime.now(timezone.utc).date())


class CardTest(WebhookCase):

    def card(self, connection):
        html = self.admin_client().get(f'/config/integrations/{connection.id}/edit').get_data(as_text=True)
        self.assertIn('id="webhooks"', html, 'the Webhooks card is on the page')
        start = html.index('id="webhooks"')
        return html[start:html.index('data-github-app-setup', start)], html

    def test_locked_while_the_installation_switch_is_off(self):
        connection = self.gitlab_connection()
        card, _html = self.card(connection)
        self.assertIn('Inbound webhooks are off for this installation', card)
        self.assertIn('INTEGRATION_WEBHOOKS_ENABLED', card)
        self.assertIn('data-webhook-kind="installation_off"', card)
        self.assertRegex(card, r'id="webhook-enabled"[^>]*disabled')
        self.assertNotIn('data-webhook-url', card, 'no URL before a secret exists')

    def test_without_a_secret_the_card_offers_generate(self):
        self.set_inbound(True)
        connection = self.gitlab_connection()
        card, _html = self.card(connection)
        self.assertIn('data-webhook-kind="no_secret"', card)
        self.assertIn('Generate secret', card)
        self.assertNotIn('Rotate secret', card)
        self.assertRegex(card, r'id="webhook-enabled"[^>]*disabled')

    def test_accepting_shows_url_counts_last_delivery_and_last_rejection(self):
        from models.native import NativeIntegrationConnection as C
        self.set_inbound(True)
        connection = self.gitlab_connection()
        self.arm(connection)
        last = _now() - timedelta(minutes=5)
        self.db.session.execute(self.db.update(C).where(C.id == connection.id).values(
            webhook_last_at=last, webhook_last_event='Issue Hook', webhook_last_outcome='processed',
            webhook_last_detail='issue #142 read: closed', webhook_rejected_at=last - timedelta(hours=1),
            webhook_rejected_reason='bad_signature', webhook_day_started_at=_now().replace(hour=0, minute=0),
            webhook_day_processed=38, webhook_day_ignored=412, webhook_day_rejected=1))
        self.db.session.commit()
        card, html = self.card(connection)
        self.assertIn('data-webhook-kind="accepting"', card)
        self.assertIn(f'/integrations/webhooks/{connection.webhook_public_id}', card)
        from services.settings_service import get_dashboard_url
        self.assertIn(f'data-copy="{get_dashboard_url().rstrip("/")}/integrations/webhooks/{connection.webhook_public_id}"',
                      card)
        self.assertIn('Rotate secret', card)
        self.assertIn('38 processed', card)
        self.assertIn('412 ignored', card)
        self.assertIn('1 rejected', card)
        self.assertIn('issue #142 read: closed', card)
        self.assertIn('Wrong or missing signature', card)
        self.assertIn('Set up in GitLab', card)
        self.assertIn('Secret token', card)
        self.assertNotRegex(card, r'id="webhook-scan-trigger"[^>]*disabled', 'part E: the scan switch is offered')
        self.assertNotIn('whsec_', html)

    def test_no_card_for_a_new_connection(self):
        html = self.admin_client().get('/config/integrations/new').get_data(as_text=True)
        self.assertNotIn('id="webhooks"', html)

    def test_the_sync_column_shows_the_last_delivery_when_accepting(self):
        from models.native import NativeIntegrationConnection as C
        self.set_inbound(True)
        connection = self.gitlab_connection()
        self.arm(connection)
        self.db.session.execute(self.db.update(C).where(C.id == connection.id).values(
            webhook_last_at=_now() - timedelta(minutes=2), webhook_last_outcome='processed'))
        self.db.session.commit()
        html = self.admin_client().get('/config/integrations/').get_data(as_text=True)
        cell = re.search(rf'<td [^>]*data-sync="{connection.id}".*?</td>', html, re.S).group(0)
        self.assertIn('Webhook', cell)
        self.assertIn('radio', cell)
        other = self.github_connection()
        html = self.admin_client().get('/config/integrations/').get_data(as_text=True)
        cell = re.search(rf'<td [^>]*data-sync="{other.id}".*?</td>', html, re.S).group(0)
        self.assertNotIn('Webhook', cell)


class ConnectedFeaturesTest(WebhookCase):

    def test_the_inbound_box_says_the_switch_the_count_and_the_path(self):
        connection = self.gitlab_connection()
        page = self.admin_client().get('/config/connected-features').get_data(as_text=True)
        box = re.search(r'<div class="card[^"]*" data-inbound.*?</div>\s*</div>', page, re.S)
        self.assertIsNotNone(box, 'the Inbound box')
        self.assertIn('Off', box.group(0))
        self.assertIn('/integrations/webhooks/', box.group(0))
        self.assertIn('INTEGRATION_WEBHOOKS_ENABLED', box.group(0))
        self.set_inbound(True)
        self.arm(connection)
        page = self.admin_client().get('/config/connected-features').get_data(as_text=True)
        box = re.search(r'<div class="card[^"]*" data-inbound.*?</div>\s*</div>', page, re.S).group(0)
        self.assertIn('data-inbound-state="on"', box)
        self.assertIn('1 connection', box)

    def test_the_setting_is_registered_admin_only_and_confirmed(self):
        from services import setting_registry as registry
        spec = registry.spec_for('INTEGRATION_WEBHOOKS_ENABLED')
        self.assertEqual((spec.type, spec.default, spec.edit_role, spec.confirm), ('bool', False, 'admin', True))
        self.assertEqual(spec.group, ('connected-features', 'Inbound webhooks'))
        self.assertTrue(str(spec.warning))
        from services import setting_key_policy as policy
        self.assertIn('INTEGRATION_CONNECTION_{}_WEBHOOK_SECRET', policy.OWN_EDITOR)


class ScheduledWebhookDispatchTest(unittest.TestCase):
    """`webhook_dispatch_job`: on the timetable every minute, claimed per run, a heartbeat job recorded by `job_run`."""

    @classmethod
    def setUpClass(cls):
        from tests import pg_support
        from tests.test_ops_02_claims import scheduler_app
        pg_support.reset_schema()
        cls.app, cls.startup = scheduler_app()

    def setUp(self):
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import ScheduledJobClaim, ScheduledJobRun, db
        self.db = db
        db.session.query(ScheduledJobClaim).filter_by(job_name='webhook_dispatch').delete(synchronize_session=False)
        db.session.query(ScheduledJobRun).delete()
        db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def job(self):
        job = self.app.apscheduler.get_job('webhook_dispatch_job')
        self.assertIsNotNone(job, 'webhook_dispatch_job is registered')
        return job

    def runs(self):
        from models import ScheduledJobRun
        self.db.session.expire_all()
        return self.db.session.query(ScheduledJobRun).filter_by(job_name='webhook_dispatch').all()

    def test_it_is_a_minute_heartbeat_job_on_the_timetable(self):
        from services import schedule
        from services.job_health_service import (HEARTBEAT_JOBS, JOB_EXPECTED_INTERVAL_SECONDS, JOB_MAX_RUNTIME_SECONDS,
                                                 KNOWN_DAILY_JOBS, HEARTBEAT_SECONDS)
        slot = schedule.TIMETABLE['webhook_dispatch_job']
        self.assertEqual((slot.seconds, slot.runs), (60, ('webhook_dispatch',)))
        self.assertIn('webhook_dispatch', KNOWN_DAILY_JOBS)
        self.assertEqual(HEARTBEAT_JOBS['webhook_dispatch'], 60)
        self.assertEqual(JOB_EXPECTED_INTERVAL_SECONDS['webhook_dispatch'], HEARTBEAT_SECONDS)
        self.assertEqual(JOB_MAX_RUNTIME_SECONDS['webhook_dispatch'], 5 * 60)
        self.job()

    def test_two_workers_in_one_window_run_the_dispatch_once(self):
        job = self.job()
        barrier = threading.Barrier(2, timeout=10)
        calls = []

        def fake_dispatch(app, outcome=None, **_kwargs):
            calls.append(threading.get_ident())
            if outcome is not None:
                outcome.report(processed=1, succeeded=1)
            return {}

        def worker():
            barrier.wait()
            job.func()

        with patch('services.integrations.webhooks.service.dispatch_webhook_events', side_effect=fake_dispatch):
            threads = [threading.Thread(target=worker) for _ in range(2)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(20)
            job.func()                                  # a third run, the same window
        self.assertEqual(len(calls), 1)
        (run,) = self.runs()
        self.assertEqual(run.status, 'success')

    def test_a_failure_is_recorded(self):
        job = self.job()
        with patch('services.integrations.webhooks.service.dispatch_webhook_events', side_effect=RuntimeError('boom')):
            job.func()
        (run,) = self.runs()
        self.assertEqual(run.status, 'failed')


if __name__ == '__main__':
    unittest.main()
