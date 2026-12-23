"""INTG-09 part B: the tracker poll on Settings > Integrations (the approved mock
internal review evidence INTG-09).

- The connection page's Polling card in each state: never polled, a clean poll, a partial one, paused after a 401 or a
  429, polling off, the connection disabled, Issues off; no card for Bitbucket (no issues to read).
- The switch is its own small POST, admin only and audited.
- "Poll now": admin only, a CSRF-protected POST, one poll of that connection through the same engine and budget as
  the job, at most once a minute per connection (a database claim, so every pod sees it), refused while the tracker's
  `Retry-After` runs, a 401 pause lifted; the flash says what it read; audited.
- The Integrations list's Sync column: a chip per connection.
- Job Health lists `tracker_poll` with its 10-minute cadence from the timetable.

The tracker is the HTTP-session GitLab stand-in of the part C tests (`tests/intg02c_support.FakeGitLab`); nothing
leaves the process.
"""
import os
import re
import sys
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests.intg02c_support import GITLAB_URL, PROJECT, FakeGitLab, PartCCase  # noqa: E402

GITLAB_HOST = 'gitlab.example.com'
GITLAB_TOKEN = 'glpat-intg09b-token'


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _istanbul(moment):
    from services.schedule import ZONE
    return moment.replace(tzinfo=timezone.utc).astimezone(ZONE)


class _SyncCase(PartCCase):
    """A migrated schema, an admin, a sec_admin and a developer, a saved GitLab connection to the stand-in."""

    def setUp(self):
        super().setUp()
        self.use_fake_findings_service()
        from models import User
        for user_id, role in (('intg09b-secadmin', 'sec_admin'), ('intg09b-dev', 'developer')):
            user = User(id=user_id, name=user_id, email=f'{user_id}@example.com')
            user.role = role
            self.db.session.add(user)
        self.db.session.commit()
        self.gitlab = FakeGitLab().install(self)
        self.gitlab.projects.add(PROJECT)
        self.connection = self.save_connection('gitlab', host=GITLAB_HOST, web_url=GITLAB_URL)

    # -- fixtures --

    def save_connection(self, provider, *, host, web_url, edition='self_hosted', auth_kind='private_token',
                        name=None, issues=True, enabled=True, **columns):
        from models.native import NativeIntegrationConnection
        from services.integrations.connections import secret_key_for
        row = NativeIntegrationConnection(provider=provider, edition=edition, name=name or f'{provider} {host}',
                                          web_url=web_url, host=host, auth_kind=auth_kind, enabled=enabled,
                                          issues_enabled=issues, scm_enabled=provider == 'bitbucket', **columns)
        self.db.session.add(row)
        self.db.session.flush()
        row.secret_setting_key = secret_key_for(row.id)
        self.db.session.commit()
        self.app.config['SETTINGS_SERVICE'].set(row.secret_setting_key, GITLAB_TOKEN, is_secret=True)
        return row

    def set_connection(self, **values):
        from models.native import NativeIntegrationConnection as C
        self.db.session.execute(self.db.update(C).where(C.id == self.connection.id).values(**values))
        self.db.session.commit()
        self.db.session.expire_all()

    def connection_row(self):
        from models.native import NativeIntegrationConnection
        self.db.session.expire_all()
        return self.db.session.get(NativeIntegrationConnection, self.connection.id)

    def linked(self, title, *, state='opened', status='opened'):
        from models.dashboard import IssueLink
        fid = self.finding(title)
        self.link(fid, status=status)
        self.db.session.execute(self.db.update(IssueLink).where(IssueLink.finding_id == fid)
                                .values(connection_id=self.connection.id))
        self.db.session.commit()
        self.gitlab.issues[(PROJECT, str(fid))] = state
        return fid

    def listings(self):
        return [r for r in self.gitlab.requests if r[0] == 'GET' and r[1].endswith('/issues')]

    def admin_client(self):
        return self.client_for(self.admin)

    def client_as(self, user_id):
        from models import User
        return self.client_for(self.db.session.get(User, user_id))

    def page(self, client=None):
        response = (client or self.admin_client()).get(f'/config/integrations/{self.connection.id}/edit')
        self.assertEqual(response.status_code, 200)
        return response.get_data(as_text=True)

    def card(self, html):
        match = re.search(r'<div class="card" id="polling".*?(?:data-poll-now>.*?</form>|data-polling-off-reason[^<]*<)',
                          html, re.S)
        self.assertIsNotNone(match, 'the Polling card is on the page')
        return match.group(0)

    @staticmethod
    def poll_button(card):
        match = re.search(r'data-poll-now>.*?(<button type="submit"[^>]*>)', card, re.S)
        return match.group(1) if match else ''

    def poll_now(self, client=None):
        return (client or self.admin_client()).post(f'/config/integrations/{self.connection.id}/poll')

    def polled_audits(self):
        return self.audits('integration_connection_polled')


# -- the Polling card ----------------------------------------------------------------------------------------------

class PollingCardTest(_SyncCase):

    def test_never_polled(self):
        html = self.page()
        card = self.card(html)
        self.assertIn('data-polling-kind="never"', card)
        self.assertIn('Not polled yet.', card)
        self.assertIn('Enabled', card)
        self.assertRegex(card, r'id="poll-enabled"[^>]*checked')
        self.assertIn('data-polling-budget="0/600"', card)
        self.assertIn('0 of 600', card)
        self.assertIn('data-polling-how="batch"', card)
        self.assertIn('GET /projects/:id/issues?iids[]=…&amp;per_page=100', card)
        self.assertIn('Next poll', card)
        self.assertIn('(every 10 minutes)', card)
        self.assertTrue(self.poll_button(card))
        self.assertNotIn('disabled', self.poll_button(card), 'Poll now is on')

    def test_a_clean_poll_shows_its_time_links_requests_and_duration(self):
        closed = self.linked('closed on the tracker', state='closed')
        self.linked('still open')
        self.linked('closed here last week', status='closed', state='closed')
        from services.tracker_poll_service import poll_all
        poll_all(self.app)
        row = self.connection_row()
        self.assertEqual(row.poll_last_status, 'ok')
        card = self.card(self.page())
        self.assertIn('data-polling-kind="ok"', card)
        self.assertIn('Last poll OK', card)
        self.assertIn(_istanbul(row.poll_last_at).strftime('%Y-%m-%d %H:%M:%S'), card)
        self.assertIn('3 links', card)
        self.assertIn('1 request', card)
        self.assertRegex(card, r'· \d+\.\d s', 'the duration of the poll the row describes')
        self.assertIn('3 (2 open, 1 closed within 30 days)', card)
        self.assertRegex(card, r'data-polling-drift>1 — <a href="/reports/issues"')
        self.assertIn('data-polling-budget="1/600"', card)
        self.assertEqual(self.link_of(closed).tracker_state, 'closed')

    def test_an_older_closed_link_is_said_not_to_be_polled(self):
        from models.dashboard import IssueLink
        old = self.linked('closed long ago', status='closed', state='closed')
        self.db.session.execute(self.db.update(IssueLink).where(IssueLink.finding_id == old)
                                .values(closed_at=_now() - timedelta(days=45)))
        self.db.session.commit()
        self.linked('open one')
        card = self.card(self.page())
        self.assertIn('1 (1 open, 0 closed within 30 days); 1 older closed link is not polled', card)

    def test_a_partial_poll_says_why(self):
        now = _now()
        self.set_connection(poll_last_at=now - timedelta(minutes=3), poll_last_status='partial',
                            poll_last_error_class='budget', poll_last_error='budget sentence', poll_last_links=250,
                            poll_last_requests=12, poll_hour_started_at=now - timedelta(minutes=20),
                            poll_hour_requests=600)
        card = self.card(self.page())
        self.assertIn('data-polling-kind="partial"', card)
        self.assertIn('Last poll partial', card)
        self.assertIn("The connection&#39;s hourly budget was spent; the rest waits for the next hour.", card)
        self.assertNotIn('budget sentence', card)
        self.assertIn('data-polling-budget="600/600"', card)
        self.assertIn('progress-bar bg-warning', card)

    def test_a_failed_poll_shows_the_class_and_the_engines_sentence(self):
        self.set_connection(poll_last_at=_now() - timedelta(minutes=3), poll_last_status='failed',
                            poll_last_error_class='transient', poll_last_error='No answer (reference TRACKER_POLL-1a2b)',
                            poll_last_links=4, poll_last_requests=1)
        card = self.card(self.page())
        self.assertIn('Last poll failed', card)
        self.assertIn('No answer: No answer (reference TRACKER_POLL-1a2b)', card)

    def test_paused_after_a_401_shows_the_reason_and_its_end_and_poll_now_stays_on(self):
        now = _now()
        until = now + timedelta(minutes=25)
        self.set_connection(poll_last_at=now - timedelta(minutes=5), poll_last_status='failed',
                            poll_last_error_class='auth', poll_last_error='rejected', poll_paused_until=until,
                            poll_last_links=2, poll_last_requests=1)
        card = self.card(self.page())
        self.assertIn('data-polling-kind="paused"', card)
        self.assertIn('Paused until ' + _istanbul(until).strftime('%H:%M'), card)
        self.assertIn('Credential rejected', card)
        from services.schedule import fire_times
        start = until.replace(tzinfo=timezone.utc)
        (first, *_rest) = fire_times('tracker_poll_job', start, start + timedelta(hours=1))
        self.assertIn(f"<dd>{first.strftime('%H:%M')} (every 10 minutes)</dd>", card, 'the first slot after the pause')
        self.assertNotIn('disabled', self.poll_button(card), 'a fixed credential can be checked at once')

    def test_paused_after_a_429_turns_poll_now_off(self):
        self.set_connection(poll_last_at=_now(), poll_last_status='failed', poll_last_error_class='rate_limited',
                            poll_paused_until=_now() + timedelta(minutes=10))
        card = self.card(self.page())
        self.assertIn('Rate limited', card)
        self.assertIn('disabled', self.poll_button(card))

    def test_polling_off(self):
        self.set_connection(poll_enabled=False)
        card = self.card(self.page())
        self.assertIn('data-polling-kind="poll_off"', card)
        self.assertNotRegex(card, r'id="poll-enabled"[^>]*checked')
        self.assertIn('<span>Off</span>', card)
        self.assertIn('disabled', self.poll_button(card))

    def test_a_disabled_connection_and_issues_off(self):
        self.set_connection(enabled=False)
        card = self.card(self.page())
        self.assertIn('data-polling-kind="disabled"', card)
        self.assertIn('The connection is disabled; nothing is read until it is enabled.', card)
        self.set_connection(enabled=True, issues_enabled=False)
        html = self.page()
        self.assertIn('data-polling-kind="issues_off"', html)
        self.assertIn('Issues is off for this connection; nothing is read.', html)
        self.assertNotIn('data-poll-now', html)

    def test_bitbucket_has_no_card(self):
        row = self.save_connection('bitbucket', host='bitbucket.org', web_url='https://bitbucket.org/octo',
                                   edition='cloud', auth_kind='bitbucket_api_token', issues=False)
        html = self.admin_client().get(f'/config/integrations/{row.id}/edit').get_data(as_text=True)
        self.assertNotIn('data-polling-card', html)

    def test_the_card_has_csrf_tokens_on_both_forms(self):
        card = self.card(self.page())
        self.assertEqual(len(re.findall(r'name="csrf_token"', card)), 2)


class PollingSwitchTest(_SyncCase):

    def test_the_admin_turns_polling_off_and_on_audited(self):
        client = self.admin_client()
        response = client.post(f'/config/integrations/{self.connection.id}/polling', data={})
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.headers['Location'].endswith(f'/config/integrations/{self.connection.id}/edit#polling'))
        self.assertFalse(self.connection_row().poll_enabled)
        response = client.post(f'/config/integrations/{self.connection.id}/polling', data={'poll_enabled': '1'})
        self.assertTrue(self.connection_row().poll_enabled)
        actions = [a.action for a in self.audits('integration_connection_polling_off')
                   + self.audits('integration_connection_polling_on')]
        self.assertEqual(actions, ['integration_connection_polling_off', 'integration_connection_polling_on'])
        self.assertIn(('success', f"Polling is on for '{self.connection.name}': its linked issues are read every "
                                  "10 minutes."), self.flashes(client))

    def test_others_are_refused(self):
        for user_id in ('intg09b-secadmin', 'intg09b-dev'):
            response = self.client_as(user_id).post(f'/config/integrations/{self.connection.id}/polling', data={})
            self.assertEqual(response.status_code, 302)
            self.assertTrue(self.connection_row().poll_enabled)
        self.assertEqual(self.audits('integration_connection_polling_off'), [])


# -- "Poll now" ----------------------------------------------------------------------------------------------------

class PollNowTest(_SyncCase):

    def test_poll_now_reads_the_connection_once_and_says_what_it_read(self):
        self.linked('closed on the tracker', state='closed')
        self.linked('still open')
        client = self.admin_client()
        response = self.poll_now(client)
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.headers['Location'].endswith('#polling'))
        self.assertEqual(len(self.listings()), 1)
        self.assertEqual(self.gitlab.writes(), [])
        self.assertIn(('success', f"Polled '{self.connection.name}': 2 of 2 links read, 1 differ from the tracker, "
                                  "0 orphaned, 0 restored. Requests: 1."), self.flashes(client))
        row = self.connection_row()
        self.assertEqual((row.poll_last_status, row.poll_last_links, row.poll_hour_requests), ('ok', 2, 1))
        (audit,) = self.polled_audits()
        self.assertEqual(audit.target_id, str(self.connection.id))
        self.assertIn('ok, 2/2 read, 1 requests', audit.detail)
        self.assertNotIn(GITLAB_TOKEN, audit.detail)

    def test_at_most_once_a_minute_per_connection(self):
        self.linked('one')
        client = self.admin_client()
        self.poll_now(client)
        self.flashes(client)
        self.poll_now(client)
        self.assertEqual(len(self.listings()), 1, 'the second click asked nothing')
        self.assertIn(('warning', f"'{self.connection.name}' was polled from this page less than a minute ago; "
                                  "try again in a minute."), self.flashes(client))
        self.assertEqual(len(self.polled_audits()), 1)

    def test_the_minute_is_a_database_claim_shared_by_every_process(self):
        from services.tracker_poll_service import poll_now
        self.linked('one')
        now = _now()
        self.assertEqual(poll_now(self.connection, now=now).outcome, 'polled')
        self.assertEqual(poll_now(self.connection_row(), now=now + timedelta(seconds=59)).outcome, 'too_soon')
        self.assertEqual(poll_now(self.connection_row(), now=now + timedelta(seconds=61)).outcome, 'polled')
        from models.dashboard import ScheduledJobClaim
        self.assertIsNotNone(self.db.session.get(ScheduledJobClaim, f'tracker_poll_now:{self.connection.id}'))

    def test_another_connection_has_its_own_minute(self):
        from services.tracker_poll_service import poll_now
        other = self.save_connection('gitlab', host='gitlab.other.example', web_url='https://gitlab.other.example')
        now = _now()
        self.assertEqual(poll_now(self.connection, now=now).outcome, 'idle')
        self.assertEqual(poll_now(other, now=now).outcome, 'idle')

    def test_a_spent_budget_reads_nothing(self):
        self.linked('one')
        self.set_connection(poll_hour_started_at=_now() - timedelta(minutes=10), poll_hour_requests=600)
        client = self.admin_client()
        self.poll_now(client)
        self.assertEqual(self.gitlab.requests, [])
        self.assertIn(('warning', f"The hourly budget of 600 requests of '{self.connection.name}' is spent; nothing "
                                  "was read. The next hour's poll reads its 1 links."), self.flashes(client))
        row = self.connection_row()
        self.assertEqual((row.poll_last_status, row.poll_last_error_class, row.poll_hour_requests),
                         ('skipped', 'budget', 600))

    def test_the_request_counts_against_the_hour_the_job_spends_from(self):
        self.linked('one')
        self.set_connection(poll_hour_started_at=_now() - timedelta(minutes=10), poll_hour_requests=598)
        self.poll_now()
        self.assertEqual(self.connection_row().poll_hour_requests, 599)

    def test_a_429_pause_is_kept(self):
        self.linked('one')
        self.set_connection(poll_last_error_class='rate_limited', poll_paused_until=_now() + timedelta(minutes=10))
        client = self.admin_client()
        self.poll_now(client)
        self.assertEqual(self.gitlab.requests, [])
        ((category, message),) = self.flashes(client)
        self.assertEqual(category, 'warning')
        self.assertIn("is paused until", message)
        self.assertEqual(self.polled_audits(), [])

    def test_a_401_pause_is_lifted_and_the_connection_read(self):
        self.linked('one')
        self.set_connection(poll_last_status='failed', poll_last_error_class='auth',
                            poll_paused_until=_now() + timedelta(minutes=30))
        self.poll_now()
        self.assertEqual(len(self.listings()), 1)
        row = self.connection_row()
        self.assertEqual((row.poll_last_status, row.poll_paused_until), ('ok', None))

    def test_polling_off_or_a_disabled_connection_is_not_polled(self):
        self.linked('one')
        for values in ({'poll_enabled': False}, {'poll_enabled': True, 'enabled': False}):
            self.set_connection(**values)
            client = self.admin_client()
            self.poll_now(client)
            self.assertEqual(self.gitlab.requests, [])
            self.assertEqual(self.flashes(client)[0][0], 'warning')
        self.assertEqual(self.polled_audits(), [])

    def test_only_the_admin(self):
        self.linked('one')
        for user_id in ('intg09b-secadmin', 'intg09b-dev'):
            response = self.poll_now(self.client_as(user_id))
            self.assertEqual(response.status_code, 302)
            self.assertFalse(response.headers['Location'].endswith('#polling'))
        self.assertEqual(self.gitlab.requests, [])
        self.assertEqual(self.polled_audits(), [])

    def test_a_post_without_the_csrf_token_is_refused(self):
        self.linked('one')
        self.app.config['WTF_CSRF_ENABLED'] = True
        try:
            response = self.poll_now()
            switch = self.admin_client().post(f'/config/integrations/{self.connection.id}/polling', data={})
        finally:
            self.app.config['WTF_CSRF_ENABLED'] = False
        self.assertEqual((response.status_code, switch.status_code), (400, 400))
        self.assertEqual(self.gitlab.requests, [])
        self.assertTrue(self.connection_row().poll_enabled)

    def test_a_get_is_not_a_poll(self):
        response = self.admin_client().get(f'/config/integrations/{self.connection.id}/poll')
        self.assertEqual(response.status_code, 405)

    def test_an_unknown_connection_is_404(self):
        self.assertEqual(self.admin_client().post('/config/integrations/999999/poll').status_code, 404)


# -- the Integrations list -----------------------------------------------------------------------------------------

class SyncColumnTest(_SyncCase):

    def cell(self, html, key):
        match = re.search(r'<td [^>]*data-sync="' + re.escape(key) + r'"[^>]*>(.*?)</td>', html, re.S)
        self.assertIsNotNone(match, key)
        return match.group(0)

    def listing(self):
        response = self.admin_client().get('/config/integrations/')
        self.assertEqual(response.status_code, 200)
        return response.get_data(as_text=True)

    def test_the_column_and_a_chip_per_connection(self):
        last = datetime(2026, 10, 5, 9, 48, 7)
        self.set_connection(poll_last_at=last, poll_last_status='ok', poll_last_links=14, poll_last_requests=3)
        paused = self.save_connection('gitlab', host='gitlab.paused.example', web_url='https://gitlab.paused.example',
                                      poll_last_at=last, poll_last_status='failed', poll_last_error_class='auth',
                                      poll_paused_until=_now() + timedelta(minutes=20))
        partial = self.save_connection('gitlab', host='gitlab.partial.example',
                                       web_url='https://gitlab.partial.example', poll_last_at=last,
                                       poll_last_status='partial', poll_last_error_class='budget')
        never = self.save_connection('gitlab', host='gitlab.never.example', web_url='https://gitlab.never.example')
        off = self.save_connection('gitlab', host='gitlab.off.example', web_url='https://gitlab.off.example',
                                   poll_enabled=False)
        scm_only = self.save_connection('gitlab', host='gitlab.scm.example', web_url='https://gitlab.scm.example',
                                        issues=False)
        bitbucket = self.save_connection('bitbucket', host='bitbucket.org', web_url='https://bitbucket.org/octo',
                                         edition='cloud', auth_kind='bitbucket_api_token', issues=False)
        html = self.listing()
        self.assertRegex(html, r'<th scope="col">Sync</th>')
        ok = self.cell(html, self.connection.key)
        self.assertIn('Polling 12:48', ok)
        self.assertIn('var(--ok)', ok)
        self.assertIn('title="Last poll 2026-10-05 12:48 +03"', ok)
        self.assertIn('#refresh-cw', ok)
        self.assertIn('Polling paused · Credential rejected', self.cell(html, paused.key))
        self.assertIn('var(--sev-medium)', self.cell(html, paused.key))
        self.assertIn('Polling 12:48 · partial', self.cell(html, partial.key))
        self.assertIn('Not polled yet', self.cell(html, never.key))
        self.assertIn('Polling off', self.cell(html, off.key))
        self.assertIn('Issues off', self.cell(html, scm_only.key))
        bb = self.cell(html, bitbucket.key)
        self.assertIn('No issues', bb)
        self.assertNotIn('#refresh-cw', bb)

    def test_failed_skipped_and_disabled(self):
        last = datetime(2026, 10, 5, 9, 48, 7)
        self.set_connection(poll_last_at=last, poll_last_status='failed', poll_last_error_class='transient')
        skipped = self.save_connection('gitlab', host='gitlab.skip.example', web_url='https://gitlab.skip.example',
                                       poll_last_at=last, poll_last_status='skipped', poll_last_error_class='budget')
        disabled = self.save_connection('gitlab', host='gitlab.dis.example', web_url='https://gitlab.dis.example',
                                        enabled=False)
        html = self.listing()
        failed = self.cell(html, self.connection.key)
        self.assertIn('Polling failed · No answer', failed)
        self.assertIn('var(--sev-high)', failed)
        self.assertIn('Polling skipped · hourly budget spent', self.cell(html, skipped.key))
        self.assertIn('Not polled', self.cell(html, disabled.key))

    def test_the_legacy_settings_row(self):
        from models.native import NativeIntegrationConnection
        self.db.session.query(NativeIntegrationConnection).delete()
        self.db.session.commit()
        html = self.listing()
        legacy = self.cell(html, 'legacy:gitlab')
        self.assertIn('Polling', legacy)
        self.assertIn('each poll is in the log', legacy)


# -- Job Health ----------------------------------------------------------------------------------------------------

class JobHealthRowTest(_SyncCase):

    def run_row(self, status, *, minutes_ago=1, error=None):
        from models import ScheduledJobRun
        started = datetime.now(timezone.utc) - timedelta(minutes=minutes_ago)
        self.db.session.add(ScheduledJobRun(job_name='tracker_poll', status=status, started_at=started,
                                            finished_at=started + timedelta(seconds=4), error=error,
                                            items_processed=14))
        self.db.session.commit()

    def summary(self):
        from services.job_health_service import get_scheduled_jobs_health
        return {item['job_name']: item for item in get_scheduled_jobs_health()}

    def test_listed_with_its_ten_minute_cadence_before_its_first_run(self):
        from services.job_health_service import JOB_EXPECTED_INTERVAL_SECONDS, KNOWN_DAILY_JOBS
        self.assertIn('tracker_poll', KNOWN_DAILY_JOBS)
        self.assertEqual(JOB_EXPECTED_INTERVAL_SECONDS['tracker_poll'], 600)
        # An installation older than the loop's window: a new one is not judged yet (ONBOARD-01 F1).
        with mock.patch('services.job_health_service._installed_at',
                        return_value=datetime(2025, 1, 1, tzinfo=timezone.utc)):
            item = self.summary()['tracker_poll']
        self.assertIsNone(item['last_run'])
        self.assertTrue(item['is_overdue'], 'a 10-minute job that never succeeded is overdue')

    def test_a_recent_run_is_healthy_and_a_stale_one_overdue(self):
        self.run_row('success', minutes_ago=1)
        item = self.summary()['tracker_poll']
        self.assertEqual((item['last_run'].status, item['is_overdue'], item['possible_double_fire']),
                         ('success', False, False))
        self.assertEqual(item['duration_sec'], 4.0)

    def test_two_runs_a_minute_apart_are_a_double_fire(self):
        self.run_row('success', minutes_ago=2)
        self.run_row('success', minutes_ago=1)
        self.assertTrue(self.summary()['tracker_poll']['possible_double_fire'])

    def test_the_page_shows_the_row_and_a_partial_runs_error(self):
        self.run_row('partial', error='gitlab#3: auth; 1 of 2 connections polled')
        html = self.admin_client().get('/config/job-health').get_data(as_text=True)
        row = re.search(r'</svg>\s*tracker_poll\s*</td>(.*?)</tr>', html, re.S)
        self.assertIsNotNone(row, 'the tracker_poll row')
        self.assertIn('Partial', row.group(1))
        self.assertIn('title="gitlab#3: auth; 1 of 2 connections polled"', row.group(1))


class ClaimIntervalTest(_SyncCase):

    def test_a_full_interval_without_tolerance(self):
        from services.job_claim_service import claim_interval
        now = _now()
        self.assertTrue(claim_interval(self.db.session, 'intg09b-claim', 60, now=now))
        self.assertFalse(claim_interval(self.db.session, 'intg09b-claim', 60, now=now + timedelta(seconds=59)))
        self.assertTrue(claim_interval(self.db.session, 'intg09b-claim', 60, now=now + timedelta(seconds=60)))


if __name__ == '__main__':
    unittest.main()
