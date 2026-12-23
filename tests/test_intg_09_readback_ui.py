"""INTG-09 part C: where people see the tracker state (the approved mock
internal review evidence INTG-09 and mock-project-issues.html; K35 a, K36 a, K37 a, K8 a).

- The finding page's band under the issue button in its five states: closed on the tracker by hand while the finding
  is open, reopened by hand while it is closed here, the tracker agrees (one muted line, K35 a), the tracker does not
  answer, the issue is gone; nothing for a link never read. The provider's own word is escaped, never translated.
- "Check now" (D14, K36 a): admin, sec_admin and the Project's owners; a CSRF-protected POST; one read of that link,
  counted against its connection's hourly budget, at most once a minute per link (a database claim); the finding never
  changes (K8 a); audited as `issue_link_read`.
- One `ui.tracker_chip` on the project page's Linked Issues, the Issues report and the three workbench tabs.
- The workbench filter `issue=` (none / linked / drift) through `routes.dashboard.read_finding_filters`, the one reader:
  the list and the bulk action's "select all matching" see one set; a bad value is a 400.
- SQL: the workbench reads the page's links in one query whatever the rows; the finding page's band costs nothing.
- Part B follow-ups: a new credential lifts a 401 / missing-credential poll pause; the Test result card's times are the
  Polling card's zone and format.
"""
import os
import re
import sys
import unittest
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests.intg02c_support import GITLAB_URL, PROJECT  # noqa: E402
from tests.test_intg_09_connection_sync import GITLAB_TOKEN, _SyncCase  # noqa: E402
from tests import sql_counter


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


class _UiCase(_SyncCase):
    """B's case (a saved GitLab connection to the HTTP stand-in, an admin, a sec_admin, a developer) with the real
    findings service (the pages render real rows), a project owner and a viewer."""

    def use_fake_findings_service(self):
        """The pages here render through the real findings service."""

    def setUp(self):
        super().setUp()
        from models import User
        from models.native import NativeProjectMember
        self.ensure_project()
        for user_id, level in (('intg09c-owner', 'owner'), ('intg09c-viewer', 'viewer'),
                               ('intg09c-devgrant', 'developer')):
            user = User(id=user_id, name=user_id, email=f'{user_id}@example.com')
            user.role = 'developer'
            self.db.session.add(user)
            self.db.session.add(NativeProjectMember(product_id=self.project_id, user_id=user_id, access_level=level))
        self.db.session.commit()

    # -- fixtures --

    def linked_finding(self, title, *, status='opened', tracker_state=None, detail=None, changed_at=None,
                       read_at=None, source='poll', link_state='linked', last_error_class=None, last_error_at=None,
                       tracker_type='gitlab', number=None, project_ref=PROJECT, connection=True, **finding):
        from models.dashboard import IssueLink
        fid = self.finding(title, **finding)
        self.link(fid, status=status, tracker_type=tracker_type, number=number, project_ref=project_ref,
                  link_state=link_state, last_error_class=last_error_class)
        values = {'tracker_state': tracker_state, 'tracker_state_detail': detail,
                  'tracker_state_changed_at': changed_at, 'tracker_state_source': source,
                  'tracker_state_at': read_at if read_at is not None else (_now() if tracker_state else None),
                  'last_error_at': last_error_at}
        if connection:
            values['connection_id'] = self.connection.id
        self.db.session.execute(self.db.update(IssueLink).where(IssueLink.finding_id == fid).values(**values))
        self.db.session.commit()
        if tracker_type == 'gitlab':
            self.gitlab.issues[(PROJECT, str(number or fid))] = tracker_state or status
        return fid

    def finding_page(self, fid, user_id=None):
        client = self.client_as(user_id) if user_id else self.admin_client()
        response = client.get(f'/finding/{fid}')
        self.assertEqual(response.status_code, 200)
        return response.get_data(as_text=True)

    def band(self, html):
        match = re.search(r'<div id="issue-link-health"[^>]*>.*?<!-- /issue-link-health -->', html, re.S)
        return match.group(0) if match else None

    def check_now(self, fid, client=None, user_id=None):
        client = client or (self.client_as(user_id) if user_id else self.admin_client())
        return client.post(f'/finding/{fid}/issue/read')

    def issue_reads(self):
        return [r for r in self.gitlab.requests if r[0] == 'GET' and re.search(r'/issues/\d+$', r[1])]


# -- the finding page band -----------------------------------------------------------------------------------------

class BandTest(_UiCase):

    def test_a_closed_by_hand_while_open(self):
        fid = self.linked_finding('closed by hand', status='opened', tracker_state='closed',
                                  changed_at=datetime(2026, 10, 3, 11, 12), read_at=datetime(2026, 10, 5, 9, 48))
        band = self.band(self.finding_page(fid))
        self.assertIsNotNone(band)
        self.assertIn('data-tracker-band="drift-closed"', band)
        self.assertIn('Closed in GitLab by hand on Oct 3, 2026, 14:12', band)     # the scheduler's zone, UTC+3
        self.assertIn('the finding is still open.', band)
        self.assertIn('The finding does not change because of this: verify the fix or rescan.', band)
        self.assertIn('Last read Oct 5, 12:48 by polling.', band)
        self.assertIn('data-tracker-check-now', band)
        self.assertIn('#triangle-alert', band)

    def test_b_reopened_by_hand_while_closed_here(self):
        fid = self.linked_finding('reopened by hand', status='closed', tracker_state='opened', detail='reopened',
                                  changed_at=datetime(2026, 10, 4, 6, 31), source='webhook', false_p=True)
        band = self.band(self.finding_page(fid))
        self.assertIn('data-tracker-band="drift-opened"', band)
        self.assertIn('Reopened in GitLab by hand on Oct 4, 2026, 09:31 (reopened)', band)
        self.assertIn('the finding is closed here as a false positive.', band)
        self.assertIn('by webhook.', band)
        self.assertIn('data-tracker-check-now', band)

    def test_c_the_tracker_agrees_one_muted_line(self):
        fid = self.linked_finding('agrees', status='opened', tracker_state='opened',
                                  read_at=datetime(2026, 10, 5, 9, 48))
        band = self.band(self.finding_page(fid))
        self.assertIn('data-tracker-band="agree"', band)
        self.assertIn('GitLab: open · read Oct 5, 12:48 by polling', band)
        self.assertNotIn('data-tracker-check-now', band)
        self.assertNotIn('#triangle-alert', band)

    def test_c_the_providers_own_word_is_shown_and_escaped(self):
        fid = self.linked_finding('jira agrees', status='opened', tracker_state='opened', detail='<b>In Progress</b>',
                                  tracker_type='jira', number='SEC-311', project_ref='SEC', connection=False)
        band = self.band(self.finding_page(fid))
        self.assertIn('Jira: &lt;b&gt;In Progress&lt;/b&gt; (open)', band)
        self.assertNotIn('<b>In Progress</b>', band)

    def test_d_the_tracker_does_not_answer(self):
        self.set_connection(poll_last_error_class='auth', poll_last_status='failed',
                            poll_paused_until=_now() + timedelta(minutes=20))
        fid = self.linked_finding('not answering', status='opened', tracker_state='opened',
                                  read_at=datetime(2026, 10, 5, 8, 20), last_error_class='auth',
                                  last_error_at=datetime(2026, 10, 5, 9, 40))
        band = self.band(self.finding_page(fid))
        self.assertIn('data-tracker-band="stale"', band)
        self.assertIn('GitLab has not answered since Oct 5, 11:20: the configured credential was rejected.', band)
        self.assertIn('The state shown (open) is from Oct 5, 11:20.', band)
        self.assertIn('Polling for this connection is paused until', band)
        self.assertIn('data-tracker-check-now', band)

    def test_d_never_read_and_failing(self):
        fid = self.linked_finding('never answered', status='opened', last_error_class='transient',
                                  last_error_at=_now())
        band = self.band(self.finding_page(fid))
        self.assertIn('data-tracker-band="stale"', band)
        self.assertIn('GitLab has not answered: the request failed; it is retried.', band)

    def test_e_the_issue_is_gone(self):
        fid = self.linked_finding('gone', status='opened', tracker_state='opened', link_state='orphaned',
                                  last_error_class='issue_missing', last_error_at=_now())
        band = self.band(self.finding_page(fid))
        self.assertIn('data-tracker-band="gone"', band)
        self.assertIn('GitLab no longer has this issue.', band)
        self.assertIn('restored if the issue answers', band)
        self.assertNotIn('data-tracker-check-now', band)

    def test_a_read_from_the_old_sweep(self):
        fid = self.linked_finding('old sweep', status='opened', tracker_state='closed', source=None)
        self.assertIn('by the earlier sweep.', self.band(self.finding_page(fid)))

    def test_never_read_shows_nothing(self):
        fid = self.linked_finding('never read', status='opened')
        self.assertIsNone(self.band(self.finding_page(fid)))

    def test_an_unsupported_reopen_is_not_a_tracker_that_does_not_answer(self):
        fid = self.linked_finding('unsupported', status='opened', tracker_state='opened',
                                  last_error_class='unsupported', last_error_at=_now())
        band = self.band(self.finding_page(fid))
        self.assertIn('data-tracker-band="agree"', band)
        self.assertIn('GitLab cannot reopen this issue from here; reopen it by hand.', band)


class CheckNowVisibilityTest(_UiCase):

    def test_admin_sec_admin_and_the_owner_see_it_a_developer_and_a_viewer_do_not(self):
        fid = self.linked_finding('drift', status='opened', tracker_state='closed')
        for user_id, shown in ((None, True), ('intg09b-secadmin', True), ('intg09c-owner', True),
                               ('intg09c-devgrant', False), ('intg09c-viewer', False)):
            with self.subTest(user=user_id):
                band = self.band(self.finding_page(fid, user_id))
                self.assertIsNotNone(band)
                self.assertEqual('data-tracker-check-now' in band, shown)

    def test_the_form_carries_a_csrf_token(self):
        fid = self.linked_finding('drift', status='opened', tracker_state='closed')
        form = re.search(r'<form[^>]*data-tracker-check-now.*?</form>', self.finding_page(fid), re.S).group(0)
        self.assertIn(f'action="/finding/{fid}/issue/read"', form)
        self.assertIn('name="csrf_token"', form)


# -- "Check now" ---------------------------------------------------------------------------------------------------

class CheckNowTest(_UiCase):

    def test_one_read_written_as_manual_the_finding_untouched_and_audited(self):
        fid = self.linked_finding('was open', status='opened', tracker_state='opened')
        self.gitlab.issues[(PROJECT, str(fid))] = 'closed'
        client = self.admin_client()
        response = self.check_now(fid, client)
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.headers['Location'].endswith(f'/finding/{fid}#issue-link-health'))
        self.assertEqual(len(self.issue_reads()), 1)
        self.assertEqual(self.gitlab.writes(), [])
        link = self.link_of(fid)
        self.assertEqual((link.tracker_state, link.tracker_state_source, link.status), ('closed', 'manual', 'opened'))
        from models.native import NativeFinding
        self.assertTrue(self.db.session.get(NativeFinding, fid).active)
        self.assertIn(('success', 'Read GitLab issue #%s just now: closed.' % fid), self.flashes(client))
        (audit,) = self.audits('issue_link_read', fid)
        self.assertIn('GitLab', audit.detail)
        self.assertNotIn(GITLAB_TOKEN, audit.detail)

    def test_it_counts_against_the_connections_hour_and_leaves_the_polls_summary(self):
        fid = self.linked_finding('one', tracker_state='opened')
        self.set_connection(poll_hour_started_at=_now() - timedelta(minutes=10), poll_hour_requests=7,
                            poll_last_status='ok', poll_last_links=3, poll_last_requests=1,
                            poll_last_at=_now() - timedelta(minutes=5))
        self.check_now(fid)
        row = self.connection_row()
        self.assertEqual((row.poll_hour_requests, row.poll_last_links, row.poll_last_requests), (8, 3, 1))

    def test_a_spent_budget_reads_nothing(self):
        fid = self.linked_finding('one', tracker_state='opened')
        self.set_connection(poll_hour_started_at=_now() - timedelta(minutes=10), poll_hour_requests=600)
        client = self.admin_client()
        self.check_now(fid, client)
        self.assertEqual(self.issue_reads(), [])
        ((category, message),) = self.flashes(client)
        self.assertEqual(category, 'warning')
        self.assertIn('hourly budget of 600 requests', message)
        self.assertEqual(self.audits('issue_link_read'), [])

    def test_at_most_once_a_minute_per_link(self):
        fid = self.linked_finding('one', tracker_state='opened')
        other = self.linked_finding('two', tracker_state='opened')
        client = self.admin_client()
        self.check_now(fid, client)
        self.flashes(client)
        self.check_now(fid, client)
        self.assertEqual(len(self.issue_reads()), 1, 'the second click asked nothing')
        self.assertIn(('info', 'This issue was read less than a minute ago; the band shows that answer.'),
                      self.flashes(client))
        self.check_now(other, client)
        self.assertEqual(len(self.issue_reads()), 2, 'another link has its own minute')

    def test_the_minute_is_a_database_claim(self):
        from services.tracker_poll_service import read_link_now
        fid = self.linked_finding('one', tracker_state='opened')
        now = _now()
        self.assertEqual(read_link_now(self.link_of(fid), now=now).outcome, 'read')
        self.assertEqual(read_link_now(self.link_of(fid), now=now + timedelta(seconds=59)).outcome, 'too_soon')
        self.assertEqual(read_link_now(self.link_of(fid), now=now + timedelta(seconds=61)).outcome, 'read')
        from models.dashboard import ScheduledJobClaim
        self.assertIsNotNone(self.db.session.get(ScheduledJobClaim, f'tracker_read:{self.link_of(fid).id}'))

    def test_a_429_pause_is_kept_a_401_pause_lets_one_read_through(self):
        fid = self.linked_finding('one', tracker_state='opened')
        self.set_connection(poll_last_error_class='rate_limited', poll_paused_until=_now() + timedelta(minutes=10))
        client = self.admin_client()
        self.check_now(fid, client)
        self.assertEqual(self.issue_reads(), [])
        self.assertEqual(self.flashes(client)[0][0], 'warning')
        self.set_connection(poll_last_error_class='auth', poll_paused_until=_now() + timedelta(minutes=10))
        self.check_now(fid, client)
        self.assertEqual(len(self.issue_reads()), 1)
        self.assertIsNotNone(self.connection_row().poll_paused_until, 'Check now does not lift the poll pause')

    def test_a_failed_read_is_recorded_on_the_link(self):
        from tests.intg02c_support import FakeResponse
        fid = self.linked_finding('one', tracker_state='opened')
        self.gitlab.answers[('GET', 'issue')] = FakeResponse(401, {'message': '401 Unauthorized'})
        client = self.admin_client()
        self.check_now(fid, client)
        self.assertEqual(self.link_of(fid).last_error_class, 'auth')
        self.assertEqual(self.flashes(client)[0][0], 'warning')

    def test_roles(self):
        fid = self.linked_finding('one', tracker_state='opened')
        for user_id in ('intg09c-devgrant', 'intg09c-viewer'):
            with self.subTest(user=user_id):
                self.assertEqual(self.check_now(fid, user_id=user_id).status_code, 403)
        self.assertEqual(self.issue_reads(), [])
        self.assertEqual(self.check_now(fid, user_id='intg09c-owner').status_code, 302)
        self.assertEqual(self.check_now(self.linked_finding('two', tracker_state='opened'),
                                        user_id='intg09b-secadmin').status_code, 302)
        self.assertEqual(len(self.issue_reads()), 2)

    def test_a_post_without_the_csrf_token_is_refused(self):
        fid = self.linked_finding('one', tracker_state='opened')
        self.app.config['WTF_CSRF_ENABLED'] = True
        try:
            response = self.check_now(fid)
        finally:
            self.app.config['WTF_CSRF_ENABLED'] = False
        self.assertEqual(response.status_code, 400)
        self.assertEqual(self.issue_reads(), [])

    def test_a_get_is_not_a_read_and_a_finding_without_a_link_reads_nothing(self):
        fid = self.linked_finding('one', tracker_state='opened')
        self.assertEqual(self.admin_client().get(f'/finding/{fid}/issue/read').status_code, 405)
        bare = self.finding('no link')
        client = self.admin_client()
        self.assertEqual(self.check_now(bare, client).status_code, 302)
        self.assertEqual(self.issue_reads(), [])
        self.assertEqual(self.flashes(client)[0][0], 'warning')


# -- the chip on three pages ---------------------------------------------------------------------------------------

class _ChipRows(_UiCase):

    def setUp(self):
        super().setUp()
        self.drift = self.linked_finding('drift row', status='opened', tracker_state='closed',
                                         changed_at=datetime(2026, 10, 3, 11, 12))
        self.agree = self.linked_finding('agree row', status='opened', tracker_state='opened')
        self.stale = self.linked_finding('stale row', status='opened', tracker_state='opened',
                                         read_at=_now() - timedelta(hours=2), last_error_class='auth',
                                         last_error_at=_now())
        self.gone = self.linked_finding('gone row', status='opened', tracker_state='opened', link_state='orphaned',
                                        last_error_class='issue_missing', last_error_at=_now())
        self.unlinked = self.finding('no issue row')

    @staticmethod
    def chips(html):
        return re.findall(r'data-tracker-health="([a-z]+)"', html)


class ProjectPageChipTest(_ChipRows):

    def test_the_tracker_column_and_the_header_chips(self):
        response = self.admin_client().get(f'/project/{self.project_id}')
        self.assertEqual(response.status_code, 200)
        html = response.get_data(as_text=True)
        table = re.search(r'Linked Issues</div>.*?</table>', html, re.S).group(0)
        self.assertIn('>Tracker</th>', table)
        self.assertEqual(sorted(self.chips(table)), ['agree', 'drift', 'gone', 'stale'])
        self.assertIn('Closed · by hand', table)
        self.assertRegex(html, r'(?s)data-issue-stat="drift"[^>]*>.*?1 differs? from the tracker')
        self.assertRegex(html, r'(?s)data-issue-stat="stale"[^>]*>.*?1 not answering')


class ReportChipTest(_ChipRows):

    def report(self, query=''):
        response = self.admin_client().get('/reports/issues' + query)
        self.assertEqual(response.status_code, 200)
        return response.get_data(as_text=True)

    def test_the_column_the_tile_and_the_rows(self):
        html = self.report()
        self.assertRegex(html, r'Tracker\s*</th>|>Tracker<')
        self.assertEqual(sorted(self.chips(html)), ['agree', 'drift', 'gone', 'stale'])
        self.assertRegex(html, r'(?s)data-issue-tile="drift".*?Differ from tracker.*?fw-extra-bold text-dark">1<')
        self.assertNotIn('Closed on GitLab by hand', html)

    def test_the_tracker_filter(self):
        for value, expected in (('drift', ['drift']), ('agree', ['agree']), ('stale', ['stale']),
                                ('gone', ['gone']), ('', ['agree', 'drift', 'gone', 'stale']),
                                ('nonsense', ['agree', 'drift', 'gone', 'stale'])):
            with self.subTest(value=value):
                html = self.report(f'?tracker={value}')
                self.assertEqual(sorted(self.chips(html)), expected)

    def test_the_filter_bar_has_an_apply_button_and_does_not_submit_on_change(self):
        html = self.report('?tracker=drift')
        form = re.search(r'<form[^>]*action="/reports/issues".*?</form>', html, re.S).group(0)
        self.assertRegex(form, r'<select name="tracker"')
        self.assertRegex(form, r'<option value="drift"\s+selected>')
        self.assertIn('data-issues-apply', form)
        self.assertNotIn('onchange', form)


class WorkbenchChipTest(_ChipRows):

    def test_the_three_tabs_show_the_chip_for_linked_findings(self):
        for path in ('/findings', '/triage', '/my-queue'):
            with self.subTest(path=path):
                response = self.client_as('intg09c-owner').get(path)
                self.assertEqual(response.status_code, 200)
                html = response.get_data(as_text=True)
                self.assertIn('drift', self.chips(html))
                self.assertIn(f'#{self.drift} · closed by hand', html)


# -- the workbench filter `issue=` ---------------------------------------------------------------------------------

class IssueFilterTest(_ChipRows):

    def reader(self, query):
        from urllib.parse import parse_qsl
        from werkzeug.datastructures import MultiDict
        from routes.dashboard import read_finding_filters
        with self.app.test_request_context('/'):
            return read_finding_filters(MultiDict(parse_qsl(query)), self.admin)

    def listed(self, **filters):
        from services.findings_service import FindingsService
        rows, total = FindingsService(self.db.session).get_all_findings(page=1, per_page=100, return_total=True,
                                                                       product_id=self.project_id, **filters)
        ids = {row['id'] for row in rows}
        self.assertEqual(total, len(ids))
        return ids

    def test_the_reader(self):
        self.assertEqual(self.reader('issue=drift')['issue'], 'drift')
        self.assertEqual(self.reader('issue=%20Linked%20')['issue'], 'linked')
        self.assertIsNone(self.reader('')['issue'])
        from werkzeug.exceptions import BadRequest
        for value in ('differs', 'all', 'gone'):
            with self.subTest(value=value):
                with self.assertRaises(BadRequest):
                    self.reader('issue=' + value)

    def test_the_sets(self):
        self.assertEqual(self.listed(issue='drift', active_only=True), {self.drift})
        self.assertEqual(self.listed(issue='linked', active_only=True), {self.drift, self.agree, self.stale})
        self.assertEqual(self.listed(issue='none', active_only=True), {self.unlinked, self.gone})
        everything = self.listed(active_only=True)
        self.assertEqual(everything, {self.drift, self.agree, self.stale, self.gone, self.unlinked})

    def test_a_closed_finding_reopened_on_the_tracker_is_a_drift_too(self):
        reopened = self.linked_finding('reopened', status='closed', tracker_state='opened', false_p=True)
        self.assertEqual(self.listed(issue='drift', active_only=False), {self.drift, reopened})

    def test_the_bulk_action_acts_on_the_set_the_list_shows(self):
        response = self.admin_client().post('/projects/bulk', data={
            'action': 'false_p', 'finding_ids': '[]', 'select_all_matching': '1',
            'filter_qs': f'issue=drift&product_id={self.project_id}', 'note': 'intg09c', 'return_url': '/findings'})
        self.assertIn(response.status_code, (302, 303))
        from models.native import NativeFinding
        self.db.session.expire_all()
        marked = {f.id for f in self.db.session.query(NativeFinding).filter_by(false_p=True).all()}
        self.assertEqual(marked, {self.drift})

    def test_a_bad_value_in_select_all_matching_acts_on_nothing(self):
        response = self.admin_client().post('/projects/bulk', data={
            'action': 'false_p', 'finding_ids': '[]', 'select_all_matching': '1',
            'filter_qs': 'issue=everything', 'note': 'intg09c', 'return_url': '/findings'})
        self.assertIn(response.status_code, (302, 303, 400))
        from models.native import NativeFinding
        self.db.session.expire_all()
        self.assertEqual(self.db.session.query(NativeFinding).filter_by(false_p=True).count(), 0)

    def test_the_three_tabs_draw_the_select_and_keep_the_value(self):
        for path in ('/findings', '/triage', '/my-queue'):
            with self.subTest(path=path):
                html = self.client_as('intg09c-owner').get(f'{path}?issue=drift').get_data(as_text=True)
                form = re.search(r'<form[^>]*id="workbenchFilterForm".*?</form>', html, re.S).group(0)
                select = re.search(r'<select name="issue".*?</select>', form, re.S).group(0)
                self.assertRegex(select, r'<option value="drift"\s+selected>')
                values = re.findall(r'<option value="([^"]*)"', select)
                self.assertEqual(values, ['', 'linked', 'none', 'drift'])
                self.assertIn(f'#{self.drift} · closed by hand', html)
                self.assertNotIn('agree row', html)

    def test_the_active_filter_chip_on_findings(self):
        html = self.admin_client().get('/findings?issue=drift').get_data(as_text=True)
        self.assertIn('Issue: Differs from tracker', html)


# -- SQL -----------------------------------------------------------------------------------------------------------

class SqlTest(_UiCase):

    def selects(self, path, user_id=None):
        self.app.config['CACHE'] = None
        with sql_counter.statements(self.db.engine, kinds=('select', 'with')) as statements:
            response = (self.client_as(user_id) if user_id else self.admin_client()).get(path)
        self.assertEqual(response.status_code, 200)
        return statements

    def test_the_workbench_reads_the_pages_links_in_one_query_whatever_the_rows(self):
        self.linked_finding('one', tracker_state='closed')
        few = self.settled('/findings')
        for index in range(8):
            self.linked_finding(f'more {index}', tracker_state='closed' if index % 2 else 'opened')
            self.finding(f'unlinked {index}')
        many = self.settled('/findings')
        self.assertEqual(few, many)
        self.assertEqual(sum('FROM issue_link' in s for s in self.selects('/findings')), 1)
        self.assertEqual(sum('FROM issue_link' in s for s in self.selects('/findings?page=9')), 1, 'an empty page too')

    def settled(self, path, user_id=None):
        """SELECTs of a page once this test's app context holds what the first loads read (the case keeps one app
        context, so its identity map keeps rows between requests): the third load."""
        for _ in range(2):
            self.selects(path, user_id)
        return len(self.selects(path, user_id))

    def test_the_band_costs_no_query_in_any_state_but_not_answering(self):
        never = self.linked_finding('never read')
        agree = self.linked_finding('agree', tracker_state='opened')
        drift = self.linked_finding('drift', tracker_state='closed')
        gone = self.linked_finding('gone', tracker_state='opened', link_state='orphaned',
                                   last_error_class='issue_missing', last_error_at=_now())
        counts = {name: self.settled(f'/finding/{fid}')
                  for name, fid in (('never', never), ('agree', agree), ('drift', drift), ('gone', gone))}
        # A link never read draws no band: the band in its other states costs what the page cost without it. (A gone
        # issue's page may ask less: no capabilities for an orphaned link.)
        self.assertEqual(counts['agree'], counts['never'], counts)
        self.assertEqual(counts['drift'], counts['never'], counts)
        self.assertLessEqual(counts['gone'], counts['never'], counts)
        # The owner's "Check now" decision reads the access level the page's capabilities read anyway (one cache).
        self.assertEqual(self.settled(f'/finding/{drift}', 'intg09c-owner'),
                         self.settled(f'/finding/{never}', 'intg09c-owner'))


# -- part B follow-ups ---------------------------------------------------------------------------------------------

class CredentialLiftsPauseTest(_UiCase):

    def form(self, **overrides):
        data = {'provider': 'gitlab', 'edition': 'self_hosted', 'name': self.connection.name,
                'web_url': GITLAB_URL, 'api_url': '', 'auth_kind': 'private_token', 'secret': '',
                'ca_bundle_pem': '', 'scm_enabled': '', 'issues_enabled': '1', 'enabled': '1'}
        data.update(overrides)
        return {k: v for k, v in data.items() if v is not None and v != ''}

    def save(self, **overrides):
        return self.admin_client().post(f'/config/integrations/{self.connection.id}/edit', data=self.form(**overrides))

    def test_a_new_credential_lifts_a_401_or_missing_credential_pause(self):
        for error_class in ('auth', 'not_configured'):
            with self.subTest(error_class=error_class):
                self.set_connection(poll_last_error_class=error_class, poll_last_status='failed',
                                    poll_paused_until=_now() + timedelta(minutes=30))
                response = self.save(secret='glpat-new-intg09c')
                self.assertEqual(response.status_code, 302, response.get_data(as_text=True)[:2000])
                self.assertIsNone(self.connection_row().poll_paused_until)

    def test_a_429_pause_stays_and_a_save_without_a_new_credential_lifts_nothing(self):
        until = _now().replace(microsecond=0) + timedelta(minutes=30)
        self.set_connection(poll_last_error_class='rate_limited', poll_paused_until=until)
        self.assertEqual(self.save(secret='glpat-new-intg09c').status_code, 302)
        self.assertEqual(self.connection_row().poll_paused_until, until)
        self.set_connection(poll_last_error_class='auth', poll_paused_until=until)
        self.assertEqual(self.save().status_code, 302)
        self.assertEqual(self.connection_row().poll_paused_until, until)

    def test_the_service_level_store(self):
        from services.integrations import connections
        self.set_connection(poll_last_error_class='auth', poll_paused_until=_now() + timedelta(minutes=30))
        row = self.connection_row()
        connections.store_secret(row, 'glpat-another')
        self.db.session.commit()
        self.assertIsNone(self.connection_row().poll_paused_until)


class TestResultTimesTest(_UiCase):

    def test_the_test_result_card_uses_the_polling_cards_zone_and_format(self):
        self.set_connection(last_ok_at=datetime(2026, 10, 5, 9, 48, 7), last_error_at=datetime(2026, 10, 5, 8, 1, 2),
                            last_error_class='auth', poll_last_at=datetime(2026, 10, 5, 9, 50, 0),
                            poll_last_status='ok', poll_last_links=1, poll_last_requests=1)
        html = self.page()
        card = re.search(r'data-test-card>.*?</div>\s*</div>\s*</div>', html, re.S).group(0)
        self.assertIn('2026-10-05 12:48:07', card)          # the last success, in the scheduler's zone
        self.assertIn('2026-10-05 11:01:02', card)          # "Earlier": the failure before it
        self.assertNotIn('09:48', card)
        self.assertIn('2026-10-05 12:50:00', self.card(html))

    def test_a_live_test_answers_in_the_same_zone_and_format(self):
        from routes.integration_connections import result_payload
        from services.integrations.errors import IntegrationResult
        result = IntegrationResult(ok=True, status=200, latency_ms=12)
        payload = result_payload(result, tested_at=datetime(2026, 10, 5, 9, 48, 7, tzinfo=timezone.utc))
        self.assertEqual(payload['tested_at'], '2026-10-05 12:48:07')


if __name__ == '__main__':
    unittest.main()
