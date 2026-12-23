"""SCAN-DETAIL-01 part 3: the scan detail page (`templates/manual_scans/detail.html`, `static/js/scan_detail.js`).

Locked here: the page's markers (rail, log stream, toolbar, sections the script re-reads), the log block absent for
someone who may not read the log, no poll URL on a finished scan nobody may read the log of and `poll_after_ms` 0 in a
finished page's first paint, no Container or Attempt dropdown, the job's reason shown masked, dates in the page's zone,
and the script: no `location.reload`, no markup built from runner text, every message it asks for in the catalogue,
and the old pollers gone from `secops.js`.
"""
import json
import re
from datetime import datetime, timedelta
from pathlib import Path

from models import db
from models.manual_scan import ManualScanJob, ManualScanTask
from models.native import NativeProjectMember
from services import manual_scan_service as ms
from services.locale_service import js_messages
from tests.manual_scan_test_utils import ManualScanTestBase

SHA = 'b' * 40
STATIC = Path(__file__).resolve().parent.parent / 'static' / 'js'
T0 = datetime(2026, 10, 24, 10, 0, 0)
TOKEN = 'glpat-detail-page-1234'


class DetailPageBase(ManualScanTestBase):

    def setUp(self):
        super().setUp()
        self.enable_manual_scans()

    def make_job(self, status=ms.RUNNING, attempt=1, task_status='running', task_error=None, **fields):
        values = dict(started_at=T0, queued_at=T0 - timedelta(seconds=30))
        values.update(fields)
        job = ManualScanJob(environment_id=self.environment.id, project_id=self.project.id, status=status,
                            requested_by_id=self.maintainer.id, ref='main', commit_sha=SHA, attempt=attempt,
                            k8s_namespace='example-dev', k8s_job_name='mscan-1-1', **values)
        db.session.add(job)
        db.session.flush()
        db.session.add(ManualScanTask(job_id=job.id, scanner='Trivy', status=task_status, attempt=attempt,
                                      error=task_error,
                                      started_at=None if task_status == 'running' else values['started_at']))
        db.session.commit()
        return job

    def viewer(self, user_id='page-viewer'):
        self.make_user(user_id)
        db.session.add(NativeProjectMember(product_id=self.project.id, user_id=user_id, access_level='viewer'))
        db.session.commit()
        return user_id

    def page(self, job, user_id=None):
        self.login(user_id or self.maintainer.id)
        resp = self.client.get(f'/scans/{job.id}')
        self.assertEqual(resp.status_code, 200)
        return resp.get_data(as_text=True)

    @staticmethod
    def initial(html):
        raw = re.search(r'<script type="application/json" id="scanLiveInitial">(.*?)</script>', html, re.S).group(1)
        return json.loads(raw)


class MarkersTest(DetailPageBase):

    def test_a_maintainer_gets_the_rail_the_stream_and_the_toolbar(self):
        html = self.page(self.make_job())
        for marker in ('data-scan-detail', 'data-live-url="/scans/', 'data-page-url="/scans/', 'data-scan-rail',
                       'data-scan-outcome', 'data-scan-live', 'role="status" aria-live="polite"', 'data-scan-alert',
                       'data-log-stream', 'role="log"', 'data-log-follow', 'aria-pressed="true"', 'data-log-pill',
                       'data-log-filters', 'data-log-filter-select', 'data-log-search', 'data-log-copy',
                       'data-log-download', 'logs.txt?all=1', 'id="scanLiveInitial"', 'js/scan_detail.js'):
            self.assertIn(marker, html, marker)
        self.assertNotIn('data-log-attempt', html)          # one attempt: nothing to switch
        for section in ('summary', 'requested', 'timeline', 'actions', 'tasks'):
            self.assertIn(f'data-live-section="{section}"', html, section)

    def test_the_stream_is_not_announced_line_by_line(self):
        html = self.page(self.make_job())
        self.assertRegex(html, r'data-log-stream role="log" aria-live="off"')

    def test_the_first_paint_is_the_live_answer_from_the_database(self):
        job = self.make_job()
        first = self.initial(self.page(job))
        self.assertEqual(first['job']['id'], job.id)
        self.assertIsNone(first['log'])
        self.assertEqual(first['poll_after_ms'], 2000)
        self.assertEqual([s['key'] for s in first['stages']], ['checkout', 'scanner-trivy', 'uploader'])

    def test_the_old_dropdowns_and_pollers_are_gone(self):
        html = self.page(self.make_job())
        for gone in ('scanLogContainer', 'scanLogAttempt', 'data-log-container', 'Detecting containers',
                     'data-scan-status-url', 'data-scan-logs-url', 'Status updates automatically every 10 seconds',
                     'Refreshes every 5 seconds'):
            self.assertNotIn(gone, html, gone)
        self.assertNotRegex(html, r'<select[^>]*data-log-attempt')

    def test_a_scan_with_more_than_one_attempt_gets_a_switch_of_buttons_not_a_dropdown(self):
        job = self.make_job(attempt=2)
        html = self.page(job)
        self.assertEqual(len(re.findall(r'<button[^>]*data-log-attempt="\d"', html)), 2)
        self.assertRegex(html, r'data-log-attempt="2" aria-pressed="true"')
        self.assertRegex(html, r'data-log-attempt="1" aria-pressed="false"')


class PermissionSplitTest(DetailPageBase):

    def test_someone_who_may_not_read_the_log_gets_no_log_block_but_still_the_rail(self):
        html = self.page(self.make_job(), self.viewer())
        for absent in ('data-scan-log', 'data-log-stream', 'data-log-follow', 'data-log-search', 'data-log-copy',
                       'data-log-download', 'logs.txt', 'logs.json'):
            self.assertNotIn(absent, html, absent)
        self.assertIn('data-scan-rail', html)
        self.assertIn('data-can-log="false"', html)
        self.assertIn('scan-live-rail-only', html)
        self.assertIn('data-live-url="/scans/', html)          # a running scan still updates its rail

    def test_a_finished_scan_nobody_may_read_the_log_of_carries_no_poll_url(self):
        job = self.make_job(status=ms.SUCCEEDED, finished_at=T0 + timedelta(minutes=2))
        html = self.page(job, self.viewer())
        self.assertNotIn('data-live-url', html)
        self.assertEqual(self.initial(html)['poll_after_ms'], 0)

    def test_a_finished_scan_asks_a_maintainer_once_for_its_log_and_says_so(self):
        job = self.make_job(status=ms.SUCCEEDED, finished_at=T0 + timedelta(minutes=2))
        html = self.page(job)
        self.assertIn('data-live-url="/scans/', html)          # the archived log is fetched once, then polling stops
        self.assertEqual(self.initial(html)['poll_after_ms'], 0)

    def test_an_admin_without_membership_gets_the_log_block(self):
        self.make_user('page-admin', role='admin')
        self.assertIn('data-log-stream', self.page(self.make_job(), 'page-admin'))


class ContentTest(DetailPageBase):

    def test_the_jobs_reason_is_shown_masked(self):
        job = self.make_job(status=ms.FAILED, finished_at=T0 + timedelta(minutes=2),
                            error=f'Clone failed: Authorization: Bearer {TOKEN}', attempt=1, max_attempts=1)
        html = self.page(job)
        self.assertNotIn(TOKEN, html)
        self.assertIn('Clone failed', html)
        self.assertNotIn(TOKEN, json.dumps(self.initial(html)))

    def test_timeline_dates_use_the_page_zone_and_not_strftime(self):
        job = self.make_job(status=ms.SUCCEEDED, finished_at=T0 + timedelta(minutes=2))
        html = self.page(job)
        self.assertIn('Oct 24, 2026', html)
        self.assertIn('13:00', html)                           # 10:00 UTC shown in the zone `|utc_to_ist` uses
        self.assertNotIn('2026-10-24 10:00', html)

    def test_the_status_chip_carries_the_tone_the_script_swaps(self):
        html = self.page(self.make_job(status=ms.SUCCEEDED, finished_at=T0 + timedelta(minutes=2)))
        self.assertRegex(html, r'class="chip\s+scan-status-chip scan-tone-ok"')


class StatesTest(DetailPageBase):
    """What part 4 fixed: a stopped stage is grey, an alert has one tone per outcome, in the first paint too."""

    @staticmethod
    def scanner(initial):
        return next(stage for stage in initial['stages'] if stage['kind'] == 'scanner')

    def test_a_cancelled_scan_stops_its_stage_and_the_alert_is_grey_with_the_cancel_reason(self):
        job = self.make_job(status=ms.CANCELLED, finished_at=T0 + timedelta(minutes=2), task_status='cancelled',
                            cancelled_by_email='jane@example.com', cancel_reason='wrong branch')
        html = self.page(job)
        self.assertEqual(self.scanner(self.initial(html))['state'], 'stopped')
        self.assertRegex(html, r'class="alert alert-secondary[^"]*"\s+role="status"')
        self.assertIn('wrong branch', html)

    def test_a_timed_out_scan_shows_the_stage_the_deadline_stopped_as_stopped_not_failed(self):
        reason = 'The job deadline passed while the runner was still working.'
        job = self.make_job(status=ms.TIMED_OUT, finished_at=T0 + timedelta(minutes=2), task_status='timed_out',
                            task_error=reason, error='The scan exceeded its deadline.')
        initial = self.initial(self.page(job))
        stage = self.scanner(initial)
        self.assertEqual(stage['state'], 'stopped')
        self.assertEqual(stage['reason'], reason)
        self.assertNotIn('failed', [s['state'] for s in initial['stages']])

    def test_a_task_that_timed_out_on_its_own_in_a_scan_that_went_on_is_still_failed(self):
        job = self.make_job(status=ms.PARTIAL_SUCCESS, finished_at=T0 + timedelta(minutes=2), task_status='timed_out',
                            task_error='The scanner ran out of time.')
        self.assertEqual(self.scanner(self.initial(self.page(job)))['state'], 'failed')

    def test_a_scan_cancelled_while_queued_claims_no_stage_ran(self):
        job = self.make_job(status=ms.CANCELLED, started_at=None, finished_at=T0, task_status='cancelled',
                            cancelled_by_email='jane@example.com')
        states = [stage['state'] for stage in self.initial(self.page(job))['stages']]
        self.assertEqual(states, ['skipped'] * len(states))

    def test_a_partial_success_alert_is_amber_and_a_failure_alert_stays_red(self):
        partial = self.make_job(status=ms.PARTIAL_SUCCESS, finished_at=T0 + timedelta(minutes=2), task_status='failed',
                                error='One scanner did not deliver a report.')
        self.assertRegex(self.page(partial), r'class="alert alert-warning[^"]*"\s+role="alert"')
        failed = self.make_job(status=ms.FAILED, finished_at=T0 + timedelta(minutes=2), task_status='failed',
                               error='Clone failed.', attempt=1, max_attempts=1)
        self.assertRegex(self.page(failed), r'class="alert alert-danger[^"]*"\s+role="alert"')


class KeyboardAndReaderTest(DetailPageBase):
    """The rules of design 2.3 that live in the markup, the script and the style sheet."""

    def script(self):
        return (STATIC / 'scan_detail.js').read_text(encoding='utf-8')

    def css(self):
        return (STATIC.parent / 'css' / 'components.css').read_text(encoding='utf-8')

    def test_the_status_region_is_polite_and_read_as_a_whole(self):
        html = self.page(self.make_job())
        self.assertRegex(html, r'data-scan-live role="status" aria-live="polite" aria-atomic="true"')

    def test_follow_is_a_toggle_that_states_its_state_once_and_keeps_its_label(self):
        html = self.page(self.make_job())
        self.assertRegex(html, r'data-log-follow aria-pressed="true">Follow</button>')
        source = self.script()
        self.assertIn("followBtn.setAttribute('aria-pressed'", source)
        self.assertNotIn('followBtn.textContent', source)

    def test_slash_only_focuses_find_outside_form_fields_and_dialogs(self):
        source = self.script()
        start = source.index("event.key !== '/'")
        window = source[start:start + 700]
        for needle in ('input|select|textarea', 'isContentEditable', '.modal.show', 'ctrlKey', 'isComposing'):
            self.assertIn(needle, window, needle)

    def test_end_in_the_stream_resumes_following_and_escape_leaves_find(self):
        source = self.script()
        self.assertRegex(source, r"(?s)event\.key !== 'End'.*?setFollow\(true\)")
        self.assertIn("event.key !== 'Escape'", source)

    def test_every_only_this_stage_button_is_named_for_its_stage_and_the_running_row_is_current(self):
        source = self.script()
        self.assertIn("only.setAttribute('aria-label', T('only_stage_for'", source)
        self.assertIn("setAttribute('aria-current', 'step')", source)

    def test_a_swapped_card_gives_focus_back(self):
        source = self.script()
        self.assertIn('rememberFocus(current)', source)
        self.assertIn('restoreFocus(current, kept)', source)

    def test_the_running_spinner_stops_for_people_who_ask_for_less_motion(self):
        css = self.css()
        block = css[css.index('@keyframes scan-spin'):][:400]
        self.assertRegex(block, r'prefers-reduced-motion: reduce\)\s*\{\s*\.scan-rail-row\.running \.scan-ico \{ animation: none')

    def test_phone_layout_rules_exist(self):
        css = self.css()
        block = css[css.index('@container scan-live (max-width: 760px)'):][:900]
        for needle in ('overflow-x: auto', '.scan-filter-select { display: inline-block; }', 'height: 55vh'):
            self.assertIn(needle, block, needle)

    def test_a_tall_stage_does_not_spread_its_neighbours_in_the_phone_rail(self):
        """Browser check 0.8.27 (390 px): the rail stretches every row to the tallest (a failed stage with its reason),
        and a grid row with `align-content: normal` then spread its name and status over the whole height."""
        css = self.css()
        block = css[css.index('@container scan-live (max-width: 760px)'):][:900]
        self.assertRegex(block, r'\.scan-rail-row \{[^}]*align-content: start')

    def test_the_stage_filter_select_keeps_room_for_its_arrow(self):
        """Browser check 0.8.27 (WebKit, 390 px): `width: auto` sized the select to the text alone, so "All stages" ran
        under the arrow."""
        match = re.search(r'\.scan-filter-select \{[^}]*\}', self.css())
        self.assertIsNotNone(match)
        self.assertIn('min-width: 9.5rem', match.group(0))


class ScriptTest(DetailPageBase):

    def script(self):
        return (STATIC / 'scan_detail.js').read_text(encoding='utf-8')

    def test_the_script_never_reloads_and_never_builds_markup_from_text(self):
        source = self.script()
        self.assertNotIn('location.reload', source)
        self.assertNotIn('.reload(', source)
        for forbidden in ('innerHTML', 'outerHTML', 'insertAdjacentHTML', 'document.write', 'eval('):
            self.assertNotIn(forbidden, source, forbidden)

    def test_the_script_honours_the_servers_cadence_and_the_tab(self):
        source = self.script()
        for needle in ('poll_after_ms', 'visibilitychange', 'document.hidden', 'BACKOFF_MS = [5000, 10000, 30000]',
                       'response.status === 401', 'response.status === 403', 'response.redirected'):
            self.assertIn(needle, source, needle)

    def test_the_old_pollers_are_gone_from_secops_js(self):
        source = (STATIC / 'secops.js').read_text(encoding='utf-8')
        for gone in ('data-scan-status-url', 'data-scan-logs-url', 'data-log-container', 'scanStatusUrl',
                     'scan.status_changed', 'logs.fetch_failed'):
            self.assertNotIn(gone, source, gone)

    def test_only_the_detail_page_loads_the_script(self):
        html = self.page(self.make_job())
        self.assertEqual(html.count('js/scan_detail.js'), 1)
        root = Path(__file__).resolve().parent.parent / 'templates'
        loaders = [name for name in ('base.html', 'manual_scans/list.html', 'manual_scans/run_scan.html')
                   if (root / name).exists() and 'scan_detail.js' in (root / name).read_text(encoding='utf-8')]
        self.assertEqual(loaders, [])

    def test_every_message_the_script_asks_for_is_in_the_catalogue(self):
        source = self.script()
        keys = set(re.findall(r"\bT\('([a-z_]+)'\s*[,)]", source))
        keys |= {f'state_{state}' for state in ('queued', 'running', 'succeeded', 'failed', 'stopped', 'skipped')}
        self.assertGreater(len(keys), 40)
        with self.app.test_request_context():
            messages = js_messages()
        missing = sorted(key for key in keys
                         if f'scan.live.{key}' not in messages
                         and f'scan.live.{key}_one' not in messages)
        self.assertEqual(missing, [])
