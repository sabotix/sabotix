"""Run scan: the Check result sits below the "Queue the scan" card, which keeps a one-line summary of it.

Owner request 2026-10-24: pressing Check used to put "Scope check" between the target card and the queue card, so the
Run now button moved out of sight. The order is now target, Queue the scan, Scope check; the queue card carries the
worst state as a chip, the manifest count and a link down to the result. Nothing changes without a check.
"""
from unittest.mock import patch

from flask_babel import refresh

from models import db
from services import manual_scan_scm_service as scm
from tests.manual_scan_test_utils import ManualScanTestBase

_LOCK = ['go.mod', 'services/api/package-lock.json', 'web/yarn.lock']


def _snapshot(paths, ref='main'):
    snapshot = scm.detect_manifests(paths, [])
    snapshot.update({'commit_sha': 'a' * 40, 'ref': ref})
    return snapshot


class RunScanCheckOrderTest(ManualScanTestBase):

    def setUp(self):
        super().setUp()
        self.enable_manual_scans()
        self.login(self.maintainer.id)

    def _page(self, paths=None, **query):
        query.setdefault('environment_id', self.environment.id)
        if paths is None:
            return self.client.get('/scans/run', query_string=query).get_data(as_text=True)
        with patch('routes.manual_scans._manifest_preview', return_value=_snapshot(paths, query.get('ref', 'main'))):
            return self.client.get('/scans/run', query_string=query).get_data(as_text=True)

    def test_the_queue_card_comes_before_the_scope_check_card(self):
        html = self._page(_LOCK, ref='main')
        queue = html.index('data-queue-section')
        scope = html.index('data-scope-check>')
        self.assertLess(html.index('id="refInput"'), queue)
        self.assertLess(queue, scope)
        self.assertLess(html.index('id="scanSubmit"'), scope)
        self.assertLess(html.index('Queue the scan'), html.index('Scope check</h6>'))
        # the result still renders fully
        self.assertIn('Detected manifests (at this commit)', html)
        self.assertIn('services/api/package-lock.json', html)
        # the Check button and the run form keep their markers
        self.assertIn('formaction="/scans/preview"', html)
        self.assertIn('data-keep-run-button', html)

    def test_the_summary_sits_above_the_run_button_and_links_to_the_card(self):
        html = self._page(_LOCK, ref='main')
        summary = html.index('data-scope-check-summary')
        self.assertGreater(summary, html.index('data-queue-section'))
        self.assertLess(summary, html.index('data-keep-run-button'))
        self.assertIn('Scope check: 3 manifests found', html)
        self.assertIn('No warning', html)
        self.assertIn('href="#scopeCheck"', html)
        self.assertIn('id="scopeCheck"', html)

    def test_a_warning_is_the_worst_state_in_the_summary(self):
        html = self._page(['Dockerfile'], ref='main')
        self.assertIn('data-scope-check-summary', html)
        summary = html[html.index('data-scope-check-summary'):html.index('data-keep-run-button')]
        self.assertIn('Warning', summary)
        self.assertNotIn('No warning', summary)

    def test_one_manifest_is_singular(self):
        html = self._page(['go.mod'], ref='main')
        self.assertIn('Scope check: 1 manifest found', html)
        self.assertNotIn('1 manifests found', html)

    def test_without_a_check_there_is_no_summary_and_no_scope_card(self):
        html = self._page()
        self.assertNotIn('data-scope-check-summary', html)
        self.assertNotIn('id="scopeCheck"', html)
        self.assertNotIn('Scope check</h6>', html)

    def test_a_failed_check_shows_its_error_and_no_summary(self):
        from services import manual_scan_service as ms
        with patch('routes.manual_scans._manifest_preview', side_effect=ms.ManualScanError('Nope, no such ref.')):
            html = self.client.get('/scans/run', query_string={
                'environment_id': self.environment.id, 'ref': 'x'}).get_data(as_text=True)
        self.assertIn('Nope, no such ref.', html)
        self.assertNotIn('data-scope-check-summary', html)
        self.assertNotIn('id="scopeCheck"', html)

    def test_turkish_summary(self):
        self.maintainer.locale = 'tr'
        db.session.commit()
        refresh()
        html = self._page(_LOCK, ref='main')
        self.assertIn('Kapsam kontrolü: 3 manifest bulundu', html)
        self.assertIn('Uyarı yok', html)
        self.assertIn('Kapsam kontrolünü göster', html)

    def test_target_card_two_row_structure_and_preserved_attributes(self):
        html = self._page()
        # Row 1 holds the scope_select in target mode
        scope_select_idx = html.index('class="scope-select"')
        self.assertIn('data-mode="target"', html)
        self.assertIn('id="environmentSelect"', html)

        # Row 2 holds refInput, scopeInput and Check button
        ref_idx = html.index('id="refInput"')
        scope_idx = html.index('id="scopeInput"')
        check_idx = html.index('formaction="/scans/preview"')
        self.assertGreater(ref_idx, scope_select_idx)
        self.assertGreater(scope_idx, scope_select_idx)
        self.assertGreater(check_idx, scope_select_idx)

        # Preserved attributes and structure
        self.assertIn('name="ref"', html)
        self.assertIn('form="scanSubmit"', html)
        self.assertIn('list="refSuggestions"', html)
        self.assertIn('data-combobox', html)
        self.assertIn('id="refSuggestions"', html)
        self.assertIn('data-default-branch=', html)
        self.assertIn('name="scope"', html)
        self.assertIn('data-definition-override', html)

        # Labels use scope-select-label style, not the old u text-muted
        self.assertIn('class="form-label scope-select-label" for="refInput"', html)
        self.assertIn('class="form-label scope-select-label" for="scopeInput"', html)
        self.assertNotIn('class="u text-muted d-block mb-1" for="refInput"', html)
        self.assertNotIn('class="u text-muted d-block mb-1" for="scopeInput"', html)

        # Responsive grid classes on row 2
        self.assertRegex(html, r'<div class="row g-2 align-items-end">\s*<div class="col-12 col-md">\s*<label[^>]*for="refInput"')
        self.assertRegex(html, r'<div class="col-12 col-md"[^>]*data-definition-override[^>]*>\s*<label[^>]*for="scopeInput"')

    def test_run_now_button_disabled_without_environment_enabled_with(self):
        # Without ?environment_id, "Run now" is disabled
        html_without = self.client.get('/scans/run').get_data(as_text=True)
        btn_match_without = html_without[html_without.index('data-keep-run-button'):html_without.index('</button>', html_without.index('data-keep-run-button'))]
        self.assertIn('disabled', btn_match_without)

        # With ?environment_id=<id> (for a scannable environment), "Run now" is not disabled
        html_with = self.client.get('/scans/run', query_string={'environment_id': self.environment.id, 'ref': 'main'}).get_data(as_text=True)
        btn_match_with = html_with[html_with.index('data-keep-run-button'):html_with.index('</button>', html_with.index('data-keep-run-button'))]
        self.assertNotIn('disabled', btn_match_with)

    def test_environment_change_handler_navigates_to_run_scan_form(self):
        html = self._page()
        self.assertIn("environment?.addEventListener('change'", html)
        self.assertIn('const params = new URLSearchParams()', html)
        self.assertIn("params.set('environment_id', environment.value)", html)
        self.assertIn("params.set('ref', refVal)", html)
        self.assertIn("params.set('scope', scopeVal)", html)
        self.assertIn("params.set('project_id', proj)", html)
        self.assertIn('window.location.href = `${window.location.pathname}?${params.toString()}`', html)

