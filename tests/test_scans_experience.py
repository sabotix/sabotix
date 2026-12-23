"""Scans UI/API compatibility and configuration failure regressions."""
import re
from unittest.mock import patch

from models import db
from models.manual_scan import ManualScanTask, ManualScanReport
from services import scan_runner_service as runner
from services.api_token_service import generate_api_token
from tests.manual_scan_test_utils import FakeK8sTransport, ManualScanTestBase


class ScansExperienceTest(ManualScanTestBase):
    def setUp(self):
        super().setUp()
        self.enable_manual_scans()

    def test_job_detail_sums_new_reopened_and_closed_from_reports(self):
        """`finding_summary` reads findings_new/findings_reactivated/
        findings_closed straight off each ManualScanReport receipt.
        findings_reactivated shipped on the read side (routes/manual_scans.py)
        without ever being added to the model or copied onto the receipt in
        manual_scan_callback_service.py, so this page 500'd on every job that
        had at least one report -- a case the other job_detail smoke test
        (test_pages_render_and_new_urls_are_canonical) doesn't cover, since the
        job it visits has no reports yet.
        """
        job = self.enqueue()
        task = ManualScanTask.query.filter_by(job_id=job.id).one()
        db.session.add(ManualScanReport(
            job_id=job.id, task_id=task.id, attempt=0, report_kind='trivy',
            checksum_sha256='a' * 64,
            status=ManualScanReport.STATUS_IMPORTED,
            findings_new=3, findings_closed=1, findings_reactivated=2,
        ))
        db.session.commit()

        self.login(self.maintainer.id)
        resp = self.client.get(f'/scans/{job.id}')
        self.assertEqual(resp.status_code, 200)

    def test_missing_callback_persists_failure_without_creating_runner(self):
        job = self.enqueue()
        self.enable_manual_scans(MANUAL_SCAN_CALLBACK_BASE_URL='')
        transport = FakeK8sTransport()
        result = runner.dispatch_job(db.session, job,
                                     k8s_client=self.k8s_client(transport))
        self.assertFalse(result['dispatched'])
        db.session.expire_all()
        self.assertEqual(job.status, 'failed')
        self.assertIn('MANUAL_SCAN_CALLBACK_BASE_URL', job.error)
        self.assertIsNone(job.k8s_job_name)

    def test_pages_render_and_new_urls_are_canonical(self):
        self.login(self.maintainer.id)
        job = self.enqueue()
        for path in ('/scans', '/scans/run', '/scans/api', f'/scans/{job.id}',
                     '/manual-scans', '/manual-scans/run'):
            response = self.client.get(path)
            self.assertEqual(response.status_code, 200, path)
        self.assertIn(b'/scans/run', self.client.get('/scans').data)

    def test_run_scan_target_picker_carries_the_cascade_contract(self):
        """The Product -> Project -> Environment cascade is `ui.scope_select` in `target` mode (SELECTOR-STD-01 P5):
        `initScopeSelect` narrows the Environment select by `data-project` and the Project select by `data-product`
        (the Product's id). Dropping either attribute leaves a picker that still renders and still submits, but
        silently stops narrowing, so the attributes are asserted, not just the selects.
        """
        self.login(self.maintainer.id)
        html = self.client.get('/scans/run').data.decode()

        self.assertIn('data-mode="target"', html)
        self.assertIn('id="environmentSelect"', html)
        self.assertIn('id="environmentSelect-project"', html)
        # Only the environment select may name the field: the Project (and Product) selects exist to narrow it and
        # must never be submitted as the scan target.
        self.assertEqual(html.count('name="environment_id"'), 1)

        self.assertIn(f'data-project="{self.project.id}"', html)
        self.assertIn(f'data-product="{self.portfolio.id}"', html)
        # The branch each Environment was last scanned on rides on its option for the same-stream warning.
        self.assertRegex(html, r'<option value="\d+" data-project="\d+"[^>]*data-latest-ref=')

    def test_run_scan_offers_semgrep_rulesets_with_focus_labels(self):
        self.enable_manual_scans(
            MANUAL_SCAN_SCANNERS='Trivy,Semgrep',
            MANUAL_SCAN_SEMGREP_RULESET='p/default,p/security-audit',
            MANUAL_SCAN_SEMGREP_REGISTRY_ENABLED='true',        # PROD-02-F2-4: the packs are offered only then
        )
        self.login(self.maintainer.id)
        html = self.client.get('/scans/run?scanner=Semgrep').data.decode()

        self.assertIn('data-semgrep-rulesets', html)
        self.assertNotIn('data-semgrep-rulesets hidden', html)
        self.assertIn('Select Semgrep above to choose one or more security profiles.', html)
        for value, focus in (
                ('p/default', 'General'),
                ('p/security-audit', 'Security'),
                ('p/owasp-top-ten', 'OWASP Top 10'),
                ('p/secrets', 'Secrets')):
            self.assertIn(f'value="{value}"', html)
            self.assertIn(f'({focus})', html)

    def test_run_scan_offers_only_the_bundled_rules_while_the_registry_rules_are_off(self):
        self.enable_manual_scans(
            MANUAL_SCAN_SCANNERS='Trivy,Semgrep',
            MANUAL_SCAN_SEMGREP_RULESET='p/default,p/security-audit',
        )
        self.login(self.maintainer.id)
        html = self.client.get('/scans/run?scanner=Semgrep').data.decode()

        self.assertIn('value="/opt/scan-runner/rules/bundled"', html)
        for value in ('p/default', 'p/security-audit', 'p/owasp-top-ten', 'p/secrets'):
            self.assertNotIn(f'value="{value}"', html)
        self.assertIn('data-semgrep-registry-off', html)

    def test_semgrep_ruleset_group_is_not_a_fieldset(self):
        """The ruleset cards collapsed to a strip in Safari only, and dropping
        the <fieldset> is what fixed it (confirmed 2026-09-24). The bug also
        reproduced in a Safari private window, so it was the element and not a
        stale stylesheet.

        Pinned as a test because the evidence is invisible in the markup and
        Playwright's WebKit does not reproduce the bug -- a future refactor
        reaching for fieldset/legend "for semantics" would reintroduce it and
        no repo test would notice.
        """
        self.enable_manual_scans(
            MANUAL_SCAN_SCANNERS='Trivy,Semgrep',
            MANUAL_SCAN_SEMGREP_RULESET='p/default,p/security-audit',
        )
        self.login(self.maintainer.id)
        html = self.client.get('/scans/run?scanner=Semgrep').data.decode()

        self.assertNotIn('<fieldset', html)
        self.assertNotIn('<legend', html)
        # The grouping semantics the fieldset/legend pair provided must survive.
        # SCANCFG-01 phase 4 added `data-definition-override` to the same element, so the attributes are matched
        # on the one tag, in any order.
        group = re.search(r'<div\b[^>]*\bdata-semgrep-rulesets(?=[\s>])[^>]*>', html)
        self.assertIsNotNone(group, 'the Semgrep ruleset group is missing')
        self.assertIn('role="group"', group.group(0))
        self.assertIn('aria-labelledby="semgrepRulesetsLabel"', group.group(0))
        self.assertIn('id="semgrepRulesetsLabel"', html)

    def test_the_old_scan_cascade_script_is_gone_and_the_shared_one_keeps_every_data_attribute(self):
        """`initScanTargetCascade()` (the Run scan page's own cascade) was replaced by `initScopeSelect` (SELECTOR-STD-01
        P5). Its re-render must copy every `data-` attribute of an option (the Environment's `data-latest-ref` is read by
        the page's branch warning), or the warning would silently stop after the first narrowing."""
        from pathlib import Path

        src = Path(__file__).resolve().parent.parent / 'static' / 'js' / 'secops.js'
        text = src.read_text(encoding='utf-8')
        self.assertNotIn('initScanTargetCascade', text)
        self.assertIn('data: Object.assign({}, option.dataset)', text)
        self.assertIn('Object.keys(entry.data)', text)

    def test_preview_redirect_preserves_visible_values_without_csrf_in_url(self):
        self.login(self.maintainer.id)
        response = self.client.post('/scans/preview', data={
            'environment_id': self.environment.id, 'ref': 'release',
            'scope': 'src', 'scanner': 'Trivy', 'csrf_token': 'not-for-url',
        })
        self.assertEqual(response.status_code, 302)
        self.assertIn('ref=release', response.location)
        self.assertIn('scope=src', response.location)
        self.assertNotIn('csrf', response.location)

    def test_new_api_trigger_status_and_legacy_status_share_job(self):
        _, token = generate_api_token(name='scans-test', scopes='scan,read', project_ids=[self.project.id])
        db.session.commit()
        headers = {'Authorization': f'Token {token}'}
        with patch.object(runner, 'dispatch_job', return_value={'dispatched': False}):
            response = self.client.post('/api/v2/scans/', headers=headers, json={
                'environment_id': self.environment.id, 'ref': 'main'})
        self.assertEqual(response.status_code, 201, response.json)
        self.assertEqual(response.json['trigger_source'], 'API')
        job_id = response.json['id']
        for prefix in ('scans', 'manual-scans'):
            result = self.client.get(f'/api/v2/{prefix}/{job_id}/', headers=headers)
            self.assertEqual(result.status_code, 200)
            self.assertEqual(result.json['id'], job_id)

    def test_api_rejects_invalid_json_shapes_and_types(self):
        _, token = generate_api_token(name='scans-validation', scopes='scan', project_ids=[self.project.id])
        db.session.commit()
        headers = {'Authorization': f'Token {token}'}
        for payload in ([], ['bad'], {'environment_id': self.environment.id, 'ref': 123}):
            response = self.client.post('/api/v2/scans/', headers=headers, json=payload)
            self.assertEqual(response.status_code, 400, response.json)

    def test_history_respects_empty_access_scope(self):
        self.enqueue()
        stranger = self.make_user('no-project-access')
        self.login(stranger.id)
        with patch('routes.manual_scans._visible_access_map', return_value={}):
            response = self.client.get('/scans')
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'No scans yet', response.data)
        self.assertNotIn(self.environment.name.encode(), response.data)
