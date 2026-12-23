"""The bundled open rules are promised only with the runner image that carries them (AIR-08 follow-up).

The application offers the option from its own copy of scan-runner/rules/bundled-rules.json and cannot read the
runner image; production job 15 selected them on an image built before 0.8.0 and failed with Semgrep exit code 7.

- the option's description and the readiness row say the rules need a runner image built from 0.8.0 or later;
- `bundled_rules_evidence`: unknown on a fresh instance, `missing` after a Semgrep task exited 7 with the bundled
  rules on the configured digest, `verified` after a succeeded task recorded `bundled@<version>` on it; another
  digest's scans say nothing; an unpinned image says nothing;
- readiness warns (never blocks) on `missing`; the run form shows the warning, the verified note or the unknown note.
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services import manual_scan_service as ms  # noqa: E402
from services import scan_readiness_service as readiness  # noqa: E402
from tests.test_air_04_semgrep_local_rules import _settings  # noqa: E402

BUNDLED = ms.SEMGREP_BUNDLED_RULES_PATH
DIGEST = 'sha256:' + 'a' * 64          # ENABLED_SETTINGS' runner image digest


@pytest.fixture
def babel_context():
    from flask import Flask
    from flask_babel import Babel
    app = Flask(__name__)
    Babel(app)
    with app.app_context():
        yield


def test_the_option_says_which_runner_image_carries_the_rules(babel_context):
    description = ms._bundled_option(False)['description']
    assert 'release 0.8.0 or later' in description
    assert 'p/default' in description
    assert ms.SEMGREP_BUNDLED_RULES_MIN_RELEASE == '0.8.0'


def test_the_readiness_row_says_so_whenever_the_bundled_rules_are_configured(babel_context):
    registry_on = {'MANUAL_SCAN_SEMGREP_REGISTRY_ENABLED': 'true'}
    both = readiness._semgrep_rules_check(_settings(MANUAL_SCAN_SEMGREP_RULESET=f'p/default,{BUNDLED}', **registry_on))
    assert both['status'] == 'ready' and 'release 0.8.0 or later' in both['detail']
    only = readiness._semgrep_rules_check(_settings(MANUAL_SCAN_SEMGREP_RULESET=BUNDLED))
    assert only['status'] == 'warning' and 'release 0.8.0 or later' in only['detail']
    volume = readiness._semgrep_rules_check(_settings(MANUAL_SCAN_SEMGREP_RULES_VOLUME='configmap/semgrep-rules'))
    assert volume['status'] == 'ready' and 'release 0.8.0 or later' in volume['detail']
    # the bundled rules are the default now (PROD-02-F2-4); without them in the configured sets the note is absent
    without = readiness._semgrep_rules_check(_settings(MANUAL_SCAN_SEMGREP_RULESET='p/default', **registry_on))
    assert '0.8.0' not in without['detail']
    by_default = readiness._semgrep_rules_check(_settings())
    assert by_default['status'] == 'warning' and 'release 0.8.0 or later' in by_default['detail']


# -- the evidence -----------------------------------------------------------------------------------------------------

from models import db  # noqa: E402
from models.manual_scan import ManualScanTask  # noqa: E402
from services.scan_diagnostics_service import bundled_rules_evidence  # noqa: E402
from tests.manual_scan_test_utils import ManualScanTestBase  # noqa: E402


class BundledRulesEvidenceTest(ManualScanTestBase):

    def setUp(self):
        super().setUp()
        self.enable_manual_scans(MANUAL_SCAN_SCANNERS='Semgrep')

    def _semgrep_task(self, *, rulesets=(BUNDLED,), digest=DIGEST, **fields):
        job = self.enqueue(scanners=['Semgrep'], semgrep_rulesets=list(rulesets))
        task = job.tasks[0]
        task.image, task.image_digest = 'registry.example:5000/secops/scan-runner', digest
        for key, value in fields.items():
            setattr(task, key, value)
        # A finished job frees the Environment for the next one.
        ms.apply_transition(db.session, job, ms.DISPATCHING)
        ms.apply_transition(db.session, job, ms.RUNNING)
        ms.apply_transition(db.session, job, ms.FAILED)
        db.session.commit()
        return job, task

    def test_unknown_then_missing_then_verified(self):
        settings = ms.get_settings(self.app)
        self.assertEqual(bundled_rules_evidence(db.session, settings)['state'], 'unknown')
        failed, _ = self._semgrep_task(status=ManualScanTask.STATUS_FAILED, exit_code=7)
        evidence = bundled_rules_evidence(db.session, settings)
        self.assertEqual((evidence['state'], evidence['job_id'], evidence['digest']), ('missing', failed.id, DIGEST))
        passed, _ = self._semgrep_task(status=ManualScanTask.STATUS_SUCCEEDED, ruleset_version='bundled@83dfb473e366')
        evidence = bundled_rules_evidence(db.session, settings)
        self.assertEqual((evidence['state'], evidence['job_id']), ('verified', passed.id))

    def test_exit_7_without_the_bundled_rules_is_not_evidence_against_the_image(self):
        # PROD-02-F2-4: a Registry pack is queued only once an administrator turned the Registry rules on
        self.enable_manual_scans(MANUAL_SCAN_SCANNERS='Semgrep', MANUAL_SCAN_SEMGREP_REGISTRY_ENABLED='true')
        self._semgrep_task(rulesets=('p/default',), status=ManualScanTask.STATUS_FAILED, exit_code=7)
        self.assertEqual(bundled_rules_evidence(db.session, ms.get_settings(self.app))['state'], 'unknown')

    def test_another_digest_says_nothing_about_this_image(self):
        self._semgrep_task(digest='sha256:' + 'b' * 64, status=ManualScanTask.STATUS_FAILED, exit_code=7)
        self._semgrep_task(digest='sha256:' + 'b' * 64, status=ManualScanTask.STATUS_SUCCEEDED,
                           ruleset_version='bundled@83dfb473e366')
        self.assertEqual(bundled_rules_evidence(db.session, ms.get_settings(self.app))['state'], 'unknown')

    def test_an_unpinned_image_says_nothing(self):
        self.enable_manual_scans(MANUAL_SCAN_SCANNERS='Semgrep', MANUAL_SCAN_AGENT_IMAGE_DIGEST='')
        evidence = bundled_rules_evidence(db.session, ms.get_settings(self.app))
        self.assertEqual((evidence['state'], evidence['digest']), ('unknown', None))

    def test_readiness_warns_on_missing_and_never_blocks(self):
        # enable_manual_scans re-applies every base setting: the scanner list has to be said again.
        self.enable_manual_scans(MANUAL_SCAN_SCANNERS='Semgrep', MANUAL_SCAN_SEMGREP_RULESET=f'p/default,{BUNDLED}',
                                 MANUAL_SCAN_SEMGREP_REGISTRY_ENABLED='true')
        failed, _ = self._semgrep_task(status=ManualScanTask.STATUS_FAILED, exit_code=7)
        result = readiness.check_readiness(db.session, settings=ms.get_settings(self.app))
        row = next(check for check in result['checks'] if check['key'] == 'semgrep_rules')
        self.assertEqual(row['status'], 'warning')
        self.assertIn(f'Scan #{failed.id}', row['detail'])
        self.assertIn('release 0.8.0 or later', row['remediation'])
        self.assertIn('semgrep_rules', result['warnings'])
        self.assertNotEqual(result['status'], 'blocked')


class RunFormEvidenceTest(ManualScanTestBase):
    """One request per test after login (see ManualScanTestBase.login)."""

    def setUp(self):
        super().setUp()
        self.enable_manual_scans(MANUAL_SCAN_SCANNERS='Semgrep')

    def _form(self):
        self.login(self.maintainer.id)
        response = self.client.get(f'/scans/run?environment_id={self.environment.id}')
        self.assertEqual(response.status_code, 200)
        return response.get_data(as_text=True)

    def test_a_fresh_instance_says_the_rules_are_not_yet_verified(self):
        body = self._form()
        self.assertIn('data-bundled-evidence="unknown"', body)
        self.assertIn('release 0.8.0', body)

    def test_with_scan_runners_there_is_no_older_image_to_warn_of(self):
        self.enable_manual_scans(MANUAL_SCAN_SCANNERS='Semgrep', MANUAL_SCAN_DISPATCH_MODE='runner')
        body = self._form()
        self.assertNotIn('data-bundled-evidence="unknown"', body)
        self.assertNotIn('release 0.8.0', body)

    def test_a_failed_scan_on_the_image_is_a_warning_on_the_form(self):
        job = self.enqueue(scanners=['Semgrep'], semgrep_rulesets=[BUNDLED])
        task = job.tasks[0]
        task.image_digest, task.status, task.exit_code = DIGEST, ManualScanTask.STATUS_FAILED, 7
        ms.apply_transition(db.session, job, ms.DISPATCHING)
        ms.apply_transition(db.session, job, ms.RUNNING)
        ms.apply_transition(db.session, job, ms.FAILED)
        db.session.commit()
        body = self._form()
        self.assertIn('data-bundled-evidence="missing"', body)
        self.assertIn(f'Scan #{job.id} failed on the configured runner image', body)
