"""Manual scan 07-2: the golden Job manifests of every Job without Dependency-Check.

The build sandbox (plan `manual-scan-07-build-image.md`, section 3) changes the Job of a scan with Dependency-Check
only. Every other Job must stay what it was, byte for byte: the cases below were rendered with the code before part
07-2 (branch `manual-scan-07`, d5614fab) into `tests/fixtures/manual_scan_07_golden_manifests.json`, and
`tests/test_manual_scan_07_build_sandbox_manifest.py` renders them again and compares.

Every case's live settings also carry the build sandbox settings (`BUILD_SETTINGS`): a Job without Dependency-Check
must not read them. Regenerate only for a change that is meant to alter these Jobs, and say so in its review:

    python -m tests.manual_scan_golden_manifests --write

No database and no application context: the manifest builder is a pure function of the job and the settings.
"""
import json
import os
import sys
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parent.parent
GOLDEN_PATH = ROOT / 'tests' / 'fixtures' / 'manual_scan_07_golden_manifests.json'

DIGEST = 'sha256:' + 'b' * 64
BUILD_DIGEST = 'sha256:' + 'c' * 64
IMAGE_TARGET = 'registry.example/team/api@sha256:' + 'd' * 64
RUNNER_SETTINGS = {'MANUAL_SCAN_AGENT_IMAGE': f'registry.example/scan-runner@{DIGEST}',
                   'MANUAL_SCAN_IMAGE_SCAN_ENABLED': 'true'}
#: Present in every case and read by none of them.
BUILD_SETTINGS = {'MANUAL_SCAN_BUILD_SCA_ENABLED': 'true',
                  'MANUAL_SCAN_BUILD_IMAGE': f'registry.example/scan-build-sandbox@{BUILD_DIGEST}',
                  'MANUAL_SCAN_BUILD_SIZE_LIMIT': '6Gi'}
FEED_ON = {'INTEL_FEED_ENABLED': 'true', 'INTEL_FEED_URL': 'https://feed.example.com/v1/',
           'INTEL_FEED_LICENCE_KEY': 'sfk_throwaway-golden-key'}

KINDS = {'Trivy': 'trivy_report', 'Semgrep': 'semgrep_report', 'OSV-Scanner': 'osv_report', 'Syft': 'sbom',
         'Trivy Image': 'trivy_image_report'}

SCANNER_SETS = {
    'trivy': ('Trivy',),
    'semgrep': ('Semgrep',),
    'osv': ('OSV-Scanner',),
    'syft': ('Syft',),
    'trivy-image': ('Trivy Image',),
    'mixed': ('Trivy', 'Semgrep', 'OSV-Scanner', 'Syft'),
    'mixed-with-image': ('Trivy', 'Semgrep', 'Trivy Image'),
}

#: (snapshot, extra live settings) per data variant.
VARIANTS = {
    'feed-off': ({'feed_mode': False, 'scanner_db_volume': '', 'trivy_db_repository': ''}, {}),
    'feed-off-volume': ({'feed_mode': False, 'scanner_db_volume': 'pvc/scanner-db', 'trivy_db_repository': ''}, {}),
    'feed-on-volume': ({'feed_mode': True, 'scanner_db_volume': 'pvc/scanner-db', 'trivy_db_repository': '',
                        'semgrep_rules_volume': 'configmap/semgrep-rules', 'semgrep_ruleset': ''}, FEED_ON),
    'feed-on-mirror-login': ({'feed_mode': True, 'scanner_db_volume': '',
                              'trivy_db_repository': 'feed.example.com/trivy/trivy-db:2',
                              'feed_credential_secret': 'feed-login', 'semgrep_rules_volume': 'pvc/rules',
                              'semgrep_ruleset': ''}, FEED_ON),
}


class _Service:
    def __init__(self, values):
        self.values = values

    def get(self, key, default=None):
        return self.values.get(key, default)

    def get_strict(self, key, default=None):
        return self.values.get(key, default)


def _task(task_id, scanner):
    return SimpleNamespace(id=task_id, scanner=scanner,
                           scope_paths=[IMAGE_TARGET] if scanner == 'Trivy Image' else [],
                           expected_report_kinds=[KINDS[scanner]])


def _job(snapshot):
    return SimpleNamespace(
        id=41, attempt=2, config_snapshot=dict(snapshot), scope_snapshot={}, k8s_namespace='scan-runner',
        deadline_at=None, scm_uri='https://gitlab.example/g/p.git', ref='main', commit_sha='a' * 40,
        scm_project_path='g/p', environment_id=3)


def cases():
    """{name: (job, tasks, settings values)} for every scanner set and data variant."""
    out = {}
    for set_name, scanners in SCANNER_SETS.items():
        for variant, (snapshot, extra) in VARIANTS.items():
            if variant == 'feed-on-mirror-login' and {'Trivy Image', 'OSV-Scanner'} & set(scanners):
                continue    # refused by assert_scanner_data_allowed (no image scan with the feed login, no OSV without
                            # its volume)
            values = dict(RUNNER_SETTINGS, **BUILD_SETTINGS)
            values.update(extra)
            values['MANUAL_SCAN_SCANNERS'] = ','.join(scanners)
            tasks = [_task(index + 1, scanner) for index, scanner in enumerate(scanners)]
            out[f'{set_name}/{variant}'] = (_job(snapshot), tasks, values)
    return out


def render(name, case):
    from services import k8s_scan_job_service as k8s
    from services import manual_scan_service as ms
    job, tasks, values = case
    settings = ms.ManualScanSettings(service=_Service(values))
    return k8s.build_job_manifest(job, tasks, callback_base_url='https://secops.example', callback_secret='cb',
                                  clone_secret='clone', namespace='scan-runner', service_account='scan-runner',
                                  settings=settings, clone_username='x-access-token', clone_ca=True,
                                  proxy_env=[{'name': 'HTTPS_PROXY', 'value': 'http://proxy.example:3128'}])


def render_all():
    return {name: render(name, case) for name, case in cases().items()}


def main(argv):
    os.environ.setdefault('SECOPS_SKIP_DOTENV', '1')
    if '--write' not in argv:
        print(__doc__)
        return 2
    manifests = render_all()
    GOLDEN_PATH.write_text(json.dumps(manifests, indent=1, sort_keys=True) + '\n', encoding='utf-8')
    print(f'{len(manifests)} manifests written to {GOLDEN_PATH.relative_to(ROOT)}')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
