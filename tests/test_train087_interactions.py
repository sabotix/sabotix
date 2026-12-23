"""Review of the 0.8.7 train: one failing test per real finding (see ../SUMMARY.md). Each test fails on review/train087
at 96e5104 and states what it expects once the finding is fixed. No application file is changed by this review.

Run from the repository root:
    poetry run python -m pytest cloud/review-train087/tests -q -p no:cacheprovider
"""
import os
from types import SimpleNamespace
from unittest.mock import patch



# -- F1: SET-04 key guard does not know the RPT-03 signing reader -----------------------------------------------------

def test_f1_scan_report_signing_stored_many_is_acknowledged_in_the_set_04_guard():
    """`scan_report_signing._stored_many` looks keys up through a variable (RPT-03). The SET-04 scan cannot name
    them, so the function must be in `setting_key_policy.DYNAMIC_READERS` with a reason (the signing keys themselves
    are in `OWN_EDITOR`). Fix: add the entry; the guard test then passes on the merged tree."""
    from tests import settings_key_scan as scan
    from services import setting_key_policy as policy

    analysis = scan.scan_repo()
    unnamed = [(u.path, u.function) for u in analysis.unresolved if (u.path, u.function) not in policy.DYNAMIC_READERS]
    assert not [u for u in unnamed if u[0] == 'services/scan_report_signing.py'], unnamed


# -- F2: the INT-09 feed-mode test stub does not satisfy ADV-15-F1's offsite fence ------------------------------------

def test_f2_a_customer_registry_target_is_still_asked_in_feed_mode_with_a_complete_target():
    """tests/test_int_09_no_fix_feed_mode.py builds `class Target` without `base_url`; since ADV-15-F1 `_offsite` reads
    `target.base_url`, so the INT-09 test dies with AttributeError. The code is right (a real `RegistryTarget` has the
    attribute); the stub is stale. This test shows the fix: a stub with `base_url`, and `check_host` patched because
    `nexus.example` does not resolve."""
    from services.advisory_content_service import http_exists

    class Target:
        base_url = 'https://nexus.example/'
        headers, auth, verify_tls, timeout = {}, None, True, 5
        verify = True  # REG-CA-01: `RegistryTarget.verify` (CA bundle path or True) is what the probe passes on

    with patch('services.integrations.netcheck.check_host', return_value=SimpleNamespace(ok=True)), \
            patch('requests.head') as head:
        head.return_value.status_code = 200
        assert http_exists('https://nexus.example/g/a/1/a-1.zip', target=Target()) is True


def test_f2_the_existing_int_09_stub_has_no_base_url():
    """The finding itself: the stub the INT-09 test uses lacks the attribute the fence reads. Fails until
    tests/test_int_09_no_fix_feed_mode.py gets the attribute (then `base_url` is on its Target)."""
    import inspect
    import tests.test_int_09_no_fix_feed_mode as module
    source = inspect.getsource(module)
    assert 'base_url' in source.split('def test_http_exists_makes_no_public_request_in_feed_mode')[1].split('def test_')[0]


# -- F3: manual scan feed_mode reads the switch leniently -------------------------------------------------------------

def test_f3_manual_scan_feed_mode_reads_as_on_when_the_settings_database_cannot_be_read():
    """`ManualScanSettings.feed_mode` promises "unreadable settings read as on", but it calls `feed_enabled` without
    `strict=True`, and the real `SettingsService.get` turns a database error into "not set". The installation's feed
    switch lives in `system_setting`, so a failed read gives feed_mode False and the Job is built for public hosts
    (INT-09 review F2 says this exact decision must be strict). The existing unit test only passes because its stub
    raises from `get`, which the real service never does. Fix: `feed_enabled(self._svc, strict=True)` (the
    `except Exception` then applies)."""
    import services.manual_scan_service as ms
    from services.settings_service import SettingsService

    class Broken:
        @staticmethod
        def get(key):
            raise RuntimeError('database unavailable')

    cleaned = {k: v for k, v in os.environ.items() if not k.startswith('INTEL_FEED_')}
    with patch.dict(os.environ, cleaned, clear=True), \
            patch('flask.has_app_context', return_value=True), \
            patch('services.settings_service.SystemSetting') as setting, \
            patch('services.settings_service.db'):
        setting.query = Broken
        assert ms.ManualScanSettings(service=SettingsService()).feed_mode is True
