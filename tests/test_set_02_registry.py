"""SET-02: the setting registry itself (group A, No-Fix): types, bounds, defaults, and the readers' defaults."""
import os
import sys
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from services import setting_registry as registry
from services.setting_registry import SettingValueError, parse

ROOT = Path(__file__).resolve().parent.parent
GROUP_A = {'NO_FIX_EVIDENCE_MAX_AGE_DAYS', 'NO_FIX_RECHECK_INTERVAL_DAYS', 'NO_FIX_TARGET_BRANCH_POLICY',
           'NO_FIX_TRUST_LOCAL_ADVISORY_RANGES', 'NO_FIX_LEGACY_REVALIDATION_ENABLED', 'NO_FIX_BACKOFF_CAP_DAYS',
           'NO_FIX_CATCHUP_PAGE_SIZE', 'NO_FIX_INELIGIBLE_RETRY_DAYS', 'NO_FIX_ROUTE_REQUEUE_LIMIT',
           'NO_FIX_UNKNOWN_RETRY_DAYS'}
# NOFIX-BOUNDS-01 removed NO_FIX_INELIGIBLE_RETRY_LIMIT, NO_FIX_RECHECK_ROW_LIMIT and NO_FIX_UNKNOWN_RETRY_LIMIT.


class RegistryTestCase(unittest.TestCase):

    def test_group_a_is_registered_whole(self):
        # The section is the plan's 13 keys and the master switch the Threat Intel form used to save on its own
        # (SET-01 classed it `ui`, already on a page, so it was never in the plan's table).
        self.assertEqual({s.key for s in registry.specs_in(registry.NO_FIX_PAGE)}, GROUP_A | {'NO_FIX_AUTO_RA_ENABLED'})

    def test_registry_keys_are_not_on_the_old_settings_page(self):
        from routes.config import SETTINGS_KEY_CATEGORY
        self.assertEqual(set(registry.SETTINGS) & set(SETTINGS_KEY_CATEGORY), set())

    def test_every_default_passes_its_own_validation(self):
        for spec in registry.SETTINGS.values():
            with self.subTest(spec.key):
                self.assertEqual(parse(spec, registry.stored(spec, spec.default)), spec.default)

    def test_an_empty_url_is_accepted_only_where_the_default_is_empty(self):
        """INT-03 part 2: the intel feed address has no default until INT-05 names it; empty means "not configured".
        An address with an official default is never emptied: Reset restores it."""
        urls = [spec for spec in registry.SETTINGS.values() if spec.type == 'url']
        self.assertIn('INTEL_FEED_URL', {spec.key for spec in urls})
        for spec in urls:
            with self.subTest(spec.key):
                if spec.default == '':
                    self.assertEqual(parse(spec, ''), '')
                else:
                    with self.assertRaises(SettingValueError):
                        parse(spec, '')

    def test_secrets_are_the_write_only_type(self):
        """A key the audit shows as *** is one the page never prints: `secret` is a type, not a flag on another type
        (INT-03 part 2; the template writes every other type's value into the page)."""
        secrets = {spec.key for spec in registry.SETTINGS.values() if spec.secret}
        self.assertEqual(secrets, {spec.key for spec in registry.SETTINGS.values() if spec.type == 'secret'})
        self.assertEqual(secrets, {'INTEL_FEED_LICENCE_KEY', 'NVD_API_KEY', 'SCAN_REPORT_TSA_PASSWORD'})  # RPT-03
        self.assertEqual(registry.SECRET_KEYS, frozenset(secrets))

    def test_confirmed_flags_are_the_plans_five_and_admin_only(self):
        trust = registry.spec_for('NO_FIX_TRUST_LOCAL_ADVISORY_RANGES')
        self.assertTrue(trust.confirm and trust.warning)
        self.assertEqual(trust.edit_role, 'admin')
        five = {'NO_FIX_TRUST_LOCAL_ADVISORY_RANGES', 'SCAN_STREAM_AUTO_CLOSE_ENABLED',
                'IMPORT_REQUIRE_RUN_ORDERING_FOR_CLOSE', 'AI_REVIEW_LOG_PROMPTS',
                'ADV_CONTENT_AUTO_DISMISS_ENABLED',      # the Advisory tab's automatic false positives (2026-09-30)
                'NO_FIX_AUTO_RA_ENABLED',                # the No-Fix master switch, moved in from Threat Intel's form
                'OS_KERNEL_HEADER_AUTO_FP_ENABLED',      # ADV-25: marks findings false positive automatically
                'ADV_CROSS_ECOSYSTEM_AUTO_FP_ENABLED',   # ADV-29: marks findings false positive automatically
                'CPE_EXTRAS_AUTO_FP_ENABLED',            # CPE-EXTRAS-02: marks findings false positive automatically
                'MALICIOUS_PACKAGE_FINDINGS_ENABLED',    # MAL-01: opens Critical findings and sends incident mail
                'INVENTORY_MATCH_FINDINGS_ENABLED',      # SBOM-01: opens findings from the kept component lists
                'INVENTORY_MATCH_AUTO_CLOSE_UNCONFIRMED',  # SBOM-01: closes Inventory Watch findings automatically
                'ADV_DERIVED_FINDINGS_ENABLED',          # ADV-14: opens findings automatically
                'NVD_CVE_CONTENT_SYNC_ENABLED',          # CVP-11: downloads and stores NVD's records (confirm + warning)
                'INTEGRATION_WEBHOOKS_ENABLED',          # INTG-09 part D: opens an inbound path (K32)
                'ISSUE_RULES_ENABLED',                   # INTG-12 part A: opens issues without a click (K6 a)
                'SCAN_REPORT_FILE_RETENTION_DAYS',       # RPT-02 part 3: removes report files (K6 a)
                'SCAN_REPORT_KEEP_LATEST',               # RPT-02: a lower floor lets the nightly run remove files
                'MANUAL_SCAN_SEMGREP_REGISTRY_ENABLED',  # PROD-02-F2-4: accepts the Semgrep Rules License (F24 a)
                'SELF_SERVICE_TOKENS_ENABLED'}           # TOK-SELF-01: people outside the security team make tokens
        confirmed = [s for s in registry.SETTINGS.values() if s.confirm]
        self.assertLessEqual({s.key for s in confirmed}, five)
        self.assertEqual({s.edit_role for s in confirmed}, {'admin'})
        self.assertTrue(all(s.warning for s in confirmed))

    def test_int_bounds(self):
        spec = registry.spec_for('NO_FIX_RECHECK_INTERVAL_DAYS')
        self.assertEqual(parse(spec, ' 7 '), 7)
        for bad in ('0', '91', '1.5', 'x', ''):
            with self.subTest(bad), self.assertRaises(SettingValueError):
                parse(spec, bad)

    def test_enum_and_bool(self):
        policy = registry.spec_for('NO_FIX_TARGET_BRANCH_POLICY')
        self.assertEqual(parse(policy, 'manual'), 'manual')
        with self.assertRaises(SettingValueError):
            parse(policy, 'Manual')
        flag = registry.spec_for('NO_FIX_LEGACY_REVALIDATION_ENABLED')
        self.assertIs(parse(flag, 'true'), True)
        self.assertIs(parse(flag, 'OFF'), False)
        with self.assertRaises(SettingValueError):
            parse(flag, 'maybe')

    def test_the_branch_policies_are_the_ones_the_classifier_accepts(self):
        source = (ROOT / 'services/no_fix_outcome.py').read_text()
        self.assertIn("if branch_policy not in ('advisory_scoped', 'same_release_line', 'manual'):", source)
        self.assertEqual(registry.spec_for('NO_FIX_TARGET_BRANCH_POLICY').choices,
                         ('advisory_scoped', 'same_release_line', 'manual'))

    def test_readers_take_their_defaults_from_the_registry(self):
        from services import no_fix_auto_ra_service as nf
        for key, value in nf._NO_FIX_SETTING_DEFAULTS.items():
            with self.subTest(key):
                self.assertEqual(value, registry.default_of(key))
        self.assertEqual((nf._CATCHUP_FINDING_LIMIT, nf._UNKNOWN_RETRY_DAYS),
                         tuple(registry.default_of(k) for k in ('NO_FIX_CATCHUP_PAGE_SIZE', 'NO_FIX_UNKNOWN_RETRY_DAYS')))
        # No literal default is left beside a registered key's reader.
        for path in ('services/no_fix_auto_ra_service.py', 'app.py'):
            text = (ROOT / path).read_text()
            for literal in ("'NO_FIX_TARGET_BRANCH_POLICY', 'advisory_scoped'",
                            "'NO_FIX_LEGACY_REVALIDATION_ENABLED'), False",
                            "'NO_FIX_BACKOFF_CAP_DAYS': 30"):
                self.assertNotIn(literal, text, path)

    def test_may_edit(self):
        trust, age = (registry.spec_for(k) for k in ('NO_FIX_TRUST_LOCAL_ADVISORY_RANGES',
                                                      'NO_FIX_EVIDENCE_MAX_AGE_DAYS'))
        self.assertTrue(registry.may_edit(age, 'sec_admin'))
        self.assertFalse(registry.may_edit(trust, 'sec_admin'))
        self.assertTrue(registry.may_edit(trust, 'admin'))
        self.assertFalse(registry.may_edit(age, 'developer'))

    def test_group_tokens(self):
        self.assertEqual(registry.group_from('threat-intel|No-Fix'), ('threat-intel', 'No-Fix'))
        self.assertIsNone(registry.group_from('threat-intel|Nope'))
        self.assertIsNone(registry.group_from(None))


if __name__ == '__main__':
    unittest.main()
