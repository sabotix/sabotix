"""ADV-28 part 5: NVD's CPE data naming the finding's package confirms the CVE for it (`nvd_cpe_names_package`).

Production case 243381 (class B): Dependency-Check reported CVE-2022-37620 on `html-minifier-terser` 7.2.0. The
advisories name only `html-minifier`; NVD's CPE names `terser:html-minifier-terser` up to 7.2.0. ADV-13 closed it on the
name. Plan: internal plan ADV-28.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests.adv28_support import Adv28Case

CVE = 'CVE-2022-37620'
TERSER = 'html-minifier-terser'
ENTRY = {'cpe': 'cpe:2.3:a:terser:html-minifier-terser:*:*:*:*:*:node.js:*:*', 'vendor': 'terser',
         'product': 'html-minifier-terser', 'version': '*', 'versionEndIncluding': '7.2.0', 'config': 0, 'node': 0,
         'operator': 'OR', 'negate': False, 'config_operator': None}


class NvdCpeConfirmationTestCase(Adv28Case):
    PREFIX = 'adv28n'

    def _nvd(self, matches=(ENTRY,), source='api'):
        from models.native import NativeNvdCve
        self.db.session.add(NativeNvdCve(cve=CVE, source=source, app_matches=list(matches)))
        self.db.session.commit()

    def _case(self, version='7.2.0'):
        finding = self.finding(TERSER, version, cve=CVE, ecosystem='npm')
        verdict = self.verdict(finding, [('html-minifier', '<= 4.0.0')], ecosystem='npm')
        return finding, verdict

    def _confirmation(self, finding):
        from services.cpe_package_confirmation import package_confirmation
        return package_confirmation(self.db.session, finding)

    def test_nvd_names_the_package_at_this_version(self):
        from services.cpe_package_confirmation import PACKAGE_CONFIRMED
        self._nvd()
        finding, verdict = self._case()
        self.assertEqual(self._confirmation(finding), ['nvd_cpe_names_package'])
        self.assertEqual(self.blocker(finding, verdict), PACKAGE_CONFIRMED)

    def test_outside_the_bounds_there_is_no_signal(self):
        self._nvd()
        finding, verdict = self._case(version='7.2.1')
        self.assertEqual(self._confirmation(finding), [])
        self.assertIsNone(self.blocker(finding, verdict))

    def test_no_nvd_row_no_signal(self):
        finding, verdict = self._case()
        self.assertEqual(self._confirmation(finding), [])
        self.assertIsNone(self.blocker(finding, verdict))

    def test_a_scanner_row_is_not_nvd(self):
        self._nvd(source='scanner:dependency-check')
        finding, _verdict = self._case()
        self.assertEqual(self._confirmation(finding), [])

    def test_a_negated_node_or_another_product_does_not_count(self):
        self._nvd(matches=(dict(ENTRY, negate=True), dict(ENTRY, product='html-minifier')))
        finding, _verdict = self._case()
        self.assertEqual(self._confirmation(finding), [])

    def test_a_version_that_cannot_be_compared_counts(self):
        self._nvd(matches=(dict(ENTRY, versionEndIncluding='seven'),))
        finding, _verdict = self._case()
        self.assertEqual(self._confirmation(finding), ['nvd_cpe_names_package'])

    def test_bounds(self):
        from services.cpe_package_confirmation import version_within
        self.assertTrue(version_within('npm', '7.2.0', ENTRY))
        self.assertFalse(version_within('npm', '7.2.1', ENTRY))
        self.assertTrue(version_within('maven', '2.0', {'version': '*', 'versionStartIncluding': '2.0',
                                                         'versionEndExcluding': '2.1'}))
        self.assertFalse(version_within('maven', '2.1', {'version': '*', 'versionEndExcluding': '2.1'}))
        self.assertTrue(version_within('pypi', '1.0', {'version': '1.0'}))
        self.assertFalse(version_within('pypi', '1.1', {'version': '1.0'}))

    def test_maven_reads_the_artifact_id_and_the_scanned_file(self):
        from services.cpe_package_confirmation import nvd_product_names
        finding = self.finding('spring-core', '7.0.7', jar='spring-webmvc-7.0.7.jar')
        self.assertEqual(nvd_product_names(finding, 'maven', 'org.springframework:spring-core'),
                         {'spring-core', 'spring-webmvc'})
        self.assertEqual(nvd_product_names(finding, 'npm', '@babel/traverse'), {'@babel/traverse', 'traverse'})

    def test_feed_scope_holds_the_cves_of_closures(self):
        from services import advisory_content_service as acs
        from services.nvd_cve_service import feed_scope
        finding = self.finding(TERSER, '7.2.0', cve=CVE, ecosystem='npm', false_p=True)
        self.verdict(finding, [('html-minifier', '<= 4.0.0')], ecosystem='npm', auto_action=acs.AUTO_DISMISSED)
        self.assertIn(CVE, feed_scope(self.db.session))


if __name__ == '__main__':
    unittest.main()
