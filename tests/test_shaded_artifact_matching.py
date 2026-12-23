"""Unit and integration tests for shaded and umbrella JAR advisory matching.

Verifies:
1. Known umbrella artifacts (e.g. io.netty:netty-all) match component advisories
   (e.g. io.netty:netty-codec-http2) with umbrella_match=True and
   machine_verified_package_mismatch=False (resolving finding 211188).
2. Bidirectional matching (module target vs umbrella advisory).
3. Same-group softening for unlisted artifacts in the same Maven groupId.
4. Truly different vendors/projects (finding 211345 contrast) still trigger
   machine_verified_package_mismatch=True.
5. Non-Maven ecosystems (npm, pypi) remain strict.
"""

import unittest
from unittest.mock import patch

from app import create_app
from models import db
from models.native import NativeAdvisoryIntel
from services.advisory_evidence_service import (
    collect_advisory_evidence,
    _matches_umbrella,
    _same_maven_group,
    _evaluate_package_match,
)


class TestShadedArtifactMatching(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.app = create_app()
        cls.app.config['TESTING'] = True
        cls.app_context = cls.app.app_context()
        cls.app_context.push()

    @classmethod
    def tearDownClass(cls):
        cls.app_context.pop()

    def setUp(self):
        db.create_all()
        db.session.query(NativeAdvisoryIntel).delete()
        db.session.commit()

    def tearDown(self):
        db.session.rollback()

    def test_matches_umbrella_helper(self):
        # netty-all bundles netty-codec-http2
        self.assertTrue(_matches_umbrella('maven', 'io.netty:netty-all', 'io.netty:netty-codec-http2'))
        self.assertTrue(_matches_umbrella('maven', 'io.netty:netty-all', 'io.netty:netty-handler'))
        self.assertTrue(_matches_umbrella('maven', 'io.netty:netty-all', 'io.netty:netty-buffer'))

        # Different group does not match
        self.assertFalse(_matches_umbrella('maven', 'io.netty:netty-all', 'com.google.guava:guava'))

        # Non-maven ecosystem does not match
        self.assertFalse(_matches_umbrella('npm', 'io.netty:netty-all', 'io.netty:netty-codec-http2'))

        # Same package is not umbrella of itself
        self.assertFalse(_matches_umbrella('maven', 'io.netty:netty-all', 'io.netty:netty-all'))

    def test_same_maven_group_helper(self):
        self.assertTrue(_same_maven_group('io.netty:netty-all', 'io.netty:netty-codec-http2'))
        self.assertTrue(_same_maven_group('org.apache.hadoop:hadoop-common', 'org.apache.hadoop:hadoop-hdfs'))
        self.assertFalse(_same_maven_group('io.netty:netty-all', 'com.google.guava:guava'))
        self.assertFalse(_same_maven_group('invalid-format', 'io.netty:netty-all'))

    def test_evaluate_package_match_netty_umbrella(self):
        comparable = [
            {'ecosystem': 'maven', 'name': 'io.netty:netty-codec-http2'}
        ]
        res = _evaluate_package_match('maven', 'io.netty:netty-all', comparable)

        self.assertFalse(res['package_match'])
        self.assertTrue(res['umbrella_match'])
        self.assertIsNotNone(res['umbrella_details'])
        self.assertEqual(res['umbrella_details']['umbrella_package'], 'io.netty:netty-all')
        self.assertEqual(res['umbrella_details']['matched_advisory_package'], 'io.netty:netty-codec-http2')
        self.assertEqual(res['umbrella_details']['direction'], 'target_is_umbrella')
        self.assertFalse(res['machine_verified_package_mismatch'])

    def test_evaluate_package_match_reverse_direction(self):
        comparable = [
            {'ecosystem': 'maven', 'name': 'io.netty:netty-all'}
        ]
        res = _evaluate_package_match('maven', 'io.netty:netty-codec-http2', comparable)

        self.assertFalse(res['package_match'])
        self.assertTrue(res['umbrella_match'])
        self.assertIsNotNone(res['umbrella_details'])
        self.assertEqual(res['umbrella_details']['umbrella_package'], 'io.netty:netty-all')
        self.assertEqual(res['umbrella_details']['direction'], 'advisory_is_umbrella')
        self.assertFalse(res['machine_verified_package_mismatch'])

    def test_evaluate_package_match_same_group_unlisted_softens_mismatch(self):
        comparable = [
            {'ecosystem': 'maven', 'name': 'com.custom.vendor:vendor-submodule'}
        ]
        res = _evaluate_package_match('maven', 'com.custom.vendor:vendor-other', comparable)

        self.assertFalse(res['package_match'])
        self.assertFalse(res['umbrella_match'])
        self.assertTrue(res['same_group_different_artifact'])
        # Mismatch must NOT be machine-verified
        self.assertFalse(res['machine_verified_package_mismatch'])

    def test_evaluate_package_match_truly_different_vendor(self):
        comparable = [
            {'ecosystem': 'maven', 'name': 'io.netty:netty-codec-http2'}
        ]
        res = _evaluate_package_match('maven', 'org.apache.commons:commons-lang3', comparable)

        self.assertFalse(res['package_match'])
        self.assertFalse(res['umbrella_match'])
        self.assertFalse(res['same_group_different_artifact'])
        self.assertTrue(res['machine_verified_package_mismatch'])

    def test_evaluate_package_match_npm_strictness(self):
        comparable = [
            {'ecosystem': 'npm', 'name': 'axios'}
        ]
        res = _evaluate_package_match('npm', 'lodash', comparable)

        self.assertFalse(res['package_match'])
        self.assertFalse(res['umbrella_match'])
        self.assertFalse(res['same_group_different_artifact'])
        self.assertTrue(res['machine_verified_package_mismatch'])

    def test_collect_advisory_evidence_integration_netty_cve_2023_44487(self):
        """Finding 211188 regression test:
        Package in finding: io.netty:netty-all
        Advisory in DB: GHSA-xpw8-rcwv-8f8p for io.netty:netty-codec-http2 (CVE-2023-44487)
        Expected result: umbrella_match=True, machine_verified_package_mismatch=False.
        """
        db.session.add(NativeAdvisoryIntel(
            advisory_id='GHSA-xpw8-rcwv-8f8p',
            cve='CVE-2023-44487',
            ecosystem='maven',
            package_name='io.netty:netty-codec-http2',
            first_patched_version='4.1.100.Final',
            vulnerable_version_range='< 4.1.100.Final',
            advisory_url='https://github.com/advisories/GHSA-xpw8-rcwv-8f8p',
            source='osv',
        ))
        db.session.commit()

        evidence = collect_advisory_evidence('CVE-2023-44487', 'maven', 'io.netty:netty-all')

        self.assertEqual(evidence['lookup_status'], 'found')
        self.assertEqual(evidence['source'], 'local_advisory_database')
        self.assertFalse(evidence['package_match'])
        self.assertTrue(evidence['umbrella_match'])
        self.assertFalse(evidence['machine_verified_package_mismatch'])
        self.assertIn('io.netty:netty-codec-http2', [p['name'] for p in evidence['affected_packages']])


if __name__ == '__main__':
    unittest.main()
