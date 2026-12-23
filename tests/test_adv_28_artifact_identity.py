"""ADV-28 part 1: the scanned file's Maven identity (`services/artifact_identity.py`).

Plan: internal plan ADV-28. Production cases from the FP accuracy measurement of
2026-10-14: finding 124736 (`spring-webmvc-7.0.7.jar` reported as `spring-core`) and 78826
(`netty-codec-dns-4.1.132.Final.jar`). No database, no network.
"""
import os
import sys
import unittest
from types import SimpleNamespace

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from services.artifact_identity import artifact_identity, differing_identity, scanned_file_name


def _finding(name, version, file_path, group='org.springframework', tags=None):
    if tags is None:
        tags = ['dependency-check', 'ecosystem:maven', f'purl-namespace:{group}']
    return SimpleNamespace(component_name=name, component_version=version, file_path=file_path, tags=tags)


class ArtifactIdentityTestCase(unittest.TestCase):

    def test_another_artifact_of_the_same_group_differs(self):
        identity = artifact_identity(_finding('spring-core', '6.1.1', '/app/lib/spring-orm-6.1.1.jar'))
        self.assertEqual(identity, {
            'ecosystem': 'maven', 'package': 'org.springframework:spring-orm', 'version': '6.1.1',
            'scanner_package': 'org.springframework:spring-core', 'scanner_version': '6.1.1',
            'file': 'spring-orm-6.1.1.jar', 'differs': True, 'source': 'file_path'})

    def test_a_longer_artifact_is_not_a_prefix_match(self):
        identity = artifact_identity(_finding('netty-codec', '4.1.132.Final',
                                              '/srv/websuite/netty-codec-dns-4.1.132.Final.jar', group='io.netty'))
        self.assertEqual(identity['package'], 'io.netty:netty-codec-dns')
        self.assertTrue(identity['differs'])

    def test_the_scanners_own_jar_does_not_differ(self):
        identity = artifact_identity(_finding('spring-core', '7.0.7', '/app/lib/spring-core-7.0.7.jar'))
        self.assertFalse(identity['differs'])
        self.assertIsNone(differing_identity(_finding('spring-core', '7.0.7', '/app/lib/spring-core-7.0.7.jar')))

    def test_a_classifier_after_the_version_is_the_same_release(self):
        identity = artifact_identity(_finding(
            'netty-transport-native-epoll', '4.1.100.Final',
            'C:\\app\\netty-transport-native-epoll-4.1.100.Final-linux-x86_64.jar', group='io.netty'))
        self.assertFalse(identity['differs'])
        self.assertEqual(identity['version'], '4.1.100.Final')

    def test_another_version_of_the_same_artifact_differs(self):
        identity = artifact_identity(_finding('spring-core', '7.0.7', '/app/lib/spring-core-6.2.0.jar'))
        self.assertTrue(identity['differs'])
        self.assertEqual(identity['version'], '6.2.0')

    def test_no_identity(self):
        cases = {
            'ambiguous file name': _finding('log4j-core', '2.17.1', '/x/log4j-1.2-api-2.17.1.jar',
                                            group='org.apache.logging.log4j'),
            'no group': _finding('spring-core', '7.0.7', '/a/spring-webmvc-7.0.7.jar', tags=['ecosystem:maven']),
            'a manifest': _finding('spring-core', '7.0.7', '/app/pom.xml'),
            'no version in the name': _finding('spring-core', '7.0.7', '/app/lib/spring-webmvc.jar'),
            'npm': SimpleNamespace(component_name='left-pad', component_version='1.0.0',
                                   file_path='/app/left-pad-1.0.0.jar', tags=['ecosystem:npm']),
            'shaded': _finding('hive-jdbc-4.2.0-standalone.jar (shaded: org.apache.commons:commons-lang3', '3.12.0)',
                               '/app/hive-jdbc-4.2.0-standalone.jar'),
        }
        for label, finding in cases.items():
            with self.subTest(label):
                self.assertIsNone(artifact_identity(finding))

    def test_an_embedded_file_is_the_inner_one(self):
        self.assertEqual(scanned_file_name('/app/app.war/WEB-INF/lib/spring-orm-6.1.1.jar'), 'spring-orm-6.1.1.jar')
        self.assertEqual(scanned_file_name('app.ear: dom4j-2.1.1.jar'), 'dom4j-2.1.1.jar')
        self.assertEqual(scanned_file_name(None), '')


if __name__ == '__main__':
    unittest.main()
