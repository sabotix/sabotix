"""ADV-28-F1: the Dependency-Check parser names a collapsed jar after the jar.

Plan: internal plan ADV-28 (user decisions K1 a, K2 a, K3 a, 2026-10-16). Dependency-Check
writes the Package URL of the first artifact it matched in a group and version on every jar of it (production,
2026-10-14: `spring-webmvc-7.0.7.jar` as `spring-core`, `netty-codec-dns-4.1.132.Final.jar` as `netty-transport`).

What these tests hold:

* the scanned jar's artifact id beats the purl's when they differ (compared whole, never by prefix); the purl still
  gives the group; the version is the purl's when the jar's is the same release, else the jar's;
* an ambiguous file name, a shaded name and a file that is not a Maven archive keep the purl's identity;
* JSON and XML give the same result;
* a reimport finds the stored row by its uid, writes the new name and refreshes the hash, without a new finding, a
  closure or a new SLA deadline; a false positive stays one; a later path change finds the row by the new hash.
"""
import io
import json
import logging
import os
import sys
import unittest
from datetime import date, timedelta
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests import pg_support

SCAN_TYPE = 'Dependency Check Scan'
FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'fixtures', 'parsers', SCAN_TYPE)

#: fileName -> (component_name, component_version, ecosystem, purl_namespace) the fixture must give.
EXPECTED = {
    'spring-orm-6.1.1.jar': ('spring-orm', '6.1.1', 'maven', 'org.springframework'),
    'netty-codec-dns-4.1.132.Final.jar': ('netty-codec-dns', '4.1.132.Final', 'maven', 'io.netty'),
    'netty-transport-native-epoll-4.1.100.Final-linux-x86_64.jar':
        ('netty-transport-native-epoll', '4.1.100.Final', 'maven', 'io.netty'),
    'spring-context-6.1.2.jar': ('spring-context', '6.1.2', 'maven', 'org.springframework'),
    'log4j-1.2-api-2.17.1.jar': ('log4j-core', '2.17.1', 'maven', 'org.apache.logging.log4j'),
    'hbase-shaded-netty-4.1.7.jar (shaded: io.netty:netty-all:4.1.100.Final)':
        ('netty-all', '4.1.100.Final', 'maven', 'io.netty'),
    'app.ear: spring-webmvc-6.1.1.jar': ('spring-webmvc', '6.1.1', 'maven', 'org.springframework'),
    'requirements.txt': ('django', '4.2.0', 'pypi', ''),
}


def _parse_fixture(name):
    from services.parsers.owasp_dep_check import DependencyCheckParser
    with open(os.path.join(FIXTURES, name), 'rb') as fh:
        return DependencyCheckParser().parse(fh, name)


def _identities(findings):
    # Keyed by the scanned file name. The title named it until DC-TITLE-01 (it names the component now), so the name
    # is looked up from the finding's file path in the fixture; the XML fixture has the same names and paths.
    with open(os.path.join(FIXTURES, 'collapsed-names.json'), encoding='utf-8') as fh:
        names = {dep['filePath']: dep['fileName'] for dep in json.load(fh)['dependencies']}
    return {names[pf.file_path]: (pf.component_name, pf.component_version, pf.ecosystem, pf.purl_namespace)
            for pf in findings}


def _dep(file_name, file_path, purl, cve='CVE-2024-22262', severity='HIGH'):
    return {'fileName': file_name, 'filePath': file_path, 'packages': [{'id': purl}],
            'vulnerabilities': [{'source': 'NVD', 'name': cve, 'severity': severity, 'description': f'about {cve}'}]}


def _report(*deps):
    return io.BytesIO(json.dumps({'reportSchema': '1.1', 'dependencies': list(deps)}).encode())


class ParserTestCase(unittest.TestCase):
    """The rule in the parser; no database."""

    def test_the_fixture_gives_the_jar_names(self):
        self.assertEqual(_identities(_parse_fixture('collapsed-names.json')), EXPECTED)

    def test_xml_gives_what_json_gives(self):
        self.assertEqual(_identities(_parse_fixture('collapsed-names.xml')), EXPECTED)

    def test_uid_title_and_tags_do_not_move(self):
        pf = next(pf for pf in _parse_fixture('collapsed-names.json') if pf.component_name == 'spring-orm')
        self.assertEqual(pf.unique_id_from_tool, '/srv/app/lib/spring-orm-6.1.1.jar|CVE-2024-22262')
        # DC-TITLE-01 moved the title on purpose (it names the component now, not the file); it is no identity.
        self.assertEqual(pf.title, 'spring-orm 6.1.1 - CVE-2024-22262')
        self.assertIn('purl-namespace:org.springframework', pf.tags)

    def test_the_count_is_logged(self):
        with self.assertLogs('services.parsers.owasp_dep_check', level=logging.INFO) as logs:
            _parse_fixture('collapsed-names.json')
        self.assertTrue(any('4 dependency name(s)' in line for line in logs.output), logs.output)

    def test_a_jar_with_the_scanners_name_keeps_the_purl_identity(self):
        from services.parsers.owasp_dep_check import DependencyCheckParser
        pf, = DependencyCheckParser().parse(_report(_dep(
            'Spring-Core-6.1.1.jar', '/lib/Spring-Core-6.1.1.jar', 'pkg:maven/org.springframework/spring-core@6.1.1')),
            'dc.json')
        self.assertEqual((pf.component_name, pf.component_version), ('spring-core', '6.1.1'))

    def test_the_identity_names_the_jar_for_ossindex_claims(self):
        """`_ossindex_claims` compares a reference's component with the finding's own package: a claim about
        spring-core is not one about the spring-orm jar any more."""
        from services.parsers.owasp_dep_check import _ossindex_claims
        reference = {'source': 'OSSINDEX',
                     'url': 'https://ossindex.sonatype.org/component/pkg:maven/org.springframework/spring-core@6.1.1'
                            '?component-type=maven&component-name=org.springframework%2Fspring-core'}
        claim, others = _ossindex_claims([reference], ('maven', 'org.springframework', 'spring-core'))
        self.assertEqual(claim, {'type': 'maven', 'name': 'org.springframework/spring-core'})
        claim, others = _ossindex_claims([reference], ('maven', 'org.springframework', 'spring-orm'))
        self.assertIsNone(claim)
        self.assertEqual(others, [{'type': 'maven', 'name': 'org.springframework/spring-core'}])

    def test_the_shared_rule(self):
        from services.parsers.base import same_release, scanned_artifact, scanned_file_name
        self.assertEqual(scanned_file_name('app.ear: web.war: x-1.0.jar'), 'x-1.0.jar')
        self.assertEqual(scanned_file_name('C:\\lib\\x-1.0.jar'), 'x-1.0.jar')
        self.assertEqual(scanned_file_name('x.jar (shaded: g:a:1)'), 'x.jar (shaded: g:a:1)')
        self.assertTrue(same_release('4.1.100.Final-linux-x86_64', '4.1.100.Final'))
        self.assertFalse(same_release('4.1.1000', '4.1.100'))
        self.assertFalse(same_release('1.0', ''))
        self.assertEqual(scanned_artifact('spring-orm-6.1.1.jar', 'spring-core', '6.1.1'), ('spring-orm', '6.1.1'))
        self.assertIsNone(scanned_artifact('spring-core-6.2.0.jar', 'spring-core', '6.1.1'),
                          'another version of the same artifact is not renamed (K1 a)')
        self.assertIsNone(scanned_artifact('foo-3d-renderer.jar', 'foo', '1.0'))
        self.assertIsNone(scanned_artifact('pom.xml', 'foo', '1.0'))


@patch("services.notification_service.NotificationService.schedule_scan_notification")
@patch("services.ai_review_service.trigger_batch_ai_review")
class ImportTestCase(unittest.TestCase):
    """The real import path against PostgreSQL."""

    ORM = ('spring-orm-6.1.1.jar', '/srv/app/lib/spring-orm-6.1.1.jar',
           'pkg:maven/org.springframework/spring-core@6.1.1')

    def setUp(self):
        os.environ["DISABLE_SCHEDULER"] = "1"
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(self.app)
        from models import db as _db
        from models.native import NativeProject, SLAProjectConfig
        self.db = _db
        self.project = NativeProject(name='f1-project', dedup_enabled=True)
        self.db.session.add(self.project)
        self.db.session.flush()
        for severity, days in {'Critical': 3, 'High': 7, 'Medium': 15, 'Low': 30, 'Info': 90}.items():
            self.db.session.add(SLAProjectConfig(product_id=self.project.id, severity=severity, days=days,
                                                 enabled=True))
        self.db.session.commit()
        self.build = 0

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _import(self, *deps):
        from services.import_service import ImportService
        self.build += 1
        svc = ImportService(self.db.session)
        common = dict(product_name='f1-project', project_name='web', environment_name='dev', scan_type=SCAN_TYPE,
                      service='web', branch_tag='main', test_title='OWASP Dependency Check',
                      build_id=str(self.build))
        if self.build > 1:
            result = svc.reimport_scan(file_obj=_report(*deps), filename='dc.json', close_old_findings=True,
                                       **common)
        else:
            result = svc.import_scan(file_obj=_report(*deps), filename='dc.json', **common)
        self.db.session.commit()
        return result

    def _findings(self):
        from models.native import NativeFinding
        return self.db.session.query(NativeFinding).order_by(NativeFinding.id).all()

    def _hash(self, file_name, file_path, purl, component_name=None):
        """The hash the parser's reading gives, or the one it gave before F1 (`component_name` = the purl's)."""
        from services.dedup_service import DedupService
        from services.parsers.owasp_dep_check import DependencyCheckParser
        pf, = DependencyCheckParser().parse(_report(_dep(file_name, file_path, purl)), 'dc.json')
        if component_name:
            pf.component_name = component_name
        return DedupService(self.db.session).compute_hash(pf, SCAN_TYPE)

    def _age_into_pre_f1_row(self, finding, *, days_old=3):
        """The row an import before F1 stored: the purl's name, a hash built from it, an older date and deadline."""
        finding.component_name = 'spring-core'
        finding.hash_code = self._hash(*self.ORM, component_name='spring-core')
        finding.date = date.today() - timedelta(days=days_old)
        finding.sla_start_date = finding.date
        finding.sla_expiration_date = finding.date + timedelta(days=7)
        self.db.session.commit()
        return (finding.id, finding.date, finding.sla_start_date, finding.sla_expiration_date)

    def test_a_reimport_renames_the_row_in_place_and_refreshes_its_hash(self, _ai, _notif):
        from models.native import NativeFindingObservation
        self._import(_dep(*self.ORM))
        row, = self._findings()
        before = self._age_into_pre_f1_row(row)
        self.assertNotEqual(row.hash_code, self._hash(*self.ORM))

        self._import(_dep(*self.ORM))

        row, = self._findings()
        self.assertEqual((row.id, row.date, row.sla_start_date, row.sla_expiration_date), before)
        self.assertEqual((row.component_name, row.component_version), ('spring-orm', '6.1.1'))
        self.assertEqual(row.hash_code, self._hash(*self.ORM))
        self.assertTrue(row.active)
        self.assertIsNone(row.mitigated)
        last = (self.db.session.query(NativeFindingObservation)
                .filter_by(finding_id=row.id).order_by(NativeFindingObservation.id.desc()).first())
        self.assertEqual(last.outcome, 'seen_updated')

    def test_a_later_path_change_finds_the_row_by_its_new_hash(self, _ai, _notif):
        self._import(_dep(*self.ORM))
        row, = self._findings()
        self._age_into_pre_f1_row(row)
        self._import(_dep(*self.ORM))
        row_id = self._findings()[0].id

        moved = ('spring-orm-6.1.1.jar', '/srv/app-v2/WEB-INF/lib/spring-orm-6.1.1.jar', self.ORM[2])
        self._import(_dep(*moved))

        findings = self._findings()
        self.assertEqual([f.id for f in findings], [row_id], 'no duplicate, no closure')
        self.assertTrue(findings[0].active)
        self.assertEqual(findings[0].file_path, moved[1])

    def test_a_false_positive_stays_one_and_takes_the_name(self, _ai, _notif):
        self._import(_dep(*self.ORM))
        row, = self._findings()
        self._age_into_pre_f1_row(row)
        row.false_p, row.active = True, False
        self.db.session.commit()

        self._import(_dep(*self.ORM))

        row, = self._findings()
        self.assertTrue(row.false_p)
        self.assertFalse(row.active)
        self.assertEqual(row.component_name, 'spring-orm')
        self.assertEqual(row.hash_code, self._hash(*self.ORM))

    def test_two_jars_the_scanner_collapsed_are_two_identities(self, _ai, _notif):
        core = ('spring-core-6.1.1.jar', '/srv/app/lib/spring-core-6.1.1.jar', self.ORM[2])
        self._import(_dep(*core), _dep(*self.ORM))
        names = {f.component_name: f.hash_code for f in self._findings()}
        self.assertEqual(set(names), {'spring-core', 'spring-orm'})
        self.assertNotEqual(names['spring-core'], names['spring-orm'])

    def test_a_row_whose_name_did_not_change_keeps_its_hash(self, _ai, _notif):
        """The refresh is the rename's: a uid match with an unchanged reading leaves a stored hash alone (K3 a)."""
        core = ('spring-core-6.1.1.jar', '/srv/app/lib/spring-core-6.1.1.jar', self.ORM[2])
        self._import(_dep(*core))
        row, = self._findings()
        row.hash_code = 'stored-by-another-rule'
        self.db.session.commit()

        self._import(_dep(*core))

        row, = self._findings()
        self.assertEqual(row.hash_code, 'stored-by-another-rule')


if __name__ == "__main__":
    unittest.main()
