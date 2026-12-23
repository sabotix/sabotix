"""MAL-01: a known malicious package version in a project, opened as a Critical, urgent finding.

Plan: internal plan MAL-01. NOT RUN by the implementer (organizer brief 2026-10-22:
the owner runs the train's tests); written to be run with `vm_pytest.sh --guard-lite <wt> <label>
tests/test_mal_01_malicious_packages.py -q -n 2`.

- the component inventory: Dependency-Check, CycloneDX and Trivy (`Packages`) hand every listed package over, an empty
  or partial list is no list, the import keeps it per test (migration 243);
- matching: PyPI PEP 503, npm scope, Maven `group:artifact`, "all versions", exact versions, range edges, never across
  ecosystems, an unreadable version is no match;
- the finding: its stream, fields, Critical and urgent; every automatic close and acceptance refuses it;
- the lifecycle: mitigated when the package leaves the scans, out of scope when the record is withdrawn (bounded),
  reopened when it comes back, a person's false positive never undone;
- one notification per project and run, each finding claimed once;
- the switch (off by default: nothing opens), the RETRO kind (preview, apply, undo), the chain step and Job Health.
"""
import io
import json
import os
import sys
import unittest
from datetime import date, datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from sqlalchemy import text

from tests import pg_support

KEY = 'MALICIOUS_PACKAGE_FINDINGS_ENABLED'


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


# -- pure parts (no rows) ---------------------------------------------------------------------------------------------

class ComponentKeyTest(unittest.TestCase):

    def test_pypi_is_pep_503_without_extras(self):
        from services.scan_component_service import component_key
        self.assertEqual(component_key('pypi', 'Foo_Bar.baz'), 'foo-bar-baz')
        self.assertEqual(component_key('PyPI', 'foo--bar__baz'), 'foo-bar-baz')
        self.assertEqual(component_key('pip', 'requests[socks]'), 'requests')

    def test_npm_keeps_the_scope(self):
        from services.scan_component_service import component_key
        self.assertEqual(component_key('npm', 'core', '@babel'), '@babel/core')
        self.assertEqual(component_key('npm', 'core', 'babel'), '@babel/core')
        self.assertEqual(component_key('npm', '@Babel/Core'), '@babel/core')
        self.assertEqual(component_key('npm', 'left-pad'), 'left-pad')
        # The scope is part of the name: `@evil/lodash` is not `lodash`.
        self.assertNotEqual(component_key('npm', 'lodash', '@evil'), component_key('npm', 'lodash'))

    def test_maven_go_and_packagist_join_the_namespace(self):
        from services.scan_component_service import component_key
        self.assertEqual(component_key('maven', 'log4j-core', 'org.apache.logging.log4j'),
                         'org.apache.logging.log4j:log4j-core')
        self.assertEqual(component_key('go', 'crypto', 'golang.org/x'), 'golang.org/x/crypto')
        self.assertEqual(component_key('packagist', 'pkg', 'vendor'), 'vendor/pkg')

    def test_rows_keep_os_packages_and_leave_out_incomplete_entries(self):
        # INV-06: an OS package is an inventory row (under its distribution's key); an entry with no ecosystem,
        # no version or an ecosystem no inventory carries is still left out.
        from services.scan_component_service import rows_from
        rows = rows_from([('npm', '@scope', 'pkg', '1.0.0'), ('npm', '', '@scope/pkg', '1.0.0'),
                          ('debian:12', '', 'libc6', '2.36'), ('', '', 'x', '1'), ('npm', '', 'y', ''),
                          ('pypi', '', 'A_b', '1.0'), ('unknown-registry', '', 'z', '1')])
        self.assertEqual([(r['ecosystem'], r['package'], r['version']) for r in rows],
                         [('npm', '@scope/pkg', '1.0.0'), ('debian:12', 'libc6', '2.36'), ('pypi', 'a-b', '1.0')])


class VersionMatchTest(unittest.TestCase):

    def setUp(self):
        from services.malicious_package_service import record_affects, version_affected
        self.affected = version_affected
        self.record = record_affects

    def test_no_range_and_no_fix_is_every_version(self):
        self.assertIs(self.affected('npm', '0.0.1', None, None), True)
        self.assertIs(self.affected('pypi', '99.0', '', None), True)

    def test_exact_versions(self):
        self.assertIs(self.affected('npm', '1.0.0', '== 1.0.0', None), True)
        self.assertIs(self.affected('npm', '1.0.1', '== 1.0.0', None), False)
        # PEP 440: 1.0 and 1.0.0 are the same release.
        self.assertIs(self.affected('pypi', '1.0', '== 1.0.0', None), True)

    def test_range_edges(self):
        rng = '>= 1.0.0, < 1.2.0'
        self.assertIs(self.affected('npm', '1.0.0', rng, None), True)
        self.assertIs(self.affected('npm', '1.1.9', rng, None), True)
        self.assertIs(self.affected('npm', '1.2.0', rng, None), False)
        self.assertIs(self.affected('npm', '0.9.9', rng, None), False)
        self.assertIs(self.affected('npm', '1.0.0', '<= 1.0.0', None), True)
        self.assertIs(self.affected('npm', '1.0.0', None, '1.0.1'), True)
        self.assertIs(self.affected('npm', '1.0.1', None, '1.0.1'), False)

    def test_an_unreadable_version_is_never_a_match(self):
        self.assertIsNone(self.affected('npm', 'not a version', '== 1.0.0', None))
        self.assertIsNone(self.affected('npm', '', None, None))
        rows = [{'vulnerable_version_range': '== 1.0.0', 'first_patched_version': None}]
        self.assertIsNone(self.record('npm', 'garbage!', rows))

    def test_one_affecting_row_is_enough(self):
        rows = [{'vulnerable_version_range': '== 1.0.0', 'first_patched_version': None},
                {'vulnerable_version_range': '== 1.0.3', 'first_patched_version': None}]
        self.assertIs(self.record('npm', '1.0.3', rows), True)
        self.assertIs(self.record('npm', '1.0.2', rows), False)

    def test_uid_round_trip(self):
        from services.malicious_package_service import make_uid, parse_uid
        uid = make_uid('MAL-2024-1', 'npm', '@scope/evil', '1.0.0')
        self.assertEqual(parse_uid(uid), ('MAL-2024-1', 'npm', '@scope/evil', '1.0.0'))
        self.assertIsNone(parse_uid('derived:advisory|CVE-1|npm|x|1'))


class UrgentGuardTest(unittest.TestCase):
    """The shared blockers every automatic close and acceptance asks refuse a malicious package finding whatever its
    stored risk level says, and every recompute keeps it urgent."""

    def test_kev_or_urgent_blocker_refuses_it(self):
        from services.threat_intel_service import BLOCK_URGENT, kev_or_urgent_blocker
        for kind in ('malicious_package', 'malicious_package_withdrawn'):
            finding = {'derived_kind': kind, 'risk_level': 'low', 'cve': None}
            self.assertEqual(kev_or_urgent_blocker(finding), BLOCK_URGENT)

    def test_auto_action_blocker_refuses_it(self):
        from services.threat_intel_service import BLOCK_URGENT, auto_action_blocker
        finding = SimpleNamespace(derived_kind='malicious_package', risk_level='low', cve=None, resolved_cve=None,
                                  advisory_id='MAL-2024-1', intel_scored_at=_now(), epss_score=None, kev_listed=False)
        intel = SimpleNamespace(lookup_failed=False, kev=False, has_intel_row=False, intel_updated_at=None)
        self.assertEqual(auto_action_blocker(finding, intel=intel), BLOCK_URGENT)

    def test_priority_forces_urgent(self):
        from services.priority_service import DEFAULT_RISK_THRESHOLDS, compute_risk_level, forces_urgent
        self.assertTrue(forces_urgent({'derived_kind': 'malicious_package'}))
        self.assertFalse(forces_urgent({'derived_kind': 'advisory_relocation'}))
        self.assertFalse(forces_urgent(None))
        engine = SimpleNamespace(risk_thresholds=DEFAULT_RISK_THRESHOLDS)
        self.assertEqual(compute_risk_level(0, engine, kev_listed=forces_urgent({'derived_kind': 'malicious_package'})),
                         'urgent')


class ParserInventoryTest(unittest.TestCase):

    def _bytes(self, data):
        return io.BytesIO(json.dumps(data).encode())

    def test_dependency_check_lists_every_dependency(self):
        from services.parsers.owasp_dep_check import DependencyCheckParser
        report = {'reportSchema': '1.1', 'scanInfo': {}, 'projectInfo': {'name': 'p'}, 'dependencies': [
            {'fileName': 'evil', 'filePath': '/app/package-lock.json?evil',
             'packages': [{'id': 'pkg:npm/%40scope/evil@1.0.0'}]},
            {'fileName': 'foo', 'filePath': '/app/requirements.txt',
             'packages': [{'id': 'pkg:pypi/Foo_Bar@2.0'}],
             'vulnerabilities': [{'name': 'CVE-2024-0001', 'severity': 'HIGH', 'description': 'x'}]},
        ]}
        result = DependencyCheckParser().parse_report(self._bytes(report), 'dc.json')
        self.assertEqual(len(result.findings), 1)
        self.assertEqual(set(result.components), {('npm', '@scope', 'evil', '1.0.0'), ('pypi', '', 'Foo_Bar', '2.0')})

    def test_a_report_that_lists_nothing_keeps_no_inventory(self):
        from services.parsers.owasp_dep_check import DependencyCheckParser
        report = {'reportSchema': '1.1', 'scanInfo': {}, 'projectInfo': {'name': 'p'}, 'dependencies': [
            {'fileName': 'app.jar', 'filePath': '/app.jar'}]}
        self.assertIsNone(DependencyCheckParser().parse_report(self._bytes(report), 'dc.json').components)

    def test_trivy_packages_and_a_target_without_them(self):
        from services.parsers.trivy import TrivyParser
        listed = {'SchemaVersion': 2, 'ArtifactName': '.', 'ArtifactType': 'filesystem', 'Results': [
            {'Target': 'package-lock.json', 'Class': 'lang-pkgs', 'Type': 'npm', 'Packages': [
                {'Name': '@scope/evil', 'Version': '1.0.0', 'Identifier': {'PURL': 'pkg:npm/%40scope/evil@1.0.0'}},
                {'Name': 'left-pad', 'Version': '1.3.0'}]}]}
        parser = TrivyParser()
        parser.parse(self._bytes(listed), 'trivy.json')
        self.assertEqual(set(parser.listed_components()),
                         {('npm', '@scope', 'evil', '1.0.0'), ('npm', '', 'left-pad', '1.3.0')})
        partial = {'SchemaVersion': 2, 'ArtifactName': '.', 'ArtifactType': 'filesystem', 'Results': [
            listed['Results'][0], {'Target': 'requirements.txt', 'Class': 'lang-pkgs', 'Type': 'pip'}]}
        parser = TrivyParser()
        parser.parse(self._bytes(partial), 'trivy.json')
        self.assertIsNone(parser.listed_components(), 'a language target without Packages: the list would be partial')

    def test_cyclonedx_sbom_without_vulnerabilities_is_an_inventory(self):
        from services.parsers.cyclonedx import CycloneDXParser
        bom = {'bomFormat': 'CycloneDX', 'specVersion': '1.5', 'components': [
            {'type': 'library', 'name': 'evil', 'version': '1.0.0', 'purl': 'pkg:npm/%40scope/evil@1.0.0'},
            {'type': 'library', 'name': 'libc6', 'version': '2.36', 'purl': 'pkg:deb/debian/libc6@2.36'}]}
        result = CycloneDXParser().parse_report(self._bytes(bom), 'bom.json')
        self.assertEqual(result.findings, [])
        # INV-06 part 1: the OS package is kept too, under its distribution (no release in the purl: the family alone).
        self.assertEqual(result.components, (('npm', '@scope', 'evil', '1.0.0'), ('debian', '', 'libc6', '2.36')))


# -- with rows ----------------------------------------------------------------------------------------------------------

class _Base(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        os.environ['DISABLE_SCHEDULER'] = '1'
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)
        with cls.app.app_context():
            from services.migration_service import run_migrations
            run_migrations(cls.app)
            from models import db, User
            from models.native import NativeEnvironment, NativeProduct, NativeProject, NativeScanTool, NativeTest
            for uid, role in (('m01_admin', 'admin'), ('m01_sec', 'sec_admin'), ('m01_person', 'admin')):
                user = User(id=uid, name=uid, email=f'{uid}@test.com')
                user.role = role
                db.session.add(user)
            portfolio = NativeProduct(name='M01Portfolio')
            db.session.add(portfolio)
            db.session.flush()
            project = NativeProject(name='m01-shop', prod_type_id=portfolio.id)
            other = NativeProject(name='m01-other', prod_type_id=portfolio.id)
            db.session.add_all([project, other])
            db.session.flush()
            env = NativeEnvironment(name='Main', product_id=project.id)
            env2 = NativeEnvironment(name='Main', product_id=other.id)
            db.session.add_all([env, env2])
            tool = NativeScanTool.query.filter_by(name='Dependency Check Scan').first() or \
                NativeScanTool(name='Dependency Check Scan')
            db.session.add(tool)
            db.session.flush()
            cls.env_id, cls.env2_id, cls.project_id, cls.tool_id = env.id, env2.id, project.id, tool.id
            db.session.commit()
            db.session.remove()

    def setUp(self):
        from models import db, User
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db
        with db.engine.begin() as conn:
            for table in ('retro_run_item', 'retro_run', 'n_finding_lifecycle_event', 'n_note',
                          'n_false_positive_finding', 'n_finding', 'n_scan_component', 'n_advisory_intel', 'n_vuln_intel_ingest_log'):
                conn.execute(text(f'DELETE FROM {table}'))
            conn.execute(text("DELETE FROM n_test WHERE title IS NULL OR title <> 'keep'"))
            conn.execute(text("DELETE FROM system_setting WHERE key = :k"), {'k': KEY})
            conn.execute(text("DELETE FROM scheduled_job_claim WHERE job_name LIKE 'mal_notice:%' "
                              "OR job_name = 'malicious_package_sweep'"))
            conn.execute(text("DELETE FROM scheduled_job_run WHERE job_name LIKE '%malicious%'"))
        self.settings = self.app.config['SETTINGS_SERVICE']
        self.admin = db.session.get(User, 'm01_admin')
        self.person = db.session.get(User, 'm01_person')
        from services import malicious_package_service as mal
        self.mal = mal
        self._fresh_ingest()

    def tearDown(self):
        self.db.session.rollback()
        self.db.session.remove()
        self.ctx.pop()

    # -- fixtures -----------------------------------------------------------------------------------------------------

    def _switch(self, on):
        self.settings.set(KEY, 'true' if on else 'false')

    def _fresh_ingest(self, age=timedelta(0)):
        from models.native import NativeVulnIntelIngestLog
        self.db.session.add(NativeVulnIntelIngestLog(source='advisory', mode='auto', record_count=1,
                                                     created_at=_now() - age))
        self.db.session.commit()

    def _scan(self, components, env=None, scan_date=None, title='dc'):
        """A test of the Dependency-Check stream holding `components` [(ecosystem, namespace, name, version)]."""
        from models.native import NativeTest
        from services.scan_component_service import store_scan_components
        test = NativeTest(environment_id=env or self.env_id, scan_tool_id=self.tool_id, title=title,
                          scan_date=scan_date or date.today())
        self.db.session.add(test)
        self.db.session.flush()
        store_scan_components(self.db.session, test.id, 1, components)
        self.db.session.commit()
        return test

    def _record(self, advisory_id, ecosystem, package, ranges=(None,), summary='Steals credentials',
                url='https://github.com/ossf/malicious-packages/blob/main/x.json'):
        from models.native import NativeAdvisoryIntel
        for rng in ranges:
            self.db.session.add(NativeAdvisoryIntel(advisory_id=advisory_id, cve='', ecosystem=ecosystem,
                                                    package_name=package, vulnerable_version_range=rng,
                                                    summary=summary, advisory_url=url, source='osv'))
        self.db.session.commit()

    def _findings(self):
        from models.native import NativeFinding
        self.db.session.expire_all()
        return (self.db.session.query(NativeFinding).filter(NativeFinding.derived_kind.in_(self.mal.KINDS))
                .order_by(NativeFinding.id).all())

    def _open(self, finding):
        from models.native import NativeFinding
        from services.findings_service import FindingsService
        return self.db.session.query(NativeFinding.id).filter(
            NativeFinding.id == finding.id, FindingsService._robust_active_filter()).first() is not None


class MatchingTest(_Base):

    def test_pypi_names_compare_by_pep_503(self):
        self._scan([('pypi', '', 'Evil_Pkg', '1.0')])
        self._record('MAL-2024-0001', 'pypi', 'evil-pkg')
        targets = self.mal.evaluate(self.db.session)
        self.assertEqual([t['advisory_id'] for t in targets.values()], ['MAL-2024-0001'])

    def test_npm_scope_is_part_of_the_name(self):
        self._scan([('npm', '@acme', 'utils', '2.0.0'), ('npm', '', 'utils', '2.0.0')])
        self._record('MAL-2024-0002', 'npm', '@evil/utils')
        self._record('MAL-2024-0003', 'npm', '@acme/utils')
        targets = self.mal.evaluate(self.db.session)
        self.assertEqual(sorted(t['advisory_id'] for t in targets.values()), ['MAL-2024-0003'])

    def test_never_across_ecosystems(self):
        self._scan([('pypi', '', 'requests-toolbelt', '1.0.0')])
        self._record('MAL-2024-0004', 'npm', 'requests-toolbelt')
        self.assertEqual(self.mal.evaluate(self.db.session), {})

    def test_listed_versions_only(self):
        self._scan([('npm', '', 'ua-parser-js', '0.7.29'), ('npm', '', 'ua-parser-js', '0.7.30')], title='a')
        self._record('MAL-2021-0005', 'npm', 'ua-parser-js', ranges=('== 0.7.29', '== 0.8.0', '== 1.0.0'))
        targets = self.mal.evaluate(self.db.session)
        self.assertEqual([t['version'] for t in targets.values()], ['0.7.29'])

    def test_only_the_newest_list_of_a_stream_counts(self):
        self._scan([('npm', '', 'evil', '1.0.0')], scan_date=date.today() - timedelta(days=3))
        self._scan([('npm', '', 'good', '1.0.0')])
        self._record('MAL-2024-0006', 'npm', 'evil')
        self.assertEqual(self.mal.evaluate(self.db.session), {})

    def test_target_carries_the_record_id_exactly_as_stored(self):
        self._scan([('npm', '', 'evil', '1.0.0')])
        self._record('MAL-2024-0007', 'npm', 'evil')
        target = next(iter(self.mal.evaluate(self.db.session).values()))
        self.assertEqual(target['advisory_id'], 'MAL-2024-0007')
        self.assertIn('https://osv.dev/vulnerability/MAL-2024-0007', target['urls'])


class FindingTest(_Base):

    def test_nothing_opens_while_the_switch_is_off(self):
        self._scan([('npm', '', 'evil', '1.0.0')])
        self._record('MAL-2024-0010', 'npm', 'evil')
        result = self.mal.create_findings(self.db.session, settings=self.settings)
        self.assertEqual((result['enabled'], result['created']), (False, 0))
        self.assertEqual(self._findings(), [])

    def test_the_finding_and_its_fields(self):
        self._switch(True)
        self._scan([('npm', '@scope', 'evil', '1.0.0')])
        self._record('MAL-2024-0011', 'npm', '@scope/evil', url='javascript:alert(1)')
        result = self.mal.create_findings(self.db.session, settings=self.settings)
        self.assertEqual(result['created'], 1)
        finding = self._findings()[0]
        self.assertEqual(finding.title, 'Malicious package: @scope/evil 1.0.0 (MAL-2024-0011)')
        self.assertEqual((finding.severity, finding.risk_level, finding.advisory_id, finding.cve),
                         ('Critical', 'urgent', 'MAL-2024-0011', None))
        self.assertEqual(finding.derived_kind, 'malicious_package')
        self.assertIn('malicious-package', finding.tags)
        self.assertIn('derived', finding.tags)
        self.assertIn('Steals credentials', finding.description)
        self.assertIn('rotate', finding.mitigation.lower())
        self.assertNotIn('javascript:', finding.refs or '')
        self.assertEqual(finding.test.title, 'Malicious packages')
        self.assertTrue(self._open(finding))
        # A second run opens nothing new: the uid is one row.
        self.assertEqual(self.mal.create_findings(self.db.session, settings=self.settings)['created'], 0)

    def test_the_stream_names_are_reserved_for_uploads(self):
        from services.derived_finding_service import reserved_stream_refusal
        self.assertIsNotNone(reserved_stream_refusal('Malicious package check', None))
        self.assertIsNotNone(reserved_stream_refusal(None, '  malicious   packages '))
        self.assertIsNone(reserved_stream_refusal('Dependency Check Scan', 'main'))


class AutoCloseGuardTest(_Base):
    """ADV-13, ADV-29, CPE-EXTRAS-02, No-Fix and the automatic risk acceptance rules all refuse the finding."""

    def setUp(self):
        super().setUp()
        self._switch(True)
        self._scan([('pypi', '', 'evil', '1.0')])
        self._record('MAL-2024-0020', 'pypi', 'evil')
        self.mal.create_findings(self.db.session, settings=self.settings)
        self.finding = self._findings()[0]
        # Even with a stored level a recompute could have lowered: the kind decides.
        self.finding.risk_level = 'low'
        self.db.session.commit()

    def test_no_fix_refuses_it(self):
        from services.no_fix_auto_ra_service import is_no_fix_eligible
        eligible, _reason, _detail = is_no_fix_eligible(self.finding, session=self.db.session)
        self.assertFalse(eligible)

    def test_adv13_refuses_it(self):
        from services import advisory_content_service as acs
        # Every check before KEV/urgent passes: an absent content result on a checked verdict, fresh data, nobody acted.
        verdict = SimpleNamespace(content_result=acs.ABSENT, verdict=sorted(acs.CHECKED_VERDICTS)[0], auto_action=None,
                                  human_action=None, advisory_data_as_of=_now())
        with patch.object(acs, 'untracked_advisory_risk', return_value=False), \
                patch.object(acs, 'file_is_advisory_package', return_value=False):
            self.assertEqual(acs.dismissal_blocker(self.db.session, self.finding, verdict), 'urgent')

    def test_adv29_refuses_it(self):
        from services import cross_ecosystem_fp_service as rule
        with patch.object(rule, '_verdict_row', return_value=SimpleNamespace(named_package_status=None)):
            self.assertEqual(rule.blocker_refusal(self.db.session, self.finding), rule.REASON_KEV_OR_URGENT)

    def test_cpe_extras_02_refuses_it(self):
        from services import pip_extras_fp_service as rule
        self.assertEqual(rule.blocker_refusal(self.db.session, self.finding, None), rule.REASON_KEV_OR_URGENT)

    def test_auto_risk_acceptance_refuses_it(self):
        from services.threat_intel_service import auto_action_blocker
        self.assertEqual(auto_action_blocker(self.finding, session=self.db.session), 'urgent')

    def test_a_recompute_keeps_it_urgent(self):
        from models.native import NativeProject
        from services.priority_service import recompute_finding_priority
        recompute_finding_priority(self.finding, self.db.session.get(NativeProject, self.project_id),
                                   self.db.session)
        self.assertEqual(self.finding.risk_level, 'urgent')


class LifecycleTest(_Base):

    def setUp(self):
        super().setUp()
        self._switch(True)
        self.first = self._scan([('npm', '', 'evil', '1.0.0'), ('npm', '', 'react', '18.0.0')],
                                scan_date=date.today() - timedelta(days=1))
        self._record('MAL-2024-0030', 'npm', 'evil')
        self.mal.create_findings(self.db.session, settings=self.settings)
        self.finding = self._findings()[0]

    def test_mitigated_when_the_package_leaves_the_scans(self):
        self._scan([('npm', '', 'react', '18.0.0')])
        stats = self.mal.lifecycle_pass(self.db.session)
        self.assertEqual(stats['mitigated'], 1)
        finding = self._findings()[0]
        self.assertFalse(self._open(finding))
        self.assertIsNotNone(finding.mitigated)

    def test_kept_when_the_environment_has_no_list_left(self):
        self.db.session.execute(text('DELETE FROM n_scan_component'))
        self.db.session.commit()
        stats = self.mal.lifecycle_pass(self.db.session)
        self.assertEqual((stats['mitigated'], stats['kept']), (0, 1))

    def test_reopened_when_the_package_comes_back(self):
        self._scan([('npm', '', 'react', '18.0.0')])
        self.mal.lifecycle_pass(self.db.session)
        self._scan([('npm', '', 'evil', '1.0.0')], scan_date=date.today() + timedelta(days=1))
        stats = self.mal.lifecycle_pass(self.db.session)
        self.assertEqual(stats['reopened'], 1)
        self.assertEqual(stats['reopened_ids'], [self.finding.id])
        finding = self._findings()[0]
        self.assertTrue(self._open(finding))
        self.assertEqual(finding.risk_level, 'urgent')
        self.assertEqual(len(self._findings()), 1, 'the same row, never a second one')

    def test_out_of_scope_when_the_record_is_withdrawn(self):
        self._record('MAL-2024-0099', 'npm', 'other-evil')      # the ecosystem still holds records
        self.db.session.execute(text("DELETE FROM n_advisory_intel WHERE advisory_id = 'MAL-2024-0030'"))
        self.db.session.commit()
        stats = self.mal.lifecycle_pass(self.db.session)
        self.assertEqual(stats['withdrawn'], 1)
        self.assertTrue(self._findings()[0].out_of_scope)

    def test_a_missing_record_is_not_withdrawn_on_stale_data(self):
        self._record('MAL-2024-0099', 'npm', 'other-evil')
        self.db.session.execute(text("DELETE FROM n_advisory_intel WHERE advisory_id = 'MAL-2024-0030'"))
        self.db.session.execute(text('DELETE FROM n_vuln_intel_ingest_log'))
        self.db.session.commit()
        self._fresh_ingest(age=timedelta(days=30))
        self.assertEqual(self.mal.lifecycle_pass(self.db.session)['withdrawn'], 0)
        self.assertTrue(self._open(self._findings()[0]))

    def test_a_missing_record_is_not_withdrawn_when_the_ecosystem_is_empty(self):
        self.db.session.execute(text("DELETE FROM n_advisory_intel"))
        self.db.session.commit()
        self.assertEqual(self.mal.lifecycle_pass(self.db.session)['withdrawn'], 0)

    def test_mass_withdrawal_closes_nothing(self):
        with patch.object(self.mal, 'WITHDRAWN_CLOSE_MAX', 0):
            self._record('MAL-2024-0099', 'npm', 'other-evil')
            self.db.session.execute(text("DELETE FROM n_advisory_intel WHERE advisory_id = 'MAL-2024-0030'"))
            self.db.session.commit()
            stats = self.mal.lifecycle_pass(self.db.session)
        self.assertEqual((stats['withdrawn'], stats['withdrawn_held']), (0, 1))
        self.assertTrue(self._open(self._findings()[0]))

    def test_a_persons_false_positive_is_never_undone(self):
        from services.finding_state_service import transition_finding_status
        from utils.audit import human_actor
        ok, _error = transition_finding_status(self.db.session, self.finding.id, 'false_p', True,
                                               actor=human_actor(self.person), actor_email=self.person.email,
                                               reason='Our own fork, checked by hand.')
        self.assertTrue(ok)
        self.assertEqual(self.mal.lifecycle_pass(self.db.session)['reopened'], 0)
        self.assertEqual(self.mal.create_findings(self.db.session, settings=self.settings)['created'], 0)
        finding = self._findings()[0]
        self.assertTrue(finding.false_p)
        self.assertFalse(self._open(finding))


class NotificationTest(_Base):

    def setUp(self):
        super().setUp()
        self._switch(True)
        self._scan([('npm', '', 'evil', '1.0.0'), ('npm', '', 'evil2', '2.0.0')])
        self._scan([('npm', '', 'evil', '1.0.0')], env=self.env2_id)
        self._record('MAL-2024-0040', 'npm', 'evil')
        self._record('MAL-2024-0041', 'npm', 'evil2')

    def test_one_message_per_project_and_each_finding_once(self):
        with patch('services.email_service.send_malicious_package_alert', return_value=True) as send:
            result = self.mal.run_pass(self.db.session, settings=self.settings)
        self.assertEqual(result['created']['created'], 3)
        self.assertEqual(send.call_count, 2, 'one e-mail per project')
        per_project = {call.args[2]: call.args[3] for call in send.call_args_list}
        self.assertEqual(len(per_project[self.project_id]), 2)
        recipients = {p['email'] for call in send.call_args_list for p in call.args[0]}
        self.assertIn('m01_sec@test.com', recipients)
        with patch('services.email_service.send_malicious_package_alert', return_value=True) as again:
            self.assertEqual(self.mal.notify(self.db.session, [f.id for f in self._findings()])['findings'], 0)
        again.assert_not_called()

    def test_a_failed_send_does_not_raise(self):
        with patch('services.email_service.send_malicious_package_alert', side_effect=RuntimeError('smtp')):
            result = self.mal.run_pass(self.db.session, settings=self.settings)
        self.assertEqual(result['notified']['failed'], 2)

    def test_the_chat_message_is_fixed_text(self):
        from services.chat_notification_service import malicious_package_message
        with self.app.test_request_context('/'):
            title, message = malicious_package_message('m01-shop', [
                {'package': 'evil', 'version': '1.0.0', 'ecosystem': 'npm', 'advisory_id': 'MAL-2024-0040',
                 'environment': 'Main'}])
        self.assertIn('m01-shop', title)
        self.assertIn('MAL-2024-0040', message)


class SwitchAndRetroTest(_Base):

    def test_the_switch_is_registered_off_admin_only_and_confirmed(self):
        from services import setting_registry as registry
        spec = registry.spec_for(KEY)
        self.assertEqual((spec.default, spec.edit_role, spec.confirm, spec.group),
                         (False, 'admin', True, registry.ADVISORY_CONTENT_PAGE))
        self.assertTrue(spec.warning)

    def test_the_confirmation_names_the_numbers(self):
        self._scan([('npm', '', 'evil', '1.0.0')])
        self._record('MAL-2024-0050', 'npm', 'evil')
        with self.app.test_request_context('/'):
            self.assertIn('1', self.mal.switch_confirmation('true'))
            self.assertIn('0', self.mal.switch_confirmation('false'))

    def test_preview_apply_and_undo(self):
        from models.retro import RetroRun
        from services import retro_service
        self._scan([('npm', '', 'evil', '1.0.0'), ('pypi', '', 'evil-py', '0.1')])
        self._record('MAL-2024-0051', 'npm', 'evil')
        self._record('MAL-2024-0052', 'pypi', 'evil_py')
        with self.app.test_request_context('/'):
            run = retro_service.preview('malicious_packages', self.admin)
        self.assertEqual(run.eligible_count, 2)
        self.assertEqual(self._findings(), [], 'a preview writes no finding')
        with self.app.test_request_context('/'):
            with self.assertRaises(retro_service.RetroRefused):
                retro_service.start_apply(run.id, self.admin, 2)      # the switch is off: preview only
        self._switch(True)
        with self.app.test_request_context('/'):
            run = retro_service.preview('malicious_packages', self.admin)
            retro_service.start_apply(run.id, self.admin, run.eligible_count)
        with patch('services.email_service.send_malicious_package_alert', return_value=True):
            retro_service.execute_apply(self.app, run.id)
        self.db.session.expire_all()
        self.assertEqual(self.db.session.get(RetroRun, run.id).applied_count, 2)
        self.assertEqual(len([f for f in self._findings() if f.derived_kind == 'malicious_package']), 2)
        with self.app.test_request_context('/'):
            retro_service.start_undo(run.id, self.admin)
        retro_service.execute_undo(self.app, run.id)
        findings = self._findings()
        self.assertEqual({f.derived_kind for f in findings}, {'malicious_package_withdrawn'})
        self.assertTrue(all(f.out_of_scope for f in findings))
        # A withdrawn uid is never opened again.
        self.assertEqual(self.mal.create_findings(self.db.session, settings=self.settings)['created'], 0)


class ChainAndJobHealthTest(_Base):

    def test_the_step_runs_in_the_chain_after_the_advisory_step(self):
        from services import intel_chain_service as chain
        from services import schedule
        steps = chain.INTEL_CHAIN_STEPS
        self.assertLess(steps.index('advisory_intel_fetch'), steps.index('malicious_package_sweep'))
        self.assertIn('malicious_package_sweep', schedule.TIMETABLE['intel_chain_job'].runs)
        with patch('services.malicious_package_service.run_sweep') as sweep:
            chain.run_malicious_package_sweep(self.app)
        sweep.assert_called_once_with(self.app)

    def test_job_health_knows_the_job(self):
        from services import job_health_service as health
        self.assertIn('malicious_package_sweep', health.KNOWN_DAILY_JOBS)
        self.assertIn('malicious_package_sweep', health.CONDITIONAL_JOBS)

    def test_an_idle_night_takes_no_claim(self):
        from models.dashboard import ScheduledJobClaim
        self.mal.run_sweep(self.app)
        self.assertIsNone(self.db.session.get(ScheduledJobClaim, 'malicious_package_sweep'))

    def test_the_sweep_claims_its_day_and_records_a_run(self):
        from models.dashboard import ScheduledJobClaim
        self._switch(True)
        self._scan([('npm', '', 'evil', '1.0.0')])
        self._record('MAL-2024-0060', 'npm', 'evil')
        with patch('services.email_service.send_malicious_package_alert', return_value=True):
            first = self.mal.run_sweep(self.app)
            second = self.mal.run_sweep(self.app)
        self.assertEqual(first['created']['created'], 1)
        self.assertIsNone(second, 'the day is claimed')
        self.db.session.expire_all()
        self.assertIsNotNone(self.db.session.get(ScheduledJobClaim, 'malicious_package_sweep'))

    def test_the_import_check_starts_no_thread_when_idle(self):
        with patch('threading.Thread') as thread:
            self.mal.trigger_import_check(self.app, self.env_id)
        thread.assert_not_called()


if __name__ == '__main__':
    unittest.main()
