"""ADV-05: safe exports, real schema validation and project authorization."""
from datetime import date
from pathlib import Path
import re
import unittest
from unittest.mock import patch
import xml.etree.ElementTree as ET

from lxml import etree

from app import create_app
from models import db, User
from models.dashboard import AuditLog
from models.native import (
    NativeAdvisoryIntel, NativeFinding, NativeFindingAdvisoryVerdict,
    NativeTest, NativeEnvironment, NativeProject, NativeProduct,
    NativeProjectMember,
)
from services.suppression_service import (
    generate_dependency_check_suppression_xml, get_pypi_mismatch_rules_for_project,
    _build_pypi_package_url_regex,
)
from tests import pg_support
from tests import sql_counter


class TestDependencyCheckSuppressionExport(unittest.TestCase):
    def setUp(self):
        pg_support.reset_schema()
        self.app = create_app()
        self.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.user = User(id='adv05-viewer', name='Viewer', email='viewer@example.com')
        self.user.role = 'developer'
        self.outsider = User(id='adv05-outsider', name='Outsider', email='outsider@example.com')
        self.outsider.role = 'developer'
        self.admin = User(id='adv05-admin', name='Admin', email='admin@example.com')
        self.admin.role = 'admin'
        portfolio = NativeProduct(name='ADV05')
        db.session.add_all([self.user, self.outsider, self.admin, portfolio])
        db.session.flush()
        self.project = NativeProject(name='service', prod_type_id=portfolio.id)
        self.other = NativeProject(name='other', prod_type_id=portfolio.id)
        db.session.add_all([self.project, self.other])
        db.session.flush()
        db.session.add(NativeProjectMember(product_id=self.project.id, user_id=self.user.id, access_level='viewer'))
        env = NativeEnvironment(name='release', product_id=self.project.id)
        other_env = NativeEnvironment(name='release', product_id=self.other.id)
        db.session.add_all([env, other_env])
        db.session.flush()
        self.scan = NativeTest(environment_id=env.id, title='Dependency Check', scan_date=date.today())
        self.other_scan = NativeTest(environment_id=other_env.id, title='Other', scan_date=date.today())
        db.session.add_all([self.scan, self.other_scan])
        db.session.commit()
        self.client = self.app.test_client()

    def tearDown(self):
        db.session.remove()
        self.ctx.pop()

    def _candidate(self, name='litellm-proxy-extras', cve='CVE-2024-9999',
                   verdict='mismatch', ecosystem='pypi', scan=None, seed_advisory=True):
        finding = NativeFinding(test_id=(scan or self.scan).id, title='probe',
                                component_name=name, component_version='1.0.0', cve=cve,
                                severity='High', active=True, date=date.today(),
                                file_path='requirements.txt')
        db.session.add(finding)
        db.session.flush()
        snapshot = NativeFindingAdvisoryVerdict(
            finding_id=finding.id, ecosystem=ecosystem, package_name=name, cve=cve,
            verdict=verdict, advisory_ids=['GHSA-aaaa-bbbb-cccc'],
            advisory_packages=[{'ecosystem': 'PyPI', 'name': 'litellm'}])
        db.session.add(snapshot)
        if seed_advisory and not db.session.query(NativeAdvisoryIntel).filter_by(cve=cve).first():
            db.session.add(NativeAdvisoryIntel(advisory_id='GHSA-aaaa-bbbb-cccc',
                                               cve=cve, ecosystem='pypi', package_name='litellm'))
        db.session.commit()
        return finding, snapshot

    def _xml(self):
        return generate_dependency_check_suppression_xml(self.project.id, session=db.session)

    def _get(self, user, project=None, alias='project'):
        with patch('flask_login.utils._get_user', return_value=user):
            return self.client.get(f'/{alias}/{project or self.project.id}/suppression.xml')

    def _assert_schema(self, xml):
        path = Path(__file__).parent / 'fixtures/dependency_check/dependency-suppression.1.3.xsd'
        schema = etree.XMLSchema(etree.parse(str(path)))
        schema.assertValid(etree.fromstring(xml.encode()))

    def test_project_scope_deduplication_and_negative_verdicts(self):
        a, _ = self._candidate()
        b, _ = self._candidate(name='LiteLLM__Proxy.Extras')
        self._candidate(name='another-wrapper', verdict='match')
        self._candidate(name='undecided-wrapper', verdict='undecided')
        self._candidate(name='missing-wrapper', verdict='no_local_advisory')
        self._candidate(name='maven-wrapper', ecosystem='maven')
        self._candidate(name='other-project-only', scan=self.other_scan)
        rules = get_pypi_mismatch_rules_for_project(self.project.id)
        self.assertEqual(len(rules), 1)
        self.assertEqual(rules[0]['finding_ids'], [a.id, b.id])
        self.assertEqual(rules[0]['package_name'], 'litellm-proxy-extras')
        self.assertEqual(rules[0]['advisory_packages'], ['litellm'])

    def test_schema_notes_and_exact_cve(self):
        self._candidate()
        xml, rules, packages, cves = self._xml()
        self._assert_schema(xml)
        self.assertEqual((rules, packages, cves), (1, 1, 1))
        self.assertIn('GHSA-aaaa-bbbb-cccc', xml)
        self.assertIn('Generated', xml)
        self.assertIn('UTC', xml)
        self.assertNotIn("{'ecosystem'", xml)
        root = ET.fromstring(xml)
        self.assertEqual(root.find('.//{*}cve').text, 'CVE-2024-9999')
        self.assertIsNone(root.find('.//{*}vulnerabilityName'))

    def test_empty_export_is_schema_valid(self):
        xml, *counts = self._xml()
        self._assert_schema(xml)
        self.assertEqual(counts, [0, 0, 0])

    def test_xml_metadata_cannot_inject_rules_or_invalid_controls(self):
        self._candidate()
        advisory = db.session.query(NativeAdvisoryIntel).one()
        advisory.advisory_id = 'GHSA-x]]><suppress>&\x01'
        db.session.commit()
        xml, *_ = self._xml()
        self._assert_schema(xml)
        root = ET.fromstring(xml)
        self.assertEqual(len(root), 1)
        self.assertIn('GHSA-x]]><suppress>&', root.find('.//{*}notes').text)

    def test_purl_matches_normalized_names_but_not_parent_or_siblings(self):
        for name in ('LiteLLM_Proxy.Extras', 'litellm--proxy-extras'):
            pattern = re.compile(_build_pypi_package_url_regex(name))
            for purl in ('pkg:pypi/litellm-proxy-extras@1.0',
                         'pkg:pypi/LITELLM__PROXY.EXTRAS@2.0?x=y#src'):
                self.assertIsNotNone(pattern.fullmatch(purl))
            for purl in ('pkg:pypi/litellm@1.0', 'pkg:pypi/litellm-enterprise@1.0',
                         'pkg:pypi/litellm-proxy-extras-more@1.0',
                         'pkg:npm/litellm-proxy-extras@1.0', 'pkg:pypi/litellm-proxy-extras@'):
                self.assertIsNone(pattern.fullmatch(purl))

    def test_changed_identity_or_cve_is_not_exported(self):
        finding, _ = self._candidate()
        finding.component_name = 'litellm'
        db.session.commit()
        self.assertEqual(self._xml()[1], 0)
        finding.component_name = 'litellm-proxy-extras'
        finding.cve = 'CVE-2025-9999'
        db.session.commit()
        self.assertEqual(self._xml()[1], 0)

    def test_changed_ecosystem_is_not_exported(self):
        finding, _ = self._candidate()
        finding.tags = ['ecosystem:npm']
        db.session.commit()
        self.assertEqual(self._xml()[1], 0)

    def test_removed_or_corrected_advisory_vetoes_stale_mismatch(self):
        self._candidate()
        advisory = db.session.query(NativeAdvisoryIntel).one()
        advisory.package_name = 'litellm_proxy_extras'
        db.session.commit()
        self.assertEqual(self._xml()[1], 0)
        db.session.delete(advisory)
        db.session.commit()
        self.assertEqual(self._xml()[1], 0)

    def test_no_current_advisory_is_not_exported(self):
        self._candidate(seed_advisory=False)
        self.assertEqual(self._xml()[1], 0)

    def test_conflicting_verdict_or_human_disagreement_vetoes_the_pair(self):
        self._candidate()
        _, second = self._candidate()
        second.human_action = 'disagree'
        db.session.commit()
        self.assertEqual(self._xml()[1], 0)
        second.human_action = None
        second.verdict = 'match'
        db.session.commit()
        self.assertEqual(self._xml()[1], 0)

    def test_malformed_snapshot_is_not_exported(self):
        _, verdict = self._candidate()
        for value in ([], ['litellm'], {'name': 'litellm'}, [{'ecosystem': 'pypi', 'name': 'litellm-proxy-extras'}]):
            verdict.advisory_packages = value
            db.session.commit()
            self.assertEqual(self._xml()[1], 0)

    def test_non_cve_or_invalid_package_is_not_exported(self):
        self._candidate(cve='GHSA-aaaa-bbbb-cccc')
        self._candidate(name='bad<package')
        self.assertEqual(self._xml()[1], 0)

    def test_active_only_uses_robust_filter_and_default_keeps_triaged_rules(self):
        finding, _ = self._candidate()
        finding.false_p = True
        db.session.commit()
        self.assertEqual(len(get_pypi_mismatch_rules_for_project(self.project.id, active_only=True)), 0)
        self.assertEqual(self._xml()[1], 1)

    def test_export_does_not_commit_or_fetch_remote_evidence(self):
        finding, _ = self._candidate()
        finding.title = 'pending caller change'
        with patch('requests.sessions.Session.request', side_effect=AssertionError('network forbidden')):
            self.assertEqual(self._xml()[1], 1)
        db.session.rollback()
        self.assertEqual(finding.title, 'probe')

    def test_queries_do_not_grow_per_finding(self):
        project_id = self.project.id

        def count(expected_rules):
            with sql_counter.statements(db.engine) as statements:
                self.assertEqual(len(get_pypi_mismatch_rules_for_project(project_id)), expected_rules)
            return len(statements)

        for index in range(8):
            self._candidate(name=f'wrapper-{index}')
        eight = count(8)
        for index in range(8, 16):
            self._candidate(name=f'wrapper-{index}')
        # The same number of statements for 8 and for 16 findings; at most 5 in all (ADV-14 added two constant
        # ones: the scans' environments and the derived findings there).
        self.assertEqual(count(16), eight)
        self.assertLessEqual(eight, 5)

    def test_route_auth_attachment_audit_and_no_state_mutation(self):
        finding, _ = self._candidate()
        response = self._get(self.user)
        self.assertEqual(response.status_code, 200)
        self._assert_schema(response.get_data(as_text=True))
        self.assertEqual(response.mimetype, 'application/xml')
        self.assertIn('attachment;', response.headers['Content-Disposition'])
        self.assertEqual(response.headers['Cache-Control'], 'private, no-store')
        audit = db.session.query(AuditLog).filter_by(action='export_suppression').one()
        self.assertEqual(audit.user_id, self.user.id)
        self.assertEqual(audit.target_id, str(self.project.id))
        db.session.refresh(finding)
        self.assertTrue(finding.active)
        self.assertFalse(finding.false_p)

    def test_anonymous_user_receives_no_export(self):
        self._candidate()
        for alias in ('project', 'products'):
            response = self.client.get(f'/{alias}/{self.project.id}/suppression.xml')
            self.assertEqual(response.status_code, 302)
            self.assertNotIn('GHSA-aaaa', response.get_data(as_text=True))
        self.assertEqual(db.session.query(AuditLog).filter_by(action='export_suppression').count(), 0)

    def test_baseline_viewer_policy_is_preserved_and_export_is_project_scoped(self):
        # Existing application policy grants baseline viewer to authenticated
        # users even without membership; export follows the project page.
        self._candidate(name='other-project-wrapper', scan=self.other_scan)
        response = self._get(self.outsider)
        self.assertEqual(response.status_code, 200)
        self.assertNotIn('other-project-wrapper', response.get_data(as_text=True))

    def test_missing_or_excluded_project_is_not_downloaded(self):
        self.assertEqual(self._get(self.admin, project=999999).status_code, 404)
        settings = self.app.config['SETTINGS_SERVICE']
        with patch.object(settings, 'get_list', side_effect=lambda key, default=None: ['ADV05'] if key == 'EXCLUDED_TYPES' else default):
            self.assertEqual(self._get(self.admin).status_code, 404)

    def test_same_scan_real_risk_is_named_and_not_suppressed(self):
        source, _ = self._candidate()
        counterpart, _ = self._candidate(name='litellm', verdict='match')
        self._candidate(name='litellm', verdict='match', scan=self.other_scan)
        rule = get_pypi_mismatch_rules_for_project(self.project.id)[0]
        self.assertEqual(rule['named_package_finding_ids'], [counterpart.id])
        self.assertEqual(rule['findings_without_named_package'], [])
        self.assertEqual(rule['finding_ids'], [source.id])
