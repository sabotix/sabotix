"""Fortify severity, parts 1 and 2: the Fortify Priority Order evidence, how the import keeps it, and where it is shown.

Plan: internal plan. The parser keeps the priority's inputs in
`scanner_evidence['fortify']` (no migration). Dependency-Check's evidence helpers must not run their own branches on it;
the finding page and the findings JSON export read it back through `fortify_priority_detail`.
"""
import os
import re
import unittest
from datetime import date
from types import SimpleNamespace
from unittest.mock import patch

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests import pg_support
from tests import sql_counter
from services.fortify_filter_service import fortify_priority_detail

IID = '6291C6A33303ED270C269917AA8A1005'

PRIORITY = {'fortify': {'v': 1, 'source': 'priority_order', 'priority': 'High', 'impact': 4.0, 'accuracy': 1.0,
                        'confidence': 5.0, 'probability': 3.0, 'likelihood': 0.6, 'instance_severity': 4.0,
                        'instance_severity_rating': 'Critical'}}
FALLBACK = {'fortify': {'v': 1, 'source': 'instance_severity_fallback', 'priority': None, 'impact': None,
                        'accuracy': None, 'confidence': 5.0, 'probability': None, 'likelihood': None,
                        'instance_severity': 4.0, 'instance_severity_rating': 'Critical',
                        'missing': ['impact', 'accuracy', 'probability']}}
#: Dependency-Check's merge adds these to whatever it merges.
DC_KEYS = {'dependency_cpes', 'purls', 'matched', 'repo_hints', 'matched_known', 'v'}


class DetailReaderTestCase(unittest.TestCase):

    def test_numbers_and_text(self):
        self.assertEqual(fortify_priority_detail('Fortify Scan', PRIORITY), {
            'source': 'priority_order', 'priority': 'High', 'instance_severity_rating': 'Critical',
            'impact': 4.0, 'accuracy': 1.0, 'confidence': 5.0, 'probability': 3.0, 'likelihood': 0.6,
            'instance_severity': 4.0, 'missing': []})
        shown = fortify_priority_detail('Fortify Scan', PRIORITY, formatted=True)
        self.assertEqual((shown['impact'], shown['likelihood'], shown['accuracy']), ('4.0', '0.6', '1.0'))
        fallback = fortify_priority_detail('Fortify', FALLBACK)
        self.assertEqual((fallback['source'], fallback['priority'], fallback['missing']),
                         ('instance_severity_fallback', None, ['impact', 'accuracy', 'probability']))

    def test_only_fortify_and_only_what_it_recorded(self):
        for tool, evidence in (('Semgrep', PRIORITY), ('Fortify Scan', None), ('Fortify Scan', {'v': 1}),
                               ('Fortify Scan', {'fortify': 'x'}), ('Fortify Scan', {'fortify': {'source': 'x'}}),
                               ('Fortify Scan', {'fortify': {'source': 'priority_order', 'priority': 'High'}}),
                               (None, PRIORITY)):
            with self.subTest(tool=tool, evidence=evidence):
                self.assertIsNone(fortify_priority_detail(tool, evidence))

    def test_stored_values_of_the_wrong_kind_are_dropped(self):
        odd = {'fortify': dict(PRIORITY['fortify'], impact='4.0', accuracy=True, instance_severity_rating='<b>',
                               missing=['impact', '<script>', 3])}
        detail = fortify_priority_detail('Fortify Scan', odd)
        self.assertEqual((detail['impact'], detail['accuracy'], detail['instance_severity_rating'], detail['missing']),
                         (None, None, None, ['impact']))

    def test_the_number_format(self):
        from services.parsers.fortify import format_fortify_number
        self.assertEqual([format_fortify_number(v) for v in (4, 0.6, 1.68, 2.5, 0.576, 5.0, 0.1)],
                         ['4.0', '0.6', '1.68', '2.5', '0.58', '5.0', '0.1'])


class EvidenceStorageTestCase(unittest.TestCase):
    """`_merge_row_evidence` -> `owasp_dep_check.evidence_for_storage` / `merge_evidence` with a Fortify dict."""

    def row(self, severity, evidence):
        from services.parsers.base import ParsedFinding
        return ParsedFinding(title='t', severity=severity, description='', scanner_evidence=evidence)

    def test_evidence_for_storage_copies_it_unchanged(self):
        from services.parsers.owasp_dep_check import evidence_for_storage
        stored = evidence_for_storage(PRIORITY)
        self.assertEqual(stored, PRIORITY)
        self.assertIsNot(stored['fortify'], PRIORITY['fortify'])

    def test_dependency_checks_merge_would_add_its_own_keys(self):
        # Why the import keeps the two apart: DC's merge always writes its lists and version.
        from services.parsers.owasp_dep_check import merge_evidence
        self.assertTrue(DC_KEYS <= set(merge_evidence(PRIORITY, FALLBACK)))

    def test_two_rows_on_one_finding_keep_the_winning_rows_evidence_and_nothing_else(self):
        from services.import_service import _merge_row_evidence
        finding = SimpleNamespace(id=7)
        low = {'fortify': dict(PRIORITY['fortify'], priority='Low', source='priority_order')}
        for rows, expected in (
                ([('Low', low), ('High', PRIORITY)], PRIORITY),          # the higher severity wins
                ([('High', PRIORITY), ('Low', low)], PRIORITY),          # a lower row adds nothing
                ([('High', PRIORITY), ('High', FALLBACK)], PRIORITY)):   # the first of equals stays
            with self.subTest(rows=[s for s, _ in rows]):
                pending = {}
                with patch('services.parsers.owasp_dep_check.merge_evidence',
                           side_effect=AssertionError('DC merge ran')):
                    for severity, evidence in rows:
                        _merge_row_evidence(pending, finding, self.row(severity, evidence))
                self.assertEqual(pending[7]['evidence'], expected)
                self.assertFalse(DC_KEYS & set(pending[7]['evidence']))

    def test_dependency_check_rows_are_still_merged(self):
        from services.import_service import _merge_row_evidence
        finding = SimpleNamespace(id=7)
        pending = {}
        dc = {'v': 1, 'dependency_cpes': [], 'purls': [], 'matched': [], 'repo_hints': []}
        with patch('services.parsers.owasp_dep_check.merge_evidence', return_value={'merged': True}) as merge:
            _merge_row_evidence(pending, finding, self.row('High', dc))
            _merge_row_evidence(pending, finding, self.row('High', dc))
        merge.assert_called_once()
        self.assertEqual(pending[7]['evidence'], {'merged': True})

    def test_the_namespace_rule(self):
        from services.parsers.base import is_namespaced_evidence
        self.assertTrue(is_namespaced_evidence(PRIORITY))
        for evidence in (None, {}, {'v': 1}, {'fortify': {}, 'v': 1}, 'fortify'):
            self.assertFalse(is_namespaced_evidence(evidence), evidence)


class _ProjectCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.addCleanup(self.ctx.pop)
        from models import db, User
        from models.native import (NativeEnvironment, NativeProduct, NativeProject, NativeProjectMember,
                                   NativeScanTool, NativeTest)
        self.db = db
        self.addCleanup(db.session.remove)
        self.admin = User(id='fsev-admin', name='Admin', email='admin@example.com')
        self.admin.role = 'admin'
        self.member = User(id='fsev-member', name='Member', email='member@example.com')
        self.member.role = 'developer'
        portfolio = NativeProduct(name='FSEV')
        db.session.add_all([self.admin, self.member, portfolio])
        db.session.flush()
        self.project = NativeProject(name='fortify severity', prod_type_id=portfolio.id)
        db.session.add(self.project)
        db.session.flush()
        db.session.add(NativeProjectMember(product_id=self.project.id, user_id=self.member.id, access_level='viewer'))
        fortify, semgrep = NativeScanTool(name='Fortify Scan'), NativeScanTool(name='Semgrep')
        env = NativeEnvironment(name='main', product_id=self.project.id)
        db.session.add_all([fortify, semgrep, env])
        db.session.flush()
        self.scan = NativeTest(environment_id=env.id, scan_tool_id=fortify.id, title='Fortify SAST',
                               scan_date=date.today())
        self.semgrep_scan = NativeTest(environment_id=env.id, scan_tool_id=semgrep.id, title='Semgrep',
                                       scan_date=date.today())
        db.session.add_all([self.scan, self.semgrep_scan])
        db.session.commit()
        self.client = self.app.test_client()

    def finding(self, evidence, *, scan=None, uid=IID, severity='High'):
        from models.native import NativeFinding
        f = NativeFinding(test_id=(scan or self.scan).id, title='CWE-284: Access Control - Database (Dao.java:10)',
                          severity=severity, active=True, date=date.today(), file_path='Dao.java', line=10,
                          unique_id_from_tool=uid, tags=['fortify', 'sast'], scanner_evidence=evidence)
        self.db.session.add(f)
        self.db.session.commit()
        return f

    def page(self, finding, user=None):
        with patch('flask_login.utils._get_user', return_value=user or self.admin):
            response = self.client.get(f'/finding/{finding.id}')
        self.assertEqual(response.status_code, 200)
        return response.get_data(as_text=True)

    @staticmethod
    def field(page):
        match = re.search(r'<span class="d-flex flex-column gap-1" data-fortify-priority="([a-z_]+)">(.*?)</span>\s*'
                          r'</div>', page, re.S)
        return (match.group(1), ' '.join(re.sub(r'<[^>]+>', ' ', match.group(2)).split())) if match else None


class FindingPageTestCase(_ProjectCase):

    def test_the_priority_and_its_inputs(self):
        page = self.page(self.finding(PRIORITY))
        self.assertIn('Fortify priority', page)
        source, text = self.field(page)
        self.assertEqual(source, 'priority_order')
        self.assertIn('High', text)
        self.assertIn('Impact 4.0, likelihood 0.6', text)
        self.assertIn('Likelihood = accuracy 1.0 × confidence 5.0 × probability 3.0 / 25', text)
        self.assertIn('InstanceSeverity 4.0, which earlier imports read as Critical.', text)

    def test_missing_rule_metadata_says_so(self):
        source, text = self.field(self.page(self.finding(FALLBACK, severity='Critical')))
        self.assertEqual(source, 'instance_severity_fallback')
        self.assertIn('Not available: the report gives no Impact, Accuracy, Probability for this issue.', text)
        self.assertIn('The severity comes from InstanceSeverity 4.0 instead.', text)

    def test_nothing_without_fortify_evidence(self):
        for finding in (self.finding(None), self.finding(PRIORITY, scan=self.semgrep_scan, uid='D' * 32)):
            page = self.page(finding)
            self.assertNotIn('data-fortify-priority', page)
            self.assertNotIn('Fortify priority', page)

    def test_turkish(self):
        from flask_babel import refresh
        self.admin.locale = 'tr'
        self.db.session.commit()
        refresh()
        page = self.page(self.finding(PRIORITY))
        self.assertIn('Fortify önceliği', page)
        _source, text = self.field(page)
        self.assertIn('Etki 4.0, olabilirlik 0.6', text)
        self.assertIn('Olabilirlik = doğruluk 1.0 × güven 5.0 × olasılık 3.0 / 25', text)
        self.assertIn('InstanceSeverity 4.0; önceki içe aktarmalar bunu Kritik olarak okuyordu.', text)
        self.assertNotIn('Fortify priority', page)
        _source, text = self.field(self.page(self.finding(FALLBACK, uid=IID[:-1] + '6')))
        self.assertIn('rapor bu bulgu için şu değerleri vermiyor: Etki, Doğruluk, Olasılık.', text)


class JsonExportTestCase(_ProjectCase):

    def test_the_export_carries_the_numbers(self):
        from services.findings_service import FindingsService
        ids = {self.finding(PRIORITY).id: fortify_priority_detail('Fortify Scan', PRIORITY),
               self.finding(FALLBACK, uid=IID[:-1] + '6').id: fortify_priority_detail('Fortify Scan', FALLBACK),
               self.finding(None, uid=IID[:-1] + '7').id: None,
               self.finding(PRIORITY, scan=self.semgrep_scan, uid='D' * 32).id: None}
        rows = FindingsService(self.db.session).get_findings_for_agent_export(self.project.id)
        self.assertEqual({r['id']: r['fortify_priority'] for r in rows}, ids)
        priority_row = next(r for r in rows if r['fortify_priority'] and r['fortify_priority']['priority'])
        self.assertIsInstance(priority_row['fortify_priority']['likelihood'], float)      # numbers, not page text
        with patch('flask_login.utils._get_user', return_value=self.member):
            response = self.client.get(f'/products/{self.project.id}/findings/export.json')
        self.assertEqual(response.status_code, 200)
        self.assertEqual({f['id']: f['fortify_priority'] for f in response.get_json()['findings']}, ids)

    def test_one_statement_reads_the_evidence_for_every_fortify_finding(self):
        from services.findings_service import FindingsService
        for n in range(4):
            self.finding(PRIORITY, uid=f'{n:032X}')
        with sql_counter.statements(self.db.session.get_bind()) as statements:
            rows = FindingsService(self.db.session).get_findings_for_agent_export(self.project.id)
        self.assertEqual(len(rows), 4)
        reads = [s for s in statements if 'scanner_evidence' in s]
        self.assertEqual(len(reads), 1, reads)


if __name__ == '__main__':
    unittest.main()
