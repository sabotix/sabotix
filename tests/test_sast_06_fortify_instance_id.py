"""SAST-06: Fortify InstanceIDs on the finding page, in the JSON export and as a fortify-filter.txt fragment.

A developer team filters single Fortify issues by InstanceID (the 32-hex `<InstanceID>` of the FPR's audit.fvdl).
The parser already stores it as `unique_id_from_tool`; when the FVDL has none it stores `class_id|file|line`, which no
filter accepts, so only a 32-hex value is shown or exported as an instance id.
"""
import io
import os
import re
import unittest
from datetime import date, datetime, timezone
from unittest.mock import patch

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests import pg_support
from tests import sql_counter
from services.fortify_filter_service import fortify_instance_id, is_fortify_tool, one_line

IID_FP = '6291C6A33303ED270C269917AA8A1005'
IID_FP2 = '0123456789ABCDEF0123456789ABCDEF'
IID_OPEN = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'
IID_RA = 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB'
IID_SPLIT = 'CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC'      # false positive in one environment, open in another
FALLBACK = 'C0FFEE00-0000-0000-0000-00000000C001|routes/api.py|42'


class InstanceIdRuleTestCase(unittest.TestCase):

    def test_only_a_32_hex_value_of_a_fortify_finding_is_an_instance_id(self):
        self.assertEqual(fortify_instance_id('Fortify Scan', IID_FP), IID_FP)
        self.assertEqual(fortify_instance_id('Fortify (FPR)', IID_FP.lower()), IID_FP.lower())
        self.assertEqual(fortify_instance_id('Fortify', f'  {IID_FP} '), IID_FP)
        for value in (FALLBACK, '', None, IID_FP[:-1], IID_FP + '0', 'G' * 32, f'{IID_FP}\n#x'):
            self.assertIsNone(fortify_instance_id('Fortify Scan', value), value)
        for tool in ('Semgrep', 'Trivy Scan', None, ''):
            self.assertIsNone(fortify_instance_id(tool, IID_FP), tool)
        self.assertTrue(is_fortify_tool('FORTIFY SCAN'))

    def test_a_comment_value_stays_on_one_line(self):
        self.assertEqual(one_line('a\nb\r\nc d e\x0bf\x85g\tz'), 'a b c d e f g z')
        self.assertEqual(one_line(None), '')
        long = one_line('x' * 1000)
        self.assertEqual(len(long), 300)
        self.assertTrue(long.endswith('…'))


class _ProjectCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import db, User
        from models.native import (NativeAppUser, NativeEnvironment, NativeProduct, NativeProject,
                                   NativeProjectMember, NativeScanTool, NativeTest)
        self.db = db
        self.member = User(id='sast06-member', name='Member', email='member@example.com')
        self.member.role = 'developer'
        self.outsider = User(id='sast06-outsider', name='Outsider', email='outsider@example.com')
        self.outsider.role = 'developer'
        self.admin = User(id='sast06-admin', name='Admin', email='admin@example.com')
        self.admin.role = 'admin'
        self.analyst = NativeAppUser(username='analyst', email='analyst@example.com')
        portfolio = NativeProduct(name='SAST06')
        db.session.add_all([self.member, self.outsider, self.admin, self.analyst, portfolio])
        db.session.flush()
        self.project = NativeProject(name='fortify service', prod_type_id=portfolio.id)
        self.other = NativeProject(name='other', prod_type_id=portfolio.id)
        db.session.add_all([self.project, self.other])
        db.session.flush()
        db.session.add(NativeProjectMember(product_id=self.project.id, user_id=self.member.id,
                                           access_level='viewer'))
        self.fortify = NativeScanTool(name='Fortify Scan')
        self.semgrep = NativeScanTool(name='Semgrep')
        main = NativeEnvironment(name='main', product_id=self.project.id)
        release = NativeEnvironment(name='release', product_id=self.project.id)
        other_env = NativeEnvironment(name='main', product_id=self.other.id)
        db.session.add_all([self.fortify, self.semgrep, main, release, other_env])
        db.session.flush()
        self.scan = NativeTest(environment_id=main.id, scan_tool_id=self.fortify.id, title='Fortify SAST',
                               scan_date=date.today())
        self.release_scan = NativeTest(environment_id=release.id, scan_tool_id=self.fortify.id,
                                       title='Fortify SAST', scan_date=date.today())
        self.semgrep_scan = NativeTest(environment_id=main.id, scan_tool_id=self.semgrep.id, title='Semgrep',
                                       scan_date=date.today())
        self.other_scan = NativeTest(environment_id=other_env.id, scan_tool_id=self.fortify.id,
                                     title='Fortify SAST', scan_date=date.today())
        db.session.add_all([self.scan, self.release_scan, self.semgrep_scan, self.other_scan])
        db.session.commit()
        self.client = self.app.test_client()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def finding(self, uid, *, scan=None, state='open', line=42, path='routes/api.py',
                category='CWE-79: Cross-Site Scripting - Reflected', justification=None):
        from models.native import NativeFalsePositive, NativeFalsePositiveFinding, NativeFinding
        f = NativeFinding(test_id=(scan or self.scan).id, title=f'{category} ({path}:{line})', severity='High',
                          active=state == 'open', date=date.today(), file_path=path, line=line,
                          unique_id_from_tool=uid, false_p=state == 'fp', risk_accepted=state == 'ra',
                          tags=['fortify', 'sast'])
        self.db.session.add(f)
        self.db.session.flush()
        if state == 'fp':
            bundle = NativeFalsePositive(name=f'FP for Finding #{f.id}',
                                         justification=justification or 'Dead code: never routed.',
                                         created_by_id=self.analyst.id,
                                         created_at=datetime(2026, 9, 30, 12, 0, tzinfo=timezone.utc))
            self.db.session.add(bundle)
            self.db.session.flush()
            self.db.session.add(NativeFalsePositiveFinding(false_positive_id=bundle.id, finding_id=f.id))
        self.db.session.commit()
        return f

    def as_user(self, user):
        return patch('flask_login.utils._get_user', return_value=user)


class FortifyFilterExportTestCase(_ProjectCase):

    def seed(self):
        self.fp = self.finding(IID_FP, state='fp',
                               justification='Sanitised upstream.\n# 0123456789ABCDEF0123456789ABCDE0\r\nsecond line')
        self.fp_release = self.finding(IID_FP, scan=self.release_scan, state='fp', line=43)
        self.fp2 = self.finding(IID_FP2, state='fp', path='services/x.py', line=7,
                                category='Path Manipulation')
        self.open_ = self.finding(IID_OPEN)
        self.ra = self.finding(IID_RA, state='ra')
        self.split_fp = self.finding(IID_SPLIT, state='fp')
        self.split_open = self.finding(IID_SPLIT, scan=self.release_scan)
        self.fallback_fp = self.finding(FALLBACK, state='fp')
        self.empty_fp = self.finding('', state='fp')
        self.empty_ra = self.finding(None, state='ra')
        self.semgrep_fp = self.finding('D' * 32, scan=self.semgrep_scan, state='fp')
        self.other_fp = self.finding('E' * 32, scan=self.other_scan, state='fp')

    def export(self):
        from services.fortify_filter_service import generate_fortify_filter
        return generate_fortify_filter(self.project.id, project_name=self.project.name, session=self.db.session)

    @staticmethod
    def filter_items(text):
        """What Fortify reads: every line that is not a comment or blank."""
        return [line for line in text.splitlines() if line.strip() and not line.startswith('#')]

    def test_only_false_positive_instance_ids_are_filter_lines(self):
        self.seed()
        text, counts = self.export()
        self.assertEqual(self.filter_items(text), [IID_FP2, IID_FP])
        self.assertEqual(counts, {'false_positive': 2, 'risk_accepted': 1, 'held_back': 1,
                                  'without_instance_id_false_positive': 2,
                                  'without_instance_id_risk_accepted': 1})
        for absent in ('D' * 32, 'E' * 32, FALLBACK):
            self.assertNotIn(absent, text)
        self.assertIn('# ' + IID_RA, text)
        self.assertIn('# ' + IID_SPLIT, text)
        self.assertIn(f'open: #{self.split_open.id}', text)

    def test_each_line_has_its_comment_and_the_header_counts(self):
        self.seed()
        text, _ = self.export()
        lines = text.splitlines()
        at = lines.index(IID_FP)
        self.assertEqual(lines[at - 2],
                         f'# CWE-79: Cross-Site Scripting - Reflected | routes/api.py:42 | finding #{self.fp.id} | '
                         'false positive by analyst@example.com on 2026-09-30 | Sanitised upstream. # '
                         '0123456789ABCDEF0123456789ABCDE0 second line')
        self.assertIn(f'routes/api.py:43 | finding #{self.fp_release.id}', lines[at - 1])
        at2 = lines.index(IID_FP2)
        self.assertTrue(lines[at2 - 1].startswith(f'# Path Manipulation | services/x.py:7 | finding #{self.fp2.id}'))
        self.assertIn('# False positive, filtered below: 2 instance ID(s).', lines)
        self.assertIn('# Risk accepted, commented out: 1. Still open in this project, held back: 1.', lines)
        self.assertIn('# Without a Fortify instance ID, cannot be filtered by id: 2 false positive, '
                      '1 risk accepted (imported before the instance ID was stored).', lines)
        self.assertTrue(any('mark the finding false positive in Sabotix FIRST' in line for line in lines))

    def test_no_comment_value_can_add_a_filter_line(self):
        self.finding(IID_FP, state='fp', path='a\nBADBADBADBADBADBADBADBADBADBADBA.py',
                     justification='x\n' + 'F' * 32 + ' ' + 'A' * 32)
        text, _ = self.export()
        self.assertEqual(self.filter_items(text), [IID_FP])

    def test_queries_do_not_grow_per_finding(self):
        for n in range(8):
            self.finding(f'{n:032X}', state='fp')
            self.finding(f'{n + 100:032X}', state='ra')
        from services.fortify_filter_service import generate_fortify_filter
        project_id, name = self.project.id, self.project.name
        with sql_counter.statements(self.db.engine) as statements:
            _, counts = generate_fortify_filter(project_id, project_name=name, session=self.db.session)
        self.assertEqual((counts['false_positive'], counts['risk_accepted']), (8, 8))
        self.assertLessEqual(len(statements), 3)

    def test_an_empty_project_still_says_what_it_counted(self):
        text, counts = self.export()
        self.assertEqual(self.filter_items(text), [])
        self.assertEqual(counts['false_positive'], 0)
        self.assertIn('# False positive, filtered below: 0 instance ID(s).', text)

    def test_route_access_audit_and_no_state_change(self):
        from models.dashboard import AuditLog
        from models.native import NativeFinding
        self.seed()
        before = {f.id: (f.active, f.false_p, f.risk_accepted, f.mitigated, f.unique_id_from_tool)
                  for f in self.db.session.query(NativeFinding)}
        for alias in ('project', 'products'):
            response = self.client.get(f'/{alias}/{self.project.id}/fortify-filter.txt')
            self.assertEqual(response.status_code, 302)                    # anonymous: to the login page
        with self.as_user(self.outsider):                                  # baseline viewer only: no grant
            self.assertEqual(self.client.get(f'/project/{self.project.id}/fortify-filter.txt').status_code, 404)
        self.assertEqual(self.db.session.query(AuditLog).filter_by(action='export_fortify_filter').count(), 0)

        with self.as_user(self.member):
            response = self.client.get(f'/project/{self.project.id}/fortify-filter.txt')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.mimetype, 'text/plain')
        self.assertIn('attachment;', response.headers['Content-Disposition'])
        self.assertIn('_fortify_filter_', response.headers['Content-Disposition'])
        self.assertEqual(response.headers['Cache-Control'], 'private, no-store')
        self.assertEqual(self.filter_items(response.get_data(as_text=True)), [IID_FP2, IID_FP])
        audit = self.db.session.query(AuditLog).filter_by(action='export_fortify_filter').one()
        self.assertEqual(audit.user_id, self.member.id)
        self.assertEqual(audit.target_id, str(self.project.id))
        self.assertIn('2 false-positive instance IDs', audit.detail)

        with self.as_user(self.admin):
            self.assertEqual(self.client.get('/project/999999/fortify-filter.txt').status_code, 404)
            settings = self.app.config['SETTINGS_SERVICE']
            with patch.object(settings, 'get_list', side_effect=lambda key, default=None:
                              ['SAST06'] if key == 'EXCLUDED_TYPES' else default):
                self.assertEqual(self.client.get(f'/project/{self.project.id}/fortify-filter.txt').status_code,
                                 404)
        self.db.session.expire_all()
        after = {f.id: (f.active, f.false_p, f.risk_accepted, f.mitigated, f.unique_id_from_tool)
                 for f in self.db.session.query(NativeFinding)}
        self.assertEqual(before, after)

    def test_the_project_page_offers_it_only_with_fortify_and_a_grant(self):
        self.seed()
        with self.as_user(self.member):
            page = self.client.get(f'/project/{self.project.id}').get_data(as_text=True)
        self.assertIn('id="fortifyFilterModal"', page)
        self.assertRegex(page, rf'href="/(project|products)/{self.project.id}/fortify-filter.txt"')
        self.assertIn('data-status-band="fortify-filter-order"', page)
        self.assertIn('Order matters: mark the finding false positive in', page)
        with self.as_user(self.outsider):
            page = self.client.get(f'/project/{self.project.id}').get_data(as_text=True)
        self.assertNotIn('fortifyFilterModal', page)
        with self.as_user(self.admin):                                     # admin: no grant needed
            page = self.client.get(f'/project/{self.other.id}').get_data(as_text=True)
        self.assertIn('fortifyFilterModal', page)
        self.other_scan.scan_tool_id = self.semgrep.id                     # its only scan is not Fortify now
        self.db.session.commit()
        with self.as_user(self.admin):
            page = self.client.get(f'/project/{self.other.id}').get_data(as_text=True)
        self.assertNotIn('fortifyFilterModal', page)


class FindingPageAndJsonExportTestCase(_ProjectCase):

    def page(self, finding, user=None):
        with self.as_user(user or self.admin):
            response = self.client.get(f'/finding/{finding.id}')
        self.assertEqual(response.status_code, 200)
        return response.get_data(as_text=True)

    def test_the_page_shows_a_32_hex_instance_id_with_a_copy_button(self):
        page = self.page(self.finding(IID_FP))
        self.assertIn('Fortify instance ID', page)
        chip = re.search(r'<span data-fortify-instance-id>(.*?)</span>\s*<span', page, re.S).group(1)
        self.assertIn(f'data-copy="{IID_FP}"', chip)
        self.assertIn('Copy Fortify instance ID', chip)
        self.assertNotIn('Scanner ID', page)

    def test_the_fallback_key_and_other_scanners_are_not_called_an_instance_id(self):
        for finding in (self.finding(FALLBACK), self.finding('D' * 32, scan=self.semgrep_scan)):
            page = self.page(finding)
            self.assertNotIn('Fortify instance ID', page)
            self.assertNotIn('data-fortify-instance-id', page)
        self.assertIn(FALLBACK, self.page(self.finding(FALLBACK)))           # still shown, as the Scanner ID

    def test_turkish(self):
        from flask_babel import refresh
        self.admin.locale = 'tr'
        self.db.session.commit()
        refresh()
        page = self.page(self.finding(IID_FP))
        self.assertIn('Fortify instance kimliği', page)
        self.assertIn('Fortify instance kimliğini kopyala', page)
        self.assertIn('Önce burada yanlış pozitif olarak işaretleyin, sonra filtreye ekleyin', page)
        self.assertNotIn('Fortify instance ID', page)
        self.assertIn(f'data-copy="{IID_FP}"', page)
        self.finding(IID_FP2, state='fp')
        refresh()
        with self.as_user(self.admin):
            project_page = self.client.get(f'/project/{self.project.id}').get_data(as_text=True)
        self.assertIn('Fortify filtresi', project_page)
        self.assertIn('Sıra önemli: bulguyu önce', project_page)
        self.assertNotIn('Order matters', project_page)

    def test_the_json_export_carries_the_field(self):
        from services.findings_service import FindingsService
        ids = {self.finding(IID_FP).id: IID_FP, self.finding(FALLBACK).id: None,
               self.finding(None).id: None, self.finding('D' * 32, scan=self.semgrep_scan).id: None}
        rows = FindingsService(self.db.session).get_findings_for_agent_export(self.project.id)
        self.assertEqual({r['id']: r['fortify_instance_id'] for r in rows}, ids)
        with self.as_user(self.member):
            response = self.client.get(f'/products/{self.project.id}/findings/export.json')
        self.assertEqual(response.status_code, 200)
        exported = {f['id']: f['fortify_instance_id'] for f in response.get_json()['findings']}
        self.assertEqual(exported, ids)


@patch("services.notification_service.NotificationService.schedule_scan_notification")
@patch("services.ai_review_service.trigger_batch_ai_review")
class ReimportTestCase(unittest.TestCase):
    """What the plan says about close-old and the August rows, against the real import path."""

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(self.app)
        from models import db
        from models.native import NativeProject
        self.db = db
        db.session.add(NativeProject(name='sast06-project', dedup_enabled=True))
        db.session.commit()
        self.build = 0

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    @staticmethod
    def fvdl(*issues):
        body = ''.join(
            '<Vulnerability><ClassInfo><ClassID>C0FFEE00-0000-0000-0000-00000000C001</ClassID>'
            '<Type>Cross-Site Scripting</Type><Subtype>Reflected</Subtype><DefaultSeverity>3.0</DefaultSeverity>'
            f'</ClassInfo><InstanceInfo><InstanceID>{iid}</InstanceID><InstanceSeverity>3.0</InstanceSeverity>'
            '</InstanceInfo><AnalysisInfo><Unified><Trace><Primary><Entry><Node isDefault="true">'
            f'<SourceLocation path="routes/api.py" line="{line}"/>'
            '</Node></Entry></Primary></Trace></Unified></AnalysisInfo></Vulnerability>'
            for iid, line in issues)
        return ('<?xml version="1.0" encoding="UTF-8"?>'
                '<FVDL xmlns="xmlns://www.fortifysoftware.com/schema/fvdl" version="1.26">'
                '<Build><BuildID>sast06</BuildID></Build>'       # coverage evidence: the run may close
                f'<Vulnerabilities>{body}</Vulnerabilities></FVDL>').encode()

    def run_import(self, payload):
        from services.import_service import ImportService
        self.build += 1
        common = dict(product_name='sast06-project', project_name='api', environment_name='main',
                      scan_type='Fortify Scan', service='api', branch_tag='main', test_title='Fortify SAST',
                      build_id=str(self.build))
        service = ImportService(self.db.session)
        if self.build > 1:
            service.reimport_scan(file_obj=io.BytesIO(payload), filename='scan.fvdl', close_old_findings=True,
                                  **common)
        else:
            service.import_scan(file_obj=io.BytesIO(payload), filename='scan.fvdl', **common)
        self.db.session.expire_all()

    def findings(self):
        from models.native import NativeFinding
        return self.db.session.query(NativeFinding).order_by(NativeFinding.id).all()

    def mark_false_positive(self, finding):
        from services.findings_service import FindingsService
        from utils.audit import system_actor
        self.assertTrue(FindingsService(self.db.session).toggle_finding_status(
            finding.id, 'false_p', True, actor=system_actor('SAST-06 test')))
        self.db.session.expire_all()

    def test_a_filtered_false_positive_is_left_alone_and_a_filtered_open_one_is_closed(self, *_):
        self.run_import(self.fvdl((IID_FP, 10), (IID_OPEN, 20)))
        fp, open_ = self.findings()
        self.mark_false_positive(fp)
        self.run_import(self.fvdl())                    # both filtered out of the next FPR
        fp, open_ = self.findings()
        self.assertEqual((fp.false_p, fp.active, fp.mitigated), (True, False, None))
        self.assertFalse(open_.active)
        self.assertIsNotNone(open_.mitigated)           # what a filter-before-triage does to the numbers

    def test_a_reimport_does_not_fill_the_id_of_an_august_row(self, *_):
        # An August row: no instance id, no SAST-05 identity, a hash from an older import path.
        self.run_import(self.fvdl((IID_FP, 10), (IID_OPEN, 20)))
        august_fp, august_open = self.findings()
        self.mark_false_positive(august_fp)
        for f in (august_fp, august_open):
            f.unique_id_from_tool = None
            f.sast_identity = None
            f.hash_code = f'august-{f.id}'
        self.db.session.commit()

        self.run_import(self.fvdl((IID_FP, 10), (IID_OPEN, 20)))

        august_fp, august_open, new_fp_twin, new_open_twin = self.findings()
        self.assertIsNone(august_fp.unique_id_from_tool)
        self.assertIsNone(august_open.unique_id_from_tool)
        self.assertEqual((august_fp.false_p, august_fp.mitigated), (True, None))
        self.assertIsNotNone(august_open.mitigated)     # not in the report by any key it has: closed
        self.assertEqual((new_fp_twin.unique_id_from_tool, new_fp_twin.active, new_fp_twin.false_p),
                         (IID_FP, True, False))         # the decision does not carry over
        self.assertEqual(new_open_twin.unique_id_from_tool, IID_OPEN)


if __name__ == '__main__':
    unittest.main()
