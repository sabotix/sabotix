"""AUDIT-11: clickable ids in the audit log (part A) and the enriched issue-creation detail (part B).

Part A renders: one registry (`services/audit_links.py`) maps a row's target to its page for the list and the
detail window, and the detail text is escaped first, then its known references become links. The stored row, the
CSV export and the SIEM line stay plain text. Part B writes: an issue creation's detail names the finding (or the
group), its Project and Environment, the rule by number and name, and the issue's address.
"""
import os
import sys
import unittest
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests import pg_support
from tests import sql_counter
from tests.intg12_support import RuleCase
from tests.test_intg_02_create_claim import RecordingTracker, _CreateCase, _created

DOT = '·'


class _AppCase(unittest.TestCase):
    """A migrated schema, the real app (its real endpoints), an admin and a request context for `url_for`."""

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        from services.migration_service import run_migrations
        self.app = create_app()
        self.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)
        self.ctx = self.app.app_context()
        self.ctx.push()
        run_migrations(self.app)
        from models import db, User
        self.db = db
        self.admin = User(id='audit11-admin', name='Audit Admin', email='audit11-admin@example.com')
        self.admin.role = 'admin'
        db.session.add(self.admin)
        db.session.commit()
        self.request = self.app.test_request_context('/config/audit')
        self.request.push()

    def tearDown(self):
        self.request.pop()
        self.db.session.remove()
        self.ctx.pop()

    def project(self, name='audit11-project', env_names=('Development',)):
        from models.native import NativeEnvironment, NativeProduct, NativeProject
        portfolio = NativeProduct(name=f'{name} portfolio')
        self.db.session.add(portfolio)
        self.db.session.flush()
        project = NativeProject(name=name, prod_type_id=portfolio.id)
        self.db.session.add(project)
        self.db.session.flush()
        envs = []
        for env_name in env_names:
            env = NativeEnvironment(name=env_name, product_id=project.id)
            self.db.session.add(env)
            envs.append(env)
        self.db.session.commit()
        return project, envs

    def row(self, action, target_type, target_id, detail):
        from models.dashboard import AuditLog
        row = AuditLog(user_id=self.admin.id, user_name=self.admin.name, user_email=self.admin.email,
                       user_role='admin', actor_type='system', action=action, target_type=target_type,
                       target_id=None if target_id is None else str(target_id), detail=detail,
                       timestamp=datetime(2026, 10, 27, 9, 0, tzinfo=timezone.utc))
        self.db.session.add(row)
        self.db.session.commit()
        return row


class TargetRegistryTest(_AppCase):

    def href(self, target_type, target_id, action='any_action', resolved=None):
        from services.audit_links import target_href
        return target_href(action, target_type, target_id, resolved)

    def test_each_linked_type_opens_its_page_by_the_stored_id(self):
        expected = {
            'finding': '/finding/5',
            'product': '/project/5',            # a Project, the pre-rename name
            'project': '/project/5',
            'project_member': '/project/5',
            'project_team': '/project/5',
            'product_type': '/product/5',       # a Product portfolio
            'product_type_member': '/product/5',
            'product_type_team': '/teams/5',    # the team page writes the team's id
            'team': '/teams/5',
            'team_member': '/teams/5',
            'product_team': '/teams/5',
            'risk_acceptance': '/risk-acceptances/5/edit',
            'scan_report': '/reports/scan/5/',
            'issue_rule': '/issue-rules/5',
            'integration_connection': '/config/integrations/5/edit',
            'internal_advisory': '/advisories/internal/5',
            'prioritization_engine': '/config/prioritization-engines/5/edit',
        }
        for target_type, url in expected.items():
            with self.subTest(target_type=target_type):
                self.assertEqual(self.href(target_type, '5'), url)
        self.assertTrue(self.href('manual_scan_job', '5').endswith('scans/5'))

    def test_product_is_a_project_except_where_the_writer_means_a_portfolio(self):
        self.assertEqual(self.href('product', '7', action='edit_product'), '/project/7')
        self.assertEqual(self.href('product', '7', action='scan_report_requested'), '/product/7')
        self.assertEqual(self.href('product', '7', action='dast_route_marks_cleared'), '/product/7')
        self.assertEqual(self.href('project', '7', action='scan_report_requested'), '/project/7')
        self.assertEqual(self.href('product_type_team', '7', action='grant_product_type_team'), '/product/7')
        self.assertEqual(self.href('product_type_team', '7', action='add_team_product_type'), '/teams/7')

    def test_unknown_types_and_ambiguous_ids_stay_text(self):
        for target_type, target_id in (('setting', 'AI_GATEWAY_ENABLED'), ('api_token', '3'), ('issue_group', '3'),
                                       ('sla_project_override', '104:Critical'), ('test_import', '26594-28665'),
                                       ('scan_stream', 'move:3'), ('scan_stream', 'env:x'), ('finding', 'abc'),
                                       ('finding', '-12'), ('finding', ''), ('finding', None),
                                       ('environment', '4'), ('ai_review', '4'), ('no_such_type', '4'),
                                       (None, '4'), ('cve', 'not-a-cve')):
            with self.subTest(target_type=target_type, target_id=target_id):
                self.assertIsNone(self.href(target_type, target_id), (target_type, target_id))

    def test_user_cve_and_resolved_targets(self):
        self.assertEqual(self.href('user', 'someone@example.com'), '/config/users')
        self.assertEqual(self.href('cve', 'cve-2024-1234'), '/cve/CVE-2024-1234')
        self.assertEqual(self.href('environment', '4', resolved={'project_id': 3, 'environment_id': 4}),
                         '/project/3?environment_id=4')
        self.assertEqual(self.href('ai_review', '4', resolved={'finding_id': 9}), '/finding/9')

    def test_environment_and_scan_stream_targets_are_resolved_in_one_query(self):
        from services.audit_links import build_target_links
        project, envs = self.project(env_names=('a', 'b', 'c'))
        rows = [self.row('repository_address_change', 'environment', env.id, 'x') for env in envs]
        rows += [self.row('scan_stream_merge', 'scan_stream', f'env:{env.id}', 'x') for env in envs]
        rows.append(self.row('scan_stream_merge', 'scan_stream', 'env:999999', 'gone'))
        with sql_counter.statements(self.db.engine, kinds=('select',)) as statements:
            links = build_target_links(self.db.session, rows)
        self.assertEqual(len([sql for sql in statements if 'n_environment' in sql]), 1, statements)
        for row in rows[:-1]:
            env_id = int(str(row.target_id).replace('env:', ''))
            self.assertEqual(links[row.id], f'/project/{project.id}?environment_id={env_id}')
        self.assertNotIn(rows[-1].id, links, 'an environment that is gone is text')


class DetailLinksTest(_AppCase):

    def html(self, text, action='issue_create'):
        from services.audit_links import detail_html
        return str(detail_html(text, action))

    def test_every_pattern_links_to_its_page(self):
        cases = [
            ('for finding #12 then', '<a href="/finding/12">finding #12</a>'),
            ('in Project #3.', '<a href="/project/3">Project #3</a>'),
            ('portfolio #4 is outside', '<a href="/product/4">portfolio #4</a>'),
            ('Risk Acceptance #5 approved', '<a href="/risk-acceptances/5/edit">Risk Acceptance #5</a>'),
            ('(rule #2)', '<a href="/issue-rules/2">rule #2</a>'),
            ('fixes CVE-2026-111497.', '<a href="/cve/CVE-2026-111497">CVE-2026-111497</a>.'),
            ('GHSA-jfh8-c2jp-5v3q', '<a href="/cve/GHSA-jfh8-c2jp-5v3q">GHSA-jfh8-c2jp-5v3q</a>'),
            ('CWE-79', '<a href="/cwe/79">CWE-79</a>'),
            ('see https://gitlab.example/g/p/-/issues/156.',
             '<a href="https://gitlab.example/g/p/-/issues/156" target="_blank" rel="noopener noreferrer">'
             'https://gitlab.example/g/p/-/issues/156</a>.'),
        ]
        for text, link in cases:
            with self.subTest(text=text):
                self.assertIn(link, self.html(text))
        self.assertRegex(self.html('Manual scan #6 cancelled'), r'<a href="/[a-z-]*scans/6">Manual scan #6</a>')

    def test_ids_with_no_page_and_other_rules_stay_text(self):
        for text in ('issue #156 in g/p', 'issue group #9', 'for product #7', 'import #3', 'ftp://host/x',
                     'retroactive run #4', 'CWE-', 'finding #'):
            with self.subTest(text=text):
                self.assertNotIn('<a ', self.html(text))
        # `rule #N` is an issue rule only in an issue action's row; an automatic risk acceptance rule has no page.
        self.assertNotIn('<a ', self.html("Rule #2 ('x') skipped", action='auto_risk_acceptance_run'))

    def test_the_text_is_escaped_and_nothing_passes_as_html(self):
        html = self.html('<script>alert("x")</script> finding #1 <b>bold</b> & \'q\'')
        self.assertNotIn('<script>', html)
        self.assertNotIn('<b>', html)
        self.assertIn('&lt;script&gt;alert(&#34;x&#34;)&lt;/script&gt;', html)
        self.assertIn('&amp; &#39;q&#39;', html)
        self.assertIn('<a href="/finding/1">finding #1</a>', html)

    def test_only_http_and_https_addresses_become_links(self):
        self.assertNotIn('href="javascript', self.html('javascript:alert(1) and JAVASCRIPT://x'))
        self.assertNotIn('<a ', self.html('javascript:alert(1)'))
        self.assertNotIn('<a ', self.html('data:text/html,<script>1</script>'))
        # A quote ends the address: no attribute can be smuggled into the anchor.
        html = self.html('https://evil.example/x" onmouseover="alert(1)')
        self.assertIn('<a href="https://evil.example/x" target="_blank" rel="noopener noreferrer">', html)
        self.assertNotIn('onmouseover="alert', html)
        self.assertIn('<a href="http://host.example/a?b=1&amp;c=2"', self.html('http://host.example/a?b=1&c=2'))

    def test_empty_detail_is_empty(self):
        self.assertEqual(self.html(None), '')
        self.assertEqual(self.html(''), '')


class AuditPageTest(_AppCase):

    def get(self, path='/config/audit'):
        client = self.app.test_client()
        with client.session_transaction() as session:
            session['_user_id'] = self.admin.id
            session['_fresh'] = True
        return client.get(path)

    def test_an_issue_creation_row_links_target_finding_rule_cve_and_issue(self):
        from models.native import NativeFinding, NativeTest
        project, (env,) = self.project('discovery-data-discovery')
        test = NativeTest(environment_id=env.id, title='trivy')
        self.db.session.add(test)
        self.db.session.flush()
        finding = NativeFinding(test_id=test.id, title='libbrotli1', severity='Medium')
        self.db.session.add(finding)
        self.db.session.commit()
        url = 'https://gitlab.example/discovery/data-discovery/-/issues/156'
        detail = (f'Created gitlab issue #156 in discovery/data-discovery for finding #{finding.id} '
                  f'"libbrotli1 1.1.0-2build2 {DOT} CVE-2026-111497" (Medium; discovery-data-discovery / Development) '
                  f'by rule #2 "Node2Shell" {DOT} {url}')
        row = self.row('issue_create', 'finding', finding.id, detail)

        response = self.get()
        body = response.data.decode()

        self.assertEqual(response.status_code, 200)
        # The list and the window take the target's page from the one registry.
        self.assertEqual(body.count(f'<a href="/finding/{finding.id}" class="text-body text-decoration-none '
                                    f'hover-primary fw-medium" data-audit-target-link>#{finding.id}</a>'), 1)
        self.assertIn(f'<a href="/finding/{finding.id}" data-audit-target-link>{finding.id}</a>', body)
        # The full detail, escaped, with its references as links.
        self.assertIn(f'<a href="/finding/{finding.id}">finding #{finding.id}</a>', body)
        self.assertIn('<a href="/issue-rules/2">rule #2</a> &#34;Node2Shell&#34;', body)
        self.assertIn('<a href="/cve/CVE-2026-111497">CVE-2026-111497</a>', body)
        self.assertIn(f'<a href="{url}" target="_blank" rel="noopener noreferrer">{url}</a>', body)
        self.assertIn(f'audit-detail-{row.id}', body)

    def test_old_rows_link_their_target(self):
        project, (env,) = self.project()
        rows = {
            'product': self.row('edit_product', 'product', project.id, 'Updated project'),
            'product_type': self.row('create_product_type', 'product_type', project.prod_type_id, 'Created'),
            'scan_stream': self.row('scan_stream_merge', 'scan_stream', f'env:{env.id}', 'Merged'),
            'setting': self.row('setting_change', 'setting', 'AI_GATEWAY_ENABLED', 'on'),
        }
        body = self.get().data.decode()
        self.assertIn(f'<a href="/project/{project.id}" data-audit-target-link>{project.id}</a>', body)
        self.assertIn(f'<a href="/product/{project.prod_type_id}" data-audit-target-link>', body)
        self.assertIn(f'<a href="/project/{project.id}?environment_id={env.id}" data-audit-target-link>env:{env.id}</a>',
                      body)
        self.assertIn('<span class="text-body">AI_GATEWAY_ENABLED</span>', body)
        self.assertNotIn('data-audit-target-link>AI_GATEWAY_ENABLED', body)
        self.assertTrue(rows)

    def test_csv_export_and_siem_line_keep_the_stored_text(self):
        from services import siem_service
        from utils.audit import log_action, system_actor
        detail = 'Created gitlab issue #1 in g/p for finding #7 "x" · https://gitlab.example/g/p/-/issues/1'
        entry = log_action('issue_create', target_type='finding', target_id='7', detail=detail,
                           actor=system_actor('Issue rules'), session=self.db.session, commit=False)
        self.db.session.commit()

        csv_body = self.get('/config/audit/export').data.decode('utf-8-sig')
        self.assertIn('finding #7 ""x""', csv_body)
        self.assertIn('https://gitlab.example/g/p/-/issues/1', csv_body)
        self.assertNotIn('<a ', csv_body)
        self.assertNotIn('href=', csv_body)

        line = siem_service.SiemService('127.0.0.1', 55514, app=self.app)._build(('audit', entry)).decode('utf-8')
        self.assertIn('finding #7', line)
        self.assertIn('https://gitlab.example/g/p/-/issues/1', line)
        self.assertNotIn('<a ', line)
        self.assertEqual(self.db.session.get(type(entry), entry.id).detail, detail, 'the stored row is unchanged')


class DetailTextTest(unittest.TestCase):
    """The phrase helpers alone (no database)."""

    def test_values_are_bounded_flattened_and_unquoted(self):
        from services import issue_audit_detail as text
        phrase = text.finding_phrase(3, {'title': 'A "quoted"\ntitle ' + 'x' * 200, 'severity': 'High',
                                         'product_name': 'p' * 200, 'project_name': 'Dev'})
        self.assertTrue(phrase.startswith('finding #3 "A \'quoted\' title '), phrase)
        self.assertEqual(phrase.count('"'), 2, phrase)
        self.assertNotIn('\n', phrase)
        self.assertLess(len(phrase), 300)
        self.assertIn('…', phrase)
        self.assertEqual(text.finding_phrase(4, {}), 'finding #4')
        self.assertEqual(text.rule_suffix(2, 'Node"2\nShell'), ' by rule #2 "Node\'2 Shell"')
        self.assertEqual(text.rule_suffix(2, ''), ' by rule #2')

    def test_only_a_whole_http_address_is_kept(self):
        from services.issue_audit_detail import url_tail
        self.assertEqual(url_tail('https://gitlab.example/g/p/-/issues/1'), f' {DOT} https://gitlab.example/g/p/-/issues/1')
        for value in (None, '', 'javascript:alert(1)', 'ftp://x/y', 'https://x/' + 'a' * 400, 'https://x/a b'):
            with self.subTest(value=value):
                self.assertEqual(url_tail(value), '')


class SingleFindingIssueDetailTest(_CreateCase):

    def enriched_finding(self):
        from models.native import NativeFinding
        fid = self.finding(title='CVE-2026-111497')
        row = self.db.session.get(NativeFinding, fid)
        row.severity, row.component_name, row.component_version, row.cve = (
            'Medium', 'libbrotli1', '1.1.0-2build2', 'CVE-2026-111497')
        self.db.session.commit()
        return fid

    def test_the_detail_names_the_finding_its_place_and_the_issue_address(self):
        from services.issue_creation_service import CREATED, create_issue_for_finding
        fid = self.enriched_finding()
        outcome = create_issue_for_finding(fid, 'g/p', 'gitlab', tracker=RecordingTracker([_created()]))
        self.assertEqual(outcome.status, CREATED)
        (row,) = self.audit('issue_create', fid)
        self.assertEqual(row.detail,
                         f'Created gitlab issue #42 in g/p for finding #{fid} "libbrotli1 1.1.0-2build2 {DOT} '
                         f'CVE-2026-111497" (Medium; intg02-project / env) {DOT} '
                         f'https://gitlab.example/g/p/-/issues/42')

    def test_the_orphaned_issue_is_recorded_with_the_finding_named(self):
        from models.dashboard import IssueLink
        from services.issue_creation_service import ORPHANED, _release, create_issue_for_finding
        fid = self.enriched_finding()
        db = self.db

        class OvertakenTracker(RecordingTracker):
            def create_issue(self, *args, **kwargs):
                claim = db.session.query(IssueLink).filter_by(finding_id=fid).one()
                _release(claim.id)
                db.session.add(IssueLink(finding_id=fid, tracker_type='gitlab', status='opened',
                                         issue_number='41', tracker_project_ref='g/p'))
                db.session.commit()
                return super().create_issue(*args, **kwargs)

        with self.assertLogs('services.issue_creation_service', level='ERROR'):
            outcome = create_issue_for_finding(fid, 'g/p', 'gitlab', tracker=OvertakenTracker([_created()]),
                                               detail_suffix=' (bulk, async)')
        self.assertEqual(outcome.status, ORPHANED)
        (row,) = self.audit('issue_orphaned', fid)
        self.assertIn(f'was created for finding #{fid} "libbrotli1 1.1.0-2build2 {DOT} CVE-2026-111497" '
                      f'(Medium; intg02-project / env) (bulk, async) but could not be linked', row.detail)
        self.assertIn('issues/42', row.detail)


class RuleIssueDetailTest(RuleCase):

    def project_name(self):
        from models.native import NativeProject
        return self.db.session.get(NativeProject, self.project_id).name

    def test_a_rule_creation_names_the_rule(self):
        fid = self.make_finding('Node shell')
        rule_id = self.make_rule(name='Node2Shell')
        self.run_rules()
        self.assertEqual(self.deliver()['created'], 1)
        (entry,) = self.audits('issue_create', fid)
        self.assertIn(f'for finding #{fid} "', entry.detail)
        self.assertIn(f' by rule #{rule_id} "Node2Shell" {DOT} https://gitlab.example/', entry.detail)

    def test_a_group_creation_names_the_component_the_project_and_the_rule(self):
        self.sca_finding(severity='High', cve='CVE-2021-44228')
        self.sca_finding(severity='Critical', cve='CVE-2021-45046')
        rule_id = self.make_rule(name='Log4Shell', grouping='component_version')
        self.run_rules()
        (group,) = self.groups()
        self.assertEqual(self.deliver()['created'], 1)
        (entry,) = self.audits('issue_create')
        self.assertEqual((entry.target_type, entry.target_id), ('issue_group', str(group.id)))
        self.assertIn(f'for issue group #{group.id} "log4j-core 2.14.1" (2 finding(s); Critical; '
                      f'{self.project_name()}) by rule #{rule_id} "Log4Shell" {DOT} https://gitlab.example/',
                      entry.detail)


if __name__ == '__main__':
    unittest.main()
