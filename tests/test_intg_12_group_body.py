"""INTG-12 part C: the SCA group issue's body (plan §3.2, §3.3, §3.10).

`issue_group_service.group_body` is a `render.IssueBody`, so each tracker renders it with its own writer: Markdown
(GitLab, GitHub), ADF (Jira Cloud), wiki markup (Jira Data Center), HTML (Azure Boards). Names that carry markup are
text in every form, the only address is the dashboard's, the group's marker is where each tracker's search finds it,
"Fixed in" comes from the advisory table or not at all, and a member's scanner text (a canary) reaches neither the
tracker nor the audit trail.
"""
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests.intg05_support import PROJECT
from tests.intg12_support import RuleCase

DASHBOARD = 'https://dash.example'
HOSTILE_NAME = 'log4j [click](https://evil.example/x) <img src=x onerror=alert(1)> {noformat} *b* [~admin] |t|'
HOSTILE_ENV = 'prod](https://evil.example) <script>alert(1)</script>'
CANARY = 'CANARY-INTG12C-7f3a'


def _view(name=HOSTILE_NAME, version='2.14.1', ecosystem='maven'):
    from services.issue_group_service import _GroupView
    return _GroupView(5, 7, name, version, ecosystem)


def _lines():
    from services.issue_group_service import MemberLine, _plain
    return [MemberLine(11, 'CVE-2021-44228', 'Critical', _plain(HOSTILE_ENV, 80), _plain('Trivy <b>x</b>', 80),
                       'CVE-2021-44228', None),
            MemberLine(12, 'GHSA-jfh8-c2jp-5v3q', 'High', 'main', 'Trivy', None, 'GHSA-jfh8-c2jp-5v3q')]


def _body():
    from services.issue_group_service import group_body
    return group_body(_view(), _lines(), DASHBOARD, fixed='2.17.1', marker='secops-group:5')


URL = re.compile(r'https?://[^\s<>"\'\]|)}]+')


class EscapingTest(unittest.TestCase):

    def test_adf_has_text_nodes_only_and_one_link_to_the_dashboard(self):
        from services.issue_tracker.render import adf_links, adf_text
        document = _body().to_adf()
        self.assertEqual(adf_links(document), [f'{DASHBOARD}/project/7'])
        text = adf_text(document)
        self.assertNotIn('://evil.example', text)
        self.assertNotIn('<script', text)
        self.assertIn('CVE-2021-44228 (Critical', text)

    def test_html_is_escaped_sanitized_and_links_only_the_dashboard(self):
        html = _body().to_html()
        self.assertEqual(re.findall(r'<a href="([^"]+)"', html), [f'{DASHBOARD}/project/7'])
        for raw in ('<script', '<img', '<b>', '://evil.example'):
            self.assertNotIn(raw, html)

    def test_wiki_markup_reads_no_notation_from_a_name_and_links_only_the_dashboard(self):
        wiki = _body().to_wiki()
        self.assertEqual(re.findall(r'\[[^\]|]*\|([^\]]+)\]', wiki), [f'{DASHBOARD}/project/7'])
        self.assertNotIn('[~admin', wiki)
        self.assertNotIn('://evil.example', wiki)
        self.assertEqual(wiki.count('{noformat}') % 2, 0, 'a name cannot open or close a {noformat} block')
        self.assertIn('\\*b\\*', wiki)

    def test_markdown_carries_no_link_or_tag_from_a_name(self):
        markdown = _body().to_markdown()
        self.assertNotIn('](', markdown)
        self.assertNotIn('<img', markdown)
        self.assertNotIn('<script', markdown)
        self.assertNotIn('://evil.example', markdown)

    def test_every_address_in_every_form_is_the_dashboards(self):
        body = _body()
        from services.issue_tracker.render import adf_text
        for form, rendered in (('markdown', body.to_markdown()), ('adf', adf_text(body.to_adf())),
                               ('html', body.to_html()), ('wiki', body.to_wiki())):
            with self.subTest(form):
                addresses = URL.findall(rendered)
                self.assertTrue(addresses)
                self.assertTrue(all(a.startswith(DASHBOARD + '/') for a in addresses), addresses)

    def test_the_title_counts_by_severity_and_the_list_names_each_finding(self):
        body = _body()
        self.assertTrue(body.title.endswith(': 2 vulnerabilities (Critical 1, High 1)'))
        self.assertIn(f'CVE-2021-44228 (Critical, environment ', body.description)
        self.assertIn(f'GHSA-jfh8-c2jp-5v3q (High, environment main): {DASHBOARD}/finding/12', body.description)
        self.assertIn(('Fixed in', '2.17.1'), body.extra_fields)
        self.assertEqual(body.severity, 'Critical')


class MarkerTest(unittest.TestCase):

    def test_each_trackers_search_finds_the_group_marker_and_not_a_longer_one(self):
        from services.issue_tracker.base import BaseIssueTrackerService
        from services.issue_tracker.render import adf_text, split_marker
        body = _body()
        exact = re.compile(re.escape('secops-group:5') + r'(?!\d)')
        rendered = {
            'markdown': BaseIssueTrackerService.embed_marker(body.to_markdown(), 'secops-group:5'),
            'adf': adf_text(body.to_adf()),
            'html': body.to_html(),
            'wiki': body.to_wiki(),
        }
        for form, text in rendered.items():
            with self.subTest(form):
                self.assertTrue(exact.search(text))
                self.assertFalse(re.search(r'secops-group:5\d', text))
        self.assertIn('{{secops-group:5}}', rendered['wiki'])
        self.assertIn('<code>secops-group:5</code>', rendered['html'])
        self.assertEqual(split_marker('body\n\nsecops-group:5'), ('body', 'secops-group:5'))

    def test_a_long_list_is_cut_and_the_marker_stays_last(self):
        from services.issue_group_service import MemberLine, group_body
        lines = [MemberLine(n, f'CVE-2021-{1000 + n}', 'High', 'env', 'Trivy', f'CVE-2021-{1000 + n}', None)
                 for n in range(1, 400)]
        body = group_body(_view('lib'), lines, DASHBOARD, marker='secops-group:5')
        self.assertIn('and 199 more on the dashboard', body.description)
        self.assertTrue(body.to_wiki().rstrip().endswith('{{secops-group:5}}'))
        self.assertTrue(body.to_html().rstrip().endswith('<p><code>secops-group:5</code></p>'))


class FixedInAndCanaryTest(RuleCase):

    def advisory(self, cve, package, fixed, *, ecosystem='Maven', advisory_id=None):
        from models.native import NativeAdvisoryIntel
        self.db.session.add(NativeAdvisoryIntel(advisory_id=advisory_id or f'GHSA-{cve[-4:]}-aaaa-bbbb', cve=cve,
                                                ecosystem=ecosystem, package_name=package,
                                                first_patched_version=fixed, source='osv'))
        self.db.session.commit()

    def test_fixed_in_is_the_highest_patched_version_on_this_package_or_nothing(self):
        from services.issue_group_service import MemberLine, fixed_in
        name = 'org.apache.logging.log4j:log4j-core'
        self.advisory('CVE-2021-44228', name, '2.15.0')
        self.advisory('CVE-2021-45046', name, '2.16.0')
        self.advisory('CVE-2021-45046', 'other:package', '9.9.9', advisory_id='GHSA-zzzz-aaaa-bbbb')
        self.advisory('CVE-2021-44228', name, '2.99.0', ecosystem='npm', advisory_id='GHSA-yyyy-aaaa-bbbb')
        lines = [MemberLine(1, c, 'High', 'env', 'Trivy', c, None) for c in ('CVE-2021-44228', 'CVE-2021-45046')]
        self.assertEqual(fixed_in(self.db.session, _view(name, '2.14.1', 'maven'), lines), '2.16.0')
        self.assertIsNone(fixed_in(self.db.session, _view(name, '2.14.1', None), lines), 'no ecosystem, no line')
        self.assertIsNone(fixed_in(self.db.session, _view('unknown:lib', '1', 'maven'), lines))

    def test_versions_that_cannot_be_ordered_give_no_fixed_in(self):
        from services.issue_group_service import MemberLine, fixed_in
        self.advisory('CVE-2022-1001', 'left-pad', '1.3.0', ecosystem='npm')
        self.advisory('CVE-2022-1002', 'left-pad', 'not-a-version', ecosystem='npm')
        lines = [MemberLine(1, c, 'High', 'env', 'Trivy', c, None) for c in ('CVE-2022-1001', 'CVE-2022-1002')]
        self.assertIsNone(fixed_in(self.db.session, _view('left-pad', '1.0.0', 'npm'), lines))

    def test_no_members_scanner_text_reaches_the_tracker_or_the_audit_trail(self):
        """The canary sits in each member's title, description and mitigation (scanner text); the group's issue lists
        identifiers, severities and environments only."""
        from models import AuditLog
        from models.native import NativeFinding
        ids = [self.sca_finding('log4j-core', '2.14.1', cve=c, title=f'{CANARY} title') for c in
               ('CVE-2021-44228', 'CVE-2021-45046')]
        for fid in ids:
            row = self.db.session.get(NativeFinding, fid)
            row.description, row.mitigation, row.refs = f'{CANARY} desc', f'{CANARY} fix', f'https://{CANARY}.example'
        self.db.session.commit()
        self.make_rule(grouping='component_version')
        self.run_rules()
        self.deliver()
        (call,) = [c for c in self.tracker.calls if c[0] == 'create_issue']
        self.assertEqual(call[1], PROJECT)
        self.assertNotIn(CANARY, call[2])
        self.assertNotIn(CANARY, call[3])
        self.db.session.expire_all()
        details = ' '.join(row.detail or '' for row in self.db.session.query(AuditLog))
        self.assertNotIn(CANARY, details)


if __name__ == '__main__':
    unittest.main()
