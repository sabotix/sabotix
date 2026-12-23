"""Run scan form: the branch warning and the explicit ref choice.

The branch is not part of the Environment, the scanner or the test title, so a second branch scanned into one
Environment lands in the streams the first one reported into. A run scan re-imports, and a successful whole-repository
run closes what it does not report (RUNSCAN-01), so the other branch's findings are closed; the warning says so. The form warns (never refuses) when the ref names a
branch other than the one the Environment was last scanned on, and it keeps the "Queue the scan" section hidden until
a ref has been chosen (no default branch is filled in).
"""
import re
import unittest
from collections import Counter
from datetime import datetime
from unittest.mock import patch

from flask_babel import refresh

from models import db
from models.manual_scan import ManualScanJob
from models.native import NativeScanTool, NativeTest, NativeTestImport
from services.scan_schedule_service import (
    bare_branch_name, branch_differs_from_last_scan, latest_environment_ref_info, names_a_branch)
from tests import sql_counter
from tests.manual_scan_test_utils import ManualScanTestBase


class _Reachable:
    @staticmethod
    def available():
        return True

    @staticmethod
    def list_jobs(namespace=None, label_selector=None):
        return []


def _tag(html, marker):
    """The opening tag that carries the attribute `marker` (matched as a whole attribute name)."""
    found = re.search(r'<(?:div|p)[^>]*\s' + re.escape(marker) + r'(?=[\s>])[^>]*>', html)
    assert found, f'{marker} not on the page'
    return found.group(0)


class BranchHelperTest(unittest.TestCase):

    def test_bare_branch_name_drops_refs_heads(self):
        self.assertEqual(bare_branch_name('refs/heads/release/1.2'), 'release/1.2')
        self.assertEqual(bare_branch_name(' main '), 'main')
        self.assertEqual(bare_branch_name(None), '')

    def test_tags_and_commits_are_not_branches(self):
        self.assertTrue(names_a_branch('main'))
        self.assertTrue(names_a_branch('refs/heads/main'))
        self.assertFalse(names_a_branch('refs/tags/v1.0.0'))
        self.assertFalse(names_a_branch('0123456789abcdef0123456789abcdef01234567'))
        self.assertFalse(names_a_branch('abc1234'))
        self.assertFalse(names_a_branch(''))

    def test_difference_rule(self):
        self.assertTrue(branch_differs_from_last_scan('feature/x', 'main'))
        self.assertFalse(branch_differs_from_last_scan('main', 'refs/heads/main'))
        self.assertFalse(branch_differs_from_last_scan('refs/heads/main', 'main'))
        self.assertFalse(branch_differs_from_last_scan('feature/x', None))
        self.assertFalse(branch_differs_from_last_scan('feature/x', ''))
        self.assertFalse(branch_differs_from_last_scan('refs/tags/v1', 'main'))
        self.assertFalse(branch_differs_from_last_scan('0123456789abcdef0123456789abcdef01234567', 'main'))


class RunFormBranchWarningTest(ManualScanTestBase):

    def setUp(self):
        super().setUp()
        self.enable_manual_scans()
        self.login(self.maintainer.id)

    def _import(self, branch, created, status='ok'):
        tool = db.session.query(NativeScanTool).filter_by(name='CI scanner').first()
        if tool is None:
            tool = NativeScanTool(name='CI scanner')
            db.session.add(tool)
            db.session.flush()
        test = NativeTest(environment_id=self.environment.id, scan_tool_id=tool.id, title='CI scan', branch_tag=branch)
        db.session.add(test)
        db.session.flush()
        db.session.add(NativeTestImport(test_id=test.id, created=created, status=status))
        db.session.commit()

    def _form(self, **query):
        query.setdefault('environment_id', self.environment.id)
        with patch('services.k8s_scan_job_service.default_client', return_value=_Reachable()):
            response = self.client.get('/scans/run', query_string=query)
        self.assertEqual(response.status_code, 200)
        return response.get_data(as_text=True)

    def _warning_shown(self, html):
        return ' hidden' not in _tag(html, 'data-branch-warning')

    # -- the warning ---------------------------------------------------------
    def test_warning_shown_when_the_ref_is_another_branch(self):
        self._import('main', datetime(2026, 10, 1, 9, 0))
        html = self._form(ref='feature/login')
        self.assertTrue(self._warning_shown(html))
        warning = html[html.index('data-branch-warning'):]
        self.assertIn('This Environment was last scanned on branch', warning)
        self.assertRegex(warning, r'data-branch-warning-branch>main</span>')
        self.assertIn('data-branch-warning-date>2026-10-01</span>', warning)
        self.assertIn('data-branch-warning-ref>feature/login</span>', warning)
        # the Environment option carries the data the script compares against
        self.assertIn('data-latest-ref="main"', html)
        self.assertIn('data-latest-ref-date="2026-10-01"', html)

    def test_warning_says_a_whole_repository_scan_closes_the_other_branchs_findings(self):
        """RUNSCAN-01: a run scan re-imports into the scanner's stream, which has no branch, and a successful
        whole-repository run closes what it does not report. The warning says so instead of the old "closes nothing"."""
        self._import('main', datetime(2026, 10, 1, 9, 0))
        html = self._form(ref='feature/login')
        warning = html[html.index('data-branch-warning'):]
        warning = warning[:warning.index('</div>')]
        self.assertIn('mixes both branches', warning)
        self.assertIn('A successful scan of the whole repository closes the findings it does not report', warning)
        self.assertIn('findings only the other branch reported are closed', warning)
        self.assertNotIn('A manual scan closes nothing', warning)
        self.assertNotIn('stay open next to the new ones', warning)
        self.assertNotIn('one scan stream', warning)

    def test_newest_branch_wins_and_failed_imports_do_not_count(self):
        self._import('old-line', datetime(2026, 9, 1, 9, 0))
        self._import('current-line', datetime(2026, 10, 1, 9, 0))
        self._import('broken-line', datetime(2026, 10, 5, 9, 0), status='failed')
        html = self._form(ref='main')
        self.assertIn('data-branch-warning-branch>current-line</span>', html)

    def test_no_warning_on_the_same_branch_with_or_without_refs_heads(self):
        self._import('refs/heads/main', datetime(2026, 10, 1, 9, 0))
        for ref in ('main', 'refs/heads/main'):
            with self.subTest(ref=ref):
                self.assertFalse(self._warning_shown(self._form(ref=ref)))

    def test_no_warning_without_an_earlier_scan(self):
        self.assertFalse(self._warning_shown(self._form(ref='feature/login')))

    def test_no_warning_for_a_tag_or_a_commit(self):
        self._import('main', datetime(2026, 10, 1, 9, 0))
        for ref in ('refs/tags/v1.0.0', '0123456789abcdef0123456789abcdef01234567'):
            with self.subTest(ref=ref):
                self.assertFalse(self._warning_shown(self._form(ref=ref)))

    def test_no_warning_without_a_ref(self):
        self._import('main', datetime(2026, 10, 1, 9, 0))
        self.assertFalse(self._warning_shown(self._form()))

    def test_the_branch_text_is_escaped(self):
        hostile = '<script>alert(1)</script>'
        self._import(hostile, datetime(2026, 10, 1, 9, 0))
        html = self._form(ref='main')
        self.assertTrue(self._warning_shown(html))
        self.assertNotIn(hostile, html)
        self.assertIn('data-branch-warning-branch>&lt;script&gt;alert(1)&lt;/script&gt;</span>', html)
        self.assertIn('data-latest-ref="&lt;script&gt;alert(1)&lt;/script&gt;"', html)

    def test_the_ref_text_is_escaped_too(self):
        self._import('main', datetime(2026, 10, 1, 9, 0))
        html = self._form(ref='x"><img src=x onerror=alert(1)>')
        self.assertNotIn('<img src=x', html)

    def test_turkish_rendering(self):
        self._import('main', datetime(2026, 10, 1, 9, 0))
        self.maintainer.locale = 'tr'
        db.session.commit()
        refresh()
        html = self._form(ref='feature/login')
        self.assertIn('Bu ortam en son', html)
        self.assertIn('Devam etmek için bir branch, tag veya commit seçin.', html)
        self.assertNotIn('This Environment was last scanned on branch', html)

    def test_the_lookup_is_one_statement(self):
        """The branch comes from the query that already fills the Environment select: one statement, no extra."""
        self._import('main', datetime(2026, 10, 1, 9, 0))
        with sql_counter.statements(db.engine) as with_import:
            self._form(ref='feature/login')
        with sql_counter.statements(db.engine) as lookup_alone:
            self.assertEqual(len(latest_environment_ref_info(db.session, [self.environment.id])), 1)
        # the lookup that fills the Environment select also carries the branch and its date: one statement
        self.assertEqual(len([s for s in with_import if 'DISTINCT ON (n_test.environment_id)' in s]), 1)
        self.assertEqual(len(lookup_alone), 1)

    def test_the_page_costs_the_same_with_and_without_an_earlier_scan(self):
        # Settings reads are left out: the import itself reads (and caches) a setting the page would otherwise read
        # once, so their number says nothing about the branch lookup.
        def not_a_setting(statement, parameters):
            return 'FROM system_setting' not in statement

        self._form(ref='feature/login')       # warm-up: first-use caches would skew the first count
        with sql_counter.statements(db.engine, where=not_a_setting, include_parameters=True) as without:
            self._form(ref='feature/login')
        self._import('main', datetime(2026, 10, 1, 9, 0))
        # the import's commit expired the session's objects (the signed-in user, ...): reloading them is not the page's
        # cost, so the page is warmed up again before it is measured
        self._form(ref='feature/login')
        with sql_counter.statements(db.engine, where=not_a_setting, include_parameters=True) as with_import:
            self._form(ref='feature/login')
        self.assertEqual(len(with_import), len(without),
                         (Counter(with_import) - Counter(without), Counter(without) - Counter(with_import)))

    # -- the explicit ref choice ---------------------------------------------
    def test_queue_section_is_hidden_without_a_ref_and_no_default_is_filled_in(self):
        html = self._form()
        self.assertIn(' hidden', _tag(html, 'data-queue-section'))
        self.assertNotIn(' hidden', _tag(html, 'data-queue-needs-ref'))
        self.assertIn('Choose a branch, tag or commit to continue.', html)
        self.assertRegex(html, r'id="refInput"[^>]*value=""')

    def test_the_last_scanned_branch_is_no_longer_prefilled(self):
        self._import('main', datetime(2026, 10, 1, 9, 0))
        html = self._form()
        self.assertRegex(html, r'id="refInput"[^>]*value=""')
        self.assertIn(' hidden', _tag(html, 'data-queue-section'))
        self.assertIn('<option value="main"></option>', html)       # offered as a suggestion

    def test_queue_section_shows_when_a_ref_is_set(self):
        html = self._form(ref='main')
        self.assertNotIn(' hidden', _tag(html, 'data-queue-section'))
        self.assertIn(' hidden', _tag(html, 'data-queue-needs-ref'))

    def test_the_default_branch_is_a_suggestion_only(self):
        html = self._form()
        self.assertIn('<datalist id="refSuggestions" data-default-branch="main">', html)

    # -- the server still refuses a missing ref ------------------------------
    def test_post_without_a_ref_is_refused_with_a_message(self):
        with patch('services.k8s_scan_job_service.default_client', return_value=_Reachable()):
            response = self.client.post('/scans/run', data={
                'environment_id': self.environment.id, 'ref': '', 'scope': ''}, follow_redirects=True)
        html = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn('A branch or tag is required.', html)
        self.assertEqual(db.session.query(ManualScanJob).count(), 0)
