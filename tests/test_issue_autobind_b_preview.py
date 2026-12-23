"""ISSUE-AUTOBIND-01 part B: the rollout preview `/config/issue-targets` (plan §8 "Preview", §3.1, §3.4, §4.4, §4.5, Q4 a).

- Who: admin and sec_admin read it; every other role gets the 404 of a page that does not exist, a manager's POST the
  central guard's 403, a person who is not signed in the sign-in redirect.
- What: every Project with its Product, address, target, layer and problem; each layer and each problem code; the
  counts of the whole installation; the layer, problem and text filters (an unknown value is no filter).
- Check targets: one `validate_target` per distinct (connection, target) pair of the rows shown, one after the other,
  at most 150 pairs and 80 seconds in one request; a refusal says its fixed reason, a crash a reference, never the
  tracker's words; the pairs beyond the cap are said to be unchecked.
- Nothing is written: no audit row, no setting, no binding, no link.
- Statements: the page's reads do not grow with the number of Projects.
- The link beside the switch (admin and sec_admin only) and the template's markup rules.
"""
import html
import os
import re
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests.issue_autobind_support import PageCase  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
PAGE = '/config/issue-targets'
CHECK = '/config/issue-targets/check'
ROW = re.compile(r'<tr data-project="(\d+)" data-layer="(\w+)"(?: data-problem="(\w+)")?>')
CRASH_WORDS = 'boom: token glpat-LEAK in the tracker answer'
TRACKER_WORDS = '404 Project Not Found: private words of the tracker'


class PreviewCase(PageCase):

    def setUp(self):
        super().setUp()
        from models import User
        for uid, role in (('b-manager', 'manager'), ('b-po', 'po')):
            user = User(id=uid, name=uid, email=f'{uid}@example.com')
            user.role = role
            self.db.session.add(user)
            self.people[role] = user
        self.db.session.commit()

    # -- projects --------------------------------------------------------------------------------------------------

    def projects(self, *specs):
        """Projects with environments in one commit: each spec is (name, [address, ...]); {name: id}."""
        from models.native import NativeEnvironment, NativeProduct, NativeProject
        portfolio = self.db.session.query(NativeProduct).first()
        made = {}
        for name, addresses in specs:
            project = NativeProject(name=name, prod_type_id=portfolio.id)
            self.db.session.add(project)
            self.db.session.flush()
            for number, address in enumerate(addresses or [None]):
                self.db.session.add(NativeEnvironment(name=f'env{number}', product_id=project.id,
                                                      source_code_management_uri=address))
            made[name] = project.id
        self.db.session.commit()
        return made

    def row_binding(self, project_id, ref, *, enabled=True):
        from models.native import NativeIssueTrackerBinding
        self.db.session.add(NativeIssueTrackerBinding(project_id=project_id, connection_id=self.connection.id,
                                                      target_ref=ref, enabled=enabled))
        self.db.session.commit()

    def scenario(self):
        """Every problem code and the project and automatic layers; {name: id}. The main project stays automatic."""
        self.make_connection(name='Switched off', host='off.example.com', enabled=False)
        self.make_connection(name='Without issues', host='noissues.example.com', issues=False)
        self.make_connection(name='Cloud GitHub', host='github.com', provider='github', edition='cloud')
        ids = self.projects(
            ('p-auto-dup', ['https://GITLAB.example.com/grp/app.git']),
            ('p-auto-two', ['https://gitlab.example.com/grp/two']),
            ('p-noaddr', []),
            ('p-nohost', ['https://elsewhere.example.org/x/y']),
            ('p-off', ['https://off.example.com/a/b']),
            ('p-noissues', ['https://noissues.example.com/a/b']),
            ('p-github', ['https://github.com/o/r']),
            ('p-badpath', ['https://gitlab.example.com/']),
            ('p-ambiguous', ['https://gitlab.example.com/grp/one', 'https://gitlab.example.com/grp/other']),
            ('p-disabled', ['https://gitlab.example.com/grp/dis']),
            ('p-chosen', ['https://gitlab.example.com/grp/ignored']))
        self.row_binding(ids['p-disabled'], 'dis/abled', enabled=False)
        self.row_binding(ids['p-chosen'], 'chosen/here')
        ids['main'] = self.project_id
        return ids

    # -- reading the page ------------------------------------------------------------------------------------------

    def get(self, who='admin', query=''):
        return self.client_for(self.people[who]).get(PAGE + query)

    def post(self, who='admin', **form):
        return self.client_for(self.people[who]).post(CHECK, data=form)

    @staticmethod
    def text(response):
        return html.unescape(response.get_data(as_text=True))

    def rows(self, response):
        return {int(pid): (layer, problem or None) for pid, layer, problem in ROW.findall(self.text(response))}

    def tbody(self, response, project_id):
        page = self.text(response)
        start = page.index(f'<tr data-project="{project_id}"')
        return page[start:page.index('</tr>', start)]


class FakeValidator:
    """`validate_target` as a tracker would answer it: records each (connection id, ref), refuses one target, crashes
    on another, and fails the test if two calls overlap (the Check is sequential)."""

    def __init__(self, refuse=(), crash=()):
        self.calls, self.active, self.refuse, self.crash = [], False, set(refuse), set(crash)

    def __call__(self, connection, target_ref, **kwargs):
        from services.issue_binding_service import TargetValidation
        assert not self.active, 'two checks overlapped'
        self.active = True
        try:
            self.calls.append((connection.id, target_ref))
            if target_ref in self.crash:
                raise RuntimeError(CRASH_WORDS)
            if target_ref in self.refuse:
                return TargetValidation(ok=False, reason='target_missing', error_class='target_missing',
                                        message=TRACKER_WORDS)
            return TargetValidation(ok=True, reason='ok', message='ok', facts=(('visibility', 'private'),))
        finally:
            self.active = False


class AccessTest(PreviewCase):

    def test_admin_and_sec_admin_read_the_page(self):
        for who in ('admin', 'sec_admin'):
            response = self.get(who)
            self.assertEqual(response.status_code, 200, who)
            self.assertIn('Issue targets', self.text(response), who)

    def test_every_other_role_gets_a_404(self):
        for who in ('owner', 'maintainer', 'developer', 'po', 'manager'):
            self.assertEqual(self.get(who).status_code, 404, who)
            self.assertEqual(self.get(who, '?layer=none').status_code, 404, who)

    def test_the_check_is_for_the_same_two_roles(self):
        validator = FakeValidator()
        with patch('services.issue_binding_service.validate_target', validator):
            for who in ('owner', 'maintainer', 'developer', 'po'):
                self.assertEqual(self.post(who).status_code, 404, who)
            self.assertIn(self.post('manager').status_code, (403, 404), 'the read-only guard answers first')
        self.assertEqual(validator.calls, [], 'no tracker was asked for a refused person')
        with patch('services.issue_binding_service.validate_target', validator):
            for who in ('admin', 'sec_admin'):
                self.assertEqual(self.post(who).status_code, 200, who)

    def test_a_person_who_is_not_signed_in_is_sent_to_sign_in(self):
        for method, path in (('get', PAGE), ('post', CHECK)):
            response = getattr(self.app.test_client(), method)(path)
            self.assertEqual(response.status_code, 302, path)
            self.assertNotIn('issue-targets', response.headers['Location'].split('?')[0])


class RowsTest(PreviewCase):

    def test_each_layer_and_each_problem_is_shown(self):
        ids = self.scenario()
        response = self.get()
        rows = self.rows(response)
        expected = {
            'main': ('automatic', None), 'p-auto-dup': ('automatic', None), 'p-auto-two': ('automatic', None),
            'p-chosen': ('project', None), 'p-disabled': ('project', 'disabled'),
            'p-noaddr': ('none', 'no_repository_address'), 'p-nohost': ('none', 'host_without_connection'),
            'p-off': ('none', 'connection_disabled'), 'p-noissues': ('none', 'connection_issues_off'),
            'p-github': ('none', 'provider_not_automatic'), 'p-badpath': ('none', 'address_not_a_target'),
            'p-ambiguous': ('none', 'ambiguous_addresses')}
        self.assertEqual(rows, {ids[name]: want for name, want in expected.items()})
        page = self.text(response)
        from services.issue_target_service import problem_sentence
        for code in ('no_repository_address', 'host_without_connection', 'connection_disabled',
                     'connection_issues_off', 'provider_not_automatic', 'address_not_a_target',
                     'ambiguous_addresses', 'disabled'):
            self.assertIn(problem_sentence(code), page, code)

    def test_a_row_names_the_project_the_product_the_address_the_target_and_the_connection(self):
        response = self.get()
        row = self.tbody(response, self.project_id)
        self.assertIn('intg02c-project', row)
        self.assertIn('Product intg02c portfolio', row)
        self.assertIn('1 environment', row)
        self.assertIn('https://gitlab.example.com/grp/app', row)
        self.assertIn('grp/app', row)
        self.assertIn('connection Company GitLab', row)
        self.assertIn('Automatic', row)
        self.assertNotIn(' data-problem="', row, 'no problem on this row')

    def test_a_project_row_shows_its_own_target_and_a_disabled_one_shows_none(self):
        ids = self.scenario()
        response = self.get()
        self.assertIn('chosen/here', self.tbody(response, ids['p-chosen']))
        self.assertIn('Chosen here', self.tbody(response, ids['p-chosen']))
        disabled = self.tbody(response, ids['p-disabled'])
        self.assertNotIn('dis/abled', disabled)
        self.assertIn('Chosen here', disabled)

    def test_the_ambiguous_project_lists_both_addresses(self):
        ids = self.scenario()
        row = self.tbody(self.get(), ids['p-ambiguous'])
        self.assertIn('https://gitlab.example.com/grp/one', row)
        self.assertIn('https://gitlab.example.com/grp/other', row)
        self.assertIn('2 environments', row)

    def test_product_and_installation_layers_are_drawn_from_the_default_rows(self):
        """Part C's rows: a Product's default covers the Projects of that Product, the installation's the rest; both
        are drawn with their chip and their target (the preview used to stand in for them)."""
        from models.native import (NativeEnvironment, NativeIssueTrackerBinding, NativeProduct, NativeProject)
        ids = self.projects(('p-inst', ['https://gitlab.example.com/grp/i']))
        other = NativeProduct(name='Other product')
        self.db.session.add(other)
        self.db.session.flush()
        project = NativeProject(name='p-prod', prod_type_id=other.id)
        self.db.session.add(project)
        self.db.session.flush()
        self.db.session.add(NativeEnvironment(name='env0', product_id=project.id,
                                              source_code_management_uri='https://gitlab.example.com/grp/p'))
        ids['p-prod'] = project.id
        for scope, ref, product_type_id in (('product', 'product/target', other.id),
                                            ('installation', 'installation/target', None)):
            self.db.session.add(NativeIssueTrackerBinding(scope_type=scope, product_type_id=product_type_id,
                                                          connection_id=self.connection.id, target_ref=ref))
        self.db.session.commit()
        response = self.get()
        rows = self.rows(response)
        self.assertEqual(rows[ids['p-prod']], ('product', None))
        self.assertEqual(rows[ids['p-inst']], ('installation', None))
        self.assertIn('From Product default', self.tbody(response, ids['p-prod']))
        self.assertIn('From installation default', self.tbody(response, ids['p-inst']))
        self.assertIn('product/target', self.tbody(response, ids['p-prod']))
        self.assertIn('installation/target', self.tbody(response, ids['p-inst']))

    def test_switched_off_the_automatic_rows_still_show_what_would_happen(self):
        self.scenario()
        self.auto(False)
        response = self.get()
        page = self.text(response)
        self.assertEqual(self.rows(response)[self.project_id], ('automatic', None))
        self.assertIn('Automatic targets are off', page)
        self.assertIn('data-status-band="issue-targets-off"', page)
        self.assertIn('/config/connected-features#automatic-issues', page)
        self.auto(True)
        page = self.text(self.get())
        self.assertIn('Automatic targets are on', page)
        self.assertNotIn('issue-targets-off', page)

    def test_the_counts_are_the_installation_s_and_the_boxes_link_to_the_filter(self):
        self.scenario()
        from services import issue_target_preview_service as preview
        data = preview.build()
        self.assertEqual(data.total, 12)
        self.assertEqual(data.counts, {'project': 2, 'product': 0, 'installation': 0, 'automatic': 3, 'none': 7})
        self.assertEqual(data.problem_counts['disabled'], 1)
        self.assertEqual(data.problem_counts['host_without_connection'], 1)
        page = self.text(self.get('admin', '?layer=none'))
        counts = page[page.index('data-issue-target-counts'):page.index('id="issueTargetsFilter"')]
        cells = {}
        for cell in counts.split('kpi-cell"')[1:]:
            label = re.search(r'<div class="u text-muted"[^>]*>\s*(.*?)\s*</div>', cell, re.S).group(1)
            cells[label] = int(re.search(r'class="m"[^>]*>\s*(\d+)\s*<', cell).group(1))
        self.assertEqual(cells, {'Projects': 12, 'Chosen on the project': 2, 'From a Product default': 0,
                                 'From the installation default': 0, 'Automatic from the repository': 3,
                                 'No target': 7}, 'the boxes count every project, not the rows the filter keeps')
        self.assertIn('/config/issue-targets?layer=automatic', counts)


class FilterTest(PreviewCase):

    def ids_of(self, ids, response):
        names = {pid: name for name, pid in ids.items()}
        return sorted(names[pid] for pid in self.rows(response))

    def test_layer_filter(self):
        ids = self.scenario()
        self.assertEqual(self.ids_of(ids, self.get('admin', '?layer=project')), ['p-chosen', 'p-disabled'])
        self.assertEqual(self.ids_of(ids, self.get('admin', '?layer=automatic')), ['main', 'p-auto-dup', 'p-auto-two'])
        self.assertEqual(len(self.rows(self.get('admin', '?layer=none'))), 7)

    def test_problem_filter(self):
        ids = self.scenario()
        self.assertEqual(self.ids_of(ids, self.get('admin', '?problem=host_without_connection')), ['p-nohost'])
        self.assertEqual(self.ids_of(ids, self.get('admin', '?problem=disabled')), ['p-disabled'])
        self.assertEqual(self.ids_of(ids, self.get('admin', '?layer=none&problem=disabled')), [])
        self.assertIn('No project matches these filters.', self.text(self.get('admin', '?layer=none&problem=disabled')))

    def test_text_filter_reads_project_product_address_and_target(self):
        ids = self.scenario()
        self.assertEqual(self.ids_of(ids, self.get('admin', '?q=ELSEWHERE')), ['p-nohost'])
        self.assertEqual(self.ids_of(ids, self.get('admin', '?q=chosen/here')), ['p-chosen'])
        self.assertEqual(self.ids_of(ids, self.get('admin', '?q=p-auto')), ['p-auto-dup', 'p-auto-two'])
        self.assertEqual(len(self.rows(self.get('admin', '?q=intg02c%20portfolio'))), 12)

    def test_an_unknown_layer_or_problem_is_no_filter(self):
        self.scenario()
        response = self.get('admin', '?layer=nonsense&problem=%3Cscript%3E&q=')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(self.rows(response)), 12)
        self.assertNotIn('value="<script>', self.text(response))
        self.assertNotIn('&lt;script&gt;', self.text(response), 'an unknown value is dropped, never echoed')

    def test_a_typed_text_is_escaped(self):
        self.scenario()
        page = self.get('admin', '?q=%22%3E%3Cscript%3Ealert(1)%3C/script%3E').get_data(as_text=True)
        self.assertNotIn('<script>alert(1)', page)


class CheckTest(PreviewCase):

    def check(self, validator, **form):
        with patch('services.issue_binding_service.validate_target', validator):
            return self.post('admin', **form)

    def test_one_call_per_distinct_pair_in_order_and_each_row_shows_its_answer(self):
        ids = self.scenario()
        validator = FakeValidator(refuse={'grp/two'}, crash={'chosen/here'})
        response = self.check(validator)
        self.assertEqual(response.status_code, 200)
        # The main project and p-auto-dup name the same repository (case, `.git`): one call for both.
        self.assertEqual(sorted(ref for _cid, ref in validator.calls), ['chosen/here', 'grp/app', 'grp/two'])
        self.assertEqual(len(validator.calls), 3)
        self.assertEqual(len(set(validator.calls)), 3)
        self.assertEqual([r for _c, r in validator.calls], ['grp/app', 'grp/two', 'chosen/here'],
                         'in the order the rows are shown')
        self.assertTrue(all(cid == self.connection.id for cid, _ref in validator.calls))
        for name in ('main', 'p-auto-dup'):
            cell = self.tbody(response, ids[name])
            self.assertIn('data-check', cell)
            self.assertRegex(cell, r'OK\s*</span>')
            self.assertIn('Private', cell)
        two = self.tbody(response, ids['p-auto-two'])
        self.assertIn('Failed', two)
        self.assertIn('The tracker could not find this target', two)
        crash = self.tbody(response, ids['p-chosen'])
        self.assertIn('Error', crash)
        self.assertRegex(crash, r'could not be checked \(reference [^)\s]+\)')
        for name in ('p-noaddr', 'p-nohost', 'p-github', 'p-disabled', 'p-ambiguous'):
            self.assertNotIn('data-check-text', self.tbody(response, ids[name]), name)

    def test_the_trackers_own_words_and_a_crash_s_text_never_reach_the_page(self):
        self.scenario()
        response = self.check(FakeValidator(refuse={'grp/two'}, crash={'chosen/here'}))
        page = response.get_data(as_text=True)
        for words in (TRACKER_WORDS, CRASH_WORDS, 'glpat-LEAK', 'RuntimeError', 'Traceback'):
            self.assertNotIn(words, page)

    def test_the_summary_says_what_was_read(self):
        self.scenario()
        response = self.check(FakeValidator(refuse={'grp/two'}, crash={'chosen/here'}))
        page = self.text(response)
        self.assertRegex(page, r'Checked 3 distinct targets in [0-9.]+ s: 2 not OK, 0 with a warning, 0 not checked\.')
        self.assertIn('Nothing is written by this page.', page)

    def test_the_check_reads_the_rows_the_filters_keep(self):
        ids = self.scenario()
        validator = FakeValidator()
        response = self.check(validator, layer='project')
        self.assertEqual([r for _c, r in validator.calls], ['chosen/here'], 'p-disabled has no target to read')
        self.assertEqual(set(self.rows(response)), {ids['p-chosen'], ids['p-disabled']})
        validator = FakeValidator()
        self.check(validator, layer='none')
        self.assertEqual(validator.calls, [], 'rows without a target are never read')
        validator = FakeValidator()
        self.check(validator, layer='bogus', problem='bogus', q='')
        self.assertEqual(len(validator.calls), 3, 'an unknown filter is no filter')

    def test_a_warning_is_shown_as_one(self):
        from services.issue_binding_service import TargetValidation
        self.scenario()

        def warn(connection, ref, **kwargs):
            return TargetValidation(ok=True, reason='ok', message='ok', warnings=('low_access',))
        response = self.check(warn)
        self.assertIn('OK, with a warning', self.tbody(response, self.project_id))
        self.assertIn('Reporter role', self.tbody(response, self.project_id))

    def test_more_than_150_pairs_read_150_and_say_which_were_left(self):
        self.projects(*[(f'bulk-{number:03d}', [f'https://gitlab.example.com/bulk/p{number:03d}'])
                        for number in range(152)])
        validator = FakeValidator()
        response = self.check(validator)
        page = self.text(response)
        self.assertEqual(len(validator.calls), 150)
        self.assertEqual(len(set(validator.calls)), 150, 'one call per distinct pair')
        self.assertEqual(page.count('data-check-text="not_checked"'), 3, '153 pairs: 3 are left out')
        self.assertIn('Not checked: at most 150 targets are read in one request.', page)
        self.assertRegex(page, r'Checked 150 distinct targets in [0-9.]+ s: 0 not OK, 0 with a warning, 3 not checked\.')

    def test_the_time_budget_stops_the_asking(self):
        from services import issue_target_preview_service as preview
        self.scenario()
        data = preview.build()
        ticks = iter(range(0, 1000, 50))
        validator = FakeValidator()
        found = preview.run_checks(data.shown, validator=validator, clock=lambda: next(ticks), budget=80)
        states = sorted(check.state for check in found.values())
        self.assertEqual(len(validator.calls), 1, 'the clock passed 80 before the second call')
        self.assertEqual(states, ['not_checked', 'not_checked', 'ok'])
        left = [check for check in found.values() if check.state == 'not_checked'][0]
        self.assertIn('ran out of time', left.text)

    def test_a_connection_that_stopped_taking_issues_is_not_asked(self):
        from services import issue_target_preview_service as preview
        self.scenario()
        data = preview.build()
        self.connection.issues_enabled = False
        self.db.session.commit()
        validator = FakeValidator()
        found = preview.run_checks(data.shown, validator=validator)
        self.assertEqual(validator.calls, [])
        self.assertEqual({check.state for check in found.values()}, {'failed'})


class NothingWrittenTest(PreviewCase):

    def snapshot(self):
        from models import AuditLog, SystemSetting
        from models.dashboard import IssueLink
        from models.native import NativeIssueTrackerBinding, NativeLifecycleOutbox
        self.db.session.expire_all()
        q = self.db.session.query
        return {
            'audit': q(AuditLog).count(), 'links': q(IssueLink).count(),
            'bindings': sorted((b.id, b.target_ref, b.enabled, b.last_validated_at, b.last_validation_error_class)
                               for b in q(NativeIssueTrackerBinding).all()),
            'settings': sorted((s.key, s.value) for s in q(SystemSetting).all()),
            'outbox': q(NativeLifecycleOutbox).count()}

    def test_neither_the_page_nor_the_check_writes_anything(self):
        self.scenario()
        before = self.snapshot()
        self.get('admin')
        self.get('sec_admin', '?layer=none')
        self.assertEqual(self.snapshot(), before, 'the page')
        self.check_all(FakeValidator(refuse={'grp/two'}, crash={'chosen/here'}))
        self.assertEqual(self.snapshot(), before, 'the Check')

    def check_all(self, validator):
        with patch('services.issue_binding_service.validate_target', validator):
            for who in ('admin', 'sec_admin'):
                self.assertEqual(self.post(who).status_code, 200)

    def test_the_tracker_is_asked_nothing_by_the_page_itself(self):
        self.scenario()
        self.get('admin')
        self.assertEqual(self.rec.calls, [], 'a GET reads the database only')

    def test_the_real_check_reads_only_and_stores_no_stamp(self):
        """Through the real `validate_target` and the recording tracker: GET requests only, nothing stored."""
        from tests.intg05_support import gitlab_project
        self.answer_project(gitlab_project())
        before = self.snapshot()
        response = self.post('admin')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(self.rec.paths(), [('GET', '/api/v4/projects/grp%2Fapp')])
        self.assertEqual(self.rec.writes(), [])
        self.assertRegex(self.tbody(response, self.project_id), r'OK\s*</span>')
        self.assertEqual(self.snapshot(), before)


class StatementBudgetTest(PreviewCase):
    """The page's reads are fixed: `resolve_targets(preview=True)` once, plus the Project list and the connections.
    More Projects on the same hosts add no statement."""
    # Part D adds one statement (the approved pairs, read once when a Project has a row of its own, for the
    # "Chosen here (target not approved)" mark): 18 and 20 before, 19 and 21 measured with it.
    BUILD_CEILING = 19
    PAGE_CEILING = 21

    def count(self, call):
        """The statements the current thread sends while `call` runs (`tests/sql_counter.py`), after one unmeasured
        call so that the settings cache is warm in both measurements."""
        from tests import sql_counter
        call()
        self.db.session.expire_all()
        with sql_counter.statements(self.db.engine) as seen:
            call()
        return seen

    def test_build_has_a_fixed_statement_count(self):
        from services import issue_target_preview_service as preview
        self.scenario()
        small = self.count(preview.build)
        self.assertLessEqual(len(small), self.BUILD_CEILING, '\n'.join(s[:90] for s in small))
        self.projects(*[(f'more-{n:03d}', [f'https://gitlab.example.com/more/p{n}']) for n in range(40)],
                      *[(f'none-{n:03d}', []) for n in range(10)])
        large = self.count(preview.build)
        self.assertEqual(len(large), len(small), 'the count does not grow with the number of projects')

    def test_the_page_has_a_fixed_statement_count(self):
        self.scenario()
        client = self.client_for(self.people['admin'])
        small = self.count(lambda: client.get(PAGE))
        self.assertLessEqual(len(small), self.PAGE_CEILING, '\n'.join(s[:90] for s in small))
        self.projects(*[(f'more-{n:03d}', [f'https://gitlab.example.com/more/p{n}']) for n in range(40)])
        large = self.count(lambda: client.get(PAGE))
        # The settings cache re-reads `system_setting` when its time is up (20 once, 19 another time): a read that
        # does not depend on the projects. Everything else must be the same number.
        def own(seen):
            return [x for x in seen if 'FROM system_setting' not in x]
        self.assertEqual(len(own(large)), len(own(small)), 'the page does not read more for more projects')
        self.assertLessEqual(len(large), self.PAGE_CEILING)

    def test_resolve_targets_is_called_once(self):
        from services import issue_target_preview_service as preview
        from services import issue_target_service as targets
        self.scenario()
        with patch.object(targets, 'resolve_targets', wraps=targets.resolve_targets) as resolve:
            preview.build()
        self.assertEqual(resolve.call_count, 1)
        self.assertTrue(resolve.call_args.kwargs['preview'])


class SettingsLinkTest(PreviewCase):

    def features(self, who):
        response = self.client_for(self.people[who]).get('/config/connected-features')
        self.assertEqual(response.status_code, 200, who)
        return self.text(response)

    def test_admin_and_sec_admin_get_the_link_beside_the_switch(self):
        for who in ('admin', 'sec_admin'):
            page = self.features(who)
            block = page[page.index('data-help-link="ISSUE_AUTO_TARGET_ENABLED"'):]
            self.assertIn('href="/config/issue-targets"', block[:300], who)
            self.assertIn('Preview the targets before turning this on', block[:500], who)

    def test_a_manager_who_reads_the_page_gets_no_link_to_a_page_that_is_a_404_for_them(self):
        self.assertNotIn('data-help-link', self.features('manager'))

    def test_the_project_page_note_links_it_for_admin_and_sec_admin_only(self):
        self.auto(False)
        link = '/config/issue-targets'
        for who, shown in (('admin', True), ('sec_admin', True), ('owner', False)):
            page = self.text(self.client_for(self.people[who]).get(f'/project/{self.project_id}'))
            self.assertEqual(link in page, shown, who)


class MarkupTest(unittest.TestCase):

    def test_template_rules(self):
        source = (ROOT / 'templates' / 'config' / 'issue_targets.html').read_text()
        self.assertNotIn('<script', source)
        self.assertNotRegex(source, r'\son[a-z]+=')
        self.assertNotRegex(source, r'#[0-9a-fA-F]{3,6}\b')

    def test_the_i18n_lint_is_clean(self):
        sys.path.insert(0, str(ROOT / 'scripts'))
        import i18n_lint
        files = [ROOT / 'templates' / 'config' / 'issue_targets.html']
        self.assertEqual(i18n_lint.lint_files(files), [])

    def test_the_route_is_a_blueprint_of_its_own_and_audits_nothing(self):
        source = (ROOT / 'routes' / 'issue_target_preview.py').read_text()
        self.assertNotIn('log_action', source)
        self.assertNotIn('commit', source)


if __name__ == '__main__':
    unittest.main()
