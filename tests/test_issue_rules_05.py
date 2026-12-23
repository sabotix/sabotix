"""ISSUE-RULES-05: one status chip per decision on an issue rule's page, and the totals in a live rule's header.

- A decision row shows ONE chip: the finding's state once the finding is closed (opened or would open), else the
  decision's own chip. Skipped and Failed rows never change.
- A live rule's header reads Last run, Opened, Fixed, Still open, Failed; a rule in dry run keeps Last run, Matched,
  Would open, Skipped, Failed.
- Opened = every opened decision in the viewer's scope (the Opened tab's number); Fixed and Still open are counted of
  those in SQL, by the ledger's conditions; a viewer's scope narrows all three.
"""
import os
import re
import sys
from datetime import date

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from models.native import NativeIssueRuleDecision
from services import issue_rule_view_service as view
from services.finding_state_service import describe_finding_state
from tests import sql_counter
from tests.intg12_support import RuleCase, naive_utc_now

_CELL = re.compile(r'<div class="u text-muted"[^>]*>\s*(.*?)\s*</div>\s*<div class="m"[^>]*>\s*(.*?)\s*</div>', re.S)


class IssueRules05Test(RuleCase):

    def page(self, rule_id, who='admin', query=''):
        return self.client_for(self.people[who]).get(f'/issue-rules/{rule_id}{query}').get_data(as_text=True)

    @staticmethod
    def header(page):
        """{label: value} of the header cards."""
        start = page.index('data-rule-kpis')
        return {label: value for label, value in _CELL.findall(page[start:start + 6000])}

    @staticmethod
    def rows(page):
        """{finding id: the row's html} of the decision list."""
        parts = re.split(r'<div class="decision-list-row"', page)[1:]
        return {int(re.search(r'data-finding="(\d+)"', part).group(1)): part.split('\n                </div>\n')[0]
                for part in parts}

    def decide(self, rule_id, finding_id, outcome='created', reason=None):
        self.db.session.add(NativeIssueRuleDecision(rule_id=rule_id, finding_id=finding_id, outcome=outcome,
                                                    reason=reason, decided_at=naive_utc_now()))
        self.db.session.commit()

    def ran(self, rule_id):
        rule = self.rule(rule_id)
        rule.last_run_at = naive_utc_now()
        rule.last_run_summary = {'matched': 4, 'staged': 3, 'would_create': 0, 'skipped': {}, 'deferred': {}}
        self.db.session.commit()

    def three_opened(self, rule_id):
        """One finding fixed, one open, one false positive; each with an opened decision. Returns (fixed, open, fp)."""
        fixed = self.make_finding('fixed one', mitigated=True)
        still = self.make_finding('open one')
        false_p = self.make_finding('false positive one', false_p=True)
        for fid in (fixed, still, false_p):
            self.decide(rule_id, fid)
        return fixed, still, false_p

    # -- A: one chip per row ---------------------------------------------------------------------------------------

    def test_one_chip_per_row_for_opened_fixed_opened_open_and_skipped(self):
        rule_id = self.make_rule(name='One chip')
        fixed = self.make_finding('fixed one', mitigated=True)
        still = self.make_finding('open one')
        skipped_closed = self.make_finding('skipped but fixed', mitigated=True)
        self.decide(rule_id, fixed)
        self.decide(rule_id, still)
        self.decide(rule_id, skipped_closed, outcome='skipped', reason='no_target')
        rows = self.rows(self.page(rule_id))

        # opened + finding fixed: only the finding-state chip
        self.assertIn('Fixed', rows[fixed])
        self.assertNotIn('decision-created', rows[fixed])
        self.assertIn('var(--ok)', rows[fixed])
        # opened + finding open: only the decision chip
        self.assertIn('decision-created', rows[still])
        self.assertNotIn('Fixed', rows[still])
        # skipped never changes, even when the finding is fixed: the decision chip, no state chip
        self.assertIn('Skipped', rows[skipped_closed])
        self.assertNotIn('Fixed', rows[skipped_closed])

    def test_would_open_and_other_closed_states_show_only_the_state_chip(self):
        rule_id = self.make_rule(name='Dry one chip', mode='dry_run')
        dup = self.make_finding('duplicate one', duplicate=True)
        self.decide(rule_id, dup, outcome='would_create')
        row = self.rows(self.page(rule_id))[dup]
        self.assertIn('Duplicate', row)
        self.assertNotIn('Would open', row)
        self.assertNotIn('decision-would', row)

    def test_the_issue_closed_chip_in_the_reason_line_stays(self):
        from models.dashboard import IssueLink, LINK_LINKED
        rule_id = self.make_rule(name='Issue chip stays')
        fid = self.make_finding('fixed with closed issue', mitigated=True)
        link = IssueLink(finding_id=fid, tracker_type='gitlab', issue_number='601', status='closed',
                         tracker_state='closed', link_state=LINK_LINKED)
        self.db.session.add(link)
        self.db.session.flush()
        self.db.session.add(NativeIssueRuleDecision(rule_id=rule_id, finding_id=fid, outcome='created',
                                                    issue_link_id=link.id, decided_at=naive_utc_now()))
        self.db.session.commit()
        row = self.rows(self.page(rule_id))[fid]
        self.assertIn('Issue #601 · closed', row)
        self.assertNotIn('decision-created', row)

    # -- B: the header -----------------------------------------------------------------------------------------------

    def test_live_header_reads_last_run_opened_fixed_still_open_failed(self):
        rule_id = self.make_rule(name='Live header')
        self.three_opened(rule_id)
        self.ran(rule_id)
        header = self.header(self.page(rule_id))
        self.assertEqual(list(header), ['Last run', 'Opened', 'Fixed', 'Still open', 'Failed'])
        self.assertEqual(header['Opened'], '3')
        self.assertEqual(header['Fixed'], '1')
        self.assertEqual(header['Still open'], '1')
        self.assertEqual(header['Failed'], '0')
        self.assertNotIn('Matched', header)
        self.assertNotIn('Skipped', header)

    def test_opened_total_is_the_opened_tab_count_and_skipped_decisions_are_left_out(self):
        rule_id = self.make_rule(name='Tab agrees')
        self.three_opened(rule_id)
        self.decide(rule_id, self.make_finding('skipped open one'), outcome='skipped', reason='no_target')
        counts = view.decision_counts(self.db.session, rule_id, None)
        totals = view.decision_totals(self.db.session, rule_id, None)
        self.assertEqual(counts['opened'], 3)
        self.assertEqual(totals, {'opened': 3, 'fixed': 1, 'still_open': 1})

    def test_fixed_is_the_chips_definition(self):
        """The header's Fixed counts exactly the findings whose chip says Fixed: mitigated with no human flag."""
        rule_id = self.make_rule(name='Same definition')
        from models.native import NativeFinding
        ids = {
            'fixed': self.make_finding('a', mitigated=True),
            'fixed_and_fp': self.make_finding('b', mitigated=True, false_p=True),
            'fixed_and_accepted': self.make_finding('c', mitigated=True, risk_accepted=True),
            'open': self.make_finding('d'),
            'closed_no_reason': self.make_finding('e', active=False),
        }
        for fid in ids.values():
            self.decide(rule_id, fid)
        self.db.session.expire_all()
        chip_fixed = 0
        for fid in ids.values():
            f = self.db.session.get(NativeFinding, fid)
            state = describe_finding_state({'active': f.active, 'mitigated_date': f.mitigated, 'false_p': f.false_p,
                                            'risk_accepted': f.risk_accepted, 'duplicate': f.duplicate,
                                            'out_of_scope': f.out_of_scope})
            chip_fixed += state['key'] == 'fixed'
        totals = view.decision_totals(self.db.session, rule_id, None)
        self.assertEqual(totals['fixed'], chip_fixed)
        self.assertEqual(totals['fixed'], 1)
        self.assertEqual(totals['still_open'], 1)

    def test_dry_run_header_is_unchanged(self):
        rule_id = self.make_rule(name='Dry header', mode='dry_run')
        self.three_opened_would(rule_id)
        rule = self.rule(rule_id)
        rule.last_run_at = naive_utc_now()
        rule.last_run_summary = {'matched': 5, 'would_create': 3, 'staged': 0, 'skipped': {'no_target': 2},
                                 'deferred': {}}
        self.db.session.commit()
        header = self.header(self.page(rule_id))
        self.assertEqual(list(header), ['Last run', 'Matched', 'Would open', 'Skipped', 'Failed'])
        self.assertEqual(header['Matched'], '5')
        self.assertEqual(header['Would open'], '3')
        self.assertEqual(header['Skipped'], '2')

    def three_opened_would(self, rule_id):
        ids = [self.make_finding('w1', mitigated=True), self.make_finding('w2'), self.make_finding('w3', false_p=True)]
        for fid in ids:
            self.decide(rule_id, fid, outcome='would_create')
        return ids

    def test_the_viewer_scope_narrows_the_totals(self):
        from models.native import NativeEnvironment, NativeProject, NativeTest
        rule_id = self.make_rule(name='Scoped')
        self.three_opened(rule_id)
        # a second Project with one fixed and one open finding, both with opened decisions
        project = self.db.session.get(NativeProject, self.project_id)
        other = NativeProject(name='other-project', prod_type_id=project.prod_type_id)
        self.db.session.add(other)
        self.db.session.flush()
        env = NativeEnvironment(name='env2', product_id=other.id)
        self.db.session.add(env)
        self.db.session.flush()
        tool_id = self.db.session.get(NativeTest, self._test_id).scan_tool_id
        test = NativeTest(environment_id=env.id, scan_tool_id=tool_id, scan_date=date.today())
        self.db.session.add(test)
        self.db.session.commit()
        for fid in (self.make_finding('o fixed', mitigated=True, test_id=test.id),
                    self.make_finding('o open', test_id=test.id)):
            self.decide(rule_id, fid)

        everything = view.decision_totals(self.db.session, rule_id, None)
        mine = view.decision_totals(self.db.session, rule_id, [self.project_id])
        theirs = view.decision_totals(self.db.session, rule_id, [other.id])
        nothing = view.decision_totals(self.db.session, rule_id, [])
        self.assertEqual(everything, {'opened': 5, 'fixed': 2, 'still_open': 2})
        self.assertEqual(mine, {'opened': 3, 'fixed': 1, 'still_open': 1})
        self.assertEqual(theirs, {'opened': 2, 'fixed': 1, 'still_open': 1})
        self.assertEqual(nothing, {'opened': 0, 'fixed': 0, 'still_open': 0})
        for scope in (None, [self.project_id], [other.id], []):
            self.assertEqual(view.decision_totals(self.db.session, rule_id, scope)['opened'],
                             view.decision_counts(self.db.session, rule_id, scope)['opened'])

    def test_the_totals_are_one_aggregate_statement(self):
        rule_id = self.make_rule(name='One query')
        self.three_opened(rule_id)
        view.decision_totals(self.db.session, rule_id, None)       # warm the mappings
        with sql_counter.statements(self.db.engine, kinds=('select', 'with')) as seen:
            view.decision_totals(self.db.session, rule_id, None)
        self.assertEqual(len(seen), 1)
