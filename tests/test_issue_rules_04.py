"""ISSUE-RULES-04: The decisions list on an issue rule shows each finding's current lifecycle state
and indicates when the linked issue is closed on the tracker.

- Three decisions of a rule:
  1. finding open + issue open -> no state chip / issue chip "Issue #N" / decision chip "Opened"
  2. finding mitigated + issue closed -> "Fixed" chip (instead of the decision chip, ISSUE-RULES-05) + "Issue #N · closed"
  3. finding false positive + issue open -> "False positive" chip (instead of the decision chip) + issue open
- Query count does not grow with the number of rows on the page (constant on a 25-row page).
- Other lifecycle states: risk accepted, duplicate, out of scope.
- Orphaned links remain marked with the existing sentence and are not treated as closed issues.
"""
import os
import re
import sys
import unittest
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from models.dashboard import IssueLink, LINK_LINKED, LINK_ORPHANED
from models.native import NativeIssueRuleDecision
from services import issue_rule_service as engine
from services import issue_rule_view_service as view
from tests import sql_counter
from tests.intg12_support import RuleCase, naive_utc_now


class IssueRules04Test(RuleCase):

    def get(self, who, path, **kwargs):
        return self.client_for(self.people[who]).get(path, **kwargs)

    def test_three_decisions_display_finding_state_and_issue_closed_state(self):
        rule_id = self.make_rule(name='State Rule')
        rule = self.rule(rule_id)

        # 1. Finding open + issue open
        f_open = self.make_finding('SQLi open finding', severity='High')
        link_open = IssueLink(
            finding_id=f_open, tracker_type='gitlab', issue_number='101',
            status='opened', tracker_state='opened', link_state=LINK_LINKED,
        )
        self.db.session.add(link_open)
        self.db.session.flush()
        d_open = NativeIssueRuleDecision(
            rule_id=rule_id, finding_id=f_open, outcome='created', issue_link_id=link_open.id,
            decided_at=naive_utc_now(),
        )
        self.db.session.add(d_open)

        # 2. Finding mitigated + issue closed
        f_mitigated = self.make_finding('XSS mitigated finding', severity='High', mitigated=True)
        link_closed = IssueLink(
            finding_id=f_mitigated, tracker_type='gitlab', issue_number='102',
            status='closed', tracker_state='closed', link_state=LINK_LINKED,
        )
        self.db.session.add(link_closed)
        self.db.session.flush()
        d_mitigated = NativeIssueRuleDecision(
            rule_id=rule_id, finding_id=f_mitigated, outcome='created', issue_link_id=link_closed.id,
            decided_at=naive_utc_now(),
        )
        self.db.session.add(d_mitigated)

        # 3. Finding false positive + issue open
        f_fp = self.make_finding('RCE false positive finding', severity='High', false_p=True)
        link_fp = IssueLink(
            finding_id=f_fp, tracker_type='gitlab', issue_number='103',
            status='opened', tracker_state='opened', link_state=LINK_LINKED,
        )
        self.db.session.add(link_fp)
        self.db.session.flush()
        d_fp = NativeIssueRuleDecision(
            rule_id=rule_id, finding_id=f_fp, outcome='created', issue_link_id=link_fp.id,
            decided_at=naive_utc_now(),
        )
        self.db.session.add(d_fp)
        self.db.session.commit()

        # Service-level verification
        rows, total = view.decision_rows(self.db.session, rule, None, 'all', 1)
        self.assertEqual(total, 3)
        row_by_fid = {r['finding_id']: r for r in rows}

        # Row 1: finding open -> no finding_state chip, issue open
        r1 = row_by_fid[f_open]
        self.assertIsNone(r1['finding_state'])
        self.assertFalse(r1['issue_closed'])
        self.assertEqual(r1['outcome'], 'created')
        self.assertEqual(r1['number'], '101')

        # Row 2: finding mitigated -> 'fixed' state with --ok dot, issue closed
        r2 = row_by_fid[f_mitigated]
        self.assertIsNotNone(r2['finding_state'])
        self.assertEqual(r2['finding_state']['key'], 'fixed')
        self.assertEqual(r2['finding_state']['label'], 'Fixed')
        self.assertEqual(r2['finding_state']['dot'], 'var(--ok)')
        self.assertTrue(r2['issue_closed'])
        self.assertEqual(r2['outcome'], 'created')
        self.assertEqual(r2['number'], '102')

        # Row 3: finding false positive -> 'false_positive' state with --ink-3 dot, issue open
        r3 = row_by_fid[f_fp]
        self.assertIsNotNone(r3['finding_state'])
        self.assertEqual(r3['finding_state']['key'], 'false_positive')
        self.assertEqual(r3['finding_state']['label'], 'False positive')
        self.assertEqual(r3['finding_state']['dot'], 'var(--ink-3)')
        self.assertFalse(r3['issue_closed'])
        self.assertEqual(r3['outcome'], 'created')
        self.assertEqual(r3['number'], '103')

        # Rendered page verification
        page = self.get('admin', f'/issue-rules/{rule_id}').get_data(as_text=True)

        # ISSUE-RULES-05: one chip per row. The open finding keeps the decision chip "Opened"; the two closed findings
        # show their own state ("Fixed", "False positive") instead of it.
        self.assertEqual(page.count('decision-created'), 1)

        # Extract rows from HTML
        # Row 1 (open finding):
        # - Has Issue #101
        # - Does NOT have "Issue #101 · closed"
        self.assertIn('Issue #101', page)
        self.assertNotIn('Issue #101 · closed', page)

        # Row 2 (mitigated finding):
        # - Has "Fixed" chip with var(--ok)
        # - Has "Issue #102 · closed" with text-muted
        self.assertIn('Fixed', page)
        self.assertIn('Issue #102 · closed', page)
        self.assertIn('var(--ok)', page)

        # Row 3 (false positive finding):
        # - Has "False positive" chip with var(--ink-3)
        # - Has "Issue #103"
        # - Does NOT have "Issue #103 · closed"
        self.assertIn('False positive', page)
        self.assertIn('Issue #103', page)
        self.assertNotIn('Issue #103 · closed', page)
        # Each issue number appears exactly once (no duplicate chips)
        self.assertEqual(page.count('Issue #101'), 1)
        self.assertEqual(page.count('Issue #102'), 1)
        self.assertEqual(page.count('Issue #103'), 1)
        self.assertEqual(page.count('Issue #102 · closed'), 1)
        self.assertEqual(page.count('Issue #101 · closed'), 0)
        self.assertEqual(page.count('Issue #103 · closed'), 0)

    def test_other_finding_states_display_expected_chips(self):
        rule_id = self.make_rule(name='Other States Rule')
        rule = self.rule(rule_id)

        f_ra = self.make_finding('Risk accepted finding', risk_accepted=True)
        f_dup = self.make_finding('Duplicate finding', duplicate=True)
        f_oos = self.make_finding('Out of scope finding', out_of_scope=True)

        for fid in (f_ra, f_dup, f_oos):
            self.db.session.add(NativeIssueRuleDecision(
                rule_id=rule_id, finding_id=fid, outcome='created',
                decided_at=naive_utc_now(),
            ))
        self.db.session.commit()

        rows, total = view.decision_rows(self.db.session, rule, None, 'all', 1)
        self.assertEqual(total, 3)
        row_by_fid = {r['finding_id']: r for r in rows}

        self.assertEqual(row_by_fid[f_ra]['finding_state']['key'], 'risk_accepted')
        self.assertEqual(row_by_fid[f_ra]['finding_state']['label'], 'Risk accepted')
        self.assertEqual(row_by_fid[f_ra]['finding_state']['dot'], 'var(--ink-3)')

        self.assertEqual(row_by_fid[f_dup]['finding_state']['key'], 'duplicate')
        self.assertEqual(row_by_fid[f_dup]['finding_state']['label'], 'Duplicate')
        self.assertEqual(row_by_fid[f_dup]['finding_state']['dot'], 'var(--ink-3)')

        self.assertEqual(row_by_fid[f_oos]['finding_state']['key'], 'out_of_scope')
        self.assertEqual(row_by_fid[f_oos]['finding_state']['label'], 'Out of scope')
        self.assertEqual(row_by_fid[f_oos]['finding_state']['dot'], 'var(--ink-3)')

        page = self.get('admin', f'/issue-rules/{rule_id}').get_data(as_text=True)
        self.assertIn('Risk accepted', page)
        self.assertIn('Duplicate', page)
        self.assertIn('Out of scope', page)

    def test_issue_link_state_and_tracker_drift_permutations(self):
        # 1. Closed in tracker via poll (tracker_state='closed', status='opened') -> issue_closed is True
        link_polled_closed = IssueLink(
            finding_id=self.make_finding('f1'), tracker_type='gitlab', issue_number='201',
            status='opened', tracker_state='closed', link_state=LINK_LINKED,
        )
        self.assertTrue(view.is_issue_closed(link_polled_closed))

        # 2. Closed by app, not yet polled (status='closed', tracker_state=None) -> issue_closed is True
        link_app_closed = IssueLink(
            finding_id=self.make_finding('f2'), tracker_type='gitlab', issue_number='202',
            status='closed', tracker_state=None, link_state=LINK_LINKED,
        )
        self.assertTrue(view.is_issue_closed(link_app_closed))

        # 3. Reopened in tracker by hand (status='closed', tracker_state='opened') -> issue_closed is False
        link_reopened = IssueLink(
            finding_id=self.make_finding('f3'), tracker_type='gitlab', issue_number='203',
            status='closed', tracker_state='opened', link_state=LINK_LINKED,
        )
        self.assertFalse(view.is_issue_closed(link_reopened))

        # 4. Orphaned link -> issue_closed is False
        link_orphaned = IssueLink(
            finding_id=self.make_finding('f4'), tracker_type='gitlab', issue_number='204',
            status='closed', tracker_state='closed', link_state=LINK_ORPHANED,
        )
        self.assertFalse(view.is_issue_closed(link_orphaned))

    def test_orphaned_link_sentence_preserved_when_skipped(self):
        rule_id = self.make_rule(name='Orphaned Rule')
        rule = self.rule(rule_id)
        fid = self.make_finding('Orphaned finding')
        link = IssueLink(
            finding_id=fid, tracker_type='gitlab', issue_number='301',
            status='opened', tracker_state='closed', link_state=LINK_ORPHANED,
        )
        self.db.session.add(link)
        self.db.session.flush()
        self.db.session.add(NativeIssueRuleDecision(
            rule_id=rule_id, finding_id=fid, outcome='skipped', reason='orphaned',
            issue_link_id=link.id, decided_at=naive_utc_now(),
        ))
        self.db.session.commit()

        rows, total = view.decision_rows(self.db.session, rule, None, 'all', 1)
        self.assertEqual(total, 1)
        self.assertIn('Issue #301 is gone from the tracker', rows[0]['sentence'])
        self.assertFalse(rows[0]['issue_closed'])

        page = self.get('admin', f'/issue-rules/{rule_id}').get_data(as_text=True)
        self.assertIn('Issue #301 is gone from the tracker. Restore or replace it on the finding page.', page)

    def test_query_count_does_not_grow_with_page_rows(self):
        rule_few_id = self.make_rule(name='Few Decisions Rule')
        rule_few = self.rule(rule_few_id)
        for i in range(3):
            fid = self.make_finding(f'Finding few {i}', priority=800 - i)
            link = IssueLink(finding_id=fid, tracker_type='gitlab', issue_number=str(400 + i), link_state=LINK_LINKED)
            self.db.session.add(link)
            self.db.session.flush()
            self.db.session.add(NativeIssueRuleDecision(
                rule_id=rule_few_id, finding_id=fid, outcome='created', issue_link_id=link.id,
                decided_at=naive_utc_now(),
            ))
        self.db.session.commit()

        rule_many_id = self.make_rule(name='Many Decisions Rule')
        rule_many = self.rule(rule_many_id)
        for i in range(25):
            fid = self.make_finding(f'Finding many {i}', priority=800 - i)
            link = IssueLink(finding_id=fid, tracker_type='gitlab', issue_number=str(500 + i), link_state=LINK_LINKED)
            self.db.session.add(link)
            self.db.session.flush()
            self.db.session.add(NativeIssueRuleDecision(
                rule_id=rule_many_id, finding_id=fid, outcome='created', issue_link_id=link.id,
                decided_at=naive_utc_now(),
            ))
        self.db.session.commit()

        # Warm up any lazy table mappings
        view.decision_rows(self.db.session, rule_few, None, 'all', 1)
        view.decision_rows(self.db.session, rule_many, None, 'all', 1)

        with sql_counter.statements(self.db.engine, kinds=('select', 'with')) as seen_few:
            rows_few, _ = view.decision_rows(self.db.session, rule_few, None, 'all', 1)
        self.assertEqual(len(rows_few), 3)

        with sql_counter.statements(self.db.engine, kinds=('select', 'with')) as seen_many:
            rows_many, _ = view.decision_rows(self.db.session, rule_many, None, 'all', 1)
        self.assertEqual(len(rows_many), 25)

        self.assertEqual(
            len(seen_few), len(seen_many),
            f"Query count grew with row count: {len(seen_few)} SELECTs for 3 rows vs {len(seen_many)} SELECTs for 25 rows",
        )

