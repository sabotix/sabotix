"""ISSUE-RULES-06: issue rules see Inventory Watch findings.

- An `inventory_match` finding is a candidate of a rule (it has no scanner finding behind it: it is the only record of
  its risk); `advisory_relocation` and `advisory_absent_package` findings stay with their scanner finding
  (`REASON_DERIVED`); withdrawn kinds are closed anyway.
- K2: when a scanner later reports the same package version, Inventory Watch closes its finding as the scanner
  finding's duplicate (`duplicate_of_id`). While that Inventory Watch finding's issue is not closed, no rule opens a
  second issue for the scanner finding: `candidate_query` leaves it out of a run and `blocker_of`, the preview and the
  finding card say `inventory_issue` in words. Once the issue sync has closed the old issue (K3, owner's option 1), the
  scanner finding is a candidate again.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from models.dashboard import IssueLink, LINK_LINKED, LINK_ORPHANED
from services import issue_rule_service as engine
from services import issue_rule_view_service as view
from services.derived_finding_service import (DERIVED_KIND_ABSENT, DERIVED_KIND_ADVISORY, DERIVED_KIND_INVENTORY,
                                              DERIVED_KIND_INVENTORY_WITHDRAWN)
from tests.intg12_support import RuleCase, naive_utc_now

CVE = 'CVE-2026-114938'


class IssueRules06Test(RuleCase):

    def link(self, finding_id, state=LINK_LINKED, number='501', status='opened'):
        row = IssueLink(finding_id=finding_id, tracker_type='gitlab', issue_number=number, status=status,
                        tracker_state=status, link_state=state)
        self.db.session.add(row)
        self.db.session.commit()
        return row.id

    def verified_pair(self, *, kind=DERIVED_KIND_INVENTORY, linked=True, state=LINK_LINKED, status='opened'):
        """A scanner finding S and a closed Inventory Watch finding that is S's duplicate; the second carries an issue
        (open unless `status` says closed) when `linked`. Returns (scanner finding id, derived finding id)."""
        scanner = self.make_finding('scanner finding', cve=CVE, component='libfoo', version='1.0.0')
        derived = self.make_finding('inventory finding', cve=CVE, derived_kind=kind, duplicate=True,
                                    duplicate_of_id=scanner)
        if linked:
            self.link(derived, state, status=status)
        return scanner, derived

    def candidates(self, rule_id, *, criteria_only=False):
        spec = engine.spec_of(self.rule(rule_id))
        found, _more, _resume = engine.matching_findings(
            self.db.session, spec, rule_id, engine.project_ids_of(self.db.session, spec), naive_utc_now(),
            limit=100, criteria_only=criteria_only)
        return sorted(fid for fid, _pid in found)

    def evaluate(self, rule_id):
        spec = engine.spec_of(self.rule(rule_id))
        return view.evaluate_now(self.db.session, spec, rule_id, naive_utc_now(), 0)

    # -- K1 ---------------------------------------------------------------------------------------------------------

    def test_an_inventory_match_finding_is_a_candidate_and_a_run_stages_it(self):
        inventory = self.make_finding('inventory finding', cve=CVE, derived_kind=DERIVED_KIND_INVENTORY)
        other = self.make_finding('another cve', cve='CVE-2026-1', derived_kind=DERIVED_KIND_INVENTORY)
        rule_id = self.make_rule(cves=[CVE], min_age_days=0)
        self.assertEqual(self.candidates(rule_id), [inventory])
        self.assertNotIn(other, self.candidates(rule_id))
        self.run_rules()
        self.assertEqual(self.staged_findings(), [inventory])
        self.assertEqual(self.decisions(rule_id), [(inventory, 'staged', None)])

    def test_the_other_derived_kinds_are_not_candidates(self):
        relocation = self.make_finding('relocation', cve=CVE, derived_kind=DERIVED_KIND_ADVISORY)
        absent = self.make_finding('absent package', cve=CVE, derived_kind=DERIVED_KIND_ABSENT)
        withdrawn = self.make_finding('withdrawn', cve=CVE, derived_kind=DERIVED_KIND_INVENTORY_WITHDRAWN)
        plain = self.make_finding('scanner', cve=CVE)
        rule_id = self.make_rule(cves=[CVE], min_age_days=0)
        self.assertEqual(self.candidates(rule_id), [plain])
        self.assertEqual(self.candidates(rule_id, criteria_only=True), [plain],
                         'the preview base is the same: a relocation finding is not listed as held back')
        self.run_rules()
        self.assertEqual(self.staged_findings(), [plain])
        for fid in (relocation, absent):
            self.assertEqual(engine.blocker_of(self.db.session, fid), 'derived')
        self.assertEqual(engine.blocker_of(self.db.session, withdrawn), 'derived')

    def test_blocker_of_lets_an_inventory_match_through_and_still_applies_the_other_checks(self):
        inventory = self.make_finding('inventory finding', cve=CVE, derived_kind=DERIVED_KIND_INVENTORY)
        self.assertIsNone(engine.blocker_of(self.db.session, inventory))
        young = self.make_finding('young', cve=CVE, derived_kind=DERIVED_KIND_INVENTORY, age_days=0)
        self.assertEqual(engine.blocker_of(self.db.session, young), 'too_young')
        closed = self.make_finding('closed', cve=CVE, derived_kind=DERIVED_KIND_INVENTORY, out_of_scope=True)
        self.assertEqual(engine.blocker_of(self.db.session, closed), 'not_active')
        linked = self.make_finding('linked', cve=CVE, derived_kind=DERIVED_KIND_INVENTORY)
        self.link(linked)
        self.assertEqual(engine.blocker_of(self.db.session, linked), 'already_linked')

    def test_an_inventory_match_with_an_issue_gets_no_second_one(self):
        inventory = self.make_finding('inventory finding', cve=CVE, derived_kind=DERIVED_KIND_INVENTORY)
        self.link(inventory)
        rule_id = self.make_rule(cves=[CVE], min_age_days=0)
        self.run_rules()
        self.assertEqual(self.staged_findings(), [])
        self.assertEqual(self.decisions(rule_id), [])

    # -- K2 ---------------------------------------------------------------------------------------------------------

    def test_the_scanner_finding_that_verified_an_inventory_finding_with_an_issue_gets_none(self):
        scanner, derived = self.verified_pair()
        rule_id = self.make_rule(cves=[CVE], min_age_days=0)
        self.assertEqual(self.candidates(rule_id), [])
        self.run_rules()
        self.assertEqual(self.staged_findings(), [])
        self.assertEqual(self.decisions(rule_id), [], 'the engine writes no row: it looks again at its next run')
        self.assertEqual(engine.blocker_of(self.db.session, scanner), 'inventory_issue')
        self.assertTrue(engine.REASON_INVENTORY_ISSUE in engine.REASONS)

    def test_any_link_state_of_an_open_issue_counts(self):
        scanner, _derived = self.verified_pair(state=LINK_ORPHANED)
        self.assertEqual(engine.blocker_of(self.db.session, scanner), 'inventory_issue')
        self.assertEqual(engine.covered_by_inventory_issue(self.db.session, [scanner]), {scanner})

    def test_once_the_old_issue_is_closed_the_scanner_finding_is_a_candidate_again(self):
        """K3: the sync closes the Inventory Watch finding's issue when the finding becomes a duplicate; the scanner
        finding's risk is still open, so a rule may open a fresh issue for it."""
        scanner, derived = self.verified_pair(status='closed')
        rule_id = self.make_rule(cves=[CVE], min_age_days=0)
        self.assertEqual(self.candidates(rule_id), [scanner])
        self.assertIsNone(engine.blocker_of(self.db.session, scanner))
        self.assertEqual(engine.covered_by_inventory_issue(self.db.session, [scanner]), set())
        self.assertEqual([fid for fid, _pid in self.evaluate(rule_id)['open']], [scanner])
        self.run_rules()
        self.assertEqual(self.staged_findings(), [scanner])
        # The issue is the old one only until the sync closes it: reopened, it holds the scanner finding again.
        self.db.session.query(IssueLink).filter(IssueLink.finding_id == derived).update({'status': 'opened'})
        self.db.session.commit()
        self.assertEqual(engine.blocker_of(self.db.session, scanner), 'inventory_issue')

    def test_without_an_issue_on_the_inventory_finding_the_scanner_finding_is_a_candidate(self):
        scanner, _derived = self.verified_pair(linked=False)
        rule_id = self.make_rule(cves=[CVE], min_age_days=0)
        self.assertEqual(self.candidates(rule_id), [scanner])
        self.assertIsNone(engine.blocker_of(self.db.session, scanner))
        self.run_rules()
        self.assertEqual(self.staged_findings(), [scanner])

    def test_only_an_inventory_match_finding_counts_not_another_derived_kind(self):
        scanner, _derived = self.verified_pair(kind=DERIVED_KIND_ADVISORY)
        self.assertIsNone(engine.blocker_of(self.db.session, scanner),
                          'ADV-14: the scanner finding carries the issue of its relocation finding')
        rule_id = self.make_rule(cves=[CVE], min_age_days=0)
        self.assertEqual(self.candidates(rule_id), [scanner])

    def test_a_link_on_an_unrelated_duplicate_does_not_hold_the_scanner_finding(self):
        scanner = self.make_finding('scanner finding', cve=CVE)
        elsewhere = self.make_finding('someone else', cve=CVE)
        derived = self.make_finding('inventory finding', cve=CVE, derived_kind=DERIVED_KIND_INVENTORY,
                                    duplicate=True, duplicate_of_id=elsewhere)
        self.link(derived)
        self.assertIsNone(engine.blocker_of(self.db.session, scanner))
        self.assertEqual(engine.blocker_of(self.db.session, elsewhere), 'inventory_issue')

    def test_the_preview_keeps_the_finding_listed_and_says_why_it_is_held(self):
        scanner, _derived = self.verified_pair()
        plain = self.make_finding('another finding', cve=CVE)
        rule_id = self.make_rule(cves=[CVE], min_age_days=0)
        self.assertEqual(self.candidates(rule_id, criteria_only=True), sorted([scanner, plain]))
        state = self.evaluate(rule_id)
        self.assertEqual(state['held'][scanner], (engine.REASON_INVENTORY_ISSUE, {}))
        self.assertEqual([fid for fid, _pid in state['open']], [plain])

    # -- the words --------------------------------------------------------------------------------------------------

    def test_the_rule_page_has_a_sentence_and_a_name_for_the_reason(self):
        sentence = view.reason_sentence(engine.REASON_INVENTORY_ISSUE)
        self.assertIn('Inventory Watch', sentence)
        self.assertIn('no second issue', sentence)
        self.assertEqual(view.reason_name(engine.REASON_INVENTORY_ISSUE), 'Issue from Inventory Watch')
        self.assertEqual(view.sentence_of(engine.REASON_INVENTORY_ISSUE), sentence)
        # The ADV-14 sentence still fits the kinds that remain excluded.
        self.assertIn('derived finding', view.reason_sentence(engine.REASON_DERIVED))

    def test_the_finding_card_says_it_is_waiting_for_the_reason(self):
        scanner, _derived = self.verified_pair()
        self.make_rule(cves=[CVE], min_age_days=0)
        from models.native import NativeFinding
        finding = self.db.session.get(NativeFinding, scanner)
        card = view.finding_card(self.db.session, self.user('admin'), finding, None)
        self.assertEqual(card['state'], 'waiting')
        self.assertEqual(card['reason'], engine.REASON_INVENTORY_ISSUE)
