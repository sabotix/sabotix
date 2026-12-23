"""Review of INTG-12 part A (branch review/intg12a, commit d073f0e): the engine itself.

Written against B and expected to FAIL on it; each passes once the finding named in its docstring is fixed.

1. K58: a pending *revision* of a decided risk acceptance is a pending request for the findings it adds.
2. A `staged` decision that the delivery settled without an issue must not stay `staged`.
3. `finding_classification` rows are written by a dry run and for findings that do not match the rule's categories,
   and a stored row outranks the live reading in AI review's OS gate.
4. A person making a rule live while a dry-run pass is writing leaves `would_create` rows on a live rule.
5. RUN_STAGE_CAP bounds the queue, not only one run.
6. An unauthorised caller learns whether a Project or a rule id exists.
"""
import json
import os
import sys
import threading
import unittest
from datetime import timedelta
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests.intg12_support import RuleCase, naive_utc_now


class PendingRiskAcceptanceRevisionTest(RuleCase):

    def test_a_pending_revision_that_adds_the_finding_to_a_decided_risk_acceptance_makes_it_wait(self):
        """`propose_revision` (services/risk_approval_service.py) adds findings to an approved bundle through a
        `NativeRiskAcceptanceRevision` whose `finding_ids_json` names them; no `NativeRiskAcceptanceFinding` row exists
        for them until the revision is approved, and the bundle's own status stays `approved`. The engine's K58 check
        looks only at `NativeRiskAcceptance.status == 'pending'` joined to `NativeRiskAcceptanceFinding`, so it opens
        an issue for a finding a person is asking to risk-accept right now."""
        from models.native import NativeRiskAcceptanceRevision
        from services import issue_rule_service as service
        covered = self.make_finding('already accepted', risk_accepted=True)
        added = self.make_finding('being added by a revision')
        ra_id = self.risk_acceptance(covered, status='approved')
        self.db.session.add(NativeRiskAcceptanceRevision(
            risk_acceptance_id=ra_id, revision_no=1, status='approved', finding_ids_json=json.dumps([covered])))
        self.db.session.add(NativeRiskAcceptanceRevision(
            risk_acceptance_id=ra_id, revision_no=2, status='pending',
            finding_ids_json=json.dumps([covered, added])))
        self.db.session.commit()
        self.make_rule()
        self.run_rules()
        self.assertEqual(self.staged_findings(), [], 'an issue was staged for a finding with a pending request')
        self.assertEqual(service.blocker_of(self.db.session, added), 'pending_risk_acceptance')


class SettledWithoutAnIssueTest(RuleCase):

    def test_a_decision_is_not_left_staged_when_the_delivery_settled_the_creation_without_an_issue(self):
        """The delivery marks a decision `created` only on CREATED / RECOVERED. If the finding was closed by a person
        between staging and delivery (or was linked by a person, or the binding refused it), the obligation is
        settled and the decision stays `staged` for ever: it counts against the daily limit that day, other rules
        read it as 'owed elsewhere' (`owed_elsewhere`) and skip the finding as `already_linked`, and the rule never
        looks at the finding again."""
        finding = self.make_finding('closed by a person before the delivery ran')
        rule_id = self.make_rule()
        self.run_rules()
        self.assertEqual(self.decisions(rule_id), [(finding, 'staged', None)])
        from models.native import NativeFinding
        row = self.db.session.get(NativeFinding, finding)
        row.false_p = True
        row.active = False
        self.db.session.commit()
        self.deliver()
        self.assertIsNone(self.link_of(finding))
        self.assertNotIn('staged', [outcome for _fid, outcome, _reason in self.decisions(rule_id)],
                         'no issue is owed any more, but the decision still says staged')


class ClassificationRowsTest(RuleCase):

    def _classification_count(self):
        from models.dashboard import FindingClassification
        self.db.session.expire_all()
        return self.db.session.query(FindingClassification).count()

    def _three_findings(self):
        return [self.make_finding('a', component='org.apache.commons'), self.make_finding('b', component='libc6'),
                self.make_finding('c', component='left-pad')]

    def test_a_dry_run_writes_no_classification_row(self):
        """`_classify_unclassified` inserts into `finding_classification` for every candidate, in dry run too."""
        self._three_findings()
        self.make_rule(mode='dry_run', categories=['package', 'os'])
        self.run_rules()
        self.assertEqual(self._classification_count(), 0, 'a dry run changed shared state other than its decisions')

    def test_findings_that_do_not_match_the_categories_are_not_classified_and_stored(self):
        """The category filter runs after the rows are stored: a rule for secrets stores 'os' / 'package' for up to
        RULE_CANDIDATE_LIMIT findings of the Project on every run."""
        self._three_findings()
        self.make_rule(categories=['secret'])
        self.run_rules()
        self.assertEqual(self._classification_count(), 0)

    def test_a_stored_classification_does_not_hide_an_os_package_tag_a_reimport_adds_later(self):
        """`ai_review_service.is_os_source_type` reads a stored row before the finding's tags. A finding classified
        'package' by the engine and later tagged `os-package` by a reimport (PARSE-12) would be read live as 'os' if
        no row existed; with the engine's row it is not OS, and enters the AI review that excludes OS findings."""
        from models.native import NativeFinding
        from services.ai_review_service import is_os_source_type
        finding = self.make_finding('library finding')
        row = self.db.session.get(NativeFinding, finding)
        row.tags = ['trivy', 'sca']
        row.file_path = 'requirements.txt'
        self.db.session.commit()
        self.make_rule(mode='dry_run', categories=['package'])
        self.run_rules()
        row = self.db.session.get(NativeFinding, finding)
        row.tags = ['trivy', 'sca', 'os-package']
        self.db.session.commit()
        self.assertTrue(is_os_source_type(self.db.session.get(NativeFinding, finding)),
                        'the engine froze the classification of a finding nobody had opened')


class ModeChangeDuringARunTest(RuleCase):

    def test_making_a_rule_live_while_a_dry_run_pass_is_writing_leaves_no_would_create_rows_on_it(self):
        """`evaluate_rule` reads the rule without a lock and writes its decisions seconds later; `set_mode` deletes
        the `would_create` rows and commits in between. The pass that began in dry run then inserts new
        `would_create` rows on a rule that is live: those findings never get an issue (a decision exists) until
        someone presses 'Evaluate again'. Taking the rule row's lock for the pass (and in `set_mode`) removes it: the
        flip below then waits, times out, and the rule is still dry run."""
        from sqlalchemy import text
        from services import issue_rule_service as service
        for title in ('a', 'b', 'c'):
            self.make_finding(title)
        rule_id = self.make_rule(mode='dry_run')
        real = service.destinations_for
        app, engine = self.app, self.db.engine

        def flip_elsewhere():
            try:
                with app.app_context(), engine.connect() as conn:
                    conn.execute(text("SET lock_timeout = '1500ms'"))
                    conn.execute(text("UPDATE n_issue_rule SET mode = 'live' WHERE id = :i"), {'i': rule_id})
                    conn.execute(text("DELETE FROM n_issue_rule_decision "
                                      "WHERE rule_id = :i AND outcome = 'would_create'"), {'i': rule_id})
                    conn.commit()
            except Exception:
                pass        # the rule row was locked by the pass: the flip waits for it, as it should

        def destinations_then_a_person_makes_it_live(*args, **kwargs):
            result = real(*args, **kwargs)
            worker = threading.Thread(target=flip_elsewhere)
            worker.start()
            worker.join(10)
            return result

        with patch.object(service, 'destinations_for', side_effect=destinations_then_a_person_makes_it_live):
            self.run_rules()
        rule = self.rule(rule_id)
        stale = [row for row in self.decisions(rule_id) if row[1] == 'would_create']
        self.assertFalse(rule.mode == 'live' and stale,
                         f'a live rule holds {len(stale)} dry-run decision(s) and will never open those issues')


class QueueBoundTest(RuleCase):

    def test_run_stage_cap_also_bounds_what_waits_in_the_queue(self):
        """The plan (section 3.4) sets RUN_STAGE_CAP so that 'a person\'s bulk action is delayed at most a minute'.
        It is per run: while the tracker is slow, down or full (not 'paused' by the poll) every run adds another
        RUN_STAGE_CAP creations to the queue, three times an hour per connection, up to every rule's daily limit.
        Here nothing is delivered between the runs."""
        from services import issue_rule_service as service
        for index in range(6):
            self.make_finding(f'finding {index}', priority=600 - index)
        self.make_rule(daily_cap=20)
        start = naive_utc_now()
        with patch.object(service, 'RUN_STAGE_CAP', 2):
            self.run_rules(now=start)
            self.run_rules(now=start + timedelta(minutes=20))
            self.run_rules(now=start + timedelta(minutes=40))
        waiting = [row for row in self.creations() if row.status != 'delivered']
        self.assertLessEqual(len(waiting), 2, f'{len(waiting)} creations wait in the queue with a cap of 2')


class ExistenceOracleTest(RuleCase):

    def _message(self, call, *args):
        from services.issue_rule_service import RuleInputError
        try:
            call(*args)
        except RuleInputError as exc:
            return exc.user_message()
        self.fail('the call was not refused')

    def test_an_unauthorised_caller_gets_the_same_answer_for_a_missing_and_an_existing_project(self):
        """`create_rule` validates the scope (`clean_rule` says 'The Project does not exist.') before it checks that
        the caller may write there, so a developer can enumerate Project ids."""
        from services import issue_rule_service as service
        developer = self.user('developer')
        existing = {'name': 'x', 'scope_type': 'project', 'scope_id': self.project_id}
        missing = dict(existing, scope_id=self.project_id + 9999)
        self.assertEqual(self._message(service.create_rule, missing, developer),
                         self._message(service.create_rule, existing, developer))

    def test_an_unauthorised_caller_gets_the_same_answer_for_a_missing_and_an_existing_rule(self):
        from services import issue_rule_service as service
        developer = self.user('developer')
        rule_id = self.make_rule()
        self.assertEqual(self._message(service.set_enabled, rule_id + 9999, False, developer),
                         self._message(service.set_enabled, rule_id, False, developer))


if __name__ == '__main__':
    unittest.main()
