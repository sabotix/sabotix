"""
tests/test_lifecycle_16_notification_and_issue_consumers.py

Lifecycle 16 — the consumers of a lifecycle change must describe the change.

Four things were being answered with the answer to a different question:

* **"What did this import do?"** was answered by listing every finding attached
  to the import's TEST and guessing from timestamp proximity. A reimport opens a
  new test, so the findings it CLOSED belong to the previous one and never
  appeared at all; and proximity is not causation.
* **"Should this tracker issue be open?"** was answered off the EMAIL's
  Critical/High display list, so a closed Medium's issue was never synced —
  a presentation choice for one channel deciding another channel's correctness.
* **"Which severities does this product want?"** was answered by a hardcoded
  pair, while the configured `threshold_severity` was read by nobody.
* **"Is this finding effectively closed?"** was answered by the raw `active`
  flag rather than the canonical resolver, so the tracker could disagree with
  the application about the same finding.

Isolated SQLite, no outbound I/O.
"""
import os
import sys
import unittest
from datetime import date, datetime, timezone
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests import pg_support


class Lifecycle16ConsumersTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        os.environ["DISABLE_SCHEDULER"] = "1"

        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(self.app)
        from models import db as _db
        self.db = _db

        from models.native import (NativeProduct, NativeProject, NativeEnvironment,
                                   NativeScanTool, NativeTest)
        pt = NativeProduct(name="Type L16")
        self.db.session.add(pt); self.db.session.flush()
        self.project = NativeProject(name="Prod L16", prod_type_id=pt.id)
        self.db.session.add(self.project); self.db.session.flush()
        self.env = NativeEnvironment(name="dev", product_id=self.project.id)
        self.db.session.add(self.env); self.db.session.flush()
        self.tool = NativeScanTool(name="Trivy L16")
        self.db.session.add(self.tool); self.db.session.flush()
        self.db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    # -- helpers -----------------------------------------------------------

    def _test_row(self, title='scan'):
        from models.native import NativeTest
        t = NativeTest(environment_id=self.env.id, scan_tool_id=self.tool.id,
                       title=title, scan_date=date.today())
        self.db.session.add(t); self.db.session.flush()
        return t

    def _import_row(self, test):
        from models.native import NativeTestImport
        imp = NativeTestImport(test_id=test.id, status='ok',
                               created=datetime.now(timezone.utc))
        self.db.session.add(imp); self.db.session.flush()
        return imp

    def _finding(self, test, title, severity='High', **kw):
        from models.native import NativeFinding
        kw.setdefault('active', True)
        f = NativeFinding(test_id=test.id, title=title, severity=severity,
                          date=date.today(), **kw)
        self.db.session.add(f); self.db.session.flush()
        return f

    def _observe(self, imp, test, finding, outcome):
        from models.native import NativeFindingObservation
        obs = NativeFindingObservation(
            test_import_id=imp.id, finding_id=finding.id, test_id=test.id,
            environment_id=self.env.id, scan_tool_id=self.tool.id,
            outcome=outcome, scan_date=date.today(), run_authority='authoritative')
        self.db.session.add(obs); self.db.session.flush()
        return obs

    def _details(self, imp):
        from services.notification_service import NotificationService
        return NotificationService._gather_scan_details(
            self.db.session, [imp.id], self.project.id)

    # =====================================================================
    # 1. What the import did comes from the ledger, not from a guess
    # =====================================================================

    def test_a_reimport_reports_the_findings_it_closed(self):
        """The closed list of a reimport was empty BY CONSTRUCTION: a reimport
        opens a new test, the findings it closes belong to the previous one,
        and the query filtered on the new test's id."""
        old_test = self._test_row('run 1')
        closed = self._finding(old_test, 'CVE-1 in left-pad', active=False,
                               mitigated=datetime.now(timezone.utc))
        new_test = self._test_row('run 2')
        imp = self._import_row(new_test)
        opened = self._finding(new_test, 'CVE-2 in express')
        self._observe(imp, new_test, opened, 'new')
        self._observe(imp, old_test, closed, 'closed')
        self.db.session.commit()

        scan = self._details(imp)[0]
        self.assertEqual([d['id'] for d in scan['all_closed']], [closed.id],
                         'a finding closed on the previous test was not reported')
        self.assertEqual([d['id'] for d in scan['all_new']], [opened.id])

    def test_a_finding_this_import_did_not_touch_is_not_reported(self):
        """Timestamp proximity is not causation: a finding created in the same
        minute for an unrelated reason counted as this import's own."""
        test = self._test_row()
        imp = self._import_row(test)
        mine = self._finding(test, 'mine')
        self._observe(imp, test, mine, 'new')
        self._finding(test, 'somebody else, same minute')
        self.db.session.commit()

        scan = self._details(imp)[0]
        self.assertEqual([d['title'] for d in scan['all_new']], ['mine'])

    def test_reactivated_findings_are_reported_separately(self):
        test = self._test_row()
        imp = self._import_row(test)
        back = self._finding(test, 'came back')
        self._observe(imp, test, back, 'reactivated')
        self.db.session.commit()
        scan = self._details(imp)[0]
        self.assertEqual([d['id'] for d in scan['all_reactivated']], [back.id])
        self.assertEqual(scan['all_new'], [])

    # =====================================================================
    # 2. The email's display list does not decide the other consumers
    # =====================================================================

    def test_the_email_list_does_not_decide_what_the_import_reports(self):
        """The tracker issue of a closed Medium was never synced, because the
        sync read the email's Critical/High display list. Which findings moved
        is a fact about the import (`all_closed`, every severity); which ones an
        email lists is a choice. The sync itself is staged by the import since
        ISSUE-EVENTS-01 A (`tests/test_issue_events_a_closing.py`)."""
        test = self._test_row()
        imp = self._import_row(test)
        medium = self._finding(test, 'medium closed', severity='Medium',
                               active=False, mitigated=datetime.now(timezone.utc))
        low = self._finding(test, 'low closed', severity='Low', active=False,
                            mitigated=datetime.now(timezone.utc))
        high = self._finding(test, 'high closed', active=False,
                             mitigated=datetime.now(timezone.utc))
        for f in (medium, low, high):
            self._observe(imp, test, f, 'closed')
        self.db.session.commit()

        scan_list = self._details(imp)
        self.assertEqual(sorted(d['id'] for d in scan_list[0]['all_closed']), sorted([medium.id, low.id, high.id]))
        # ...while the email still lists only what it is meant to list.
        self.assertEqual([d['id'] for d in scan_list[0]['closed_findings']], [high.id])

    def test_the_notification_pipeline_no_longer_syncs_issues(self):
        """ISSUE-EVENTS-01 A: closing a linked issue does not depend on the notification (its switch, its window, its
        scheduling), so the pipeline has no issue sync of its own."""
        from services.notification_service import NotificationService
        self.assertFalse(hasattr(NotificationService, '_sync_linked_issues'))

    # =====================================================================
    # 3. threshold_severity is a preference, not decoration
    # =====================================================================

    def test_the_configured_threshold_is_applied(self):
        """The column, the five-option select, the validated form field and its
        route test have all existed since it was added — and no sender ever
        read it. A "Critical only" product kept receiving High."""
        from models.native import NativeNotificationConfig
        test = self._test_row()
        imp = self._import_row(test)
        crit = self._finding(test, 'crit', severity='Critical')
        high = self._finding(test, 'high', severity='High')
        self._observe(imp, test, crit, 'new')
        self._observe(imp, test, high, 'new')
        self.db.session.add(NativeNotificationConfig(
            product_id=self.project.id, threshold_severity='critical'))
        self.db.session.commit()

        scan = self._details(imp)[0]
        self.assertEqual([d['id'] for d in scan['findings']], [crit.id],
                         'a "Critical only" product was still sent High')
        # The threshold shapes the email, not the ledger the other consumers read.
        self.assertEqual(len(scan['all_new']), 2)

    def test_the_threshold_widens_as_well_as_narrows(self):
        """Round 6 repro, and the half of my own start verification I closed and
        then did not. The email set was INTERSECTED with a hardcoded
        ('Critical','High'), and an intersection can only narrow — so four of
        the five options in the UI produced identical mail while the select
        told a "Medium & Higher" product it would receive Medium. My round-1
        tests only exercised `critical`, which is the narrowing direction, so
        they could not have caught it."""
        from models.native import NativeNotificationConfig
        test = self._test_row()
        imp = self._import_row(test)
        made = {}
        for severity in ('Critical', 'High', 'Medium', 'Low', 'Info'):
            f = self._finding(test, f'{severity} new', severity=severity)
            self._observe(imp, test, f, 'new')
            closed = self._finding(test, f'{severity} closed', severity=severity,
                                   active=False)
            self._observe(imp, test, closed, 'closed')
            made[severity] = (f.id, closed.id)
        config = NativeNotificationConfig(product_id=self.project.id,
                                          threshold_severity='critical')
        self.db.session.add(config)
        self.db.session.commit()

        expected = {
            'critical': {'Critical'},
            'high': {'Critical', 'High'},
            'medium': {'Critical', 'High', 'Medium'},
            'low': {'Critical', 'High', 'Medium', 'Low'},
            'info': {'Critical', 'High', 'Medium', 'Low', 'Info'},
        }
        for threshold, severities in expected.items():
            with self.subTest(threshold=threshold):
                config.threshold_severity = threshold
                self.db.session.commit()
                scan = self._details(imp)[0]
                for group in ('findings', 'closed_findings'):
                    got = {d['severity'] for d in scan[group]}
                    self.assertEqual(got, severities,
                                     f'{threshold} produced {sorted(got)} in {group}')

    def test_no_configured_threshold_keeps_the_default_display_list(self):
        """"Nothing was chosen here" and an explicit `info` are different
        statements. Only the second one means every severity."""
        from services.notification_service import NotificationService
        test = self._test_row()
        imp = self._import_row(test)
        for severity in ('Critical', 'Medium'):
            f = self._finding(test, f'{severity} new', severity=severity)
            self._observe(imp, test, f, 'new')
        self.db.session.commit()

        self.assertIsNone(NotificationService._severities_at_or_above(None))
        self.assertIsNone(NotificationService._severities_at_or_above(''))
        scan = self._details(imp)[0]
        self.assertEqual({d['severity'] for d in scan['findings']}, {'Critical'})
        self.assertEqual(len(scan['all_new']), 2,
                         'the threshold leaked into the ledger the other consumers read')

    def test_an_unknown_threshold_does_not_silence_the_product(self):
        """Refusing to notify because a configuration string is unfamiliar
        turns a typo into silence."""
        from services.notification_service import NotificationService
        self.assertIsNone(
            NotificationService._severities_at_or_above('not-a-severity'))
        self.assertEqual(
            NotificationService._severities_at_or_above('critical'), {'Critical'})
        self.assertEqual(
            NotificationService._severities_at_or_above('medium'),
            {'Medium', 'High', 'Critical'})
        self.assertEqual(
            NotificationService._severities_at_or_above('info'),
            {'Info', 'Low', 'Medium', 'High', 'Critical'})

    # =====================================================================
    # 4. The issue's target state comes from the canonical resolver
    # =====================================================================

    def test_a_still_accepted_finding_does_not_reopen_its_issue(self):
        """The raw `active` flag is one column somebody may have just written.
        Whether the finding is effectively open is "does any decision still
        hold it closed?" — task 10's resolver."""
        from models import IssueLink
        from models.native import (NativeRiskAcceptance, NativeRiskAcceptanceFinding)
        from datetime import timedelta
        test = self._test_row()
        f = self._finding(test, 'accepted but flagged active', active=True,
                          risk_accepted=True)
        ra = NativeRiskAcceptance(name='still in force', status='approved',
                                  expiration_date=date.today() + timedelta(days=30))
        self.db.session.add(ra); self.db.session.flush()
        self.db.session.add(NativeRiskAcceptanceFinding(risk_acceptance_id=ra.id,
                                                        finding_id=f.id))
        self.db.session.add(IssueLink(finding_id=f.id, issue_number='1',
                                      tracker_project_ref='g/p', status='closed',
                                      tracker_type='gitlab'))
        self.db.session.commit()

        from services import issue_sync_service
        gitlab = MagicMock()
        self.app.config['DOJO_SERVICE'] = MagicMock(
            get_finding_by_id=MagicMock(return_value={'active': True}))
        self.app.config['GITLAB_SERVICE'] = gitlab
        issue_sync_service.sync_single_finding(self.app, f.id)
        gitlab.reopen_issue.assert_not_called()

    def test_multiple_acceptances_decide_by_the_time_bound_one(self):
        """`.first()` on an unordered query made a coin flip decide whether a
        tracker issue closed. With several acceptances the question is not "is
        one permanent?" but "is any of them time-bound?" — a single pending
        re-review makes closing wrong."""
        from models.native import NativeRiskAcceptance, NativeRiskAcceptanceFinding
        from services.issue_sync_service import _is_permanently_risk_accepted
        from datetime import timedelta
        test = self._test_row()
        f = self._finding(test, 'two acceptances', active=False, risk_accepted=True)
        forever = NativeRiskAcceptance(name='forever', status='approved',
                                       expiration_date=None)
        timed = NativeRiskAcceptance(name='until next quarter', status='approved',
                                     expiration_date=date.today() + timedelta(days=30))
        self.db.session.add_all([forever, timed]); self.db.session.flush()
        for ra in (forever, timed):
            self.db.session.add(NativeRiskAcceptanceFinding(
                risk_acceptance_id=ra.id, finding_id=f.id))
        self.db.session.commit()
        self.assertFalse(_is_permanently_risk_accepted(f.id))

        # With only the permanent one left in force, it is permanent again.
        timed.expiration_date = date.today() - timedelta(days=1)
        self.db.session.commit()
        self.assertTrue(_is_permanently_risk_accepted(f.id),
                        'an expired acceptance was still counted as holding the finding')

    # =====================================================================
    # 5. One policy, one meaning
    # =====================================================================

    def test_the_no_fix_reopen_chat_call_matches_the_real_signature(self):
        """Called with two arguments the message was MISSING and every call
        raised TypeError — which the surrounding `except` turned into a
        warning, so this notification has never been sent while the code read
        as healthy. A caught exception is not a delivery."""
        import inspect
        from services.chat_notification_service import (send_slack_notification,
                                                        send_teams_notification)
        import services.no_fix_auto_ra_service as svc

        for fn in (send_slack_notification, send_teams_notification):
            params = list(inspect.signature(fn).parameters)
            self.assertEqual(params[:3], ['webhook_url', 'title', 'message'])

        # NOFIX-REV-01-F4: every retire is announced from `_announce_retired_acceptance`, not from the nightly loop.
        announce = inspect.getsource(svc._announce_retired_acceptance)
        self.assertIn('send_slack_notification(cfg.slack_webhook_url, chat_title, chat_msg', announce)
        self.assertIn('send_teams_notification(cfg.teams_webhook_url, chat_title, chat_msg', announce)
        for source in (announce, inspect.getsource(svc.run_no_fix_daily_job)):
            for call in ('send_slack_notification(cfg.slack_webhook_url, chat_msg)',
                         'send_teams_notification(cfg.teams_webhook_url, chat_msg)'):
                self.assertNotIn(call, source,
                                 'the two-argument call that always raised is still there')


if __name__ == '__main__':
    unittest.main()
