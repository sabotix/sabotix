"""ADV-28 absent-package derived findings: the SLA starts on the day the finding is derived (owner decision t53).

Before t53 the SLA of an absent-package derived finding started at the ADV-13 closure of its sources
(`target['closed_at']`, the verdict's `auto_action_at`). In a backlog (the switch was off for a while) or after missed
nights that gave findings born with a deadline in the past: counted as breached from the first day, listed unmarked in
the first SLA digest, with no "new breach" mail. Decision B (2026-10-17): the SLA starts on the derivation day
(`sla_start_date` = today, the UTC day the SLA metrics measure with); the finding's `date` stays the closure day.

What each channel does now, for a finding whose closure is older than the policy's days:

  0. The finding: `date` = closure day, `sla_start_date` = derivation day, deadline = derivation day + policy days;
     `born_in_breach` is 0. On its closure day the finding is exactly what it was before.
  1. SLA digest (`analytics.check_sla_breaches`, daily 09:00): lists every breached open finding of a product. The
     finding is in it only once its new deadline has passed (and then again the next day, as any breach).
  2. Stale notification (`analytics.check_stale_scans`): about a project's last scan (`n_test_import`), not about
     findings. The derived test has no import row, so a derived finding neither triggers nor hides it.
  3. Dashboard SLA counts (`FindingsService`): the shared `SLAService.breach_filter`; the finding counts as a breach
     only after its new deadline.
  4. "Newly breached" mail: there is none. Nothing is sent when the derived finding is made (K8).

"Time passes" is simulated by moving the stored SLA dates back (`_age`), as if the pass had run that many days ago.
"""
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from sqlalchemy import text

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests.adv28_support import Adv28Case

BOOT = 'org.springframework.boot'
AUTOCONFIGURE = f'{BOOT}:spring-boot-autoconfigure'
OLD_CVE = 'CVE-2026-41001'    # closed by ADV-13 CLOSED_DAYS_AGO days ago: the backlog case
NEW_CVE = 'CVE-2026-41002'    # closed today: derived on its closure day (the control)
CLOSED_DAYS_AGO = 30
HIGH_DAYS = 14                # the instance policy this file sets; a priority-adjusted deadline can only be earlier


def _today():
    return datetime.now(timezone.utc).date()


class BornBreachedSlaTestCase(Adv28Case):
    PREFIX = 'adv28s'

    def setUp(self):
        super().setUp()
        from models import SLAInstanceConfig
        policy = self.db.session.query(SLAInstanceConfig).filter_by(severity='High').first()
        if policy is None:
            policy = SLAInstanceConfig(severity='High', days=HIGH_DAYS, enabled=True)
            self.db.session.add(policy)
        policy.days, policy.enabled = HIGH_DAYS, True
        self.db.session.commit()

    def tearDown(self):
        self.db.session.rollback()
        for table in ('n_lifecycle_outbox', 'scheduled_job_run', 'sla_digest_notification', 'stale_notification',
                      'n_test_import'):
            self.db.session.execute(text(f'DELETE FROM {table}'))
        self.db.session.execute(text("DELETE FROM system_setting WHERE key = 'ADV_DERIVED_FINDINGS_ENABLED'"))
        self.db.session.commit()
        super().tearDown()

    # -- fixtures -----------------------------------------------------------------------------------------------------

    def _closed(self, *, cve, closed_days_ago, name='spring-boot-starter-jetty', version='3.5.9'):
        """A scanner finding (dated 90 days ago) that ADV-13 closed `closed_days_ago` days ago on an `absent` result."""
        from services import advisory_content_service as acs
        finding = self.finding(name, version, group=BOOT, cve=cve, false_p=True,
                               date=_today() - timedelta(days=90))
        verdict = self.verdict(finding, [(AUTOCONFIGURE, '>= 3.5.0, < 3.5.10')], auto_action=acs.AUTO_DISMISSED)
        verdict.auto_action_at = (datetime.now(timezone.utc).replace(tzinfo=None)
                                  - timedelta(days=closed_days_ago))
        self.db.session.commit()
        return finding

    def _pass(self):
        from services import derived_finding_service as derived
        with mock.patch.object(derived, 'derived_enabled', return_value=True):
            return derived.run_absent_package_pass(self.db.session)

    def _derived(self, cve):
        from models.native import NativeFinding
        from services import derived_finding_service as derived
        self.db.session.expire_all()
        [made] = (self.db.session.query(NativeFinding)
                  .filter(NativeFinding.derived_kind == derived.DERIVED_KIND_ABSENT, NativeFinding.cve == cve).all())
        return made

    def _age(self, finding, days):
        """Let `days` days go by since the finding was derived: its SLA start and deadline move back by that much."""
        finding.sla_start_date -= timedelta(days=days)
        finding.sla_expiration_date -= timedelta(days=days)
        self.db.session.commit()

    def _both(self):
        """The backlog finding (closed long ago) and the control (closed today), derived by one pass."""
        self._closed(cve=OLD_CVE, closed_days_ago=CLOSED_DAYS_AGO)
        self._closed(cve=NEW_CVE, closed_days_ago=0)
        result = self._pass()
        self.assertEqual((result['created'], result['failed']), (2, 0))
        return result, self._derived(OLD_CVE), self._derived(NEW_CVE)

    def _service(self):
        from services.findings_service import FindingsService
        return FindingsService(self.db.session)

    def _scanner_breach(self):
        """An ordinary breached scanner finding of the same project: the digest's older breach."""
        return self.finding('commons-text', '1.9', group='org.apache.commons', cve='CVE-2026-42000',
                            date=_today() - timedelta(days=60),
                            sla_expiration_date=_today() - timedelta(days=46))

    def _digest(self, *, contacts=True):
        """Run the daily digest the way the scheduler does; returns the mocked `send_sla_breach_digest`."""
        from services import analytics
        users = [{'email': 'owner@example.com', 'name': 'Owner'}] if contacts else []
        with mock.patch.object(analytics, '_get_product_contacts', return_value=users), \
                mock.patch('services.email_service.send_sla_breach_digest', return_value=True) as send:
            analytics.check_sla_breaches(self._service())
        return send

    @staticmethod
    def _listed(send):
        """[(product id, sorted finding ids)] of every digest the run sent."""
        return [(call.args[2], sorted(f['id'] for f in call.args[3])) for call in send.call_args_list]

    # -- the finding itself -------------------------------------------------------------------------------------------

    def test_a_backlog_finding_gets_its_deadline_counted_from_the_derivation_day(self):
        from services.sla_service import SLAService
        result, old, new = self._both()
        today = _today()
        # `date` stays the ADV-13 closure day (not the scanner finding's own date, 90 days ago); the SLA starts today.
        self.assertEqual(old.date, today - timedelta(days=CLOSED_DAYS_AGO))
        self.assertEqual(old.sla_start_date, today)
        self.assertEqual(old.sla_expiration_date, today + timedelta(days=HIGH_DAYS))
        self.assertEqual(result['born_in_breach'], 0)
        for finding in (old, new):
            self.assertEqual((finding.active, finding.mitigated, finding.false_p), (True, None, False))
        self.assertFalse(SLAService.finding_breached(old, self.project_id, session=self.db.session))
        self.assertFalse(SLAService.finding_breached(new, self.project_id, session=self.db.session))
        # A later recompute (RETRO-01, the priority tightening) counts from the stored start, not from `date`.
        self.assertEqual(SLAService.deadline_for_finding(old, self.project_id, session=self.db.session),
                         old.sla_expiration_date)

    def test_a_finding_derived_on_its_closure_day_behaves_as_before(self):
        _result, _old, new = self._both()
        today = _today()
        self.assertEqual((new.date, new.sla_start_date), (today, today))
        self.assertEqual(new.sla_expiration_date, new.date + timedelta(days=HIGH_DAYS))   # the old rule's deadline

    def test_a_closure_a_few_days_old_starts_the_sla_on_the_derivation_day_too(self):
        self._closed(cve=OLD_CVE, closed_days_ago=3)
        self.assertEqual(self._pass()['born_in_breach'], 0)
        made = self._derived(OLD_CVE)
        self.assertEqual(made.date, _today() - timedelta(days=3))
        self.assertEqual(made.sla_expiration_date, _today() + timedelta(days=HIGH_DAYS))

    def test_a_year_old_closure_is_not_born_in_breach_either(self):
        self._closed(cve=OLD_CVE, closed_days_ago=400)
        result = self._pass()
        self.assertEqual((result['created'], result['born_in_breach']), (1, 0))
        self.assertEqual(self._derived(OLD_CVE).sla_expiration_date, _today() + timedelta(days=HIGH_DAYS))

    def test_a_second_pass_leaves_the_sla_alone(self):
        _result, old, _new = self._both()
        start, deadline = old.sla_start_date, old.sla_expiration_date
        self._age(old, 5)
        again = self._pass()
        self.assertEqual((again['created'], again['born_in_breach']), (0, 0))
        made = self._derived(OLD_CVE)
        self.assertEqual((made.sla_start_date, made.sla_expiration_date),
                         (start - timedelta(days=5), deadline - timedelta(days=5)))

    # -- (3) the dashboard counts ---------------------------------------------------------------------------------------

    def _counts(self, service):
        stats = service.get_project_stats(self.project_id)
        [project] = [p for p in service.get_all_products() if p['info']['id'] == self.project_id]
        counts = service.get_finding_counts(active_only=True, product_id=self.project_id)
        listed = service.get_all_findings(active_only=True, breached_only=True, limit=100)
        return ((stats['active'], stats['breaches']), (project['stats']['active'], project['stats']['breaches']),
                (counts['total'], counts['sla_breached']), sorted(f['id'] for f in listed))

    def test_the_dashboard_counts_the_backlog_finding_as_a_breach_only_after_its_new_deadline(self):
        _result, old, new = self._both()
        service = self._service()
        # Day of derivation: both are active, neither is a breach.
        self.assertEqual(self._counts(service), ((2, 0), (2, 0), (2, 0), []))
        # The deadline day itself is still inside the SLA (a breach is a deadline before today).
        self._age(old, HIGH_DAYS)
        self.assertEqual(self._counts(service), ((2, 0), (2, 0), (2, 0), []))
        # One day later it is a breach, in every counter (project page, project list, findings page, list filter).
        self._age(old, 1)
        self.assertEqual(self._counts(service), ((2, 1), (2, 1), (2, 1), [old.id]))
        self.assertNotIn(new.id, self._counts(service)[3])

    # -- (1) the SLA digest ---------------------------------------------------------------------------------------------

    def test_the_first_digest_leaves_the_backlog_finding_out_and_lists_only_the_older_scanner_breach(self):
        _result, old, new = self._both()
        scanner = self._scanner_breach()
        send = self._digest()
        self.assertEqual(self._listed(send), [(self.project_id, [scanner.id])])
        self.assertNotIn(old.id, self._listed(send)[0][1])
        self.assertNotIn(new.id, self._listed(send)[0][1])

    def test_the_digest_lists_the_finding_once_its_new_deadline_has_passed(self):
        from models import SlaDigestNotification
        _result, old, _new = self._both()
        scanner = self._scanner_breach()
        self._age(old, HIGH_DAYS)                 # the deadline day: not yet
        self.assertEqual(self._listed(self._digest()), [(self.project_id, [scanner.id])])
        SlaDigestNotification.query.filter_by(product_id=self.project_id).delete()
        self.db.session.commit()
        self._age(old, 1)                         # a day past it
        self.assertEqual(self._listed(self._digest()), [(self.project_id, sorted([scanner.id, old.id]))])

    def test_a_project_whose_only_open_finding_is_derived_gets_no_digest_before_its_deadline(self):
        _result, old, _new = self._both()
        self.assertEqual(self._listed(self._digest()), [])
        self._age(old, HIGH_DAYS + 1)
        self.assertEqual(self._listed(self._digest()), [(self.project_id, [old.id])])

    def test_a_project_without_contacts_gets_no_digest_mail_for_it(self):
        _result, old, _new = self._both()
        self._age(old, HIGH_DAYS + 1)
        send = self._digest(contacts=False)
        send.assert_not_called()

    def test_the_digest_names_the_same_finding_again_the_next_day(self):
        from models import SlaDigestNotification
        _result, old, _new = self._both()
        self._age(old, HIGH_DAYS + 1)
        self.assertEqual(len(self._listed(self._digest())), 1)
        self.assertEqual(self._listed(self._digest()), [])   # the same day: claimed
        row = SlaDigestNotification.query.filter_by(product_id=self.project_id).one()
        row.last_sent_date = _today() - timedelta(days=1)
        self.db.session.commit()
        self.assertEqual(self._listed(self._digest()), [(self.project_id, [old.id])])

    # -- (2) the stale notification -------------------------------------------------------------------------------------

    def test_the_stale_notification_is_about_the_last_scan_and_the_derived_finding_does_not_move_it(self):
        from models.native import NativeTestImport
        from services import analytics
        old_scan = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=30)
        self.db.session.add(NativeTestImport(test_id=self.test_id, created=old_scan))
        self.db.session.commit()

        def stale_run():
            self.db.session.execute(text('DELETE FROM stale_notification'))
            self.db.session.commit()
            with mock.patch.object(analytics, '_get_product_contacts', return_value=[{'email': 'o@example.com'}]), \
                    mock.patch.object(analytics, 'send_stale_notification', return_value=True) as send:
                analytics.check_stale_scans(self._service(), excluded_types=[], included_projects=[])
            return [call.args for call in send.call_args_list if call.args[1] == self.project_id]

        before = stale_run()
        self.assertEqual(len(before), 1)
        self._both()
        after = stale_run()
        # The same single mail, about the same last scan: the derived test is not a scan (no import row) and the mail
        # carries no finding or SLA information at all.
        self.assertEqual(len(after), 1)
        self.assertEqual(after[0][3], before[0][3])
        self.assertEqual(len(after[0]), 4)

    # -- (4) "newly breached" mail on the first sweep ---------------------------------------------------------------------

    def test_the_pass_that_makes_a_backlog_finding_sends_nothing(self):
        self._closed(cve=OLD_CVE, closed_days_ago=CLOSED_DAYS_AGO)
        outbox_before = self.db.session.execute(
            text("SELECT count(*) FROM n_lifecycle_outbox WHERE destination <> 'siem'")).scalar()
        with mock.patch('services.email_service.send_sla_breach_digest') as digest, \
                mock.patch('services.email_service.send_stale_notification') as stale, \
                mock.patch('services.email_service.send_with_timeout') as raw, \
                mock.patch('services.chat_notification_service.send_slack_notification') as slack, \
                mock.patch('services.chat_notification_service.send_teams_notification') as teams:
            result = self._pass()
        self.assertEqual((result['created'], result['born_in_breach']), (1, 0))
        for sender in (digest, stale, raw, slack, teams):
            sender.assert_not_called()
        # No claim row either: nothing marks the finding as "already told about".
        for table in ('sla_digest_notification', 'stale_notification'):
            self.assertEqual(self.db.session.execute(text(f'SELECT count(*) FROM {table}')).scalar(), 0)
        self.assertEqual(self.db.session.execute(
            text("SELECT count(*) FROM n_lifecycle_outbox WHERE destination <> 'siem'")).scalar(), outbox_before)


if __name__ == '__main__':
    unittest.main()
