"""INV-10: the internal advisory page's findings summary (opened, open, closed), why the closed ones closed, the
environment table's Closed and Last change, the list's Closed column and the staff-only pending-matches endpoint.

Plan: internal plan INV-10. Run with
`vm_pytest.sh --guard-lite <wt> <label> tests/test_inv_10_advisory_summary.py
tests/test_inv_03_internal_advisory_ui.py tests/test_inv_03_internal_advisory_budget.py -q -n 4`.

- the reason of a closure from its latest non-information event: Inventory Watch's own `decision_ref`s, a person's
  decision by event type, another automation and a missing event as "other"; an information event after the close does
  not change it;
- the counts stay inside the viewer's project scope (a grant on one project does not show the other's numbers);
- the pending endpoint is for staff (403 otherwise), counts the matches that would open and have not, says so only
  while the switch is off, never runs from the page itself, and fails with a reference, not the exception's text;
- the list has a Closed column;
- a finding an administrator withdrew (`inventory_match_withdrawn`) stays the advisory's: counted as opened and closed
  on the page and the list, with its own reason (`withdrawn`, whatever its events say), also after a CVE is linked.
"""
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from sqlalchemy import text

from tests.test_inv_03_internal_advisory_ui import _Base

SYSTEM = 'inventory-watch@secops.local'


class ClosureReasonTest(unittest.TestCase):

    def reason(self, *args):
        from services.internal_advisory_view_service import closure_reason
        return closure_reason(*args)

    def test_inventory_watch_closures_are_read_by_their_decision_ref(self):
        for ref, expected in (('inventory_match:package_gone', 'package_gone'),
                              ('inventory_match:scanner_verified', 'scanner_verified'),
                              ('inventory_match:record_withdrawn', 'record_changed'),
                              ('inventory_match:record_narrowed', 'record_changed'),
                              ('inventory_match:not_confirmed', 'not_confirmed')):
            with self.subTest(ref=ref):
                self.assertEqual(self.reason(SYSTEM, ref, 'mitigated'), expected)

    def test_a_person_closes_by_what_they_decided(self):
        for event, expected in (('false_positive', 'person_false_positive'), ('risk_accepted', 'person_risk_accepted'),
                                ('out_of_scope', 'person_out_of_scope'), ('mitigated', 'person_mitigated'),
                                ('duplicate', 'person_duplicate')):
            with self.subTest(event=event):
                self.assertEqual(self.reason('someone@example.com', None, event), expected)
        # a person's own decision_ref does not matter, and a person using Inventory Watch's words is still a person
        self.assertEqual(self.reason('someone@example.com', 'inventory_match:package_gone', 'mitigated'),
                         'person_mitigated')

    def test_anything_unreadable_is_other(self):
        for args in ((SYSTEM, 'inventory_match:something_new', 'mitigated'), (SYSTEM, None, 'mitigated'),
                     (SYSTEM, 'internal_advisory:cve_linked', 'duplicate'),
                     ('system@secops.local', None, 'out_of_scope'), (None, None, 'mitigated'),
                     ('someone@example.com', None, 'reopened'), ('someone@example.com', None, 'status_update'),
                     ('someone@example.com', None, None), (None, None, None)):
            with self.subTest(args=args):
                self.assertEqual(self.reason(*args), 'other')


class _Summary(_Base):

    def _two_projects(self):
        """One advisory, one finding in each project (both component lists are current)."""
        self.scan([('npm', '', 'left-pad', '1.0.0')])
        self.scan([('npm', '', 'left-pad', '1.1.0')], env=self.env2)
        advisory = self._draft()
        self._switch(True)
        self.ias.publish(self.db.session, advisory.id, self.admin, settings=self.settings)
        findings = self._findings()
        self.assertEqual(len(findings), 2)
        by_env = {}
        from models.native import NativeTest
        for finding in findings:
            by_env[self.db.session.get(NativeTest, finding.test_id).environment_id] = finding
        return advisory, by_env[self.env1], by_env[self.env2]

    def _close(self, finding, flag, actor_email, decision_ref, event_type, at=None):
        """Close `finding` the way a transition leaves it (flags and one lifecycle event), without the transition's
        side effects: this tests the reader."""
        from models.native import NativeFinding, NativeFindingLifecycleEvent
        row = self.db.session.get(NativeFinding, finding.id)
        row.active = False
        if flag == 'mitigated':
            row.mitigated = datetime.now(timezone.utc).replace(tzinfo=None)
        else:
            setattr(row, flag, True)
        self.db.session.add(NativeFindingLifecycleEvent(
            finding_id=row.id, event_type=event_type, actor_email=actor_email, decision_ref=decision_ref,
            created_at=at or datetime.now(timezone.utc).replace(tzinfo=None)))
        self.db.session.commit()

    def _reset(self, finding):
        from models.native import NativeFinding
        with self.db.engine.begin() as conn:
            conn.execute(text('DELETE FROM n_finding_lifecycle_event WHERE finding_id = :f'), {'f': finding.id})
            conn.execute(text('UPDATE n_finding SET active = true, mitigated = NULL, false_p = false, '
                              'out_of_scope = false, duplicate = false, risk_accepted = false WHERE id = :f'),
                         {'f': finding.id})
        self.db.session.expire_all()
        self.assertIsNotNone(self.db.session.get(NativeFinding, finding.id))

    def _page(self, advisory, user=None):
        from services import internal_advisory_view_service as view
        self.db.session.expire_all()
        return view.detail(self.db.session, advisory.id, user or self.admin)


class SummaryTest(_Summary):

    def test_opened_open_and_closed(self):
        advisory, one, two = self._two_projects()
        page = self._page(advisory)
        self.assertEqual((page['findings'], page['open'], page['closed'], page['closed_reasons']), (2, 2, 0, []))
        self._close(two, 'false_p', 'person@example.com', None, 'false_positive')
        page = self._page(advisory)
        self.assertEqual((page['findings'], page['open'], page['closed']), (2, 1, 1))
        self.assertEqual(page['closed_reasons'], [('person_false_positive', 1)])
        html = self._get(f'/advisories/internal/{advisory.id}')
        self.assertIn('data-findings-summary', html)
        self.assertIn('data-closed-reason="person_false_positive"', html)
        self.assertIn('decision: false positive', html)

    def test_each_inventory_watch_decision_reads_as_its_reason(self):
        advisory, one, _two = self._two_projects()
        cases = (('mitigated', 'inventory_match:package_gone', 'mitigated', 'Version changed or package gone'),
                 ('duplicate', 'inventory_match:scanner_verified', 'duplicate', 'Taken over by the scanner'),
                 ('out_of_scope', 'inventory_match:record_withdrawn', 'out_of_scope', 'Advisory withdrawn or narrowed'),
                 ('out_of_scope', 'inventory_match:record_narrowed', 'out_of_scope', 'Advisory withdrawn or narrowed'),
                 ('out_of_scope', 'inventory_match:not_confirmed', 'out_of_scope', 'Not confirmed by the scanner'))
        for flag, ref, event, label in cases:
            with self.subTest(ref=ref):
                self._reset(one)
                self._close(one, flag, SYSTEM, ref, event)
                page = self._page(advisory)
                self.assertEqual(page['closed'], 1)
                self.assertEqual(len(page['closed_reasons']), 1, page['closed_reasons'])
                self.assertIn(label, self._get(f'/advisories/internal/{advisory.id}'))

    def test_a_person_by_event_type_and_an_unknown_event_is_other(self):
        advisory, one, _two = self._two_projects()
        for flag, event, code in (('risk_accepted', 'risk_accepted', 'person_risk_accepted'),
                                  ('out_of_scope', 'out_of_scope', 'person_out_of_scope'),
                                  ('mitigated', 'mitigated', 'person_mitigated'),
                                  ('false_p', 'status_update', 'other')):
            with self.subTest(code=code):
                self._reset(one)
                self._close(one, flag, 'person@example.com', None, event)
                self.assertEqual(self._page(advisory)['closed_reasons'], [(code, 1)])
        self._reset(one)
        from models.native import NativeFinding
        row = self.db.session.get(NativeFinding, one.id)
        row.active = False
        self.db.session.commit()
        self.assertEqual(self._page(advisory)['closed_reasons'], [('other', 1)], 'closed with no event at all')

    def test_the_latest_decision_wins_and_an_information_event_after_it_does_not(self):
        advisory, one, _two = self._two_projects()
        self._reset(one)      # drops the finding's own creation event, so the dates below are the newest
        before = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=3)
        self._close(one, 'mitigated', SYSTEM, 'inventory_match:package_gone', 'mitigated', at=before)
        from models.native import NativeFindingLifecycleEvent
        for event in ('inventory_match_unconfirmed', 'inventory_match_close_held'):
            self.db.session.add(NativeFindingLifecycleEvent(
                finding_id=one.id, event_type=event, actor_email=SYSTEM, created_at=before + timedelta(days=1)))
        self.db.session.commit()
        page = self._page(advisory)
        self.assertEqual(page['closed_reasons'], [('package_gone', 1)])
        envs = {e['environment_id']: e for p in page['projects'] for e in p['environments']}
        self.assertEqual(envs[self.env1]['closed'], 1)
        # Last change reads every event, information ones included: the newest is the unconfirmed run's day.
        self.assertEqual(envs[self.env1]['last_change'].date(), (before + timedelta(days=1)).date())
        self.assertEqual(envs[self.env2]['closed'], 0)
        html = self._get(f'/advisories/internal/{advisory.id}')
        self.assertIn('data-env-closed', html)
        self.assertIn('data-env-last-change', html)

    def test_a_person_who_decided_after_inventory_watch_is_a_person(self):
        advisory, one, _two = self._two_projects()
        early = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=2)
        self._close(one, 'mitigated', SYSTEM, 'inventory_match:package_gone', 'mitigated', at=early)
        self._close(one, 'false_p', 'person@example.com', None, 'false_positive')
        self.assertEqual(self._page(advisory)['closed_reasons'], [('person_false_positive', 1)])


class WithdrawnTest(_Summary):
    """INV-10 gap: `inventory_match_service.withdraw` re-kinds the finding; the page keeps counting it."""

    def _withdraw(self, finding, user=None):
        from services import inventory_match_service as inv
        from utils.audit import human_actor
        user = user or self.admin
        row = self.db.session.get(type(finding), finding.id)
        inv.withdraw(self.db.session, row, actor=human_actor(user), actor_email=user.email, actor_name=user.name,
                     reason='Taken back in a test.')
        self.db.session.commit()
        self.db.session.refresh(row)
        self.assertEqual(row.derived_kind, inv.KIND_WITHDRAWN)

    def test_the_reason_is_told_by_the_kind_not_by_the_event(self):
        from services.internal_advisory_view_service import closure_reason
        from services.inventory_match_service import KIND, KIND_WITHDRAWN
        # `withdraw` writes an ordinary out-of-scope event under the person (or the system actor for a RETRO undo).
        for email in ('admin@example.com', SYSTEM, None):
            for ref, event in ((None, 'out_of_scope'), ('inventory_match:package_gone', 'mitigated'), (None, None)):
                with self.subTest(email=email, ref=ref, event=event):
                    self.assertEqual(closure_reason(email, ref, event, KIND_WITHDRAWN), 'withdrawn')
        self.assertEqual(closure_reason('admin@example.com', None, 'out_of_scope', KIND), 'person_out_of_scope')
        self.assertEqual(closure_reason('admin@example.com', None, 'out_of_scope'), 'person_out_of_scope')

    def test_a_withdrawn_finding_is_opened_and_closed_with_its_own_reason(self):
        advisory, one, two = self._two_projects()
        self._withdraw(two)
        page = self._page(advisory)
        self.assertEqual((page['findings'], page['open'], page['closed']), (2, 1, 1))
        self.assertEqual(page['closed_reasons'], [('withdrawn', 1)])
        env_two = [e for p in page['projects'] for e in p['environments'] if e['environment_id'] == self.env2]
        self.assertEqual((env_two[0]['findings'], env_two[0]['open'], env_two[0]['closed']), (1, 0, 1))
        html = self._get(f'/advisories/internal/{advisory.id}')
        self.assertIn('data-closed-reason="withdrawn"', html)
        self.assertIn('Taken back by an administrator', html)
        self.assertNotIn('decision: out of scope', html)

    def test_a_closed_finding_that_is_withdrawn_afterwards_reads_as_withdrawn(self):
        advisory, one, _two = self._two_projects()
        self._close(one, 'mitigated', SYSTEM, 'inventory_match:package_gone', 'mitigated')
        self._withdraw(one)
        self.assertEqual(self._page(advisory)['closed_reasons'], [('withdrawn', 1)])

    def test_the_list_counts_a_withdrawn_finding_as_closed(self):
        advisory, one, two = self._two_projects()
        self._withdraw(one)
        from services import internal_advisory_view_service as view
        self.db.session.expire_all()
        rows = view.list_advisories(self.db.session, self.admin)
        self.assertEqual((rows[0]['findings'], rows[0]['open'], rows[0]['closed']), (2, 1, 1))
        self.assertIn('data-closed-findings>1<', self._get('/advisories/internal/'))

    def test_a_withdrawn_finding_still_counts_after_the_cve_is_linked(self):
        advisory, one, two = self._two_projects()
        self._withdraw(two)
        self.ias.relink_cve(self.db.session, advisory.id, self.admin, cve='CVE-2026-114990')
        from models.native import NativeFinding
        self.db.session.expire_all()
        row = self.db.session.get(NativeFinding, two.id)
        self.assertEqual(row.cve, 'CVE-2026-114990')
        self.assertIn('|CVE-2026-114990|', row.unique_id_from_tool)
        page = self._page(advisory)
        self.assertEqual((page['findings'], page['open'], page['closed']), (2, 1, 1))
        self.assertEqual(page['closed_reasons'], [('withdrawn', 1)])
        from services import internal_advisory_view_service as view
        self.db.session.expire_all()
        rows = view.list_advisories(self.db.session, self.admin)
        self.assertEqual((rows[0]['findings'], rows[0]['open'], rows[0]['closed']), (2, 1, 1))


class ScopeTest(_Summary):

    def test_a_grant_on_one_project_does_not_show_the_other_projects_numbers(self):
        advisory, one, two = self._two_projects()
        self._close(two, 'false_p', 'person@example.com', None, 'false_positive')
        admin = self._page(advisory)
        self.assertEqual((admin['findings'], admin['open'], admin['closed']), (2, 1, 1))
        from models import User
        dev = self.db.session.get(User, 'ia_dev')      # a viewer grant on project one only
        page = self._page(advisory, dev)
        self.assertEqual((page['findings'], page['open'], page['closed']), (1, 1, 0))
        self.assertEqual(page['closed_reasons'], [])
        self.assertEqual([p['project_id'] for p in page['projects']], [self.project1])
        self.login('ia_dev')
        html = self._get(f'/advisories/internal/{advisory.id}')
        self.assertNotIn('data-closed-reasons', html)
        self.assertNotIn('data-pending-matches', html, 'the band is staff only')
        rows = self._list_rows('ia_dev')
        self.assertEqual((rows[0]['open'], rows[0]['closed'], rows[0]['findings']), (1, 0, 1))

    def test_a_user_without_a_grant_gets_nothing(self):
        advisory, one, two = self._two_projects()
        self._close(two, 'false_p', 'person@example.com', None, 'false_positive')
        self.login('ia_out')
        self._get(f'/advisories/internal/{advisory.id}', status=404)
        self.assertEqual(self._list_rows('ia_out'), [])

    def _list_rows(self, user_id):
        from models import User
        from services import internal_advisory_view_service as view
        self.db.session.expire_all()
        return view.list_advisories(self.db.session, self.db.session.get(User, user_id))


class ListTest(_Summary):

    def test_the_list_has_a_closed_column(self):
        advisory, one, two = self._two_projects()
        self._close(one, 'mitigated', SYSTEM, 'inventory_match:package_gone', 'mitigated')
        html = self._get('/advisories/internal/')
        self.assertIn('data-closed-findings', html)
        from services import internal_advisory_view_service as view
        self.db.session.expire_all()
        rows = view.list_advisories(self.db.session, self.admin)
        self.assertEqual((rows[0]['findings'], rows[0]['open'], rows[0]['closed']), (2, 1, 1))
        self.assertIn('data-closed-findings>1<', html)


class PendingTest(_Summary):

    def _published_not_opened(self):
        """Published with the switch off: env1 would open, env2's list is stale."""
        self._two_environments()
        advisory = self._draft()
        self._switch(False)
        self.ias.publish(self.db.session, advisory.id, self.admin, settings=self.settings)
        self.assertEqual(self._findings(), [])
        return advisory

    def _pending(self, advisory, status=200):
        resp = self.client.get(f'/advisories/internal/{advisory.id}/pending.json')
        self.assertEqual(resp.status_code, status, resp.get_data(as_text=True)[:200])
        return resp

    def test_staff_get_the_number_and_the_band_text_while_the_switch_is_off(self):
        advisory = self._published_not_opened()
        for user in ('s01_admin', 'ia_sec'):
            with self.subTest(user=user):
                self.login(user)
                body = self._pending(advisory).get_json()
                self.assertEqual(body['pending'], 1)
                self.assertFalse(body['switch_on'])
                self.assertEqual(body['message'], 'The switch is off: 1 match was not opened.')

    def test_no_band_text_when_the_switch_is_on_or_nothing_is_pending(self):
        advisory = self._published_not_opened()
        self._switch(True)
        body = self._pending(advisory).get_json()
        self.assertEqual((body['pending'], body['switch_on'], body['message']), (1, True, None))
        self._switch(False)
        draft_only = self._draft(package='no-such-package', title='Nothing matches')
        self.ias.publish(self.db.session, draft_only.id, self.admin, settings=self.settings)
        body = self._pending(draft_only).get_json()
        self.assertEqual((body['pending'], body['switch_on'], body['message']), (0, False, None))

    def test_a_draft_has_nothing_pending_and_runs_no_matcher(self):
        advisory = self._draft()
        with mock.patch('services.inventory_match_service.evaluate', side_effect=AssertionError('matcher ran')):
            body = self._pending(advisory).get_json()
        self.assertEqual((body['pending'], body['message']), (0, None))

    def test_only_staff_may_ask(self):
        advisory = self._published_not_opened()
        for user in ('ia_mgr', 'ia_dev', 'ia_out'):
            with self.subTest(user=user):
                self.login(user)
                self._pending(advisory, status=403)

    def test_an_unknown_advisory_is_a_404(self):
        resp = self.client.get('/advisories/internal/999999/pending.json')
        self.assertEqual(resp.status_code, 404)

    def test_a_failure_gives_a_reference_and_not_the_exception_text(self):
        advisory = self._published_not_opened()
        with mock.patch('services.internal_advisory_view_service.pending_matches',
                        side_effect=RuntimeError('secret-detail-xyz')):
            resp = self._pending(advisory, status=500)
        text_body = resp.get_data(as_text=True)
        self.assertIn('correlation_id', text_body)
        self.assertNotIn('secret-detail-xyz', text_body)

    def test_the_page_never_runs_the_matcher_and_carries_the_loader_for_staff_only(self):
        advisory = self._published_not_opened()
        with mock.patch('services.inventory_match_service.evaluate', side_effect=AssertionError('matcher ran')):
            html = self._get(f'/advisories/internal/{advisory.id}')
        self.assertIn(f'data-pending-url="/advisories/internal/{advisory.id}/pending.json"', html)
        self.assertIn('internal_advisory_pending.js', html)
        self.assertIn(f'/advisories/internal/{advisory.id}/preview', html)
        self.login('ia_mgr')
        html = self._get(f'/advisories/internal/{advisory.id}')
        self.assertNotIn('data-pending-url', html)
        self.assertNotIn('internal_advisory_pending.js', html)
