"""SBOM-01 review fixes (Inventory Watch, before the train ships).

Plan: internal plan SBOM-01. Run with
`vm_pytest.sh --guard-lite <wt> <label> tests/test_inventory_match_review_fixes.py
tests/test_inventory_match_lifecycle.py tests/test_inventory_match_service.py -q -n 2`.

1. K12's automatic close never takes a KEV or urgent finding: it goes to review, and the history says why;
2. a withdrawn or narrowed advisory never closes a KEV or urgent finding;
3. a finding a person verified is never closed out of scope by Inventory Watch;
4. K11's duplicate reopens when the scanner itself closed the finding that verified it, not after a person's close;
5. creation commits per environment: no environment's lock is held while the next one opens;
6. the switch confirmation quotes the latest RETRO preview and never evaluates the install; `confirmation_text` rolls
   the session back when its provider fails on the database;
7. a decision is acted on only while the finding is still in the state it saw;
8. a stale component list does not reopen.
"""
import os
import sys
from datetime import date, timedelta
from types import SimpleNamespace
from unittest.mock import patch

from sqlalchemy import text

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests.inventory_match_support import now
from tests.test_inventory_match_lifecycle import AUTO_KEY, CVE, _Base


def _failing_provider(_new):
    """A confirm_text provider whose statement fails on the database, aborting the transaction."""
    from models import db
    db.session.execute(text('SELECT 1 / 0'))
    return 'never'


class _Fixes(_Base):

    def _kev(self):
        from models.native import NativeVulnIntel
        self.db.session.add(NativeVulnIntel(cve=CVE, kev_listed=True))
        self.db.session.commit()

    def _withdraw_advisory(self):
        self.advisory('GHSA-other', 'CVE-2024-7999', 'npm', 'unrelated')   # the ecosystem still has rows
        self.db.session.execute(text("DELETE FROM n_advisory_intel WHERE advisory_id = 'GHSA-7001'"))
        self.db.session.commit()

    def _narrow_advisory(self):
        self.db.session.execute(text("UPDATE n_advisory_intel SET vulnerable_version_range = '== 0.9.0' "
                                     "WHERE advisory_id = 'GHSA-7001'"))
        self.db.session.commit()

    def _verify_by_person(self, finding):
        from services.finding_state_service import transition_finding_status
        from utils.audit import human_actor
        ok, error = transition_finding_status(self.db.session, finding.id, 'verified', True,
                                              actor=human_actor(self.admin), actor_email=self.admin.email,
                                              reason='Reproduced in the shipped image.')
        self.assertTrue(ok, error)

    def _held(self, finding_id):
        return self._events(finding_id, 'inventory_match_close_held')


class KevAndUrgentTest(_Fixes):
    """Findings 1 and 2: `kev_or_urgent_blocker` holds every out-of-scope close of Inventory Watch."""

    def test_k12_auto_close_sends_a_kev_finding_to_review(self):
        from models.native import NativeReviewCase
        self._kev()
        finding = self._opened(age_days=10)
        self._switch(True, AUTO_KEY)
        self.scan([('npm', '', 'left-pad', '1.0.0')])
        stats = self._pass()
        self.assertEqual((stats['auto_closed'], stats['review'], stats['close_held']), (0, 1, 1))
        self.assertTrue(self._open(self._findings(self.inv.KIND)[0]))
        cases = self.db.session.query(NativeReviewCase).filter_by(finding_id=finding.id).all()
        self.assertEqual([(c.case_type, c.status) for c in cases], [('inventory_unconfirmed', 'open')])
        held = self._held(finding.id)
        self.assertEqual(len(held), 1)
        self.assertIn('KEV or urgent', held[0].reason)

    def test_a_withdrawn_advisory_does_not_close_a_kev_finding(self):
        self._kev()
        finding = self._opened(age_days=0)
        self._withdraw_advisory()
        stats = self._pass()
        self.assertEqual((stats['withdrawn'], stats['close_held']), (0, 1))
        self.assertTrue(self._open(self._findings(self.inv.KIND)[0]))
        self.assertEqual(len(self._held(finding.id)), 1)
        self.assertEqual(self._pass()['withdrawn'], 0)
        self.assertEqual(len(self._held(finding.id)), 1, 'recorded once, not every night')

    def test_a_narrowed_advisory_does_not_close_an_urgent_finding(self):
        finding = self._opened(age_days=0)
        finding.risk_level = 'urgent'
        self.db.session.commit()
        self._narrow_advisory()
        stats = self._pass()
        self.assertEqual((stats['narrowed'], stats['close_held']), (0, 1))
        self.assertTrue(self._open(self._findings(self.inv.KIND)[0]))


class VerifiedTest(_Fixes):
    """Finding 3: a person's verification is never undone by an automatic close."""

    def test_a_verified_finding_is_not_closed_when_its_advisory_is_withdrawn(self):
        finding = self._opened(age_days=0)
        self._verify_by_person(finding)
        self._withdraw_advisory()
        stats = self._pass()
        self.assertEqual((stats['withdrawn'], stats['close_held']), (0, 1))
        finding = self._findings(self.inv.KIND)[0]
        self.assertTrue(self._open(finding))
        self.assertTrue(finding.verified)
        self.assertIn('a person verified', self._held(finding.id)[0].reason)

    def test_a_verified_finding_is_not_auto_closed_by_k12(self):
        finding = self._opened(age_days=10)
        self._verify_by_person(finding)
        self._switch(True, AUTO_KEY)
        self.scan([('npm', '', 'left-pad', '1.0.0')])
        stats = self._pass()
        self.assertEqual((stats['auto_closed'], stats['review']), (0, 1))
        finding = self._findings(self.inv.KIND)[0]
        self.assertTrue(self._open(finding))
        self.assertFalse(finding.out_of_scope)


class VerificationLapseTest(_Fixes):
    """Finding 4: K11's duplicate comes back when the scanner itself closes its finding, not after a person's close."""

    def _verified_pair(self):
        finding = self._opened(age_days=0)
        scanner = self.scanner_finding(CVE, 'left-pad', '1.0.0')
        self.assertEqual(self._pass()['verified'], 1)
        return finding.id, scanner.id

    def test_a_scanner_close_reopens_the_inventory_watch_finding(self):
        from models.native import NativeFinding
        finding_id, scanner_id = self._verified_pair()
        # What an import does to a finding its report no longer lists: no lifecycle event.
        self.db.session.execute(text('UPDATE n_finding SET active = false, mitigated = now() WHERE id = :id'),
                                {'id': scanner_id})
        self.db.session.commit()
        stats = self._pass()
        self.assertEqual(stats['reopened'], 1)
        self.db.session.expire_all()
        finding = self.db.session.get(NativeFinding, finding_id)
        self.assertFalse(finding.duplicate)
        self.assertIsNone(finding.duplicate_of_id)
        self.assertTrue(self._open(finding))
        reopened = self._events(finding_id, 'reopened')
        self.assertEqual(reopened[-1].actor_email, 'inventory-watch@secops.local')
        self.assertEqual(len(self._audits('inventory_match_finding_reopened')), 1)
        self.assertEqual(self._pass()['reopened'], 0, 'once')

    def test_a_persons_close_of_the_scanner_finding_leaves_everything_closed(self):
        from models.native import NativeFinding
        from services.finding_state_service import transition_finding_status
        from utils.audit import human_actor
        finding_id, scanner_id = self._verified_pair()
        ok, error = transition_finding_status(self.db.session, scanner_id, 'active', False,
                                              actor=human_actor(self.admin), actor_email=self.admin.email,
                                              reason='Fixed in the hotfix branch.')
        self.assertTrue(ok, error)
        self.assertEqual(self._pass()['reopened'], 0)
        self.db.session.expire_all()
        self.assertTrue(self.db.session.get(NativeFinding, finding_id).duplicate)


class CreationPerEnvironmentTest(_Fixes):
    """Finding 5: each environment's opens commit before the next environment's lock is taken."""

    def test_no_environment_lock_is_held_while_the_next_environment_opens(self):
        self.scan([('npm', '', 'left-pad', '1.0.0')])
        self.scan([('npm', '', 'left-pad', '1.0.0')], env=self.env2)
        self.advisory('GHSA-7001', CVE, 'npm', 'left-pad', created_at=now())
        self._switch(True)
        original = self.inv.open_target
        held_before = []

        def counting(session, target, **kwargs):
            held_before.append((target['environment_id'], session.execute(text(
                "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND pid = pg_backend_pid()")).scalar()))
            return original(session, target, **kwargs)

        with patch.object(self.inv, 'open_target', side_effect=counting):
            result = self.inv.create_findings(self.db.session, settings=self.settings)
        self.assertEqual((result['created'], result['failed']), (2, 0), result)
        self.assertEqual(held_before, [(self.env1, 0), (self.env2, 0)])


class SwitchConfirmationTest(_Fixes):
    """Finding 6."""

    def _preview(self, age, eligible=3, projects=2):
        from models.retro import RetroRun
        self.db.session.add(RetroRun(kind='inventory_matches', status='previewed', settings_fingerprint='x',
                                     previewed_at=now() - age,
                                     metrics_json=f'{{"eligible": {eligible}, "projects": {projects}}}'))
        self.db.session.commit()

    def test_the_switch_confirmation_never_evaluates_the_install(self):
        with self.app.test_request_context('/'), \
                patch.object(self.inv, 'evaluate', side_effect=AssertionError('evaluate ran')):
            first = self.inv.switch_confirmation('true')
            self.assertIn('run the preview', first)
            self._preview(timedelta(days=8))
            self.assertIn('run the preview', self.inv.switch_confirmation('true'), 'too old to quote')
            self._preview(timedelta(hours=1), eligible=17, projects=4)
            quoted = self.inv.switch_confirmation('true')
        self.assertIn('17 findings', quoted)
        self.assertIn('4 projects', quoted)
        self.assertIn((now() - timedelta(hours=1)).date().isoformat(), quoted)

    def test_confirmation_text_rolls_back_after_a_database_error(self):
        from services.setting_registry import confirmation_text
        spec = SimpleNamespace(key='X_TEST',
                               confirm_text='tests.test_inventory_match_review_fixes:_failing_provider')
        self.assertIsNone(confirmation_text(spec, 'true'))
        self.assertEqual(self.db.session.execute(text('SELECT 1')).scalar(), 1, 'the session is usable again')


class RecheckUnderLockTest(_Fixes):
    """Finding 7: a person's change between the decision and the action wins."""

    def test_a_finding_a_person_changed_meanwhile_is_skipped(self):
        finding = self._opened(age_days=0)
        self._withdraw_advisory()
        original = self.inv.lifecycle_decision

        def decide_then_person_acts(session, row, **kwargs):
            decision = original(session, row, **kwargs)
            with self.db.engine.begin() as conn:      # another connection: a person's risk acceptance
                conn.execute(text('UPDATE n_finding SET risk_accepted = true, active = false, '
                                  'state_version = state_version + 1 WHERE id = :id'), {'id': row.id})
            return decision

        with patch.object(self.inv, 'lifecycle_decision', side_effect=decide_then_person_acts):
            stats = self._pass()
        self.assertEqual((stats['withdrawn'], stats['changed_meanwhile']), (0, 1))
        finding = self._findings(self.inv.KIND)[0]
        self.assertTrue(finding.risk_accepted)
        self.assertFalse(finding.out_of_scope)


class StaleReopenTest(_Fixes):
    """Finding 8: a list creation would not open from does not reopen either."""

    def test_a_stale_list_does_not_reopen(self):
        from services.scan_stream_service import DEFAULT_STALE_DAYS
        self._opened(age_days=0)
        self.scan([('npm', '', 'left-pad', '1.2.0')])            # upgraded
        self.assertEqual(self._pass()['mitigated'], 1)
        self.scan([('npm', '', 'left-pad', '1.0.0')], title='old-stream',
                  scan_date=date.today() - timedelta(days=DEFAULT_STALE_DAYS + 5))
        stats = self._pass()
        self.assertEqual((stats['reopened'], stats['reopen_stale']), (0, 1))
        self.assertFalse(self._open(self._findings(self.inv.KIND)[0]))
        self.scan([('npm', '', 'left-pad', '1.0.0')], title='old-stream')   # the same stream, scanned today
        self.assertEqual(self._pass()['reopened'], 1)
