"""ADV-13 (b) — closing on the content result, reopening, and running it.

Plan: internal plan ADV-13. Decision: ADV-06, 2026-09-29, with the organizer's change
of the same day: only KEV and urgent block, not the whole `auto_action_blocker`.
"""
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services import advisory_content_service as acs


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


class _DbCase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        os.environ['DISABLE_SCHEDULER'] = '1'
        from tests import pg_support
        pg_support.reset_schema()
        from app import create_app
        from services.migration_service import run_migrations
        cls.app = create_app()
        cls.app.config['TESTING'] = True
        with cls.app.app_context():
            run_migrations(cls.app)

    def setUp(self):
        from models import db
        from models.native import NativeEnvironment, NativeProduct, NativeProject, NativeScanTool, NativeTest
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db
        product = NativeProduct(name=f'adv13b-{self._testMethodName}')
        db.session.add(product)
        db.session.flush()
        project = NativeProject(name=f'adv13b-project-{self._testMethodName}', prod_type_id=product.id)
        db.session.add(project)
        db.session.flush()
        env = NativeEnvironment(name='Production', product_id=project.id)
        tool = NativeScanTool(name=f'dc-{self._testMethodName}')
        db.session.add_all([env, tool])
        db.session.flush()
        self.test = NativeTest(title='SCA Scan', environment_id=env.id, scan_tool_id=tool.id)
        db.session.add(self.test)
        db.session.commit()
        self.patches = [mock.patch.object(acs, 'auto_dismiss_enabled', return_value=True),
                        mock.patch('utils.async_sync.trigger_finding_sync')]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in reversed(self.patches):
            p.stop()
        self.db.session.rollback()
        self.db.session.remove()
        self.ctx.pop()

    def _finding(self, *, cve='CVE-2026-45674', risk_level='needs_action', severity='Critical'):
        """219305's shape by default: netty-codec-mqtt, Critical, EPSS NULL, not KEV, not urgent."""
        from models.native import NativeFinding
        f = NativeFinding(title=f'netty-codec-mqtt - {cve}', severity=severity, active=True, false_p=False,
                          duplicate=False, out_of_scope=False, risk_accepted=False, component_name='netty-codec-mqtt',
                          component_version='4.1.132.Final', cve=cve, file_path='pom.xml', test_id=self.test.id,
                          risk_level=risk_level, epss_score=None,
                          tags=['sca', 'ecosystem:maven', 'purl-namespace:io.netty'])
        self.db.session.add(f)
        self.db.session.flush()
        return f

    def _absent(self, finding, *, as_of=None, result=acs.ABSENT):
        from models.native import NativeFindingAdvisoryVerdict
        as_of = as_of or _now() - timedelta(days=1)
        row = NativeFindingAdvisoryVerdict(
            finding_id=finding.id, ecosystem='maven', package_name='io.netty:netty-codec-mqtt', cve=finding.cve,
            verdict='undecided', advisory_ids=['GHSA-test'],
            advisory_packages=[{'ecosystem': 'Maven', 'canonical_ecosystem': 'maven',
                                'name': 'io.netty:netty-resolver-dns', 'vulnerable_version_range': '< 4.1.135.Final'}],
            advisory_data_as_of=as_of, content_result=result, content_checked_at=_now(),
            content_advisory_as_of=as_of,
            content_evidence=[{'advisory_package': 'io.netty:netty-resolver-dns', 'advisory_version': '4.1.132.Final',
                               'outcome': acs.DISJOINT, 'shared': 0, 'advisory_entries': 91, 'finding_entries': 64}])
        self.db.session.add(row)
        self.db.session.commit()
        return row

    def _reload(self, finding, verdict):
        self.db.session.expire_all()
        from models.native import NativeFinding, NativeFindingAdvisoryVerdict
        return (self.db.session.get(NativeFinding, finding.id),
                self.db.session.get(NativeFindingAdvisoryVerdict, verdict.finding_id))


class DismissTestCase(_DbCase):

    def test_the_219305_shape_is_closed_as_a_false_positive_by_the_system(self):
        from models.dashboard import AuditLog
        from models.native import NativeNote
        finding = self._finding()
        verdict = self._absent(finding)

        stats = acs.apply_content_dismissals(self.db.session, [finding.id])

        finding, verdict = self._reload(finding, verdict)
        self.assertEqual(stats['dismissed'], 1)
        self.assertTrue(finding.false_p)
        self.assertFalse(finding.active)
        self.assertEqual(verdict.auto_action, acs.AUTO_DISMISSED)
        self.assertIsNone(verdict.human_action, 'automation never writes the human precision record')
        audit = self.db.session.query(AuditLog).filter_by(action='advisory_content_auto_dismissed',
                                                         target_id=str(finding.id)).one()
        self.assertEqual((audit.actor_type, audit.user_name), ('system', acs.SYSTEM_ACTOR_NAME))
        notes = ' '.join(n.entry for n in self.db.session.query(NativeNote).filter_by(finding_id=finding.id))
        self.assertIn('io.netty:netty-resolver-dns', notes)
        self.assertIn('0 of its 91 code files', notes)

    def test_an_unscored_finding_is_closed_too(self):
        # The whole auto_action_blocker would hold it back as unscored; this decision does not rest on the score.
        from services.threat_intel_service import BLOCK_UNSCORED, auto_action_blocker
        finding = self._finding(risk_level=None)
        verdict = self._absent(finding)
        self.assertEqual(auto_action_blocker(finding, session=self.db.session), BLOCK_UNSCORED)
        self.assertEqual(acs.apply_content_dismissals(self.db.session, [finding.id])['dismissed'], 1)

    def test_the_owner_of_the_advisory_package_is_named_in_the_note(self):
        from models.native import NativeFinding, NativeNote
        finding = self._finding()
        owner = NativeFinding(title='netty-resolver-dns - CVE-2026-45674', severity='High', active=True,
                              false_p=False, duplicate=False, out_of_scope=False, risk_accepted=False,
                              component_name='netty-resolver-dns', component_version='4.1.132.Final',
                              cve='CVE-2026-45674', file_path='pom.xml', test_id=self.test.id,
                              tags=['sca', 'ecosystem:maven', 'purl-namespace:io.netty'])
        self.db.session.add(owner)
        self.db.session.flush()
        self._absent(finding)
        acs.apply_content_dismissals(self.db.session, [finding.id])
        notes = ' '.join(n.entry for n in self.db.session.query(NativeNote).filter_by(finding_id=finding.id))
        self.assertIn(f'finding #{owner.id}', notes)

    def test_kev_and_urgent_are_never_closed(self):
        from models.native import NativeVulnIntel
        kev = self._finding(cve='CVE-2026-00001')
        self.db.session.add(NativeVulnIntel(cve='CVE-2026-00001', kev_listed=True))
        urgent = self._finding(cve='CVE-2026-00002', risk_level='urgent')
        self._absent(kev)
        self._absent(urgent)
        stats = acs.apply_content_dismissals(self.db.session, [kev.id, urgent.id])
        self.assertEqual(stats['dismissed'], 0)
        self.assertEqual(stats['blocked'], {'kev_listed': 1, 'urgent': 1})

    def test_a_person_s_decision_is_never_overruled(self):
        from models.dashboard import AIReview
        from models.native import NativeFindingLifecycleEvent
        decided = self._finding(cve='CVE-2026-00011')
        self._absent(decided).human_action = 'agree_kept_open'
        assessed = self._finding(cve='CVE-2026-00012')
        self._absent(assessed)
        self.db.session.add(AIReview(finding_id=assessed.id, status_type='AUTO_TRIAGE', user_email='ai@example.com',
                                     verdict='confirmed', human_assessment='incorrect'))
        withdrawn = self._finding(cve='CVE-2026-00013')
        self._absent(withdrawn)
        self.db.session.add(NativeFindingLifecycleEvent(finding_id=withdrawn.id, event_type='reopened',
                                                        old_state='false_positive', new_state='active',
                                                        actor_email='someone@example.com'))
        self.db.session.commit()
        stats = acs.apply_content_dismissals(self.db.session, [decided.id, assessed.id, withdrawn.id])
        self.assertEqual(stats['dismissed'], 0)
        self.assertEqual(stats['blocked'], {acs.BLOCK_HUMAN_ACTION: 1, acs.BLOCK_HUMAN_ASSESSMENT: 1,
                                            acs.BLOCK_FP_WITHDRAWN: 1})

    def test_advisory_data_older_than_a_week_is_not_acted_on(self):
        finding = self._finding()
        self._absent(finding, as_of=_now() - timedelta(days=8))
        self.assertEqual(acs.apply_content_dismissals(self.db.session, [finding.id])['blocked'],
                         {acs.BLOCK_ADVISORY_STALE: 1})

    def test_only_an_absent_result_closes(self):
        ids = []
        for index, result in enumerate((acs.CARRIES_CODE, acs.PARTIAL_RESULT, acs.UNDECIDED)):
            finding = self._finding(cve=f'CVE-2026-0002{index}')
            self._absent(finding, result=result)
            ids.append(finding.id)
        self.assertEqual(acs.apply_content_dismissals(self.db.session, ids)['dismissed'], 0)

    def test_nothing_closes_while_the_switch_is_off(self):
        finding = self._finding()
        self._absent(finding)
        with mock.patch.object(acs, 'auto_dismiss_enabled', return_value=False):
            stats = acs.apply_content_dismissals(self.db.session, [finding.id])
        self.assertTrue(stats.get('disabled'))
        self.db.session.refresh(finding)
        self.assertTrue(finding.active)


class ReopenTestCase(_DbCase):

    def _dismissed(self):
        finding = self._finding()
        verdict = self._absent(finding)
        acs.apply_content_dismissals(self.db.session, [finding.id])
        return self._reload(finding, verdict)

    def test_a_closure_that_no_longer_holds_is_reopened_by_the_system(self):
        from models.dashboard import AuditLog
        finding, verdict = self._dismissed()
        verdict.content_result = acs.CARRIES_CODE
        self.db.session.commit()
        # Reopening does not depend on the closing switch: turning closing off must not freeze closures.
        with mock.patch.object(acs, 'auto_dismiss_enabled', return_value=False):
            stats = acs.apply_content_reopens(self.db.session, [finding.id])
        finding, verdict = self._reload(finding, verdict)
        self.assertEqual(stats['reopened'], 1)
        self.assertFalse(finding.false_p)
        self.assertTrue(finding.active)
        self.assertEqual(verdict.auto_action, acs.AUTO_REOPENED)
        self.assertIsNone(verdict.human_action)
        self.assertEqual(self.db.session.query(AuditLog).filter_by(action='advisory_content_auto_reopened').count(), 1)

    def test_a_person_undoing_it_is_a_disagreement_and_it_sticks(self):
        from services.finding_state_service import transition_finding_status
        from utils.audit import human_actor
        from models.dashboard import User
        finding, verdict = self._dismissed()
        user = User(id='7', name='Ayşe', email='ayse@example.com')
        user.role = 'admin'
        self.db.session.add(user)
        self.db.session.commit()
        person = SimpleNamespace(id=7, role='admin', name='Ayşe', email='ayse@example.com')
        ok, error = transition_finding_status(self.db.session, finding.id, 'false_p', False,
                                              actor=human_actor(person), actor_email=person.email,
                                              actor_name=person.name, reason='The artifact does ship it.')
        self.assertTrue(ok, error)
        finding, verdict = self._reload(finding, verdict)
        self.assertEqual((verdict.auto_action, verdict.human_action), (acs.HUMAN_REOPENED, 'disagree'))
        self.assertEqual(verdict.human_action_by_id, '7')
        # Never closed again by the check, even with the code still absent.
        self.assertEqual(acs.apply_content_dismissals(self.db.session, [finding.id])['dismissed'], 0)
        self.assertTrue(finding.active)

    def test_the_system_s_own_reopen_is_not_a_person_s(self):
        finding, verdict = self._dismissed()
        verdict.content_result = acs.CARRIES_CODE
        self.db.session.commit()
        acs.apply_content_reopens(self.db.session, [finding.id])
        finding, verdict = self._reload(finding, verdict)
        self.assertIsNone(verdict.human_action)
        self.assertFalse(acs.fp_ever_withdrawn(self.db.session, finding.id),
                         "this check's own reopen does not make the finding untouchable")


class DryRunTestCase(_DbCase):

    def test_the_counts_the_organizer_checks_before_switching_it_on(self):
        from models.native import NativeVulnIntel
        self._absent(self._finding(cve='CVE-2026-00101'))                     # closes
        self._absent(self._finding(cve='CVE-2026-00102', risk_level=None))    # closes; the full blocker would hold it
        kev = self._finding(cve='CVE-2026-00103')
        self.db.session.add(NativeVulnIntel(cve='CVE-2026-00103', kev_listed=True))
        self._absent(kev)                                                     # left to people: KEV
        self._absent(self._finding(cve='CVE-2026-00104'), result=acs.CARRIES_CODE)
        with mock.patch.object(acs, 'auto_dismiss_enabled', return_value=False):
            summary = acs.dry_run_summary(self.db.session)
        self.assertEqual(summary['would_close'], 2)
        self.assertEqual(summary['held_by_full_blocker'], 1)
        self.assertEqual(summary['left_to_people'], {'kev_listed': 1})
        self.assertEqual(summary[acs.CARRIES_CODE], 1)


class RunningTestCase(_DbCase):

    def test_the_daily_sweep_runs_once_a_day(self):
        with mock.patch.object(acs, 'content_check_enabled', return_value=True), \
                mock.patch.object(acs, 'run_content_check', return_value={'check': {'checked': 0}}) as run:
            first = acs.run_advisory_content_sweep()
            second = acs.run_advisory_content_sweep()
        self.assertIsNotNone(first)
        self.assertIsNone(second)
        run.assert_called_once()

    def test_the_verdict_worker_runs_the_content_pass_after_the_verdicts(self):
        from services import advisory_verdict_service as avs
        calls = []

        class _Inline:
            def __init__(self, target, daemon=None):
                self.target = target

            def start(self):
                self.target()

        with mock.patch.object(avs.threading, 'Thread', _Inline), \
                mock.patch.object(avs, 'recompute_advisory_verdicts', side_effect=lambda **kw: calls.append('verdict')), \
                mock.patch.object(acs, 'content_pass_needed', return_value=True), \
                mock.patch.object(acs, 'run_content_check', side_effect=lambda s, ids: calls.append(('content', ids))):
            avs.trigger_advisory_verdict_evaluation(self.app, [1, 2])
        self.assertEqual(calls, ['verdict', ('content', [1, 2])])

    def _worker_runs_content(self, finding_ids):
        """Whether the post-import worker called the content pass, with verdicts and the thread made inline."""
        from services import advisory_verdict_service as avs

        class _Inline:
            def __init__(self, target, daemon=None):
                self.target = target

            def start(self):
                self.target()

        with mock.patch.object(avs.threading, 'Thread', _Inline), \
                mock.patch.object(avs, 'recompute_advisory_verdicts'), \
                mock.patch.object(acs, 'run_content_check') as run:
            avs.trigger_advisory_verdict_evaluation(self.app, finding_ids)
        return run.called

    def test_with_the_check_off_and_nothing_closed_the_import_skips_the_content_pass(self):
        # TEST-HARNESS-04 (organizer): the same gate as the daily sweep, so an import does not read the setting and
        # run two empty queries for nothing.
        finding = self._finding()
        self._absent(finding)
        with mock.patch.object(acs, 'content_check_enabled', return_value=False):
            self.assertFalse(self._worker_runs_content([finding.id]))

    def test_a_finding_the_check_closed_still_gets_its_pass_with_the_check_off(self):
        # Reopening does not wait for the switch.
        finding = self._finding()
        verdict = self._absent(finding)
        verdict.auto_action = acs.AUTO_DISMISSED
        self.db.session.commit()
        with mock.patch.object(acs, 'content_check_enabled', return_value=False):
            self.assertTrue(self._worker_runs_content([finding.id]))
            self.assertFalse(self._worker_runs_content([finding.id + 1000]), 'only the ids it was given count')
        with mock.patch.object(acs, 'content_check_enabled', return_value=True):
            self.assertTrue(self._worker_runs_content([finding.id + 1000]))


class FingerprintTestCase(_DbCase):
    """Organizer, 2026-09-29: the advisory sync rewrites updated_at daily; only a change in content re-runs the check."""

    def setUp(self):
        super().setUp()
        from tests.test_adv_13_content_check import FIXTURE_FETCHERS, FIXTURE_LISTERS
        self.fetch = {e: mock.Mock(side_effect=f) for e, f in FIXTURE_FETCHERS.items()}
        self.fixture_patches = [mock.patch.dict(acs._FETCHERS, self.fetch),
                                mock.patch.dict(acs._VERSION_LISTERS, FIXTURE_LISTERS),
                                mock.patch.object(acs, 'content_check_enabled', return_value=True)]
        for p in self.fixture_patches:
            p.start()

    def tearDown(self):
        for p in reversed(self.fixture_patches):
            p.stop()
        super().tearDown()

    def _check(self, finding):
        return acs.record_content_results(self.db.session, [finding.id],
                                          ctx=acs.ContentContext(session=self.db.session, catalog=None,
                                                                 allow_public=True))   # ADV-15: as production

    def _row(self, finding):
        verdict = self._absent(finding, result=None)
        verdict.content_evidence = None
        self.db.session.commit()
        return verdict

    def test_a_sync_that_changes_nothing_does_not_re_run_the_check(self):
        finding = self._finding()
        verdict = self._row(finding)
        self.assertEqual(self._check(finding)['checked'], 1)
        for fetch in self.fetch.values():
            fetch.reset_mock()
        verdict.advisory_data_as_of = _now()
        self.db.session.commit()
        stats = self._check(finding)
        self.assertEqual((stats['checked'], stats['skipped_unchanged']), (0, 1))
        self.assertFalse(any(f.called for f in self.fetch.values()), 'nothing is fetched for an unchanged advisory')

    def test_a_changed_package_or_range_re_runs_it(self):
        finding = self._finding()
        verdict = self._row(finding)
        self._check(finding)
        for change in ({'vulnerable_version_range': '< 4.1.140.Final'}, {'name': 'io.netty:netty-codec-dns'}):
            with self.subTest(change=change):
                packages = [dict(p, **change) for p in verdict.advisory_packages]
                verdict.advisory_packages = packages
                self.db.session.commit()
                self.assertEqual(self._check(finding)['checked'], 1)

    def test_an_undecided_result_is_tried_again(self):
        finding = self._finding()
        verdict = self._row(finding)
        self._check(finding)
        verdict.content_result = acs.UNDECIDED
        self.db.session.commit()
        self.assertEqual(self._check(finding)['checked'], 1)


class FreshnessTestCase(_DbCase):

    def test_no_closing_while_the_advisory_sync_has_stopped_for_eight_days(self):
        finding = self._finding()
        self._absent(finding, as_of=_now() - timedelta(days=8))
        self.assertEqual(acs.apply_content_dismissals(self.db.session, [finding.id])['blocked'],
                         {acs.BLOCK_ADVISORY_STALE: 1})

    def test_content_checked_long_ago_closes_when_the_sync_ran_today(self):
        finding = self._finding()
        verdict = self._absent(finding, as_of=_now() - timedelta(days=8))
        verdict.advisory_data_as_of = _now()   # the verdict sweep refreshed it today
        self.db.session.commit()
        self.assertEqual(acs.apply_content_dismissals(self.db.session, [finding.id])['dismissed'], 1)


class StoredSummaryTestCase(_DbCase):

    def test_the_sweep_leaves_the_dry_run_numbers_for_the_page(self):
        self._absent(self._finding())
        with mock.patch.object(acs, 'content_check_enabled', return_value=True), \
                mock.patch.object(acs, 'run_content_check', return_value={'check': {'checked': 0}}), \
                mock.patch.object(acs, 'auto_dismiss_enabled', return_value=False):
            acs.run_advisory_content_sweep()
        latest = acs.latest_dry_run_summary(self.db.session)
        self.assertIsNotNone(latest)
        self.assertEqual((latest.trigger, latest.summary['would_close']), ('sweep', 1))


class BlockerTestCase(unittest.TestCase):
    """`auto_action_blocker` answers exactly as before; KEV and urgent now come from one place."""

    def test_the_full_blocker_is_unchanged(self):
        from services import threat_intel_service as tis
        intel = lambda **kw: SimpleNamespace(lookup_failed=kw.get('failed', False), kev=kw.get('kev', False),
                                             has_intel_row=False, intel_updated_at=None)
        cases = [
            (dict(failed=True), 'urgent', tis.BLOCK_INTEL_UNAVAILABLE),
            (dict(kev=True), 'low', tis.BLOCK_KEV),
            ({}, None, tis.BLOCK_UNSCORED),
            ({}, 'urgent', tis.BLOCK_URGENT),
            ({}, 'low', None),
        ]
        for intel_kw, level, expected in cases:
            with self.subTest(intel=intel_kw, level=level):
                finding = SimpleNamespace(risk_level=level, intel_scored_at=None)
                self.assertEqual(tis.auto_action_blocker(finding, intel=intel(**intel_kw)), expected)

    def test_kev_or_urgent_skips_the_scoring_blocks(self):
        from services import threat_intel_service as tis
        intel = SimpleNamespace(lookup_failed=False, kev=False, has_intel_row=True, intel_updated_at=_now())
        finding = SimpleNamespace(risk_level=None, intel_scored_at=None)
        self.assertEqual(tis.auto_action_blocker(finding, intel=intel), tis.BLOCK_UNSCORED)
        self.assertIsNone(tis.kev_or_urgent_blocker(finding, intel=intel))


if __name__ == '__main__':
    unittest.main()
