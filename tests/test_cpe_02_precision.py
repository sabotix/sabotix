"""CPE-02 part 10 — labels, precision per signature with Wilson bounds, the dry run and the measurement run.

Plan: internal plan CPE-02, "Kapı" (K4 = a), Q18/Q19 and the Parça 10 row:
- the label unit is the signature (ecosystem, package, CPE product): the five CVEs of one jar are one decision, and a
  signature with any disagreement counts as one disagreement;
- a person's agreement on the card, or a false positive a person set after the result, is an agreement (the second
  is "implicit"); a system actor (`@secops.local`) is never a label;
- one person is one decider whichever path they used;
- the gate's label half: at least 73 clean signatures, no disagreement, at least 2 people, Wilson lower bound 0.950;
- the measurement run evaluates the closed Dependency-Check findings of the last 365 days and changes nothing.
"""
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests.test_cpe_02_finding_card import CpeUiCase, evidence  # noqa: E402


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


class WilsonTestCase(unittest.TestCase):

    def test_known_values(self):
        from services.cpe_check_service import wilson_bounds
        self.assertEqual(wilson_bounds(0, 0), (None, None))
        lower, upper = wilson_bounds(8, 10)
        self.assertAlmostEqual(lower, 0.4902, places=4)
        self.assertAlmostEqual(upper, 0.9433, places=4)
        # The plan's gate numbers: 73 clean signatures reach 0.950, 72 do not; 381 reach the AI gate's 0.990.
        self.assertGreaterEqual(wilson_bounds(73, 73)[0], 0.95)
        self.assertAlmostEqual(wilson_bounds(73, 73)[0], 0.950, places=3)
        self.assertLess(wilson_bounds(72, 72)[0], 0.95)
        self.assertAlmostEqual(wilson_bounds(381, 381)[0], 0.990, places=3)
        self.assertEqual(wilson_bounds(0, 1)[0], 0.0)


class _LabelCase(CpeUiCase):

    def fp_event(self, finding_id, *, email, at=None, actor=True):
        from models import NativeAppUser
        from models.native import NativeFindingLifecycleEvent
        user = self.db.session.query(NativeAppUser).filter_by(email=email).first()
        if user is None and actor:
            user = NativeAppUser(email=email, first_name=email, last_name='', username=email.split('@')[0])
            self.db.session.add(user)
            self.db.session.flush()
        self.db.session.add(NativeFindingLifecycleEvent(
            finding_id=finding_id, event_type='status_change', old_state='open', new_state='false_positive',
            actor_id=user.id if actor else None, actor_email=email, created_at=at or _now()))
        self.db.session.commit()

    def basis_row(self, basis='fix_invariant'):
        from services.cpe_check_service import precision_by_basis
        rows = {row['basis']: row for row in precision_by_basis(self.db.session)}
        return rows.get(basis)


class LabelTestCase(_LabelCase):

    def test_a_system_actor_is_never_a_label(self):
        finding = self.finding('CVE-2026-70001')
        self.fp_event(finding.id, email='advisory-content@secops.local')
        self.fp_event(finding.id, email='cpe-check@secops.local')
        row = self.basis_row()
        self.assertEqual((row['agree'], row['disagree'], row['deciders'], row['implicit']), (0, 0, 0, 0))

    def test_a_persons_false_positive_after_the_result_is_an_implicit_agreement(self):
        after = self.finding('CVE-2026-70002', package='org.a:a')
        before = self.finding('CVE-2026-70003', package='org.b:b')
        self.fp_event(after.id, email='cpe8-dev@example.com')
        self.fp_event(before.id, email='cpe8-dev@example.com', at=_now() - timedelta(days=3))
        row = self.basis_row()
        self.assertEqual((row['agree'], row['implicit'], row['labelled']), (1, 1, 1))

    def test_the_label_unit_is_the_signature(self):
        jar = [self.finding(f'CVE-2026-7100{i}', human='agree_fp', human_by='cpe8-dev') for i in range(5)]
        self.assertEqual(len(jar), 5)
        row = self.basis_row()
        self.assertEqual((row['agree'], row['disagree'], row['rows']), (1, 0, 5))
        # One disagreement in the jar makes the whole signature a disagreement.
        self.finding('CVE-2026-71009', human='disagree', human_by='cpe8-dev2')
        row = self.basis_row()
        self.assertEqual((row['agree'], row['disagree']), (0, 1))
        # Another product is another signature.
        self.finding('CVE-2026-71010', evidence_=evidence('elastic:kibana'), basis=['fix_invariant'],
                     human='agree_fp', human_by='cpe8-dev')
        self.assertEqual((self.basis_row()['agree'], self.basis_row()['disagree']), (1, 1))

    def test_one_person_is_one_decider_on_any_path(self):
        self.finding('CVE-2026-72001', package='org.a:a', human='agree_fp', human_by='cpe8-dev')
        implicit = self.finding('CVE-2026-72002', package='org.b:b')
        self.fp_event(implicit.id, email='CPE8-DEV@example.com')
        self.assertEqual(self.basis_row()['deciders'], 1)
        self.finding('CVE-2026-72003', package='org.c:c', human='agree_keep_open', human_by='cpe8-dev2')
        self.assertEqual(self.basis_row()['deciders'], 2)

    def test_a_reopen_by_a_person_is_a_disagreement(self):
        finding = self.finding('CVE-2026-73001')
        from models.native import NativeFindingAdvisoryVerdict
        self.db.session.query(NativeFindingAdvisoryVerdict).filter_by(finding_id=finding.id).update(
            {'cpe_auto_action': 'human_reopened'})
        self.db.session.commit()
        self.assertEqual(self.basis_row()['disagree'], 1)

    def test_each_basis_is_counted_on_its_own(self):
        basis = ['payload_clean', 'repo_anchored_differs', 'scheme_incomparable']
        self.finding('CVE-2026-74001', result='likely_refuted', human='agree_fp', human_by='cpe8-dev')
        for code in basis:
            self.assertEqual(self.basis_row(code)['agree'], 1)
        self.assertIsNone(self.basis_row('fix_invariant'))

    def test_only_refuted_and_likely_refuted_rows_are_labelled(self):
        for result in ('suspect', 'supported', 'unknown', 'blind'):
            self.finding(f'CVE-2026-75{len(result):03d}', result=result, human='disagree', human_by='cpe8-dev')
        from services.cpe_check_service import precision_by_basis
        self.assertEqual(precision_by_basis(self.db.session), [])


class GateTestCase(_LabelCase):

    def _signatures(self, n, *, deciders=('cpe8-dev', 'cpe8-dev2')):
        for i in range(n):
            self.finding(f'CVE-2026-6{i:04d}', package=f'org.sig:p{i}', human='agree_fp',
                         human_by=deciders[i % len(deciders)])

    def test_73_clean_signatures_by_two_people_meet_the_label_half_of_the_gate(self):
        self._signatures(73)
        row = self.basis_row()
        self.assertEqual((row['agree'], row['deciders']), (73, 2))
        self.assertAlmostEqual(row['wilson_lower'], 0.95, places=3)
        self.assertTrue(row['gate_met'], row['gate_reasons'])

    def test_72_signatures_or_one_person_or_one_disagreement_do_not(self):
        self._signatures(72)
        self.assertEqual(sorted(self.basis_row()['gate_reasons']), ['signatures', 'wilson'])
        self.finding('CVE-2026-69999', package='org.sig:last', human='agree_fp', human_by='cpe8-dev')
        self.assertTrue(self.basis_row()['gate_met'])
        self.finding('CVE-2026-69998', package='org.sig:bad', human='disagree', human_by='cpe8-dev')
        self.assertIn('disagreements', self.basis_row()['gate_reasons'])

    def test_one_person_alone_never_opens_it(self):
        self._signatures(73, deciders=('cpe8-dev',))
        self.assertEqual(self.basis_row()['gate_reasons'], ['deciders'])


class DryRunTestCase(_LabelCase):

    def test_it_counts_results_blind_reasons_and_blockers_and_changes_nothing(self):
        from services import cpe_check_service as ccs
        from models.native import NativeFinding
        ok = self.finding('CVE-2026-76001', evidence_=evidence(control={'package': 'org.elasticsearch:elasticsearch',
                                                                        'state': 'changed'}), basis=['fix_invariant'])
        self.finding('CVE-2026-76002')   # no positive control
        self.finding('CVE-2026-76003', result='blind')
        self.finding('CVE-2026-76004', severity='Critical',
                     evidence_=evidence(control={'package': 'org.x:y', 'state': 'changed'}), basis=['fix_invariant'])
        self.finding('CVE-2026-76005', human='disagree', human_by='cpe8-dev')
        from models.native import NativeVulnIntelIngestLog
        self.db.session.add(NativeVulnIntelIngestLog(source='advisory', mode='auto', record_count=1,
                                                     created_at=_now() - timedelta(days=1)))
        self.db.session.commit()
        before = {(f.id, f.false_p, f.active) for f in self.db.session.query(NativeFinding).all()}
        summary = ccs.dry_run_summary(self.db.session)
        self.assertEqual(summary['results']['refuted'], 4)
        self.assertEqual(summary['blind'], {'nvd_unanalyzed': 1})
        self.assertEqual(summary['held'], {'no_positive_control': 1, 'critical': 1, 'human_decided': 1})
        self.assertEqual(summary['would_close'], 1)
        self.assertFalse(summary['advisory_stale'])
        self.db.session.expire_all()
        self.assertEqual({(f.id, f.false_p, f.active) for f in self.db.session.query(NativeFinding).all()}, before)
        self.assertIsNone(self.verdict(ok.id).cpe_auto_action)

    def test_a_stale_advisory_ingest_holds_everything_back(self):
        from services import cpe_check_service as ccs
        self.finding('CVE-2026-77001', evidence_=evidence(control={'package': 'org.x:y', 'state': 'changed'}),
                     basis=['fix_invariant'])
        summary = ccs.dry_run_summary(self.db.session)
        self.assertTrue(summary['advisory_stale'])
        self.assertEqual((summary['would_close'], summary['held']), (0, {'advisory_stale': 1}))

    def test_stored_runs_keep_their_own_triggers(self):
        from services import cpe_check_service as ccs
        from services.advisory_content_service import latest_dry_run_summary
        self.finding('CVE-2026-78001')
        row = ccs.store_dry_run_summary(self.db.session, trigger=ccs.DRY_RUN_MANUAL)
        self.assertEqual(ccs.latest_dry_run_summary(self.db.session).id, row.id)
        self.assertIsNone(latest_dry_run_summary(self.db.session))
        self.assertIn('precision', row.summary)


class MeasurementTestCase(CpeUiCase):
    """The measurement over closed findings, with part 7's canaries (recorded public data)."""

    def helper(self):
        from services import cpe_artifact_service as cas
        from tests.test_cpe_02_evaluator import CpeCase
        helper = CpeCase('run')
        helper.db, helper.settings = self.db, self.settings
        helper.store = cas.ReleaseStore(self.db.session)
        return helper

    def close(self, finding, *, email):
        from models import NativeAppUser
        from models.native import NativeFinding, NativeFindingLifecycleEvent
        user = self.db.session.query(NativeAppUser).filter_by(email=email).first()
        self.db.session.query(NativeFinding).filter_by(id=finding.id).update({'false_p': True, 'active': False})
        self.db.session.add(NativeFindingLifecycleEvent(
            finding_id=finding.id, event_type='status_change', old_state='open', new_state='false_positive',
            actor_id=user.id if user else None, actor_email=email, created_at=_now() - timedelta(days=2)))
        self.db.session.commit()

    def test_closed_findings_are_measured_and_nothing_is_written(self):
        from sqlalchemy.orm import Load
        from models.native import NativeFinding, NativeFindingAdvisoryVerdict
        from services import cpe_check_service as ccs
        helper = self.helper()
        person = helper.libfb303(test_id=self.test_id)
        system = helper.rest_client(test_id=self.test2_id)
        self.close(person, email='cpe8-dev@example.com')
        self.close(system, email='advisory-content@secops.local')
        self.finding('CVE-2026-79001', open_=True)   # open: not measured
        snapshot = lambda: sorted(  # noqa: E731
            (v.finding_id, v.cpe_result, v.cpe_human_action, f.false_p, f.active)
            for v, f in self.db.session.query(NativeFindingAdvisoryVerdict, NativeFinding)
            .join(NativeFinding, NativeFinding.id == NativeFindingAdvisoryVerdict.finding_id)
            .options(Load(NativeFindingAdvisoryVerdict).undefer_group('cpe_check')).all())
        before = snapshot()
        summary = ccs.measure_closed(self.db.session, settings=self.settings)
        self.db.session.expire_all()
        self.assertEqual(snapshot(), before)
        self.assertEqual(summary['closed'], 2)
        self.assertEqual(summary['in_scope'], 2)
        self.assertEqual(summary['results']['likely_refuted'], 1)
        self.assertEqual(summary['results']['refuted'], 1)
        self.assertEqual(summary['by_closure'], {'likely_refuted:person_fp': 1, 'refuted:system_fp': 1})
        self.assertEqual(summary['implicit_agreement'], {'likely_refuted:payload_clean': 1,
                                                         'likely_refuted:repo_anchored_differs': 1,
                                                         'likely_refuted:scheme_incomparable': 1})
        self.assertEqual(summary['signatures'], {'likely_refuted': 1, 'refuted': 1})

    def test_older_closures_are_outside_the_window(self):
        from models.native import NativeFinding
        from services import cpe_check_service as ccs
        old = self.helper().libfb303(test_id=self.test_id)
        self.db.session.query(NativeFinding).filter_by(id=old.id).update(
            {'false_p': True, 'active': False, 'created': _now() - timedelta(days=400)})
        self.db.session.commit()
        self.assertEqual(ccs.measure_closed(self.db.session, settings=self.settings)['closed'], 0)
        self.assertEqual(ccs.measure_closed(self.db.session, settings=self.settings, days=500)['closed'], 1)

    def test_the_stored_measurement_is_not_a_dry_run(self):
        from services import cpe_check_service as ccs
        row = ccs.store_measurement(self.db.session, settings=self.settings)
        self.assertEqual(row.trigger, ccs.MEASURE_RUN)
        self.assertIsNone(ccs.latest_dry_run_summary(self.db.session))
        self.assertEqual(ccs.latest_run(self.db.session, (ccs.MEASURE_RUN,)).id, row.id)


if __name__ == '__main__':
    unittest.main()
