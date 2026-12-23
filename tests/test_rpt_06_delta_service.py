"""RPT-06 part 2: the comparison (delta) engine (`services/scan_report_delta.py`).

PostgreSQL (`pg_support`) and the real models. One Fortify stream of an environment whose project is reached through
`NativeEnvironment.product_id` only, with runs before, at, between and after the two points. What is checked: the five
buckets one by one (run to run, report to report with and without a stored snapshot, report to now); a finding not
seen by the target but not closed is never "fixed" (K3); a state reconstructed from dates (K4) follows the decision
dates and says when it cannot know; a stored snapshot is used only when its hash matches; dedup's identity (a merged
duplicate, a relocated finding, a deleted record matched by its Fortify InstanceID); the minimum severity on both
sides; the row cap; the hash; and every refusal, an environment of another project among them.
"""
import datetime as dt
import gzip
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests import pg_support  # noqa: E402

D = dt.datetime
#: The two points of most tests: run A (baseline), run B (target), and a run M between them.
T_Z, T_Z2, T_A, T_M, T_B = (D(2026, 8, 20, 9, 0), D(2026, 8, 25, 9, 0), D(2026, 9, 1, 10, 0), D(2026, 9, 5, 10, 0),
                            D(2026, 9, 10, 10, 0))
T_REPORT_A, T_REPORT_B = D(2026, 9, 1, 11, 0), D(2026, 9, 10, 11, 0)


class _Base(unittest.TestCase):

    def setUp(self):
        os.environ['DISABLE_SCHEDULER'] = '1'
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.addCleanup(self.ctx.pop)
        from models import db
        self.db = db
        self.addCleanup(db.session.remove)
        self.app.config['SETTINGS_SERVICE'].set('DEFAULT_LOCALE', 'en')
        self.report_seq = 0
        self.world()

    # -- data ----------------------------------------------------------------------------------------------------

    def scan_run(self, test, created, **kw):
        from models.native import NativeTestImport
        row = NativeTestImport(test_id=test.id, created=created, status=kw.pop('status', 'ok'), **kw)
        self.db.session.add(row)
        self.db.session.flush()
        return row

    def finding(self, title, severity='High', test=None, **kw):
        from models.native import NativeFinding
        row = NativeFinding(test_id=(test or self.test).id, title=title, severity=severity,
                            active=kw.pop('active', True), date=kw.pop('date', dt.date(2026, 8, 1)),
                            created=kw.pop('created', D(2026, 8, 1, 9, 0)), **kw)
        self.db.session.add(row)
        self.db.session.flush()
        return row

    def observe(self, run, finding, outcome='seen_unchanged'):
        from models.native import NativeFindingObservation
        self.db.session.add(NativeFindingObservation(
            test_import_id=run.id, finding_id=finding.id, test_id=run.test_id,
            environment_id=run.test.environment_id, scan_tool_id=run.test.scan_tool_id, outcome=outcome,
            scan_date=run.created.date()))

    def accept(self, finding, approved_at):
        from models.native import NativeRiskAcceptance, NativeRiskAcceptanceFinding
        ra = NativeRiskAcceptance(name=f'RA {finding.title}', status='approved', origin='human',
                                  approved_at=approved_at, expiration_date=dt.date(2027, 3, 1))
        self.db.session.add(ra)
        self.db.session.flush()
        self.db.session.add(NativeRiskAcceptanceFinding(risk_acceptance_id=ra.id, finding_id=finding.id))
        return ra

    def dismiss(self, finding, created_at, retired_at=None):
        from models.native import NativeFalsePositive, NativeFalsePositiveFinding
        fp = NativeFalsePositive(name=f'FP {finding.title}', justification='Not reachable.', created_at=created_at,
                                 retired_at=retired_at)
        self.db.session.add(fp)
        self.db.session.flush()
        self.db.session.add(NativeFalsePositiveFinding(false_positive_id=fp.id, finding_id=finding.id))
        return fp

    def world(self):
        """Run A observes f1..f6 (and a duplicate, a finding under review, a Low one); run M closes f3; run B sees f1,
        f4, f5 again, closes f2, finds n1 and reopens n2 (seen in run Z, closed by run Z2, both before A). f6 is not
        seen by B and not closed (a manual scan closes nothing). After A: f4 risk accepted, f5 a false positive."""
        from models.native import NativeEnvironment, NativeProduct, NativeProject, NativeScanTool, NativeTest
        s = self.db.session
        portfolio = NativeProduct(name='delta-portfolio')
        s.add(portfolio)
        s.flush()
        self.project = NativeProject(name='delta-project', prod_type_id=portfolio.id)
        other_project = NativeProject(name='other-project', prod_type_id=portfolio.id)
        s.add_all([self.project, other_project])
        s.flush()
        self.env = NativeEnvironment(name='Tag Release', product_id=self.project.id, project_id=None)
        self.other_env = NativeEnvironment(name='Elsewhere', product_id=other_project.id, project_id=None)
        s.add_all([self.env, self.other_env])
        s.flush()
        self.fortify = NativeScanTool(name='Fortify Scan', category='sast')
        self.trivy = NativeScanTool(name='Trivy Scan', category='sca')
        s.add_all([self.fortify, self.trivy])
        s.flush()
        self.test = NativeTest(environment_id=self.env.id, scan_tool_id=self.fortify.id, title='Fortify Scan')
        self.trivy_test = NativeTest(environment_id=self.env.id, scan_tool_id=self.trivy.id, title='Trivy Scan')
        self.other_test = NativeTest(environment_id=self.other_env.id, scan_tool_id=self.fortify.id,
                                     title='Fortify Scan')
        s.add_all([self.test, self.trivy_test, self.other_test])
        s.flush()
        self.run_z = self.scan_run(self.test, T_Z)
        self.run_z2 = self.scan_run(self.test, T_Z2)
        self.run_a = self.scan_run(self.test, T_A)
        self.run_m = self.scan_run(self.test, T_M)
        self.run_b = self.scan_run(self.test, T_B)
        self.other_run = self.scan_run(self.other_test, T_A)
        self.trivy_run = self.scan_run(self.trivy_test, T_A)

        f = self.finding
        self.f1 = f('F1 ongoing', 'Critical', file_path='src/A.java', tags=['OWASP-A05:2025'])
        self.f2 = f('F2 fixed by B', 'High', active=False, mitigated=D(2026, 9, 10, 10, 0, 5))
        self.f3 = f('F3 fixed by M', 'High', active=False, mitigated=D(2026, 9, 5, 10, 0, 5))
        self.f4 = f('F4 accepted after A', 'High', active=False, risk_accepted=True)
        self.f5 = f('F5 dismissed after A', 'Medium', active=False, false_p=True, cwe='566')
        self.f6 = f('F6 not seen by B', 'Medium')
        self.n1 = f('N1 new in B', 'High', created=D(2026, 9, 10, 10, 0, 1), file_path='src/G.java',
                    unique_id_from_tool='ABCDEF0123456789ABCDEF0123456789')
        self.n2 = f('N2 reopened by B', 'High', created=D(2026, 8, 20, 9, 0, 1))
        self.dup = f('Duplicate', 'High', duplicate=True)
        self.review = f('Under review', 'High', under_review=True)
        self.low = f('Low one', 'Low', active=False, mitigated=D(2026, 9, 10, 10, 0, 5))
        self.elsewhere = f('Another environment', 'Critical', test=self.other_test)

        self.observe(self.run_z, self.n2, 'new')
        self.observe(self.run_z2, self.n2, 'closed')
        for x in (self.f1, self.f2, self.f3, self.f4, self.f5, self.f6, self.dup, self.review, self.low):
            self.observe(self.run_a, x)
        self.observe(self.run_m, self.f1)
        self.observe(self.run_m, self.f3, 'closed')
        for x in (self.f1, self.f4, self.f5, self.dup, self.review):
            self.observe(self.run_b, x)
        self.observe(self.run_b, self.f2, 'closed')
        self.observe(self.run_b, self.low, 'closed')
        self.observe(self.run_b, self.n1, 'new')
        self.observe(self.run_b, self.n2, 'reactivated')
        self.observe(self.other_run, self.elsewhere, 'new')

        self.accept(self.f4, D(2026, 9, 7, 9, 0))
        self.dismiss(self.f5, D(2026, 9, 8, 9, 0))
        s.commit()

    def report(self, generated_at, *, snapshot=None, env=None, **kw):
        """A ready environment report row; `snapshot` (a data dict) is stored the way `process_report` stores it."""
        from models.native import NativeScanReport
        from services import scan_report_service as svc
        self.report_seq += 1
        env = env or self.env
        values = dict(report_no=f'SR-2026-{self.report_seq:06d}', revision=self.report_seq,
                      environment_id=env.id, project_id=env.product_id, scan_tool_id=self.fortify.id,
                      language='en', status='ready', generated_at=generated_at, kind='environment',
                      options={'run': 'latest', 'min_severity': 'Low', 'scan_tool_id': self.fortify.id})
        if snapshot is not None:
            values.update(snapshot_data=gzip.compress(svc.canonical_snapshot(snapshot, with_document=True), mtime=0),
                          snapshot_schema=snapshot['schema'], snapshot_sha256=svc.snapshot_hash(snapshot))
        values.update(kw)
        row = NativeScanReport(**values)
        self.db.session.add(row)
        self.db.session.commit()
        return row

    def snapshot_of(self, states, run, extra_rows=()):
        """The data an environment report would have stored: `states` {finding: state} as it printed them."""
        rows = [{'id': f.id, 'title': f.title, 'severity': f.severity, 'state': state, 'location': f.file_path,
                 'scanner_id': None, 'tool': 'Fortify Scan', 'line': None, 'owasp_2025': [], 'owasp_2025_source': None}
                for f, state in states.items()]
        return {'schema': 4, 'scope': {'mode': 'latest'},
                'streams': [{'tool': 'Fortify Scan', 'import': {'id': run.id}}],
                'findings': rows + list(extra_rows), 'document': {'report_no': 'SR-x', 'generated_at': '2026-09-01'}}

    def delta(self, baseline, target='latest', **options):
        from services import scan_report_delta as delta
        options.setdefault('min_severity', 'Medium')
        scope = delta.resolve_delta_scope(self.env, baseline, target, options)
        return delta.collect_delta(scope)

    def buckets(self, data):
        ids = {f.id: name for name, f in self.names().items()}
        return {bucket: {ids.get(i, i) for i in found} for bucket, found in data['buckets'].items()}

    def names(self):
        return {name: getattr(self, name) for name in ('f1', 'f2', 'f3', 'f4', 'f5', 'f6', 'n1', 'n2', 'dup',
                                                         'review', 'low')}

    def row(self, data, finding):
        return next(r for r in data['findings'] if r['id'] == finding.id)


class BucketTestCase(_Base):

    EXPECTED = {'new': {'n1', 'n2'}, 'fixed': {'f2', 'f3'}, 'changed': {'f4', 'f5'}, 'ongoing': {'f1'},
                'unseen_open': {'f6'}}

    def test_run_to_run_gives_the_five_buckets(self):
        from services import scan_report_service as svc
        data = self.delta(self.run_a, self.run_b)
        self.assertEqual(self.buckets(data), self.EXPECTED)
        self.assertEqual((data['kind'], data['schema'], data['scope']['mode']),
                         ('delta', svc.SNAPSHOT_SCHEMA, 'delta'))
        self.assertEqual((self.row(data, self.f4)['baseline_state'], self.row(data, self.f4)['state']),
                         ('open', 'risk_accepted'))
        self.assertEqual((self.row(data, self.f5)['baseline_state'], self.row(data, self.f5)['state']),
                         ('open', 'false_positive'))
        self.assertTrue(self.row(data, self.n2)['reopened'])
        self.assertEqual(self.row(data, self.n2)['baseline_state'], 'fixed')
        self.assertFalse(self.row(data, self.n1)['reopened'])
        self.assertIsNone(self.row(data, self.n1)['baseline_state'])           # did not exist at the baseline
        self.assertEqual(self.row(data, self.f3)['closed_on'], '2026-09-05')    # closed by the run between the two
        self.assertEqual(data['counts']['fixed']['total'], 2)
        self.assertEqual((data['counts']['total_b0'], data['counts']['total_b1']), (6, 5))
        self.assertEqual(data['counts']['reopened'], 1)
        self.assertEqual(data['scope']['target']['import_id'], self.run_b.id)
        self.assertEqual([s['import']['id'] for s in data['streams']['baseline']], [self.run_a.id])
        self.assertEqual([s['import']['id'] for s in data['streams']['target']], [self.run_b.id])

    def test_run_to_now_reads_the_states_as_they_are(self):
        data = self.delta(self.run_a)
        self.assertEqual(self.buckets(data), self.EXPECTED)
        self.assertEqual(self.row(data, self.f4)['state_source'], 'current')
        self.assertEqual(self.row(data, self.f4)['baseline_state_source'], 'reconstructed')
        self.assertEqual(data['counts']['net_open'], data['counts']['open_b1'] - data['counts']['open_b0'])
        from services import scan_report_delta as delta
        self.assertEqual(delta.delta_summary(data),
                         {'new': 2, 'fixed': 2, 'changed': 2, 'ongoing': 1, 'unseen_open': 1,
                          'net_open': data['counts']['net_open']})
        self.assertEqual(delta.target_view(data)['counts']['total'], data['counts']['total_b1'])

    def test_not_seen_and_not_closed_is_never_fixed(self):
        data = self.delta(self.run_a, self.run_b)
        self.assertIn(self.f6.id, data['buckets']['unseen_open'])
        self.assertNotIn(self.f6.id, data['buckets']['fixed'])
        self.assertEqual(self.row(data, self.f6)['state'], 'open')
        self.assertIsNone(self.row(data, self.f6)['closed_on'])
        self.assertNotIn(self.f6.id, [r['id'] for r in data['findings'] if r['state'] == 'fixed'])

    def test_minimum_severity_applies_to_both_points(self):
        narrow = self.delta(self.run_a, self.run_b)
        self.assertNotIn(self.low.id, {r['id'] for r in narrow['findings']})
        wide = self.delta(self.run_a, self.run_b, min_severity='Low')
        self.assertIn(self.low.id, wide['buckets']['fixed'])
        high = self.delta(self.run_a, self.run_b, min_severity='High')
        self.assertNotIn(self.f6.id, {r['id'] for r in high['findings']})          # Medium, below the floor
        self.assertNotIn(self.f5.id, {r['id'] for r in high['findings']})

    def test_duplicates_and_findings_under_review_are_in_neither_point(self):
        data = self.delta(self.run_a, self.run_b, min_severity='Info')
        listed = {r['id'] for r in data['findings']}
        self.assertNotIn(self.dup.id, listed)
        self.assertNotIn(self.review.id, listed)
        self.assertNotIn(self.elsewhere.id, listed)

    def test_owasp_breakdown_is_per_bucket_and_names_only_2025(self):
        data = self.delta(self.run_a, self.run_b)
        self.assertEqual(set(data['owasp']), {'new', 'fixed', 'changed', 'ongoing', 'unseen_open', 'target',
                                              'comparison'})
        a05 = next(c for c in data['owasp']['ongoing']['categories'] if c['code'] == 'A05')
        self.assertEqual(a05['count'], 1)
        comparison = {c['code']: c for c in data['owasp']['comparison']}
        self.assertEqual((comparison['A05']['baseline_open'], comparison['A05']['target_open']), (1, 1))
        self.assertEqual(sum(c['fixed'] for c in data['owasp']['comparison']), 2)
        self.assertEqual(sum(c['new'] for c in data['owasp']['comparison']), 2)
        self.assertNotIn('2021', repr(data['owasp']))

    def test_details_are_for_new_and_changed_findings_only(self):
        data = self.delta(self.run_a, self.run_b)
        with_text = {r['id'] for r in data['findings'] if 'text' in r}
        self.assertEqual(with_text, {self.n1.id, self.n2.id, self.f4.id, self.f5.id})
        self.assertEqual(data['detailed'], {'shown': 4, 'total': 4})
        self.assertIsNone(self.delta(self.run_a, self.run_b, detail=False)['detailed'])


class ReconstructionTestCase(_Base):

    def test_a_report_without_snapshot_is_reconstructed_from_dates(self):
        base_report = self.report(T_REPORT_A)
        data = self.delta(f'report:{base_report.id}')
        self.assertEqual(self.buckets(data), BucketTestCase.EXPECTED)
        self.assertEqual(data['scope']['baseline_state_source'], 'reconstructed')
        self.assertIn('baseline_reconstructed', data['limits'])
        self.assertIn('deleted_findings_unseen', data['limits'])
        # "Latest run" when the report was generated: run A, not run M or B that came later.
        self.assertEqual([s['import']['id'] for s in data['streams']['baseline']], [self.run_a.id])

    def test_an_acceptance_before_the_baseline_continues_and_one_after_it_changes(self):
        from models.native import NativeRiskAcceptance
        base_report = self.report(T_REPORT_A)
        changed = self.delta(f'report:{base_report.id}')
        self.assertIn(self.f4.id, changed['buckets']['changed'])
        ra = self.db.session.query(NativeRiskAcceptance).filter_by(name='RA F4 accepted after A').one()
        ra.approved_at = D(2026, 8, 30, 9, 0)
        self.db.session.commit()
        ongoing = self.delta(f'report:{base_report.id}')
        self.assertIn(self.f4.id, ongoing['buckets']['ongoing'])
        self.assertEqual(self.row(ongoing, self.f4)['baseline_state'], 'risk_accepted')

    def test_a_withdrawn_false_positive_was_one_at_the_baseline(self):
        from models.native import NativeFalsePositive
        fp = self.db.session.query(NativeFalsePositive).filter_by(name='FP F5 dismissed after A').one()
        fp.created_at, fp.retired_at = D(2026, 8, 30, 9, 0), D(2026, 9, 8, 9, 0)
        self.f5.false_p, self.f5.active = False, True
        self.db.session.commit()
        data = self.delta(self.run_a)
        self.assertIn(self.f5.id, data['buckets']['changed'])
        self.assertEqual((self.row(data, self.f5)['baseline_state'], self.row(data, self.f5)['state']),
                         ('false_positive', 'open'))

    def test_a_decision_no_record_dates_is_taken_as_it_is_now_and_said(self):
        self.f6.out_of_scope, self.f6.active = True, False         # set by an old path: no lifecycle event
        self.db.session.commit()
        data = self.delta(self.run_a)
        row = self.row(data, self.f6)
        self.assertEqual((row['baseline_state'], row['state'], row['bucket']),
                         ('out_of_scope', 'out_of_scope', 'unseen_open'))
        self.assertEqual(row['uncertain'], {'baseline': ['out_of_scope_undated']})
        self.assertIn('undated_decisions', data['limits'])
        self.assertEqual(data['states']['baseline']['uncertain'], {'out_of_scope_undated': 1})

    def test_lifecycle_events_date_an_out_of_scope_decision(self):
        from models.native import NativeFindingLifecycleEvent
        self.f6.out_of_scope, self.f6.active = True, False
        self.db.session.add(NativeFindingLifecycleEvent(
            finding_id=self.f6.id, event_type='out_of_scope', old_state='active', new_state='out_of_scope',
            payload_json='{"status_type": "out_of_scope", "value": true}', created_at=D(2026, 9, 6, 9, 0)))
        self.db.session.commit()
        data = self.delta(self.run_a)
        row = self.row(data, self.f6)
        self.assertEqual((row['baseline_state'], row['state'], row['bucket']), ('open', 'out_of_scope', 'changed'))
        self.assertEqual(row['uncertain'], {})

    def test_event_signals_follow_the_state_label_order(self):
        from services.scan_report_delta import event_signals
        # A risk-accepted finding marked false positive is still accepted underneath: nothing said about it.
        self.assertEqual(event_signals('false_positive', 'risk_accepted', 'false_positive', None), {'fp': True})
        # Out of scope is below mitigated in the label order: a label of out_of_scope says it is not mitigated.
        self.assertEqual(event_signals('out_of_scope', 'active', 'out_of_scope', None),
                         {'oos': True, 'fp': False, 'ra': False, 'closed': False})
        self.assertEqual(event_signals('ra_expired_reopened', 'closed', 'active', None),
                         {'ra': False, 'fp': False, 'oos': False, 'closed': False})
        self.assertEqual(event_signals('reopened', 'false_positive', 'closed', None),
                         {'closed': True, 'fp': False, 'ra': False, 'oos': False})


class SnapshotTestCase(_Base):

    def test_a_stored_snapshot_gives_the_baseline_states(self):
        # The snapshot says F4 was already accepted when report A was made; the dates say otherwise. The snapshot wins.
        states = {self.f1: 'open', self.f2: 'open', self.f3: 'open', self.f4: 'risk_accepted', self.f5: 'open',
                  self.f6: 'open'}
        base_report = self.report(T_REPORT_A, snapshot=self.snapshot_of(states, self.run_a))
        data = self.delta(f'report:{base_report.id}')
        self.assertIn(self.f4.id, data['buckets']['ongoing'])
        self.assertEqual(self.row(data, self.f4)['baseline_state_source'], 'snapshot')
        self.assertEqual(data['scope']['baseline_state_source'], 'snapshot')
        self.assertEqual(data['scope']['baseline']['snapshot_sha256'], base_report.snapshot_sha256)
        self.assertNotIn('baseline_reconstructed', data['limits'])

    def test_a_snapshot_that_does_not_match_its_hash_is_refused(self):
        from services import scan_report_delta as delta
        base_report = self.report(T_REPORT_A, snapshot=self.snapshot_of({self.f1: 'open'}, self.run_a))
        base_report.snapshot_sha256 = '0' * 64
        self.db.session.commit()
        with self.assertRaises(delta.SnapshotMismatch):
            self.delta(f'report:{base_report.id}')
        base_report.snapshot_sha256 = None
        base_report.snapshot_data = b'not gzip'
        self.db.session.commit()
        with self.assertRaises(delta.SnapshotMismatch):
            self.delta(f'report:{base_report.id}')

    def test_a_deleted_record_is_matched_by_its_instance_id_or_listed_as_removed(self):
        gone = {'id': 99999901, 'title': 'N1 before a re-import', 'severity': 'High', 'state': 'open',
                'location': 'src/G.java', 'scanner_id': 'ABCDEF0123456789ABCDEF0123456789', 'tool': 'Fortify Scan',
                'line': None, 'owasp_2025': [], 'owasp_2025_source': None}
        lost = {**gone, 'id': 99999902, 'title': 'Deleted', 'scanner_id': None, 'location': 'src/H.java'}
        base_report = self.report(T_REPORT_A, snapshot=self.snapshot_of({self.f1: 'open'}, self.run_a, [gone, lost]))
        data = self.delta(f'report:{base_report.id}')
        row = self.row(data, self.n1)
        self.assertEqual((row['bucket'], row['matched_by'], row['baseline_id']), ('ongoing', 'scanner_id', 99999901))
        self.assertEqual([(r['id'], r['reason']) for r in data['baseline_removed']], [(99999902, 'deleted')])
        self.assertEqual(data['counts']['baseline_removed'], 1)

    def test_a_finding_merged_as_duplicate_is_removed_never_fixed(self):
        base_report = self.report(T_REPORT_A, snapshot=self.snapshot_of({self.f1: 'open', self.dup: 'open'},
                                                                          self.run_a))
        data = self.delta(f'report:{base_report.id}')
        self.assertEqual([(r['id'], r['reason']) for r in data['baseline_removed']], [(self.dup.id, 'duplicate')])
        self.assertNotIn(self.dup.id, data['buckets']['fixed'])

    def test_report_to_report_with_and_without_the_target_snapshot(self):
        base_report = self.report(T_REPORT_A)
        plain = self.report(T_REPORT_B)
        data = self.delta(f'report:{base_report.id}', f'report:{plain.id}')
        self.assertEqual(self.buckets(data), BucketTestCase.EXPECTED)
        self.assertIn('target_reconstructed', data['limits'])
        # The target report printed F5 as still open: its snapshot is what the target state is.
        states = {self.f1: 'open', self.f4: 'risk_accepted', self.f5: 'open', self.n1: 'open', self.n2: 'open',
                  self.f2: 'fixed'}
        stored = self.report(D(2026, 9, 10, 12, 0), snapshot=self.snapshot_of(states, self.run_b))
        data = self.delta(f'report:{base_report.id}', f'report:{stored.id}')
        self.assertIn(self.f5.id, data['buckets']['ongoing'])
        self.assertEqual(self.row(data, self.f5)['state_source'], 'snapshot')


class DedupIdentityTestCase(_Base):

    def test_a_relocated_finding_keeps_its_row_and_its_bucket(self):
        from models.native import NativeFindingObservation
        obs = self.db.session.query(NativeFindingObservation).filter_by(test_import_id=self.run_b.id,
                                                                        finding_id=self.f5.id).one()
        obs.outcome = 'relocated'                  # SAST-05: the same false positive, its line moved
        self.db.session.commit()
        data = self.delta(self.run_a, self.run_b)
        self.assertIn(self.f5.id, data['buckets']['changed'])
        self.assertNotIn(self.f5.id, data['buckets']['new'])

    def test_a_finding_marked_duplicate_after_the_baseline_leaves_both_points(self):
        self.f6.duplicate = True
        self.f6.duplicate_of_id = self.f1.id
        self.db.session.commit()
        data = self.delta(self.run_a, self.run_b)
        self.assertNotIn(self.f6.id, {r['id'] for r in data['findings']})
        self.assertEqual(data['counts']['fixed']['total'], 2)


class ScopeTestCase(_Base):

    def test_the_project_is_the_environments_product(self):
        from services import scan_report_delta as delta
        self.assertIsNone(self.env.project_id)
        scope = delta.resolve_delta_scope(self.env, self.run_a)
        self.assertEqual(scope.project.id, self.project.id)
        self.env.product_id = None
        self.db.session.commit()
        with self.assertRaises(delta.ScanReportError):
            delta.resolve_delta_scope(self.env, self.run_a)

    def test_points_of_another_environment_or_project_are_refused(self):
        from services import scan_report_delta as delta
        foreign = self.report(T_REPORT_A, env=self.other_env)
        for baseline, target in ((f'import:{self.other_run.id}', 'latest'), (f'report:{foreign.id}', 'latest'),
                                 (self.run_a, f'import:{self.other_run.id}')):
            with self.subTest(baseline=str(baseline), target=target):
                with self.assertRaises(delta.ScanReportError):
                    delta.resolve_delta_scope(self.env, baseline, target)

    def test_the_target_must_be_later_and_not_the_same(self):
        from services import scan_report_delta as delta
        for baseline, target in ((self.run_b, self.run_a), (self.run_a, self.run_a), ('latest', 'latest'),
                                 (self.run_a, f'import:{self.trivy_run.id}')):
            with self.subTest(baseline=str(baseline), target=str(target)):
                with self.assertRaises(delta.ScanReportError):
                    delta.resolve_delta_scope(self.env, baseline, target)
        early, late = self.report(T_REPORT_A), self.report(T_REPORT_B)
        with self.assertRaises(delta.ScanReportError):
            delta.resolve_delta_scope(self.env, f'report:{late.id}', f'report:{early.id}')
        with self.assertRaises(delta.ScanReportError):
            delta.resolve_delta_scope(self.env, f'report:{early.id}', f'report:{early.id}')
        with self.assertRaises(delta.ScanReportError):     # a run baseline ends at a run, not at a report
            delta.resolve_delta_scope(self.env, self.run_a, f'report:{late.id}')

    def test_only_a_ready_environment_report_is_a_baseline(self):
        from services import scan_report_delta as delta
        for values in ({'status': 'queued'}, {'kind': 'delta'}, {'generated_at': None, 'status': 'failed'}):
            with self.subTest(**{k: str(v) for k, v in values.items()}):
                values = dict(values)
                row = self.report(values.pop('generated_at', T_REPORT_A), **values)
                with self.assertRaises(delta.ScanReportError):
                    delta.resolve_delta_scope(self.env, f'report:{row.id}')

    def test_unknown_points_are_refused(self):
        from services import scan_report_delta as delta
        for value in ('report:abc', 'run:1', 'import:', 'drop table'):
            with self.subTest(value=value):
                with self.assertRaises(delta.ScanReportError):
                    delta.parse_point(value)

    def test_the_row_cap_counts_both_points(self):
        from services import scan_report_delta as delta
        scope = delta.resolve_delta_scope(self.env, self.run_a, self.run_b, {'min_severity': 'Medium'})
        self.assertEqual(delta.count_rows_delta(scope), 8)          # f1-f6 and n1, n2
        with patch.object(delta, 'SCAN_REPORT_MAX_ROWS', 7):
            with self.assertRaises(delta.ScopeTooLarge):
                delta.collect_delta(scope)

    def test_the_hash_does_not_depend_on_order_or_the_document(self):
        from services import scan_report_delta as delta
        from services import scan_report_service as svc
        scope = delta.resolve_delta_scope(self.env, self.run_a, self.run_b, {'min_severity': 'Medium'})
        first, second = delta.collect_delta(scope), delta.collect_delta(scope)
        second['findings'] = list(reversed(second['findings']))
        second['document']['generated_at'] = '2030-01-01T00:00:00'
        self.assertEqual(svc.snapshot_hash(first), svc.snapshot_hash(second))

    def test_a_stored_comparison_row_gives_the_same_scope_back(self):
        from models.native import NativeScanReport
        from services import scan_report_delta as delta
        scope = delta.resolve_delta_scope(self.env, self.run_a, self.run_b, {'min_severity': 'High'})
        values = delta.row_values(scope)
        self.assertEqual((values['kind'], values['baseline_test_import_id'], values['test_import_id']),
                         ('delta', self.run_a.id, self.run_b.id))
        row = NativeScanReport(report_no='SR-2026-900001', environment_id=self.env.id, project_id=self.project.id,
                               language='en', status='queued', **values)
        self.db.session.add(row)
        self.db.session.commit()
        again = delta.scope_for_delta_report(row)
        self.assertEqual((again.baseline.token, again.target.token, again.options['min_severity'], again.report.id),
                         (f'import:{self.run_a.id}', f'import:{self.run_b.id}', 'High', row.id))
        self.assertEqual(delta.collect_delta(again)['document']['report_no'], 'SR-2026-900001')


if __name__ == '__main__':
    unittest.main()
