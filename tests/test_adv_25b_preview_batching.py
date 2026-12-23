"""ADV-25b: the kernel header kind's RETRO preview costs a constant number of statements, not several per finding.

Production shape (organizer, read-only, 2026-10-04): 3,293 open `linux-libc-dev` findings in 4 tests (1,959 + 1,173 +
160 + 1), 3 projects, 1 KEV, 20 Critical; every target is a container image and no test has a kernel package. The
first preview of the kind runs inside one web request (gunicorn `--timeout 120`), and `decide` used to ask about six
questions of the database per finding. The facts are now read once for all candidates (`prefetch`) and handed to
`decide` through its memo; these tests pin the statement count and that no decision changed.
"""
import json
import os
import sys
import time
import unittest
import unittest.mock
from datetime import date

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests.test_adv_25_kernel_header_fp import IMAGE, KIND, _Base, _now
from tests.test_perf_02_slow_requests import recorded_statements

#: (tests, findings per test) of the production measurement.
SHAPE = (1959, 1173, 160, 1)
KEV_CVE = 'CVE-2025-31500'


def _cve(index):
    return f'CVE-2025-{30000 + index}'


class _Shape(_Base):
    """A database of the production shape, built with bulk inserts."""

    def _build_shape(self, shape=SHAPE):
        from models.native import NativeFinding, NativeTest, NativeVulnIntel
        from utils.bulk_sql import insert_many
        session = self.db.session
        env_id = session.get(NativeTest, self.tests['image']).environment_id
        trivy_id = session.get(NativeTest, self.tests['image']).scan_tool_id
        test_ids = []
        for _ in shape:
            test = NativeTest(environment_id=env_id, scan_tool_id=trivy_id, scan_date=date.today())
            session.add(test)
            session.flush()
            test_ids.append(test.id)
        pool = max(shape)
        insert_many(session, NativeVulnIntel, [
            {'cve': _cve(i), 'epss_score': 0.01 + (i % 50) / 1000, 'kev_listed': _cve(i) == KEV_CVE,
             'updated_at': _now()} for i in range(pool)])
        rows = []
        for test_id, count in zip(test_ids, shape):
            for i in range(count):
                cve = _cve(i)
                kev = cve == KEV_CVE
                rows.append(dict(
                    test_id=test_id, title=f'linux-libc-dev - {cve}', severity='Critical' if i % 160 == 0 else 'Medium',
                    date=date.today(), active=True, false_p=False, duplicate=False, out_of_scope=False,
                    risk_accepted=False, verified=False, is_manual=False, under_review=False,
                    kev_listed=kev, risk_level='urgent' if kev else 'medium', component_name='linux-libc-dev',
                    component_version='6.8.0-101.101', file_path=IMAGE, cve=cve, mitigation='6.8.0-117.117',
                    tags=['trivy', 'os-package']))
        insert_many(session, NativeFinding, rows)
        session.commit()
        self.shape_tests = test_ids
        return test_ids

    def _build_variety(self):
        """The cases the production shape lacks, so that the comparison reaches every refusal the rule has."""
        from models.native import NativeFinding, NativeTest
        session = self.db.session
        env_id = session.get(NativeTest, self.tests['image']).environment_id
        trivy_id = session.get(NativeTest, self.tests['image']).scan_tool_id
        kernel_test = NativeTest(environment_id=env_id, scan_tool_id=trivy_id, scan_date=date.today())
        session.add(kernel_test)
        session.flush()

        def add(test_id, **extra):
            values = dict(test_id=test_id, title='x', severity='Medium', date=date.today(), active=True, false_p=False,
                          duplicate=False, out_of_scope=False, risk_accepted=False, risk_level='medium',
                          component_name='linux-libc-dev', component_version='6.8.0-101.101', file_path=IMAGE,
                          cve='CVE-2025-30003', tags=['trivy'])
            values.update(extra)
            finding = NativeFinding(**values)
            session.add(finding)
            return finding

        main = self.shape_tests[0]
        add(kernel_test.id, cve='CVE-2025-30004')
        add(kernel_test.id, cve='CVE-2025-30005')
        add(kernel_test.id, component_name='linux-image-6.8.0-101-generic')
        add(self.tests['other_tool'], tags=['os-package'])
        add(main, tags=['os-package'])                                    # no trivy tag: the test's tool decides
        add(main, active=False, mitigated=_now())
        add(main, false_p=True, active=False)
        add(main, component_name='Linux-Libc-Dev')
        add(main, cve='')
        add(main, cve='', resolved_cve='CVE-2025-30006')
        add(main, file_path='/ (ubuntu 24.04)')
        add(main, file_path='registry.local:5000/team/app:1 (debian 13.1)')
        add(main, cve='CVE-2025-39999', kev_listed=True, risk_level='high')   # no intel row, own KEV column
        add(main, cve='CVE-2025-39998')                                   # no intel row at all
        add(main, cve='cve-2025-30007')                                   # lower case: its own key
        add(main, cve='CVE-2025-30008', risk_level='urgent')
        add(main, component_name='openssl')
        session.commit()

    def _ids(self):
        from models.native import NativeFinding
        return [fid for (fid,) in self.db.session.query(NativeFinding.id).order_by(NativeFinding.id)]

    def _humans(self, ids):
        """A few findings a person decided about: 4 assessed, 3 with an advisory action, 3 withdrawn, 2 undone."""
        from models.dashboard import AIReview
        from models.native import NativeFindingAdvisoryVerdict, NativeFindingLifecycleEvent
        from models.retro import ITEM_UNDONE, RetroRun, RetroRunItem
        session = self.db.session
        for fid in ids[10:14]:
            session.add(AIReview(finding_id=fid, status_type='AUTO_TRIAGE', user_email='x@test.com',
                                 verdict='flagged', human_assessment='correct'))
        for fid in ids[20:23]:
            session.add(NativeFindingAdvisoryVerdict(finding_id=fid, verdict='no_advisory_source',
                                                     human_action='disagree'))
        for fid in ids[30:33]:
            session.add(NativeFindingLifecycleEvent(finding_id=fid, event_type='reopened', old_state='false_positive',
                                                    new_state='active', actor_email='someone@test.com',
                                                    created_at=_now()))
        # The rule's own reopen does not count as a person's.
        session.add(NativeFindingLifecycleEvent(finding_id=ids[34], event_type='reopened', old_state='false_positive',
                                                new_state='active', actor_email=self.rule.SYSTEM_ACTOR_EMAIL,
                                                created_at=_now()))
        run = RetroRun(kind=KIND, status='undone', settings_fingerprint='x' * 64, previewed_at=_now())
        session.add(run)
        session.flush()
        for fid in ids[40:42]:
            session.add(RetroRunItem(run_id=run.id, finding_id=fid, state=ITEM_UNDONE))
        session.commit()

    def _preview(self):
        return self.retro.preview(KIND, self.admin)


class PreviewCostTest(_Shape):

    def _measured_preview(self):
        started = time.perf_counter()
        with recorded_statements(self.db.engine) as seen:
            run = self._preview()
        return run, seen, time.perf_counter() - started

    @staticmethod
    def _per_candidate_free(run, statements):
        """The statements that are not one per page of rows: the framework loads findings 500 at a time (a preview's
        sample and counts need them), counts severities and inserts the run's items 1,000 at a time."""
        pages = -(-run.candidate_count // 500) + 2 * -(-run.eligible_count // 1000)
        return statements - pages

    def test_the_preview_of_the_production_shape_costs_a_constant_number_of_statements(self):
        self._build_shape()
        ids = self._ids()
        self.assertEqual(len(ids), sum(SHAPE))
        self._humans(ids)
        run, seen, elapsed = self._measured_preview()
        print(f'\nADV-25b preview: {len(ids)} candidates, {len(seen)} statements, {elapsed:.2f} s')
        rule = self.rule
        self.assertEqual(run.candidate_count, sum(SHAPE))
        self.assertEqual(json.loads(run.reasons_json), {
            rule.REASON_KEV_OR_URGENT: 1, rule.REASON_HUMAN_ASSESSMENT: 4, rule.REASON_HUMAN_ACTION: 3,
            rule.REASON_FP_WITHDRAWN: 3, rule.REASON_RUN_UNDONE: 2})
        self.assertEqual(run.eligible_count, sum(SHAPE) - 13)
        by_severity = json.loads(run.metrics_json)['by_severity']
        self.assertEqual(sum(by_severity.values()), run.eligible_count)
        constant = self._per_candidate_free(run, len(seen))
        self.assertLessEqual(constant, 12, 'the decision facts are read in a fixed number of statements')

        # A tenth of the candidates costs the same, apart from the pages of rows.
        self.db.session.rollback()
        with self.db.engine.begin() as conn:
            for table in ('retro_run_item', 'retro_run', 'ai_review', 'n_finding_advisory_verdict',
                          'n_finding_lifecycle_event', 'n_finding', 'n_vuln_intel'):
                conn.exec_driver_sql(f'DELETE FROM {table}')
        self._build_shape(tuple(count // 10 for count in SHAPE))
        small_run, small_seen, _ = self._measured_preview()
        self.assertEqual(small_run.candidate_count, sum(count // 10 for count in SHAPE))
        self.assertEqual(self._per_candidate_free(small_run, len(small_seen)), constant)


class DecisionsUnchangedTest(_Shape):

    def test_batched_and_unbatched_decisions_are_the_same_for_every_finding(self):
        from models.native import NativeFinding
        self._build_shape()
        ids = self._ids()
        self._humans(ids)
        self._build_variety()
        session = self.db.session
        all_ids = self._ids()
        self.assertGreater(len(all_ids), sum(SHAPE))

        unbatched = {}
        for finding in session.query(NativeFinding).order_by(NativeFinding.id):
            unbatched[finding.id] = self.rule.decide(session, finding, None)
        session.expire_all()

        memo = {}
        self.rule.prefetch(session, all_ids, memo)
        batched = {}
        with recorded_statements(self.db.engine) as seen:
            for finding in session.query(NativeFinding).order_by(NativeFinding.id):
                batched[finding.id] = self.rule.decide(session, finding, memo)
        self.assertEqual(batched, unbatched)
        self.assertEqual(len(seen), 1, 'deciding from the prefetch asks the database nothing (one statement loads rows)')

        reasons = {reason for _, reason in unbatched.values()}
        rule = self.rule
        self.assertEqual(reasons, {
            None, rule.REASON_NOT_OPEN, rule.REASON_PACKAGE_NAME, rule.REASON_NO_CVE, rule.REASON_NOT_TRIVY,
            rule.REASON_NOT_IMAGE, rule.REASON_KERNEL_IN_TEST, rule.REASON_KEV_OR_URGENT,
            rule.REASON_HUMAN_ASSESSMENT, rule.REASON_HUMAN_ACTION, rule.REASON_FP_WITHDRAWN, rule.REASON_RUN_UNDONE},
            'the fixture reaches every refusal but an unreadable intel table, which the next test covers')
        self.assertEqual(sum(1 for ok, _ in unbatched.values() if ok), sum(batched[i][0] for i in batched))

    def test_a_failed_intel_prefetch_refuses_like_a_failed_lookup(self):
        from models.native import NativeFinding, NativeVulnIntel
        self._build_shape((20, 10, 1))
        session = self.db.session
        ids = self._ids()
        real_query = session.query

        def failing_query(*entities, **kwargs):
            if entities and entities[0] is NativeVulnIntel:
                raise RuntimeError('intel table unreachable')
            return real_query(*entities, **kwargs)

        memo = {}
        with unittest.mock.patch.object(session, 'query', side_effect=failing_query):
            self.rule.prefetch(session, ids, memo)
        decided = {self.rule.decide(session, finding, memo)
                   for finding in session.query(NativeFinding).order_by(NativeFinding.id)}
        self.assertEqual(decided, {(False, self.rule.REASON_INTEL_UNAVAILABLE)})

    def test_a_finding_the_prefetch_did_not_cover_is_decided_by_its_own_queries(self):
        self._build_shape((5,))
        ids = self._ids()
        memo = {}
        self.rule.prefetch(self.db.session, ids[:2], memo)
        from models.native import NativeFinding
        outcomes = [self.rule.decide(self.db.session, self.db.session.get(NativeFinding, i), memo) for i in ids]
        self.assertEqual(outcomes, [(True, None)] * 5)


if __name__ == '__main__':
    unittest.main()
