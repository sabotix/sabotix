"""The CI gate counts in the database instead of loading every finding.

`GET /api/v2/gate/` answers with counts only, and CI calls it on every pipeline run. It used to load every
robust-active finding of the project as a full `NativeFinding` entity, plus every dismissed finding id, to count
severity, risk level and SLA breaches. These tests pin two things:

1. the response is byte for byte what the entity-loading code answered (the old computation is kept here as the oracle);
2. the gate loads no full finding row, and its statement count does not grow with the number of findings.
"""
import os
import sys
import unittest
from datetime import date, timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support, sql_counter

RISK_HIERARCHY = ["low", "medium", "needs_action", "urgent"]


class GateLeanLoadTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()

        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.ctx = self.app.app_context()
        self.ctx.push()

        from services.migration_service import run_migrations
        run_migrations(self.app)

        from models import db as _db
        self.db = _db
        self.client = self.app.test_client()

        from services.api_token_service import generate_api_token
        token_obj, raw = generate_api_token("gate-lean-token", scopes="gate", all_projects=True)
        self.db.session.add(token_obj)
        self.db.session.commit()
        self.headers = {"Authorization": f"Token {raw}"}
        self._seed_project()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    # -- seed --------------------------------------------------------------

    def _seed_project(self):
        from models.native import (NativeEnvironment, NativeProduct, NativeProject, NativeTest,
                                   NativeTestImport, SLAProjectConfig)
        session = self.db.session
        ptype = NativeProduct(name='Lean Type')
        session.add(ptype)
        session.flush()
        project = NativeProject(name='Lean Project', prod_type_id=ptype.id)
        session.add(project)
        session.flush()
        env = NativeEnvironment(name='dev', product_id=project.id)
        session.add(env)
        session.flush()
        self.project_id = project.id
        self.env_id = env.id
        self.test_a = NativeTest(environment_id=env.id, title='scan a')
        self.test_b = NativeTest(environment_id=env.id, title='scan b')
        session.add_all([self.test_a, self.test_b])
        session.flush()
        self.import_b = NativeTestImport(test_id=self.test_b.id, status='ok')
        session.add(self.import_b)
        # A project override: Low has no SLA, so its past deadline is not a breach.
        session.add(SLAProjectConfig(product_id=project.id, severity='Low', days=30, enabled=False))
        session.flush()

        past = date.today() - timedelta(days=5)
        future = date.today() + timedelta(days=5)
        self.rows = {}
        spec = [
            # key, test, severity, risk_level, sla date, flags
            ('crit_urgent_past', 'a', 'Critical', 'urgent', past, {}),
            ('crit_none_future', 'a', 'Critical', None, future, {}),
            ('crit_upper', 'b', 'CRITICAL', 'low', past, {}),
            ('high_needs_past', 'b', 'High', 'needs_action', past, {}),
            ('high_low_nodate', 'a', 'High', 'low', None, {}),
            ('med_medium_past', 'a', 'Medium', 'medium', past, {}),
            ('low_low_past', 'b', 'Low', 'low', past, {}),
            ('info_odd_past', 'a', 'Info', 'weird', past, {}),
            ('fp_pending', 'b', 'High', 'urgent', past, {'false_p': True}),
            ('ra_confirmed', 'b', 'High', 'urgent', past, {'risk_accepted': True}),
            ('dup', 'a', 'Critical', 'urgent', past, {'duplicate': True}),
            ('oos', 'a', 'Critical', 'urgent', past, {'out_of_scope': True}),
            ('mitigated', 'a', 'Critical', 'urgent', past, {'mitigated': True}),
            ('inactive', 'a', 'Critical', 'urgent', past, {'active': False}),
        ]
        from datetime import datetime, timezone
        from models.native import NativeFinding, NativeFindingObservation
        for key, which, sev, risk, deadline, flags in spec:
            flags = dict(flags)
            if flags.pop('mitigated', False):
                flags['mitigated'] = datetime.now(timezone.utc).replace(tzinfo=None)
            test = self.test_a if which == 'a' else self.test_b
            finding = NativeFinding(test_id=test.id, title=key, severity=sev, risk_level=risk,
                                    sla_expiration_date=deadline, active=flags.pop('active', True), **flags)
            session.add(finding)
            session.flush()
            self.rows[key] = finding.id
        # What import b observed: some live findings, both dismissals, one closed observation.
        for key, outcome in [('crit_upper', 'seen_unchanged'), ('high_needs_past', 'new'),
                             ('low_low_past', 'new'), ('fp_pending', 'seen_unchanged'),
                             ('ra_confirmed', 'seen_unchanged'), ('crit_urgent_past', 'closed')]:
            session.add(NativeFindingObservation(
                test_import_id=self.import_b.id, finding_id=self.rows[key], test_id=self.test_b.id,
                environment_id=self.env_id, outcome=outcome))
        from models.dashboard import AIReview
        session.add(AIReview(finding_id=self.rows['fp_pending'], status_type='false_p', user_email='a@example.com',
                             verdict='pending'))
        session.add(AIReview(finding_id=self.rows['ra_confirmed'], status_type='risk_accepted',
                             user_email='a@example.com', verdict='confirmed'))
        session.commit()

    def _add_bulk(self, count):
        """`count` more robust-active findings of mixed severity, risk level and deadline."""
        from models.native import NativeFinding
        severities = ['Critical', 'High', 'Medium', 'Low', 'Info']
        risks = ['urgent', 'needs_action', 'medium', 'low', None]
        past = date.today() - timedelta(days=9)
        for i in range(count):
            self.db.session.add(NativeFinding(
                test_id=self.test_a.id, title=f'bulk {i}', severity=severities[i % 5], risk_level=risks[i % 5],
                sla_expiration_date=past if i % 2 else None))
        self.db.session.commit()

    # -- the old computation, kept as the oracle ---------------------------

    def _old_body(self, **params):
        """The response the entity-loading gate gave: every finding loaded, counted in Python."""
        from models.dashboard import AIReview
        from models.native import (NativeEnvironment, NativeFinding, NativeFindingObservation,
                                   NativeTest, NativeTestImport)
        from services.findings_service import FindingsService
        from services.sla_service import SLAService
        session = self.db.session
        test_id = params.get('test_id')
        scope, scan_status, import_id = 'product', None, None
        if test_id:
            test_import = (session.query(NativeTestImport)
                           .filter(NativeTestImport.test_id == test_id, NativeTestImport.is_scan())
                           .order_by(NativeTestImport.id.desc()).first())
            query = (session.query(NativeFinding)
                     .join(NativeFindingObservation, NativeFindingObservation.finding_id == NativeFinding.id)
                     .filter(NativeFindingObservation.test_import_id == test_import.id,
                             NativeFindingObservation.outcome != 'closed',
                             FindingsService._robust_active_filter()))
            dismissed = [r[0] for r in session.query(NativeFinding.id)
                         .join(NativeFindingObservation, NativeFindingObservation.finding_id == NativeFinding.id)
                         .filter(NativeFindingObservation.test_import_id == test_import.id,
                                 NativeFindingObservation.outcome != 'closed',
                                 self.db.or_(NativeFinding.false_p == True, NativeFinding.risk_accepted == True))
                         .all()]
            scope, scan_status, import_id = 'scan_observation', test_import.status, test_import.id
        else:
            query = (session.query(NativeFinding).join(NativeTest).join(NativeEnvironment)
                     .filter(NativeEnvironment.product_id == self.project_id,
                             FindingsService._robust_active_filter()))
            dismissed = [r[0] for r in session.query(NativeFinding.id)
                         .join(NativeTest, NativeFinding.test_id == NativeTest.id)
                         .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)
                         .filter(NativeEnvironment.product_id == self.project_id,
                                 self.db.or_(NativeFinding.false_p == True, NativeFinding.risk_accepted == True))
                         .all()]
        pending = sorted({r[0] for r in session.query(AIReview.finding_id)
                          .filter(AIReview.finding_id.in_(dismissed), AIReview.verdict == 'pending').all()}
                         if dismissed else set())
        findings = query.all()

        def num(name):
            return int(params[name]) if name in params else None
        max_critical, max_high, max_medium = num('max_critical'), num('max_high'), num('max_medium')
        max_risk_level = params.get('max_risk_level')
        fail_on_sla_breach = str(params.get('fail_on_sla_breach', 'false')).lower() == 'true'

        violations = []
        sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for f in findings:
            sev = str(f.severity).lower()
            if sev in sev_counts:
                sev_counts[sev] += 1
        for rule, limit in (('max_critical', max_critical), ('max_high', max_high), ('max_medium', max_medium)):
            actual = sev_counts[rule.split('_')[1]]
            if limit is not None and actual > limit:
                violations.append({"rule": rule, "limit": limit, "actual": actual})
        if max_risk_level:
            max_idx = RISK_HIERARCHY.index(max_risk_level.strip().lower())
            violating = 0
            for f in findings:
                level = str(f.risk_level).lower() if f.risk_level else ""
                if level not in RISK_HIERARCHY or RISK_HIERARCHY.index(level) > max_idx:
                    violating += 1
            if violating > 0:
                violations.append({"rule": "max_risk_level", "limit": max_risk_level, "actual": violating})
        if fail_on_sla_breach:
            states = {sev: SLAService.get_sla_policy(sev, self.project_id, session)['state']
                      for sev in {f.severity for f in findings}}
            breaches = sum(1 for f in findings
                           if SLAService.finding_breached(f, self.project_id, policy_state=states[f.severity]))
            if breaches > 0:
                violations.append({"rule": "fail_on_sla_breach", "limit": 0, "actual": breaches})
        if pending:
            violations.append({"rule": "pending_evaluation", "limit": 0, "actual": len(pending),
                               "finding_ids": pending})
        return {
            "passed": len(violations) == 0,
            "product_id": self.project_id,
            "test_id": test_id,
            "violations": violations,
            "scope": scope,
            "evaluated_findings": len(findings),
            "scan_status": scan_status,
            "test_import_id": import_id,
            "pending_evaluations": pending,
            "policy": {
                "max_critical": max_critical,
                "max_high": max_high,
                "max_medium": max_medium,
                "max_risk_level": max_risk_level,
                "fail_on_sla_breach": fail_on_sla_breach,
            },
        }

    def _gate(self, **params):
        params = {k: v for k, v in params.items() if v is not None}
        qs = "&".join(f"{k}={v}" for k, v in {'product_id': self.project_id, **params}.items())
        return self.client.get(f"/api/v2/gate/?{qs}", headers=self.headers)

    # -- 1. the response does not change ----------------------------------

    CASES = [
        {},
        {'max_critical': 0},
        {'max_critical': 5, 'max_high': 5, 'max_medium': 5},
        {'max_critical': 0, 'max_high': 0, 'max_medium': 0},
        {'max_risk_level': 'low'},
        {'max_risk_level': 'needs_action'},
        {'max_risk_level': 'urgent'},
        {'fail_on_sla_breach': 'true'},
        {'max_critical': 1, 'max_high': 1, 'max_medium': 0, 'max_risk_level': 'medium',
         'fail_on_sla_breach': 'true'},
    ]

    def _assert_same(self, extra=None):
        for params in self.CASES:
            params = {**params, **(extra or {})}
            with self.subTest(params=params):
                expected = self._old_body(**params)
                resp = self._gate(**params)
                self.assertEqual(resp.status_code, 200 if expected['passed'] else 422)
                self.assertEqual(resp.get_json(), expected)

    def test_product_wide_response_equals_the_entity_loading_gate(self):
        self._assert_same()

    def test_commit_scoped_response_equals_the_entity_loading_gate(self):
        self._assert_same({'test_id': self.test_b.id})

    def test_the_seed_exercises_every_branch(self):
        """Guards the equality test itself: it must have something to be equal about."""
        body = self._gate(max_critical=0, max_risk_level='low', fail_on_sla_breach='true').get_json()
        rules = {v['rule']: v['actual'] for v in body['violations']}
        self.assertEqual(rules['max_critical'], 3)
        self.assertEqual(rules['max_risk_level'], 5)
        # Six open findings are past their deadline; the policy decides how many of them breach (Low is disabled
        # for this project, so low_low_past never does), so the count is neither none nor all six.
        self.assertGreater(rules['fail_on_sla_breach'], 0)
        self.assertLess(rules['fail_on_sla_breach'], 6)
        self.assertEqual(body['evaluated_findings'], 8)
        self.assertEqual(body['pending_evaluations'], [self.rows['fp_pending']])

    # -- 2. lean load ------------------------------------------------------

    def _gate_statements(self, **params):
        with sql_counter.statements(self.db.engine, kinds=('select', 'with')) as seen:
            resp = self._gate(**params)
        self.assertIn(resp.status_code, (200, 422))
        return seen

    def test_the_listener_sees_the_old_full_load(self):
        """The negative checks below only mean something if the listener would catch an entity load."""
        for params in ({'fail_on_sla_breach': 'true'}, {'test_id': self.test_b.id, 'fail_on_sla_breach': 'true'}):
            with sql_counter.statements(self.db.engine, kinds=('select', 'with')) as seen:
                self._old_body(**params)
            self.assertTrue(any('n_finding.title' in statement for statement in seen))

    def test_the_gate_loads_no_full_finding_row(self):
        for params in ({'fail_on_sla_breach': 'true', 'max_risk_level': 'low'},
                       {'test_id': self.test_b.id, 'fail_on_sla_breach': 'true', 'max_risk_level': 'low'}):
            with self.subTest(params=params):
                self._gate(**params)  # warm: settings, token and policy lookups
                for statement in self._gate_statements(**params):
                    # An entity load names every column; `title` and `description` are never needed.
                    self.assertNotIn('n_finding.title', statement, statement)
                    self.assertNotIn('n_finding.description', statement, statement)

    def test_statement_count_does_not_grow_with_the_findings(self):
        for params in ({'fail_on_sla_breach': 'true', 'max_risk_level': 'low'},
                       {'test_id': self.test_b.id, 'fail_on_sla_breach': 'true', 'max_risk_level': 'low'}):
            with self.subTest(params=params):
                self._gate(**params)  # warm
                seen_small = self._gate_statements(**params)
                small = len(seen_small)
                self._add_bulk(60)
                # Observed path: the bulk rows are not observed; add observations for them too.
                from models.native import NativeFinding, NativeFindingObservation
                for f in self.db.session.query(NativeFinding).filter(NativeFinding.title.like('bulk %')).all():
                    exists = self.db.session.query(NativeFindingObservation).filter_by(
                        test_import_id=self.import_b.id, finding_id=f.id).first()
                    if exists is None:
                        self.db.session.add(NativeFindingObservation(
                            test_import_id=self.import_b.id, finding_id=f.id, test_id=self.test_b.id,
                            environment_id=self.env_id, outcome='seen_unchanged'))
                self.db.session.commit()
                self._gate(**params)  # warm again: a commit expires the session's objects
                seen_large = self._gate_statements(**params)
                large = len(seen_large)
                self.assertEqual(sum('n_finding' in st for st in seen_small),
                                 sum('n_finding' in st for st in seen_large))
                self.assertEqual(small, large, seen_large)
                self.assertGreater(
                    self._gate(**params).get_json()['evaluated_findings'], 40)

    def test_response_stays_equal_with_many_findings(self):
        self._add_bulk(60)
        self._assert_same()


if __name__ == '__main__':
    unittest.main()
