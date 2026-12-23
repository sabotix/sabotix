"""AUD-01 part 4: the SQL budget of the evidence pack collector (internal plan AUD-01 section 5,
part 4).

`collect` reads in a fixed number of statements: one for the scope, one for the coverage policy, two for the reports,
one each for the coverage, the SLA table, the two decision tables, the people they name and the audit rows. The count
must not grow with the data: the same collect is measured on a scope of 4 environments with a few hundred findings and
on one of 40 environments with 20,000 findings over a 12-month period (more imports, risk acceptances, false
positives, audit rows and reports as well), for each kind of scope (a portfolio, projects, environments), and must
issue the same number of statements, so a query per environment, finding or decision fails here. Building the zip
reads nothing.

Counts are taken without the application cache (`CACHE=None`), after one warm-up call. `CEILING['pack_collect']` is the
measured maximum, raised only with a line in the plan saying what the collector now reads.
"""
import os
import sys
from datetime import date, timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sqlalchemy import insert, text  # noqa: E402

from tests import sql_counter  # noqa: E402
from tests.aud_pack_support import GITLEAKS, TRIVY, PackBase, at  # noqa: E402

#: The most SELECTs one `collect` may issue over every scope kind measured here (measured on the test VM, 4 and 40
#: environments alike; see the plan's progress note). The target was 30.
CEILING = {'pack_collect': 10}

PERIOD_12_MONTHS = (date(2025, 6, 1), date(2026, 5, 31))


class PackBudgetTest(PackBase):

    def setUp(self):
        super().setUp()
        self.created_projects = []
        self.created_envs = []
        self.portfolio_id = self.portfolio

    def tearDown(self):
        from sqlalchemy import text as sql
        self.clear()
        with self.db.engine.begin() as conn:
            if self.created_envs:
                conn.execute(sql('DELETE FROM n_environment WHERE id = ANY(:ids)'), {'ids': self.created_envs})
            if self.created_projects:
                conn.execute(sql('DELETE FROM n_product WHERE id = ANY(:ids)'), {'ids': self.created_projects})
        super().tearDown()

    def fill(self, environments, findings, label):
        """`environments` more environments (ten to a project) with a monthly scan of two scanners over twelve months,
        `findings` findings spread over them and the period, and decisions, audit rows and reports in proportion."""
        from models.native import (NativeEnvironment, NativeFinding, NativeProject, NativeRiskAcceptance,
                                   NativeRiskAcceptanceFinding, NativeFalsePositive, NativeFalsePositiveFinding,
                                   NativeScanReport, NativeTest, NativeTestImport)
        from models.dashboard import AuditLog
        session = self.db.session
        envs, projects = [], []
        for n in range(environments):
            if n % 10 == 0:
                project = NativeProject(name=f'bud-{label}-{n // 10}', prod_type_id=self.portfolio_id)
                session.add(project)
                session.flush()
                projects.append(project)
                self.created_projects.append(project.id)
            env = NativeEnvironment(name=f'bud-{label}-env-{n}', product_id=projects[-1].id)
            session.add(env)
            session.flush()
            envs.append(env)
            self.created_envs.append(env.id)
        # a monthly scan of two scanners per environment, twelve months
        for env in envs:
            for month in range(12):
                when = at(f'2025-{(5 + month) % 12 + 1:02d}-10') if month < 7 else at(f'2026-{month - 6:02d}-10')
                for tool in (TRIVY, GITLEAKS):
                    test = NativeTest(environment_id=env.id, scan_tool_id=self.tools[tool], title='bud', created=when,
                                      scan_date=when.date())
                    session.add(test)
                    session.flush()
                    session.add(NativeTestImport(test_id=test.id, status='ok', created=when))
        findings_test = {}
        for env in envs:
            test = NativeTest(environment_id=env.id, scan_tool_id=self.tools['Pack Findings Scan'], title='findings',
                              created=at('2025-01-01'))
            session.add(test)
            session.flush()
            findings_test[env.id] = test.id
        session.commit()
        start = date(2025, 6, 1)
        severities = ('Critical', 'High', 'Medium', 'Low', 'Info')
        test_ids = [findings_test[e.id] for e in envs]
        rows = []
        for i in range(findings):
            opened = start + timedelta(days=i % 365)
            closed = i % 3 == 0
            rows.append({
                'test_id': test_ids[i % len(test_ids)], 'title': f'f{i}', 'severity': severities[i % 5],
                'date': opened, 'created': at(opened.isoformat()),
                'mitigated': at((opened + timedelta(days=10)).isoformat()) if closed else None,
                'active': not closed, 'sla_expiration_date': opened + timedelta(days=15 if i % 2 else 5),
            })
        for lo in range(0, len(rows), 2000):
            session.execute(insert(NativeFinding.__table__), rows[lo:lo + 2000])
        session.commit()
        ids = [r[0] for r in session.execute(
            text('SELECT id FROM n_finding WHERE title LIKE :p ORDER BY id'), {'p': 'f%'}).all()][-findings:]
        for n in range(max(1, findings // 400)):
            chunk = ids[n * 3:n * 3 + 3]
            ra = NativeRiskAcceptance(name=f'bud-ra-{label}-{n}', status='approved', origin='human',
                                      created_at=at('2025-08-01'), approved_at=at('2025-08-02'),
                                      created_by_id=self.people['alice'], approved_by_id=self.people['bob'])
            fp = NativeFalsePositive(name=f'bud-fp-{label}-{n}', justification='not reachable',
                                     created_at=at('2025-09-01'), created_by_id=self.people['alice'])
            session.add_all([ra, fp])
            session.flush()
            session.execute(insert(NativeRiskAcceptanceFinding.__table__),
                            [{'risk_acceptance_id': ra.id, 'finding_id': f} for f in chunk])
            session.execute(insert(NativeFalsePositiveFinding.__table__),
                            [{'false_positive_id': fp.id, 'finding_id': f} for f in chunk])
        session.execute(insert(AuditLog.__table__), [
            {'user_name': 'Alice Analyst', 'user_email': 'alice@corp.example', 'user_role': 'user',
             'actor_type': 'human', 'action': 'status_change', 'target_type': 'finding',
             'target_id': str(ids[i % len(ids)]), 'detail': 'detail', 'ip_address': '203.0.113.9',
             'timestamp': at('2025-07-01') + timedelta(hours=i)}
            for i in range(max(10, findings // 40))])
        for i, env in enumerate(envs):
            data = f'%PDF {label} {i}'.encode()
            session.add(NativeScanReport(report_no=f'SR-BUD-{label}-{i}', kind='environment', status='ready',
                                         format='pdf', environment_id=env.id, project_id=env.product_id,
                                         generated_at=at('2025-12-01'), requested_at=at('2025-12-01'),
                                         size_bytes=len(data), pdf_data=data, pdf_sha256='0' * 64))
        session.commit()
        return [p.id for p in projects], [e.id for e in envs]

    def scopes(self, projects, envs):
        return {'portfolio': {'product_type_id': self.portfolio_id, 'project_ids': projects},
                'projects': {'project_ids': projects},
                'environments': {'environment_ids': envs}}

    def measure(self, projects, envs):
        from services import audit_evidence_pack as pack
        counts = {}
        for kind, scope in self.scopes(projects, envs).items():
            pack.collect(scope, PERIOD_12_MONTHS, self.db.session)                       # warm-up
            with sql_counter.statements(self.db.engine, kinds=('select', 'with')) as seen:
                collected = pack.collect(scope, PERIOD_12_MONTHS, self.db.session)
            counts[kind] = len(seen)
            self.assertEqual(len(collected['scope']['environments']), len(envs))
        return counts, collected

    def test_the_count_stays_within_its_ceiling_and_does_not_grow_with_the_data(self):
        small_projects, small_envs = self.fill(4, 200, 'small')
        small, _ = self.measure(small_projects, small_envs)
        more_projects, more_envs = self.fill(36, 19800, 'large')
        large, collected = self.measure(small_projects + more_projects, small_envs + more_envs)
        self.assertEqual(len(collected['scope']['environments']), 40)
        self.assertEqual(collected['period']['days'], 365)
        self.assertEqual(small, large, 'the statement count grew with the data: a query per environment or finding')
        worst = max(list(small.values()) + list(large.values()))
        self.assertLessEqual(worst, CEILING['pack_collect'], f'{worst} SELECTs: {large}')
        self.assertEqual(worst, CEILING['pack_collect'], f'the ceiling is not the measured maximum: {large}')
        print(f'AUD-01 pack_collect SELECTs: 4 environments {small}, 40 environments {large}')

    def test_the_large_pack_has_the_data_and_building_it_reads_nothing(self):
        from services import audit_evidence_pack as pack
        projects, envs = self.fill(40, 20000, 'all')
        collected = pack.collect({'project_ids': projects}, PERIOD_12_MONTHS, self.db.session)
        self.assertEqual(sum(r['opened'] for r in collected['sla']), 20000)
        self.assertEqual(len(collected['reports']), 40)
        self.assertEqual(len(collected['coverage']), 40 * 5)
        self.assertGreater(len(collected['risk_acceptances']), 0)
        self.assertGreater(len(collected['false_positives']), 0)
        self.assertEqual(len(collected['audit']), 500)
        with sql_counter.statements(self.db.engine) as seen:
            built = pack.build_zip(collected)
        self.assertEqual(len(seen), 0, seen)
        self.assertLess(len(built.data), pack.EVIDENCE_PACK_MAX_BYTES)
