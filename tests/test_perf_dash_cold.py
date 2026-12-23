"""PERF (api-latency report, cold caches): the dashboard and `/metrics/posture` must not change a number while their
cold renders get faster.

Four statements dominated the two cold renders on the VM benchmark (production pays them every time a 90 s / 900 s
cache expires):

* the earliest SLA dates of the posture page's next actions (`_earliest_sla_dates`): two correlated `EXISTS` index
  probes into `n_vuln_intel` for each of the 17,525 open findings, 131-144 ms, in a plan that cannot run in
  parallel. KEV and EPSS are now one LEFT JOIN to `n_vuln_intel` (the join the posture snapshot makes); its `cve` is the
  primary key, so a finding sees the same single row, or none, that the `EXISTS` looked at;
* `weekly_active_rows` (sparklines and trends, both pages): the boundary week's samples, about 70,000 JSON values,
  were sent to Python and decoded one by one; PostgreSQL now adds the ones at or after the cutoff up;
* the project list's counts, which read every finding twice (once for the counts, once for the oldest open date);
* the posture grades' counts, which read every finding although each of the six numbers a grade uses counts open
  findings only.

The oracles are the retired forms, copied here: the `EXISTS` query, the Python boundary-week average and the full
counts with a separate oldest-date pass. They are compared on seeded data (KEV-listed, high-EPSS, both, neither,
unknown and blank CVEs, a CVE only in `resolved_cve`, findings without a CVE, resolved findings, several projects,
portfolios and SLA overrides) for the numbers and for the rendered pages, as an admin and as a viewer who sees part of
the projects.
"""
import os
import re
import sys
import unittest
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from sqlalchemy import and_, case, exists, func

from tests import pg_support, sql_counter
from app import create_app
from models import db, User, ProductSnapshot, SyncSnapshot
from models.native import (
    NativeEnvironment, NativeFinding, NativeProduct, NativeProject, NativeProjectMember, NativeScanTool,
    NativeTest, NativeVulnIntel, SLAInstanceConfig, SLAProductConfig, SLAProjectConfig,
)

TODAY = datetime.now(timezone.utc).date()
NOW = datetime.now(timezone.utc)

# SQL budgets of the two cold renders (cache cleared): measured counts on this seed, not guesses.
# ONBOARD-01 part B: 23 -> 25 for the setup card an administrator's `/` now asks about: one statement for "a Project and
# a scan result exist" and one `system_setting` read of the dashboard address (the cached answer was just cleared). The
# fixture sets the address and has a Project and a scan result, so all three items are done and the card draws nothing
# (no third statement for the person's own "do not show" row).
# INTEL-ON-01: 25 -> 27 for the threat intelligence question an administrator of this seed has not answered (both
# download switches off, the feed off): one `system_setting` read for every key the card needs, and one read of the
# ingest log for each source's last load.
DASHBOARD_COLD_STATEMENTS = 27
POSTURE_COLD_STATEMENTS = 17


def _naive(value):
    return value.astimezone(timezone.utc).replace(tzinfo=None)


class DashColdTest(unittest.TestCase):
    maxDiff = None

    def setUp(self):
        pg_support.reset_schema()
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.app.config['DASHBOARD_URL'] = 'https://dashboard.dc.test'    # ONBOARD-01: the setup card's first item is done
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.app.config['CACHE'].clear()

        self.admin = User(id="dc-admin", name="DC Admin", email="admin@dc.test")
        self.admin.role = "admin"
        self.viewer = User(id="dc-viewer", name="DC Viewer", email="viewer@dc.test")
        self.viewer.role = "user"
        db.session.add_all([self.admin, self.viewer])
        portfolios = [NativeProduct(name="dc-portfolio-1"), NativeProduct(name="dc-portfolio-2")]
        db.session.add_all(portfolios)
        db.session.flush()
        self.portfolio_ids = [portfolio.id for portfolio in portfolios]
        tool = NativeScanTool(name="Trivy Scan")
        db.session.add(tool)
        self.projects, self.envs = [], []
        for index, name in enumerate(("alpha", "beta", "gamma", "delta", "epsilon")):
            project = NativeProject(name=name, prod_type_id=portfolios[index % 2].id)
            db.session.add(project)
            db.session.flush()
            self.projects.append(project)
            for env_name in ("Development", "Tag Release"):
                env = NativeEnvironment(name=env_name, product_id=project.id)
                db.session.add(env)
                db.session.flush()
                test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, title="t", scan_date=TODAY)
                db.session.add(test)
                db.session.flush()
                self.envs.append((env, test))
        orphan = NativeEnvironment(name="Orphan", product_id=None)
        db.session.add(orphan)
        db.session.flush()
        orphan_test = NativeTest(environment_id=orphan.id, scan_tool_id=tool.id, title="t", scan_date=TODAY)
        db.session.add(orphan_test)
        db.session.flush()
        self.envs.append((orphan, orphan_test))

        for severity, days, enabled in (('Critical', 7, True), ('High', 14, True), ('Medium', 30, False),
                                        ('Low', 60, True)):
            row = db.session.query(SLAInstanceConfig).filter_by(severity=severity).first()
            if row is None:
                row = SLAInstanceConfig(severity=severity, days=days)
                db.session.add(row)
            row.enabled = enabled
        db.session.add_all([
            SLAProductConfig(product_type_id=portfolios[1].id, severity='Low', days=10, enabled=False),
            SLAProjectConfig(product_id=self.projects[1].id, severity='High', days=5, enabled=False),
            SLAProjectConfig(product_id=self.projects[0].id, severity='Medium', days=5, enabled=True),
        ])
        db.session.add_all([
            NativeVulnIntel(cve="CVE-2026-0001", kev_listed=True, epss_score=0.02),     # KEV only
            NativeVulnIntel(cve="CVE-2026-0002", kev_listed=True, epss_score=0.9),      # KEV and high EPSS
            NativeVulnIntel(cve="CVE-2026-0003", kev_listed=False, epss_score=0.8),     # high EPSS, not KEV
            NativeVulnIntel(cve="CVE-2026-0004", kev_listed=False, epss_score=0.001),   # neither
            NativeVulnIntel(cve="CVE-2026-0005", kev_listed=False, epss_score=None),    # no score at all
            NativeVulnIntel(cve="CVE-2026-0006", kev_listed=True, epss_score=None),     # KEV, no score
        ])
        # (cve, resolved_cve): the effective CVE is `cve` unless it is blank, then `resolved_cve`.
        identities = [
            (None, None), ("CVE-2026-0001", None), ("CVE-2026-0002", None), ("CVE-2026-0003", None),
            ("CVE-2026-0004", None), ("CVE-2026-9999", None), ("", "CVE-2026-0003"), ("  ", "CVE-2026-0001"),
            ("", None), (None, "CVE-2026-0002"), ("CVE-2026-0005", None), ("CVE-2026-0006", None),
            ("CVE-2026-0003", "CVE-2026-0001"),     # `cve` wins over `resolved_cve`
        ]
        severities = ["Critical", "High", "Medium", "Low", "Info", "high", "CRITICAL"]
        n = 0
        epsilon_id = self.projects[4].id        # a project whose only findings are closed: a counts row of zeros
        for index, (env, test) in enumerate(self.envs):
            for k in range(0 if env.product_id == epsilon_id else index + 5):
                n += 1
                cve, resolved = identities[n % len(identities)]
                db.session.add(NativeFinding(
                    test_id=test.id, title=f"f{n}", severity=severities[n % len(severities)], cve=cve,
                    resolved_cve=resolved, date=TODAY - timedelta(days=(n * 17) % 130), active=True, false_p=False,
                    duplicate=False, out_of_scope=False, risk_accepted=False,
                    risk_level='urgent' if n % 4 == 0 else None,
                    sla_expiration_date=(TODAY - timedelta(days=1 + n % 5)) if n % 3 != 1
                    else (TODAY + timedelta(days=9 + n % 4)) if n % 6 != 1 else None))
            # resolved, false positive, risk accepted, duplicate, out of scope: none of these is open, and the
            # KEV ones must not reach any earliest date or count
            for flag in ('closed', 'fp', 'ra', 'dup', 'oos'):
                db.session.add(NativeFinding(
                    test_id=test.id, title=f"{flag}{index}", severity="High", cve="CVE-2026-0001",
                    date=TODAY - timedelta(days=400), active=flag == 'dup',
                    mitigated=datetime(2026, 9, 1) if flag == 'closed' else None,
                    false_p=flag == 'fp', duplicate=flag == 'dup', out_of_scope=flag == 'oos',
                    risk_accepted=flag == 'ra', sla_expiration_date=TODAY - timedelta(days=30)))
        db.session.add(NativeProjectMember(product_id=self.projects[0].id, user_id=self.viewer.id,
                                           access_level="viewer"))
        db.session.add(NativeProjectMember(product_id=self.projects[1].id, user_id=self.viewer.id,
                                           access_level="viewer"))
        db.session.commit()
        self._seed_snapshots()

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.ctx.pop()

    def _seed_snapshots(self, weeks=14, now=NOW):
        """Fourteen weeks of snapshots with odd hours (none sits on a cutoff), a NULL `active` sample now and then,
        and one project that has samples only in some weeks; closed weeks are rolled up like the nightly job does."""
        open_week = _naive(now).replace(hour=0, minute=0, second=0, microsecond=0)
        open_week -= timedelta(days=open_week.weekday())
        ids = [p.id for p in self.projects]
        for age in range(weeks):
            for day, hour in ((0, 3), (1, 13), (2, 7), (4, 21), (6, 11)):
                stamp = open_week - timedelta(weeks=age) + timedelta(days=day, hours=hour, minutes=17 + age)
                if stamp >= _naive(now):
                    continue
                sync = SyncSnapshot(timestamp=stamp)
                db.session.add(sync)
                db.session.flush()
                for i, product_id in enumerate(ids):
                    if i == 4 and age % 3 == 0:
                        continue
                    active = None if (i == 2 and day == 2 and age % 2 == 0) else 40 + i * 13 + age * 3 + day
                    db.session.add(ProductSnapshot(
                        snapshot_id=sync.id, product_id=product_id, name=f"p{product_id}", total=100,
                        active=active, mitigated=5, critical=3, high=9, score=0, sla_breaches=2))
        db.session.commit()
        from services.snapshot_rollup_service import fill_missing_closed_weeks
        fill_missing_closed_weeks(db.session, now=now)
        db.session.commit()

    # -- oracle 1: the retired EXISTS form of the earliest SLA dates -------------------------------------------------

    @staticmethod
    def _old_earliest(snapshot, link_scope, group_by, today):
        from services.advisory_identity import effective_cve_expr
        from services.findings_service import FindingsService
        from services.sla_service import SLAService
        t = snapshot['totals']
        rows = snapshot['rows']
        top = rows[0] if group_by == 'project' and rows and rows[0]['active'] else None
        pairs = SLAService.enabled_pairs_table()
        breached = SLAService.breach_filter(NativeEnvironment.product_id, NativeFinding.severity, today, pairs=pairs)
        sla_filters = {'urgent': NativeFinding.risk_level == 'urgent'}
        if not link_scope.get('severity'):
            sla_filters['critical'] = and_(breached, NativeFinding.severity.ilike('Critical'))
            sla_filters['high'] = and_(breached, NativeFinding.severity.ilike('High'))
        else:
            sla_filters['severity'] = and_(breached, NativeFinding.severity.ilike(link_scope['severity']))
        if t.get('kev'):
            sla_filters['kev'] = exists().where(and_(
                NativeVulnIntel.cve == effective_cve_expr(),
                NativeVulnIntel.kev_listed == True)).correlate(NativeFinding)
        epss_cutoff = snapshot.get('epss_threshold', 0.1)
        if t.get('high_epss_only'):
            sla_filters['epss'] = exists().where(and_(
                NativeVulnIntel.cve == effective_cve_expr(),
                NativeVulnIntel.epss_score >= epss_cutoff,
                func.coalesce(NativeVulnIntel.kev_listed, False).is_(False))).correlate(NativeFinding)
        if top is not None:
            sla_filters['top'] = NativeEnvironment.product_id == top['id']
        q = (db.session.query(*[func.min(NativeFinding.sla_expiration_date).filter(cond).label(f'sla_{name}')
                                for name, cond in sla_filters.items()])
             .select_from(NativeFinding)
             .join(NativeTest, NativeTest.id == NativeFinding.test_id)
             .join(NativeEnvironment, NativeEnvironment.id == NativeTest.environment_id)
             .outerjoin(pairs, SLAService.pairs_join_condition(pairs, NativeEnvironment.product_id,
                                                               NativeFinding.severity))
             .filter(FindingsService._robust_active_filter(), NativeFinding.sla_expiration_date.isnot(None)))
        if link_scope.get('environment_id'):
            q = q.filter(NativeEnvironment.id == link_scope['environment_id'])
        elif link_scope.get('product_id'):
            q = q.filter(NativeEnvironment.product_id == link_scope['product_id'])
        else:
            row_ids = [r['id'] for r in snapshot.get('rows', []) if r.get('id') is not None]
            if not row_ids:
                return {}
            if group_by == 'project':
                q = q.filter(NativeEnvironment.product_id.in_(row_ids))
            elif group_by == 'environment':
                q = q.filter(NativeEnvironment.id.in_(row_ids))
        if link_scope.get('severity'):
            q = q.filter(NativeFinding.severity.ilike(link_scope['severity']))
        row = q.one()
        return {name: row[i] for i, name in enumerate(sla_filters)}

    def _scopes(self):
        from services.metrics_snapshot_service import compute_snapshot
        ids = [p.id for p in self.projects]
        env_of_beta = self.envs[2][0].id
        cases = [
            ({'project_ids': None}, {}, 'project'),
            ({'project_ids': ids[:2]}, {}, 'project'),                                   # the viewer's scope
            ({'project_ids': ids}, {'severity': 'High'}, 'project'),
            ({'project_ids': ids}, {'severity': 'critical'}, 'project'),
            ({'project_ids': ids}, {'product_id': ids[0]}, 'project'),
            ({'project_ids': ids}, {'product_id': ids[0], 'environment_id': env_of_beta}, 'project'),
            ({'project_ids': ids[:2]}, {}, 'environment'),
            ({'project_ids': ids, 'severity': 'low'}, {'severity': 'low'}, 'environment'),
            ({'project_ids': []}, {}, 'project'),
        ]
        for kwargs, link_scope, group_by in cases:
            snapshot = compute_snapshot(db.session, today=TODAY, group_by=group_by, **kwargs)
            yield snapshot, link_scope, group_by

    def test_earliest_sla_dates_equal_the_exists_form(self):
        from routes.dashboard import _earliest_sla_dates
        seen_kev = seen_epss = 0
        for snapshot, link_scope, group_by in self._scopes():
            new = _earliest_sla_dates(snapshot, link_scope, group_by, TODAY)
            old = self._old_earliest(snapshot, link_scope, group_by, TODAY)
            self.assertEqual(new, old, (link_scope, group_by))
            seen_kev += 1 if new.get('kev') else 0
            seen_epss += 1 if new.get('epss') else 0
        # The data really exercises both intel conditions and not only the empty answer.
        self.assertGreater(seen_kev, 0)
        self.assertGreater(seen_epss, 0)

    def test_earliest_sla_dates_without_kev_or_epss_findings(self):
        """No KEV and no high-EPSS finding in scope: no intel join is built, and the answer is the old one."""
        from routes.dashboard import _earliest_sla_dates
        from services.metrics_snapshot_service import compute_snapshot
        db.session.query(NativeVulnIntel).delete()
        db.session.commit()
        snapshot = compute_snapshot(db.session, today=TODAY)
        self.assertEqual(snapshot['totals']['kev'], 0)
        self.assertEqual(_earliest_sla_dates(snapshot, {}, 'project', TODAY),
                         self._old_earliest(snapshot, {}, 'project', TODAY))

    def test_next_actions_equal_the_exists_form(self):
        from routes.dashboard import _posture_next_actions
        for snapshot, link_scope, group_by in self._scopes():
            with self.app.test_request_context('/metrics/posture'):
                new = _posture_next_actions(snapshot, link_scope, group_by)
            with self.app.test_request_context('/metrics/posture'), \
                    mock.patch('routes.dashboard._earliest_sla_dates', self._old_earliest):
                old = _posture_next_actions(snapshot, link_scope, group_by)
            self.assertEqual(new, old, (link_scope, group_by))
        snapshot = next(self._scopes())[0]
        with self.app.test_request_context('/metrics/posture'):
            actions = _posture_next_actions(snapshot, {}, 'project')
        self.assertTrue(any('SLA' in a['text'] and 'No SLA target date' not in a['target_date'] for a in actions),
                        actions)

    # -- oracle 2: the boundary-week average in Python ----------------------------------------------------------------

    @staticmethod
    def _old_weekly_active_rows(session, cutoff, now=None):
        from models import ProductSnapshotWeeklyRollup
        from services.snapshot_rollup_service import _naive_utc, _sample_time, _source_filter, iso_week_start
        cutoff_naive = _naive_utc(cutoff)
        first_week = iso_week_start(cutoff_naive)
        open_week = iso_week_start(now or datetime.now(timezone.utc))
        closed = (session.query(
            ProductSnapshotWeeklyRollup.product_id, ProductSnapshotWeeklyRollup.week_start,
            ProductSnapshotWeeklyRollup.active_sum, ProductSnapshotWeeklyRollup.active_count)
                  .filter(ProductSnapshotWeeklyRollup.week_start >= first_week.date(),
                          ProductSnapshotWeeklyRollup.week_start < open_week.date())
                  .order_by(ProductSnapshotWeeklyRollup.product_id, ProductSnapshotWeeklyRollup.week_start).all())
        if not closed:
            return None
        boundary_samples = {}
        if first_week < cutoff_naive:
            boundary_samples = dict(session.query(
                ProductSnapshotWeeklyRollup.product_id, ProductSnapshotWeeklyRollup.samples,
            ).filter(ProductSnapshotWeeklyRollup.week_start == first_week.date()).all())
        rows = []
        for rollup in closed:
            week_time = datetime.combine(rollup.week_start, datetime.min.time())
            if week_time < cutoff_naive:
                values = [sample[1] for sample in boundary_samples.get(rollup.product_id, ())
                          if sample[1] is not None and _sample_time(sample[0]) >= cutoff_naive]
                if not values:
                    continue
                average = Decimal(sum(values)) / Decimal(len(values))
            elif rollup.active_count:
                average = Decimal(rollup.active_sum) / Decimal(rollup.active_count)
            else:
                average = Decimal(0)
            rows.append((rollup.product_id, rollup.week_start.strftime('%G-%V'), average))
        rolled_weeks = {rollup.week_start for rollup in closed}
        source_filter = _source_filter(rolled_weeks, cutoff_naive, first_week, open_week)
        current = (session.query(
            ProductSnapshot.product_id, func.to_char(SyncSnapshot.timestamp, 'IYYY-IW').label('week'),
            func.avg(ProductSnapshot.active).label('active'))
            .join(SyncSnapshot, ProductSnapshot.snapshot_id == SyncSnapshot.id)
            .filter(source_filter)
            .group_by(ProductSnapshot.product_id, func.to_char(SyncSnapshot.timestamp, 'IYYY-IW'))
            .order_by(ProductSnapshot.product_id, func.to_char(SyncSnapshot.timestamp, 'IYYY-IW')).all())
        rows.extend((row.product_id, row.week, row.active or Decimal(0)) for row in current)
        rows.sort(key=lambda row: (row[0], row[1]))
        return rows

    def test_weekly_active_rows_equal_the_python_boundary_average(self):
        from services.snapshot_rollup_service import weekly_active_rows
        checked = 0
        for weeks in (1, 4, 8, 12, 13):
            for shift in (timedelta(0), timedelta(hours=-5), timedelta(days=2, hours=3), timedelta(days=-3)):
                now = NOW + shift
                cutoff = now - timedelta(weeks=weeks)
                new = weekly_active_rows(db.session, cutoff, now=now)
                old = self._old_weekly_active_rows(db.session, cutoff, now=now)
                self.assertEqual(new, old, (weeks, shift))
                checked += len(new or [])
        self.assertGreater(checked, 100)

    def test_boundary_week_with_no_sample_after_the_cutoff_and_with_null_samples(self):
        """A cutoff after every sample of its week drops that week; a NULL `active` is not counted."""
        from services.snapshot_rollup_service import weekly_active_rows
        now = NOW
        cutoff = now - timedelta(weeks=8)
        week_start = cutoff.replace(hour=0, minute=0, second=0, microsecond=0, tzinfo=None)
        week_start -= timedelta(days=week_start.weekday())
        # Everything in that week at or after the cutoff is removed: the product has no boundary average.
        db.session.execute(db.text(
            "DELETE FROM product_snapshot WHERE snapshot_id IN (SELECT id FROM sync_snapshot WHERE timestamp >= :a "
            "AND timestamp < :b)"), {'a': week_start, 'b': week_start + timedelta(days=7)})
        db.session.execute(db.text("DELETE FROM product_snapshot_weekly_rollup WHERE week_start = :w"),
                           {'w': week_start.date()})
        db.session.execute(db.text("""
            INSERT INTO product_snapshot_weekly_rollup (product_id, week_start, active_sum, active_count, samples)
            VALUES (1, :w, 10, 1, CAST(:s AS jsonb)), (2, :w, 0, 0, CAST(:n AS jsonb))
        """), {'w': week_start.date(),
               's': '[["%s", 10, 0, 0, 0]]' % (_naive(cutoff) - timedelta(hours=1)).strftime('%Y-%m-%dT%H:%M:%S.%f'),
               'n': '[["%s", null, 0, 0, 0], ["%s", 4, 0, 0, 0], ["%s", null, 0, 0, 0]]' % (
                   (_naive(cutoff) + timedelta(hours=1)).strftime('%Y-%m-%dT%H:%M:%S.%f'),
                   (_naive(cutoff) + timedelta(hours=2)).strftime('%Y-%m-%dT%H:%M:%S.%f'),
                   (_naive(cutoff) + timedelta(hours=3)).strftime('%Y-%m-%dT%H:%M:%S.%f'))})
        db.session.commit()
        new = weekly_active_rows(db.session, cutoff, now=now)
        old = self._old_weekly_active_rows(db.session, cutoff, now=now)
        self.assertEqual(new, old)
        boundary = {(pid, week): avg for pid, week, avg in new if week == week_start.strftime('%G-%V')}
        self.assertNotIn((1, week_start.strftime('%G-%V')), boundary)          # its only sample is before the cutoff
        self.assertEqual(boundary[(2, week_start.strftime('%G-%V'))], Decimal(4))

    # -- oracle 3: the counts the metrics pages and the project list used to read ---------------------------------------

    @staticmethod
    def _legacy_counts(service, light=False, with_oldest=False):
        """The retired `_project_counts_subquery` (every count, over every finding) joined to the retired separate
        oldest-open-date pass, under the column names the readers use."""
        from services.sla_service import SLAService
        robust = service._robust_active_filter()
        pairs = SLAService.enabled_pairs_table()
        counts = db.session.query(
            NativeEnvironment.product_id,
            func.count(case((robust, NativeFinding.id), else_=None)).label('active_count'),
            func.count(case((and_(NativeFinding.mitigated != None, NativeFinding.active == False),
                             NativeFinding.id), else_=None)).label('mitigated_count'),
            func.count(case((service._mitigated_recently_filter(), NativeFinding.id), else_=None)).label(
                'mitigated_30d_count'),
            func.count(case((and_(NativeFinding.severity == 'Critical', robust), NativeFinding.id),
                            else_=None)).label('crit_count'),
            func.count(case((and_(NativeFinding.severity == 'High', robust), NativeFinding.id),
                            else_=None)).label('high_count'),
            func.count(case((and_(NativeFinding.severity == 'Medium', robust), NativeFinding.id),
                            else_=None)).label('med_count'),
            func.count(case((and_(NativeFinding.severity == 'Low', robust), NativeFinding.id),
                            else_=None)).label('low_count'),
            func.count(case((SLAService.breach_filter(NativeEnvironment.product_id, NativeFinding.severity,
                                                      pairs=pairs), NativeFinding.id), else_=None)).label(
                'breach_count'),
            func.count(case((and_(NativeFinding.active == False, NativeFinding.false_p == True),
                             NativeFinding.id), else_=None)).label('false_p_count'),
            func.count(case((and_(NativeFinding.active == False, NativeFinding.risk_accepted == True),
                             NativeFinding.id), else_=None)).label('risk_accepted_count'),
        ).select_from(NativeFinding) \
            .join(NativeTest, NativeFinding.test_id == NativeTest.id) \
            .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id) \
            .outerjoin(pairs, SLAService.pairs_join_condition(pairs, NativeEnvironment.product_id,
                                                              NativeFinding.severity)) \
            .group_by(NativeEnvironment.product_id).subquery()
        oldest = db.session.query(
            NativeEnvironment.product_id,
            func.min(case((robust, NativeFinding.date), else_=None)).label('oldest_date'),
        ).select_from(NativeFinding) \
            .join(NativeTest, NativeFinding.test_id == NativeTest.id) \
            .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id) \
            .group_by(NativeEnvironment.product_id).subquery()
        return db.session.query(counts, oldest.c.oldest_date) \
            .outerjoin(oldest, counts.c.product_id == oldest.c.product_id).subquery()

    def test_counts_subquery_forms_equal_the_legacy_counts(self):
        from services.findings_service import FindingsService
        service = FindingsService(db.session)
        legacy = self._legacy_counts(service)
        names = ['active_count', 'crit_count', 'high_count', 'med_count', 'low_count', 'breach_count']

        def read(sub, columns):
            # A finding whose environment has no project is a group nobody joins (the readers join by project id).
            return {row[0]: tuple(row[1:]) for row in db.session.query(
                sub.c.product_id, *[sub.c[c] for c in columns]).all() if row[0] is not None}

        full_columns = names + ['mitigated_count', 'mitigated_30d_count', 'false_p_count', 'risk_accepted_count',
                                'oldest_date']
        expected = read(legacy, full_columns)
        self.assertEqual(read(service._project_counts_subquery(with_oldest=True), full_columns), expected)
        # The light form has only the open findings' rows; a project without one is a row of zeros in the full form.
        light = read(service._project_counts_subquery(light=True), names)
        wanted = {pid: vals[:6] for pid, vals in expected.items() if vals[0]}
        self.assertEqual(light, wanted)
        for pid, vals in expected.items():
            self.assertEqual(light.get(pid, (0,) * 6), vals[:6])
        # The data really has a project with findings and none open, an oldest open date and a breach.
        self.assertTrue(any(vals[0] == 0 for vals in expected.values()))
        self.assertTrue(any(vals[-1] is not None for vals in expected.values()))
        self.assertTrue(any(vals[5] for vals in expected.values()))

    # -- the pages ----------------------------------------------------------------------------------------------------

    def _login(self, user):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = user.id
            sess['_fresh'] = True

    @staticmethod
    def _normal(html):
        text = html.decode('utf-8', 'replace')
        text = re.sub(r'nonce="[^"]*"', 'nonce=""', text)
        text = re.sub(r'<div hidden data-whats-new-src="[^"]*"[^>]*></div>', '', text)
        text = re.sub(r'<div hidden data-locale-prompt-src="[^"]*"[^>]*></div>', '', text)   # I18N-11: first page of a session
        text = re.sub(r'<div[^>]*data-hint[^>]*>.*?</div>', '', text, flags=re.S)
        return re.sub(r'(name="csrf_token"[^>]*value=")[^"]*', r'\1', text)

    def _render(self, path, user):
        self._login(user)
        self.app.config['CACHE'].clear()
        response = self.client.get(path)
        self.assertEqual(response.status_code, 200, path)
        return self._normal(response.data)

    def _retired(self):
        """Patches that put every retired form back: EXISTS dates, Python boundary average, full counts + oldest."""
        from services.findings_service import FindingsService
        legacy_counts = self._legacy_counts
        return (
            mock.patch('routes.dashboard._earliest_sla_dates', self._old_earliest),
            mock.patch('services.snapshot_rollup_service.weekly_active_rows', self._old_weekly_active_rows),
            mock.patch.object(FindingsService, '_project_counts_subquery',
                              lambda service, light=False, with_oldest=False: legacy_counts(service)),
        )

    def test_pages_equal_the_retired_forms_for_admin_and_scoped_viewer(self):
        paths = ['/', '/?view=breached', '/metrics/posture', '/metrics/posture?severity=High',
                 f'/metrics/posture?product_id={self.projects[0].id}', f'/metrics/posture?product_type_id={self.portfolio_ids[1]}']
        for user in (self.admin, self.viewer):
            for path in paths:
                self._render(path, user)                 # one-shot elements (What's new, hints) show here, not below
                patches = self._retired()
                with patches[0], patches[1], patches[2]:
                    old_html = self._render(path, user)
                new_html = self._render(path, user)
                self.assertEqual(new_html, old_html, f'{user.id} {path}')
        viewer_html = self._render('/metrics/posture', self.viewer)
        admin_html = self._render('/metrics/posture', self.admin)
        self.assertNotIn('gamma', viewer_html)
        self.assertIn('gamma', admin_html)
        # The dashboard's baseline is that every signed-in user reads every project (access_service), so only the
        # metrics pages narrow by scope; the dashboard page is still compared for the viewer above.
        self.assertIn(f'/project/{self.projects[2].id}', self._render('/', self.admin))

    # -- the cold renders' statement budgets ---------------------------------------------------------------------------

    def _cold(self, path, user):
        self._login(user)
        self._render(path, user)                         # one-shot elements; also warms the process
        self._render(path, user)                         # I18N-11: the locale prompt takes the first page, What's new the next
        self.app.config['CACHE'].clear()
        with sql_counter.statements(db.engine) as seen:
            response = self.client.get(path)
        self.assertEqual(response.status_code, 200)
        return list(seen)

    def test_dashboard_cold_statement_bound_and_one_pass_over_the_findings(self):
        seen = self._cold('/', self.admin)
        self.assertLessEqual(len(seen), DASHBOARD_COLD_STATEMENTS, '\n'.join(s[:120] for s in seen))
        listing = [s for s in seen if 'oldest_date' in s]
        self.assertEqual(len(listing), 1)
        # The oldest open date comes out of the counts' own pass: one statement, one subquery over n_finding with
        # that column, and no second `min(...)` over every finding.
        self.assertEqual(' '.join(listing[0].split()).count('min(CASE WHEN'), 1)
        self.assertNotIn('product_snapshot_weekly_rollup.samples', ' '.join(' '.join(s.split()) for s in seen))

    def test_mapping_link_reads_the_saved_connection_only_for_a_mapped_project(self):
        # With no legacy GitLab address the one saved GitLab connection serves a mapping's link (INTG-SCM-TAB-RETIRE-01
        # part C), but a render with no project to link reads no connection at all.
        from models import ProjectMapping
        from models.native import NativeIntegrationConnection
        from routes.dashboard import get_cached_products
        db.session.add(NativeIntegrationConnection(
            provider='gitlab', edition='self_hosted', name='DC GitLab', web_url='https://gitlab.dc.example',
            host='gitlab.dc.example', auth_kind='private_token', issues_enabled=True, scm_enabled=True, enabled=True))
        db.session.commit()

        def connection_reads():
            self.app.config['CACHE'].clear()
            with sql_counter.statements(db.engine, where=lambda s, _p: 'n_integration_connection' in s) as seen:
                products = get_cached_products()['products']
            return list(seen), {p['info']['name']: p['info']['scm_url'] for p in products}

        with mock.patch.dict(self.app.config, {'GITLAB_URL': ''}):
            reads, links = connection_reads()
            self.assertEqual(reads, [])
            self.assertIsNone(links['alpha'])
            db.session.add(ProjectMapping(product_name='alpha', gitlab_path='grp/alpha', project_ref='grp/alpha',
                                          tracker_type='gitlab'))
            db.session.commit()
            reads, links = connection_reads()
            self.assertEqual(len(reads), 1)
            self.assertEqual(links['alpha'], 'https://gitlab.dc.example/grp/alpha')
            self.assertIsNone(links['beta'])

    def test_posture_cold_statement_bound_and_no_per_finding_intel_probe(self):
        seen = self._cold('/metrics/posture', self.admin)
        self.assertLessEqual(len(seen), POSTURE_COLD_STATEMENTS, '\n'.join(s[:120] for s in seen))
        flat = [' '.join(s.split()) for s in seen]
        # The earliest-dates statement joins the intel row; none of the statements asks `EXISTS (... n_vuln_intel`.
        dates = [s for s in flat if 'sla_urgent' in s]
        self.assertEqual(len(dates), 1)
        self.assertIn('LEFT OUTER JOIN n_vuln_intel', dates[0])
        for statement in flat:
            self.assertNotRegex(statement, r'EXISTS \(SELECT \* FROM n_vuln_intel')
        self.assertNotIn('product_snapshot_weekly_rollup.samples', ' '.join(flat))
        # The grades' counts read the open findings only.
        grades = [s for s in flat if 'anon_1.breach_count' in s]
        self.assertEqual(len(grades), 1)
        self.assertNotIn('false_p_count', grades[0])
        self.assertNotIn('mitigated_30d_count', grades[0])


if __name__ == '__main__':
    unittest.main()
