"""Isolated native DB checks for SLA state and live product aggregates."""
from datetime import date, timedelta
from cachelib import SimpleCache
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from test_lifecycle_12_durable_ai_review_jobs import _DurableJobsBase
from tests import pg_support


class Lifecycle17SLACacheTests(_DurableJobsBase):
    def test_breach_uses_utc_day_even_when_local_date_has_rolled_over(self):
        from datetime import datetime, timezone
        from unittest.mock import patch
        from models import SLAProjectConfig
        from services.findings_service import FindingsService
        f = self._finding()
        today = datetime.now(timezone.utc).date()
        f.sla_expiration_date = today
        self.db.session.add(SLAProjectConfig(product_id=f.test.environment.product_id,
                                            severity=f.severity, enabled=True, days=14))
        self.db.session.commit()
        with patch('services.findings_service.date', wraps=date) as local_date:
            local_date.today.return_value = today+timedelta(days=1)
            self.assertEqual(FindingsService(self.db.session).get_finding_counts()['sla_breached'], 0)

    def test_release_audit_reports_but_does_not_repair_conflicting_flags(self):
        from services.lifecycle_audit_service import audit_lifecycle
        f = self._finding()
        f.risk_accepted = True
        self.db.session.commit()
        result = audit_lifecycle(self.db.session)
        self.assertEqual(result['active_with_closed_flags'], 1)
        self.assertEqual(result['risk_accepted_without_link'], 1)
        self.assertEqual(result['samples']['risk_accepted_without_link'], [f.id])
        self.assertEqual(audit_lifecycle(self.db.session, sample_limit=0)['samples']['risk_accepted_without_link'], [])
        self.db.session.refresh(f)
        self.assertTrue(f.active)
        self.assertTrue(f.risk_accepted)

    def test_explicit_restart_anchor_survives_priority_recompute(self):
        from models import SLAProjectConfig
        from services.sla_service import SLAService
        from services.priority_service import recompute_finding_priority
        from unittest.mock import patch
        f = self._finding()
        project = f.test.environment.product
        f.date = date.today()-timedelta(days=100)
        f.sla_start_date = date.today()
        policy = SLAProjectConfig(product_id=project.id, severity='High', enabled=True, days=14)
        self.db.session.add(policy); self.db.session.commit()
        with patch.object(SLAService, 'get_priority_adjusted_sla_days', return_value=5):
            f.sla_expiration_date = SLAService.deadline_for_finding(f, project.id)
            self.assertEqual(f.sla_expiration_date, date.today()+timedelta(days=5))
            self.assertTrue(recompute_finding_priority(f, project, self.db.session))
            self.assertEqual(f.sla_expiration_date, date.today()+timedelta(days=5))
        policy.enabled = False; self.db.session.commit()
        self.assertIsNone(SLAService.deadline_for_finding(f, project.id))

    def test_missing_deadline_is_not_invented(self):
        from utils.helpers import calculate_sla_status
        result = calculate_sla_status(date.today() - timedelta(days=100), 'Critical')
        self.assertEqual(result['state'], 'missing_deadline')
        self.assertIsNone(result['days_overdue'])

    def test_disabled_policy_overrides_stored_deadline(self):
        from models import SLAProjectConfig
        from services.sla_service import SLAService
        from utils.helpers import calculate_sla_status
        f = self._finding()
        project_id = f.test.environment.product_id
        self.db.session.add(SLAProjectConfig(product_id=project_id, severity='High',
                                            enabled=False, days=14))
        self.db.session.commit()
        self.assertEqual(SLAService.get_sla_policy('High', project_id)['state'], 'disabled')
        status = calculate_sla_status(f.date, 'High', date.today()-timedelta(days=2),
                                      product_id=project_id)
        self.assertEqual(status['state'], 'disabled')
        self.assertIsNone(status['days_overdue'])
        from services.findings_service import FindingsService
        f.sla_expiration_date = date.today()-timedelta(days=2)
        self.db.session.commit()
        products = FindingsService(self.db.session).get_all_products()
        self.assertEqual(products[0]['stats']['breaches'], 0)
        service = FindingsService(self.db.session)
        self.assertEqual(service.get_all_findings(breached_only=True), [])
        self.assertEqual(service.get_finding_counts()['sla_breached'], 0)
        # A disabled policy hides the stored deadline from every consumer, and the finding itself is untouched:
        # still active, still counted by the summaries, deadline still stored.
        self.assertEqual(service.get_findings_summary_stats()['active'], 1)
        self.assertEqual(service.get_findings_summary_totals()['active'], 1)
        self.db.session.refresh(f)
        self.assertEqual(f.sla_expiration_date, date.today()-timedelta(days=2))

    def test_live_breach_count_requires_enabled_policy_and_effective_active(self):
        from models import SLAProjectConfig
        from services.findings_service import FindingsService
        f = self._finding()
        self.db.session.add(SLAProjectConfig(
            product_id=f.test.environment.product_id, severity=f.severity,
            enabled=True, days=14))
        f.sla_expiration_date = date.today() - timedelta(days=2)
        self.db.session.commit()
        service = FindingsService(self.db.session)
        self.assertEqual(service.get_finding_counts()['sla_breached'], 1)
        for flag in ('false_p', 'risk_accepted', 'duplicate', 'out_of_scope'):
            with self.subTest(flag=flag):
                setattr(f, flag, True)
                self.db.session.commit()
                self.assertEqual(service.get_finding_counts()['sla_breached'], 0)
                self.assertEqual(service.get_all_products()[0]['stats']['breaches'], 0)
                # Effective open risk is gone, the stored flag is not: the summaries stop counting it as active
                # and the row itself still has active=True.
                self.assertEqual(service.get_findings_summary_stats()['active'], 0)
                self.assertEqual(service.get_findings_summary_totals()['active'], 0)
                self.db.session.refresh(f)
                self.assertTrue(f.active)
                setattr(f, flag, False)
                self.db.session.commit()
                self.assertEqual(service.get_findings_summary_stats()['active'], 1)
                self.assertEqual(service.get_findings_summary_totals()['active'], 1)

    def test_cache_namespaces_distinguish_separate_databases(self):
        """Two databases must never share a cache namespace.

        This used to build two in-memory SQLite engines, because those render
        as the same URL and so exercised a special case in `scoped_cache_key`.
        DB-01 removed both the SQLite backend and that special case; the
        invariant it protected is unchanged and is asserted here directly.
        """
        from services.cache_scope_service import scoped_cache_key
        base = pg_support.base_url()
        a = create_engine(pg_support.schema_url('dbtest_cachescope_a', base))
        b = create_engine(pg_support.schema_url('dbtest_cachescope_b', base))
        try:
            with Session(a) as sa, Session(b) as sb:
                self.assertNotEqual(scoped_cache_key('trends', sa),
                                    scoped_cache_key('trends', sb))
        finally:
            a.dispose()
            b.dispose()

    def test_product_aggregate_refresh_does_not_flush_unrelated_cache(self):
        from routes.dashboard import get_cached_all_products_unfiltered
        f = self._finding()
        cache = SimpleCache()
        self.app.config['CACHE'] = cache
        cache.set('unrelated', 'keep')
        before = get_cached_all_products_unfiltered()
        f.false_p = True
        self.db.session.commit()
        after = get_cached_all_products_unfiltered()
        self.assertNotEqual(before[0]['stats'], after[0]['stats'])
        self.assertEqual(cache.get('unrelated'), 'keep')
