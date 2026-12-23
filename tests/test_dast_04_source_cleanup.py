"""DAST-04 K11 (a): closed source rows older than 90 days are deleted by the weekly prune job.

- `prune_closed_sources` deletes `n_dast_route_source` rows whose `superseded_at` (the close time of a Remove and of a
  later load of the same kind and label alike) is more than `DAST_SOURCE_RETENTION_DAYS` old; a current row is never
  deleted, however old; rules, dismissals and audit rows are not touched.
- It deletes in bounded batches and returns the count.
- It is one more step of the weekly prune job (`prune_snapshots_job`, claim `prune_job_runs`), inside that job's
  `job_run`, with the count in the run's `items_processed`; one pass a week; a failing step is a partial run and does
  not stop the others.
"""
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests import pg_support  # noqa: E402
from tests import sql_counter
from tests.test_dast_04_suggestions import SuggestionSetup  # noqa: E402


def _naive_now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


class _SourceCase(unittest.TestCase):
    """One scheduler-free app on a fresh schema, a Product and a helper to write source rows of a given age."""

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        from tests.test_ops_02_claims import scheduler_app
        cls.app, _startup = scheduler_app()
        with cls.app.app_context():
            from services.migration_service import run_migrations
            run_migrations(cls.app)

    def setUp(self):
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import ScheduledJobClaim, ScheduledJobRun, db
        from models.dashboard import AuditLog
        from models.native import (NativeDastRoute, NativeDastRouteSource, NativeDastRouteSuggestionDismissal,
                                   NativeProduct)
        self.db = db
        for model in (ScheduledJobRun, NativeDastRouteSuggestionDismissal, NativeDastRoute, NativeDastRouteSource,
                      AuditLog):
            db.session.query(model).delete()
        db.session.query(ScheduledJobClaim).filter_by(job_name='prune_job_runs').delete(synchronize_session=False)
        db.session.commit()
        self.product = NativeProduct.query.filter_by(name='cleanup-shop').first()
        if self.product is None:
            self.product = NativeProduct(name='cleanup-shop')
            db.session.add(self.product)
            db.session.commit()
        self.n = 0

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def source(self, closed_days_ago=None, *, label=None, kind='ingress', created_days_ago=None):
        """A source row closed `closed_days_ago` days ago (None: current). Its `created` is earlier than that."""
        from models.native import NativeDastRouteSource
        self.n += 1
        now = _naive_now()
        closed = None if closed_days_ago is None else now - timedelta(days=closed_days_ago)
        created = now - timedelta(days=created_days_ago if created_days_ago is not None
                                  else (closed_days_ago or 0) + 5)
        row = NativeDastRouteSource(product_id=self.product.id, kind=kind, origin='upload',
                                    label=label or f'src-{self.n}.yaml', fingerprint=f'{self.n:064d}',
                                    entries=[], entry_count=0, created=created, superseded_at=closed)
        self.db.session.add(row)
        self.db.session.commit()
        return row.id

    def surviving(self):
        from models.native import NativeDastRouteSource
        self.db.session.expire_all()
        return {row.id for row in self.db.session.query(NativeDastRouteSource).all()}


class PruneClosedSourcesTest(_SourceCase):

    def test_old_superseded_and_removed_rows_go_recent_and_current_ones_stay(self):
        from services.dast_route_sources import DAST_SOURCE_RETENTION_DAYS, prune_closed_sources
        old = DAST_SOURCE_RETENTION_DAYS + 1
        # a later load of the same kind and label closed the first one (superseded); a Remove closed the other (removed)
        superseded = self.source(old, label='shared.yaml')
        current_of_it = self.source(None, label='shared.yaml')
        removed = self.source(old + 200, label='removed.yaml')
        recent_closed = self.source(DAST_SOURCE_RETENTION_DAYS - 1, label='recent.yaml')
        just_closed = self.source(0, label='today.yaml')
        current = self.source(None, label='current.yaml')
        ancient_current = self.source(None, label='ancient.yaml', created_days_ago=1000)
        deleted = prune_closed_sources(self.db.session)
        self.assertEqual(deleted, 2)
        self.assertEqual(self.surviving(), {current_of_it, recent_closed, just_closed, current, ancient_current})
        self.assertFalse({superseded, removed} & self.surviving())

    def test_a_current_row_is_never_deleted_whatever_its_age_or_the_window(self):
        from services.dast_route_sources import prune_closed_sources
        ids = [self.source(None, created_days_ago=age) for age in (0, 91, 400, 5000)]
        self.assertEqual(prune_closed_sources(self.db.session, days=0), 0)
        self.assertEqual(self.surviving(), set(ids))

    def test_a_row_exactly_at_the_cutoff_stays_and_one_just_past_it_goes(self):
        from models.native import NativeDastRouteSource
        from services.dast_route_sources import prune_closed_sources
        now = _naive_now()
        edge, past = self.source(1), self.source(1)
        cutoff = now - timedelta(days=90)
        self.db.session.query(NativeDastRouteSource).filter_by(id=edge).update({'superseded_at': cutoff})
        self.db.session.query(NativeDastRouteSource).filter_by(id=past).update(
            {'superseded_at': cutoff - timedelta(seconds=1)})
        self.db.session.commit()
        self.assertEqual(prune_closed_sources(self.db.session, now=now), 1)
        self.assertEqual(self.surviving(), {edge})

    def test_an_aware_now_is_read_as_utc(self):
        from services.dast_route_sources import prune_closed_sources
        doomed, kept = self.source(100), self.source(80)
        self.assertEqual(prune_closed_sources(self.db.session, now=datetime.now(timezone.utc)), 1)
        self.assertEqual(self.surviving(), {kept})
        self.assertNotIn(doomed, self.surviving())

    def test_it_deletes_in_bounded_batches_oldest_first_and_the_next_pass_finishes(self):
        from services.dast_route_sources import prune_closed_sources
        ids = [self.source(500 - i) for i in range(7)]   # ids[0] is the oldest close
        self.assertEqual(prune_closed_sources(self.db.session, batch=2, max_batches=2), 4)
        self.assertEqual(self.surviving(), set(ids[4:]))
        self.assertEqual(prune_closed_sources(self.db.session, batch=2, max_batches=10), 3)
        self.assertEqual(self.surviving(), set())

    def test_every_statement_deletes_at_most_one_batch(self):
        from services.dast_route_sources import prune_closed_sources
        for _ in range(5):
            self.source(500)
        with sql_counter.statements(self.db.engine, kinds=('delete from n_dast_route_source',)) as statements:
            self.assertEqual(prune_closed_sources(self.db.session, batch=2, max_batches=10), 5)
        self.assertEqual(len(statements), 3, '2 + 2 + 1: the last, short batch ends the loop')
        self.assertTrue(all('LIMIT' in statement.upper() for statement in statements))

    def test_an_empty_table_is_zero(self):
        from services.dast_route_sources import prune_closed_sources
        self.assertEqual(prune_closed_sources(self.db.session), 0)

    def test_rules_dismissals_and_audit_rows_are_not_touched(self):
        from models.dashboard import AuditLog
        from models.native import NativeDastRoute, NativeDastRouteSuggestionDismissal, NativeProject
        from services.dast_route_service import save_route
        from services.dast_route_sources import prune_closed_sources
        from utils.audit import log_action, system_actor
        project = NativeProject(name='cleanup-shop-billing', prod_type_id=self.product.id)
        self.db.session.add(project)
        self.db.session.flush()
        save_route(self.db.session, product_id=self.product.id, host='app.example.com', path_prefix='/api',
                   target_project_id=project.id, actor=system_actor('sec-admin'))
        self.db.session.add(NativeDastRouteSuggestionDismissal(product_id=self.product.id, host='app.example.com',
                                                               path_prefix='/home', dismissed_by='someone'))
        log_action('dast_route_source_load', target_type='dast_route_source', target_id='1', detail='ingress x.yaml',
                   session=self.db.session, commit=False, actor=system_actor('sec-admin'))
        self.db.session.commit()
        self.source(500)
        before = (self.db.session.query(NativeDastRoute).count(),
                  self.db.session.query(NativeDastRouteSuggestionDismissal).count(),
                  self.db.session.query(AuditLog).count())
        self.assertEqual(prune_closed_sources(self.db.session), 1)
        self.db.session.expire_all()
        after = (self.db.session.query(NativeDastRoute).count(),
                 self.db.session.query(NativeDastRouteSuggestionDismissal).count(),
                 self.db.session.query(AuditLog).count())
        self.assertEqual(before, after)
        self.assertTrue(all(count >= 1 for count in after))

    def test_another_products_rows_are_pruned_by_the_same_rule_and_the_product_stays(self):
        from models.native import NativeProduct
        from services.dast_route_sources import prune_closed_sources
        self.source(500)
        self.assertEqual(prune_closed_sources(self.db.session), 1)
        self.assertIsNotNone(self.db.session.get(NativeProduct, self.product.id))

    def test_the_constants_are_the_documented_ones(self):
        from services import dast_route_sources as sources
        self.assertEqual(sources.DAST_SOURCE_RETENTION_DAYS, 90)
        self.assertEqual(sources.SOURCE_PRUNE_BATCH, 500)
        self.assertEqual(sources.CLOSED_SHOWN, 10)


class StoreAndRemoveThenPruneTest(_SourceCase):
    """The rows the product writes (`store_source`, `remove_source`) are the rows the prune reads."""

    def test_a_replaced_and_a_removed_source_are_pruned_after_the_window_and_the_current_one_is_not(self):
        from models.native import NativeDastRouteSource
        from services import dast_route_sources as sources
        from utils.audit import system_actor
        actor = system_actor('sec-admin')
        parsed = sources.parse_source(b'openapi: 3.0.0\ninfo: {title: t}\nservers: [{url: "https://a.example.com/api"}]\n'
                                      b'paths: {/v1/users: {}}\n', 'api.yaml')
        first = sources.store_source(self.db.session, self.product.id, parsed, label='api.yaml', fingerprint='a' * 64,
                                     actor=actor).row
        second = sources.store_source(self.db.session, self.product.id, parsed, label='api.yaml', fingerprint='b' * 64,
                                      actor=actor).row
        other = sources.store_source(self.db.session, self.product.id, parsed, label='other.yaml',
                                     fingerprint='c' * 64, actor=actor).row
        sources.remove_source(self.db.session, self.product.id, other.id, actor=actor)
        self.db.session.commit()
        first_id, second_id, other_id = first.id, second.id, other.id
        self.assertEqual(sources.prune_closed_sources(self.db.session), 0, 'closed just now: inside the window')
        later = datetime.now(timezone.utc) + timedelta(days=91)
        self.assertEqual(sources.prune_closed_sources(self.db.session, now=later), 2)
        self.assertEqual(self.surviving(), {second_id})
        self.assertEqual({first_id, other_id} & self.surviving(), set())
        self.assertIsNone(self.db.session.query(NativeDastRouteSource).filter_by(id=second_id).one().superseded_at)


class WeeklyPruneJobTest(_SourceCase):
    """The prune as app.py runs it: a step of the weekly job, inside its one Job Health run, once per week."""

    def run_job(self):
        job = self.app.apscheduler.get_job('prune_snapshots_job')
        self.assertIsNotNone(job)
        with patch('services.analytics.prune_old_snapshots'), \
                patch('services.job_health_service.prune_old_job_runs'), \
                patch('services.ai_budget_service.prune_expired_cache', return_value=0), \
                patch('services.issue_delivery_service.prune_delivered_issue_obligations', return_value=0):
            job.func()

    def runs(self):
        from models import ScheduledJobRun
        self.db.session.expire_all()
        return self.db.session.query(ScheduledJobRun).filter_by(job_name='prune_job_runs').all()

    def test_the_weekly_job_prunes_and_records_the_rows_in_its_run(self):
        doomed = [self.source(100), self.source(400)]
        kept = [self.source(10), self.source(None)]
        self.run_job()
        self.assertEqual(self.surviving(), set(kept))
        self.assertFalse(set(doomed) & self.surviving())
        (run,) = self.runs()
        self.assertEqual((run.status, run.items_processed), ('success', 2))

    def test_one_pass_a_week(self):
        self.source(100)
        self.run_job()
        self.source(100)
        self.run_job()
        self.assertEqual(len(self.runs()), 1)
        self.assertEqual(len(self.surviving()), 1, 'the second call was a claimed week')

    def test_the_step_runs_inside_the_job_run_after_the_claim(self):
        from models import ScheduledJobClaim
        seen = {}

        def spy(session, **_kwargs):
            seen['runs'] = [(r.status, r.finished_at) for r in self.runs()]
            seen['claimed'] = session.query(ScheduledJobClaim).filter_by(job_name='prune_job_runs').count()
            return 3

        with patch('services.dast_route_sources.prune_closed_sources', side_effect=spy):
            self.run_job()
        self.assertEqual(seen['runs'], [('running', None)], 'called while the job_run row is still open')
        self.assertEqual(seen['claimed'], 1)
        (run,) = self.runs()
        self.assertEqual((run.status, run.items_processed), ('success', 3))

    def test_a_failing_step_is_a_partial_run_and_does_not_stop_the_rest(self):
        self.source(100)
        with patch('services.dast_route_sources.prune_closed_sources', side_effect=RuntimeError('boom')), \
                patch('services.issue_delivery_service.prune_delivered_issue_obligations', return_value=4) as issues:
            job = self.app.apscheduler.get_job('prune_snapshots_job')
            with patch('services.analytics.prune_old_snapshots'), \
                    patch('services.job_health_service.prune_old_job_runs'), \
                    patch('services.ai_budget_service.prune_expired_cache', return_value=0):
                job.func()
        (run,) = self.runs()
        self.assertEqual(run.status, 'partial')
        self.assertEqual(run.items_processed, 4)
        issues.assert_called_once()
        self.assertEqual(len(self.surviving()), 1, 'nothing was deleted by the failed step')

    def test_a_failing_earlier_step_does_not_hide_the_source_step_behind_a_claim_less_retry(self):
        # The step before it (the issue outbox prune) fails: its own guard keeps the job going to this step.
        self.source(100)
        job = self.app.apscheduler.get_job('prune_snapshots_job')
        with patch('services.analytics.prune_old_snapshots'), \
                patch('services.job_health_service.prune_old_job_runs'), \
                patch('services.ai_budget_service.prune_expired_cache', return_value=0), \
                patch('services.issue_delivery_service.prune_delivered_issue_obligations',
                      side_effect=RuntimeError('boom')):
            job.func()
        (run,) = self.runs()
        self.assertEqual(run.status, 'partial')
        self.assertEqual(len(self.surviving()), 0)


class SourcesCardTest(SuggestionSetup, unittest.TestCase):
    """The Sources card tells how long a closed source stays, from the same constant, and still lists at most
    `CLOSED_SHOWN` closed rows."""

    def _closed(self, count):
        from models.native import NativeDastRouteSource
        for i in range(count):
            self.db.session.add(NativeDastRouteSource(
                product_id=self.shop.id, kind='ingress', origin='upload', label=f'closed-{i}.yaml',
                fingerprint=f'{i:064d}', entries=[], entry_count=0,
                created=_naive_now() - timedelta(days=30 + i), superseded_at=_naive_now() - timedelta(days=20 + i)))
        self.db.session.commit()

    def test_the_card_says_closed_sources_are_kept_for_the_retention_days_and_the_list_is_capped(self):
        from services.dast_route_sources import CLOSED_SHOWN, DAST_SOURCE_RETENTION_DAYS, list_sources
        self._closed(CLOSED_SHOWN + 3)
        self._login('pmaint')
        html = self.client.get(f'{self._base()}?tab=suggestions').get_data(as_text=True)
        self.assertIn(f'for {DAST_SOURCE_RETENTION_DAYS} days', html)
        self.assertNotIn('%(days)s', html)
        self.assertEqual(len(list_sources(self.db.session, self.shop.id)), CLOSED_SHOWN)


if __name__ == '__main__':
    unittest.main()
