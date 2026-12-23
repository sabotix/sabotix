"""Opt-in real-service 10k benchmark; no production database or timing SLA."""
import gc
import json
import os
import time
import tracemalloc
import unittest
from test_lifecycle_12_durable_ai_review_jobs import _DurableJobsBase
from tests import sql_counter


@unittest.skipUnless(os.environ.get('LIFECYCLE_PERF') == '1', 'Opt-in 10k benchmark')
class LifecyclePerformance(_DurableJobsBase):
    def test_real_recompute_bounded_vs_unbounded_batch(self):
        from models.native import NativeFinding
        from services.priority_service import recompute_findings_for_product
        f = self._finding()
        pid, tid = f.test.environment.product_id, f.test_id
        self.db.session.bulk_insert_mappings(NativeFinding, [
            {'test_id': tid, 'title': f'Perf {i}', 'severity': 'High', 'active': True,
             'date': f.date, 'cve': 'CVE-2026-1111'} for i in range(9999)])
        self.db.session.commit()
        results = {}
        for name, batch in [('unbounded_10000', 10000), ('bounded_250', 250)]:
            self.db.session.expunge_all(); gc.collect()
            with sql_counter.statements(self.db.engine) as queries:
                tracemalloc.start(); start = time.perf_counter()
                try:
                    processed = recompute_findings_for_product(pid, session=self.db.session, batch_size=batch)
                    elapsed = time.perf_counter()-start
                    _, peak = tracemalloc.get_traced_memory()
                finally:
                    tracemalloc.stop()
            self.assertEqual(processed, 10000)
            results[name] = {'rows': processed, 'seconds': round(elapsed, 3),
                             'peak_mib': round(peak/1024/1024, 2), 'statements': len(queries)}
        print('LIFECYCLE_PERF_RESULT '+json.dumps(results, sort_keys=True))
        self.assertLess(results['bounded_250']['peak_mib'], results['unbounded_10000']['peak_mib'])
