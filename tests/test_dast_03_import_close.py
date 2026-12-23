"""DAST-03 part 2: with visit evidence, a routed target stream closes only what the scan visited.

Against PostgreSQL, through ImportService:

- a finding closes in a target stream only when its URL was visited and the report no longer has it; the rest stays
  open and is counted (`kept_open.url_not_visited`), a finding without a usable URL included (review note 2);
- a target with no findings is imported empty when the scan visited under its rules and its stream exists, so a
  clean prefix closes; otherwise `prefix_not_visited` / `nothing_to_close`, and nothing is created (K5);
- the uploaded Project's stream closes as before (K4); without evidence the summary and behaviour are DAST-01's;
- GitLab DAST's own `scanned_resources` is evidence, and a failed run's is not.
"""
import io
import json
import os
import sys
import unittest
from datetime import date
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support
from tests.test_dast_01_import_routing import HOST, _zap

BILLING_A, BILLING_B, USERS_1 = f'{HOST}/api/billing/a', f'{HOST}/api/billing/b', f'{HOST}/api/users/1'


def _gitlab_dast(paths, visited, status='success'):
    vulnerabilities = [{
        'id': f'00000000-0000-4000-8000-{i:012d}', 'name': f'Issue at {path}', 'description': 'Observed.',
        'severity': 'High', 'solution': 'Fix it.',
        'identifiers': [{'type': 'ZAProxy_PluginId', 'name': 'Issue', 'value': '40012'}],
        'location': {'hostname': HOST, 'method': 'GET', 'path': path, 'param': 'q'},
    } for i, path in enumerate(paths)]
    return json.dumps({
        'version': '15.0.0', 'vulnerabilities': vulnerabilities,
        'scan': {'analyzer': {'id': 'gitlab-dast', 'name': 'GitLab DAST', 'version': '5', 'vendor': {'name': 'G'}},
                 'scanner': {'id': 'zap', 'name': 'ZAP', 'version': '2', 'vendor': {'name': 'G'}},
                 'type': 'dast', 'start_time': '2026-09-30T08:00:00', 'end_time': '2026-09-30T08:30:00',
                 'status': status,
                 'scanned_resources': [{'method': 'GET', 'type': 'url', 'url': url} for url in visited]},
    }).encode()


class DastVisitCloseTest(unittest.TestCase):

    def setUp(self):
        os.environ["DISABLE_SCHEDULER"] = "1"
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(self.app)
        for target in ("services.notification_service.NotificationService.schedule_scan_notification",
                       "services.ai_review_service.trigger_batch_ai_review"):
            patcher = patch(target)
            patcher.start()
            self.addCleanup(patcher.stop)
        from models import db
        from models.native import NativeProduct, NativeProject
        from services.dast_route_service import save_route
        self.db = db
        shop = NativeProduct(name='shop')
        db.session.add(shop)
        db.session.flush()
        self.gateway, self.billing, self.users = (NativeProject(name=name, prod_type_id=shop.id)
                                                  for name in ('shop-gateway', 'shop-billing', 'shop-users'))
        db.session.add_all([self.gateway, self.billing, self.users])
        db.session.flush()
        for prefix, project in (('/api/billing', self.billing), ('/api/users', self.users)):
            save_route(db.session, product_id=shop.id, host='app.example.com', path_prefix=prefix,
                       target_project_id=project.id)
        db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _import(self, payload, *, build='1', reimport=True, visited=None, scan_type='ZAP Scan', close_old=True,
                provenance=None):
        from services.import_service import ImportService
        service = ImportService(self.db.session)
        method = service.reimport_scan if reimport else service.import_scan
        extra = {'close_old_findings': close_old} if reimport else {}
        return method(product_name='shop-gateway', project_name='dast', environment_name='dast',
                      scan_type=scan_type, file_obj=io.BytesIO(payload), filename='report', branch_tag='main',
                      service='web', commit_hash=build * 40, build_id=build, scan_date=date.today(),
                      visited_urls=visited, provenance=provenance, **extra)

    def _open(self, project):
        from models.native import NativeEnvironment, NativeFinding, NativeTest
        self.db.session.expire_all()
        return sorted(f.file_path for f in self.db.session.query(NativeFinding)
                      .join(NativeTest, NativeFinding.test_id == NativeTest.id)
                      .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)
                      .filter(NativeEnvironment.product_id == project.id, NativeFinding.active.is_(True)))

    @staticmethod
    def _target(test_import, name):
        return next(t for t in test_import.routing['targets'] if t['project'] == name)

    # -- closing on evidence ---------------------------------------------------------------------------------------

    def test_a_token_that_may_not_import_into_a_target_closes_nothing_there(self):
        """DAST-01/TOK-01: visit evidence imports a target stream empty so that a clean prefix closes. A token scoped
        to the gateway may not do that to billing or users: both are skipped as 'token_scope' and keep what the scan
        visited and no longer reports."""
        from services.import_service import ImportProvenance
        from utils.audit import system_actor
        self._import(_zap(BILLING_A, USERS_1), reimport=False)
        scoped = ImportProvenance(channel='api_v3', actor=system_actor('DAST-01/TOK-01 test'), executor_name='test',
                                  audit_namespace='api', import_project_ids=frozenset({self.gateway.id}))
        second = self._import(_zap(f'{HOST}/home'), build='2', visited=[BILLING_A, USERS_1, f'{HOST}/home'],
                              provenance=scoped)
        self.assertEqual((self._open(self.billing), self._open(self.users)), ([BILLING_A], [USERS_1]))
        self.assertEqual({t['project']: t.get('skipped') for t in second.routing['targets']},
                         {'shop-billing': 'token_scope', 'shop-users': 'token_scope'})

    def test_a_visited_clean_prefix_closes_and_an_unvisited_url_stays_open(self):
        self._import(_zap(BILLING_A, BILLING_B, USERS_1), reimport=False)
        second = self._import(_zap(f'{HOST}/home'), build='2', visited=[BILLING_A, USERS_1, f'{HOST}/home'])

        self.assertEqual(self._open(self.billing), [BILLING_B])
        self.assertEqual(self._open(self.users), [])
        billing, users = self._target(second, 'shop-billing'), self._target(second, 'shop-users')
        self.assertEqual((billing['new'], billing['closed'], billing['kept_open'], billing['visit_evidence']),
                         (0, 1, {'url_not_visited': 1}, {'urls': 1}))
        self.assertEqual((users['closed'], users['kept_open'], users['created']),
                         (1, {'url_not_visited': 0}, {'environment': False, 'stream': False}))
        self.assertEqual(second.routing['visit_evidence'],
                         {'source': 'visited_urls', 'urls': 3, 'targets': 2, 'origin': 0, 'unmatched': 1,
                          'skipped': 0, 'truncated': False})
        self.assertEqual(self._open(self.gateway), [f'{HOST}/home'])     # the upload's stream, as before (K4)

    def test_with_findings_only_the_visited_ones_close(self):
        self._import(_zap(BILLING_A, BILLING_B), reimport=False)
        second = self._import(_zap(f'{HOST}/api/billing/c'), build='2', visited=[BILLING_A, f'{HOST}/api/billing/c'])
        self.assertEqual(self._open(self.billing), [BILLING_B, f'{HOST}/api/billing/c'])
        billing = self._target(second, 'shop-billing')
        self.assertEqual((billing['new'], billing['closed'], billing['kept_open']), (1, 1, {'url_not_visited': 1}))

    def test_a_target_finding_without_a_usable_url_stays_open(self):
        from models.native import NativeFinding
        self._import(_zap(BILLING_A, BILLING_B), reimport=False)
        broken = self.db.session.query(NativeFinding).filter_by(file_path=BILLING_B).one()
        broken.file_path, broken.dast_evidence = 'not a url', None
        self.db.session.commit()
        second = self._import(_zap(f'{HOST}/home'), build='2', visited=[BILLING_A, BILLING_B, 'not a url'])
        self.assertEqual(self._open(self.billing), ['not a url'])
        self.assertEqual(self._target(second, 'shop-billing')['kept_open'], {'url_not_visited': 1})
        self.assertEqual(second.routing['visit_evidence']['skipped'], 1)

    def test_an_unvisited_prefix_and_a_target_without_a_stream_are_left_alone(self):
        from models.native import NativeEnvironment
        self._import(_zap(BILLING_A), reimport=False)
        second = self._import(_zap(f'{HOST}/home'), build='2', visited=[f'{HOST}/home', USERS_1])
        self.assertEqual(self._target(second, 'shop-billing')['skipped'], 'prefix_not_visited')
        self.assertEqual(self._open(self.billing), [BILLING_A])
        self.assertEqual(self._target(second, 'shop-users')['skipped'], 'nothing_to_close')
        self.assertEqual(self.db.session.query(NativeEnvironment).filter_by(product_id=self.users.id).count(), 0)

    def test_closing_not_asked_for_imports_no_empty_stream(self):
        from models.native import NativeTestImport
        self._import(_zap(BILLING_A, BILLING_B), reimport=False)
        before = self.db.session.query(NativeTestImport).count()
        second = self._import(_zap(f'{HOST}/home'), build='2', visited=[BILLING_A], close_old=False)
        self.assertEqual(self._target(second, 'shop-billing')['skipped'], 'no_findings_under_prefix')
        self.assertEqual(self.db.session.query(NativeTestImport).count(), before + 1)    # the upload's own only
        self.assertEqual(self._open(self.billing), [BILLING_A, BILLING_B])

    def test_an_excluded_target_is_not_touched(self):
        settings = self.app.config['SETTINGS_SERVICE']
        self._import(_zap(BILLING_A), reimport=False)
        settings.set('EXCLUDED_TYPES', 'shop', 'Excluded types')
        settings.set('INCLUDED_PROJECTS', 'shop-gateway', 'Exceptions')
        second = self._import(_zap(f'{HOST}/home'), build='2', visited=[BILLING_A])
        self.assertEqual(self._target(second, 'shop-billing')['skipped'], 'target_excluded')
        self.assertEqual(self._open(self.billing), [BILLING_A])

    def test_past_the_cap_a_url_is_not_visited(self):
        from services import dast_route_service
        self._import(_zap(BILLING_A, BILLING_B), reimport=False)
        with patch.object(dast_route_service, 'VISITED_URLS_MAX', 1):
            second = self._import(_zap(f'{HOST}/home'), build='2', visited=[BILLING_A, BILLING_B])
        self.assertEqual(self._open(self.billing), [BILLING_B])
        self.assertTrue(second.routing['visit_evidence']['truncated'])

    def test_without_evidence_the_summary_is_dast_01_s(self):
        self._import(_zap(BILLING_A, BILLING_B), reimport=False)
        second = self._import(_zap(BILLING_A), build='2')
        self.assertNotIn('visit_evidence', second.routing)
        billing = self._target(second, 'shop-billing')
        self.assertNotIn('kept_open', billing)
        self.assertEqual(billing['closed'], 1)                  # K3: one finding still closes the prefix
        self.assertEqual(self._target(second, 'shop-users')['skipped'], 'no_findings_under_prefix')

    # -- GitLab DAST: evidence in the report -----------------------------------------------------------------------

    def test_gitlab_scanned_resources_close_a_clean_prefix_and_a_failed_run_does_not(self):
        self._import(_gitlab_dast(['/api/billing/a', '/api/billing/b'], []), reimport=False,
                     scan_type='GitLab DAST Report')
        self.assertEqual(self._open(self.billing), [BILLING_A, BILLING_B])
        failed = self._import(_gitlab_dast([], [BILLING_A], status='failure'), build='2',
                              scan_type='GitLab DAST Report')
        self.assertNotIn('visit_evidence', failed.routing)
        self.assertEqual(self._open(self.billing), [BILLING_A, BILLING_B])
        done = self._import(_gitlab_dast([], [BILLING_A, f'{HOST}/']), build='3', scan_type='GitLab DAST Report')
        self.assertEqual(self._open(self.billing), [BILLING_B])
        self.assertEqual(done.routing['visit_evidence']['source'], 'scanned_resources')
        self.assertEqual(self._target(done, 'shop-billing')['kept_open'], {'url_not_visited': 1})


if __name__ == '__main__':
    unittest.main()
