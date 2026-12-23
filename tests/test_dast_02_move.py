"""DAST-02 part 3: moving the findings a rule covers now, the preview, undo, and the `dast_prefix=` findings filter.

- The preview and the move count the same findings (`plan_move`), the ones whose longest matching rule is the new rule
  and that are not in its target yet, open and closed, from any Project of the Product (K4a).
- The rows move into twin tests carrying the source run's identity and position; the id and everything on it stay;
  a timeline row and an audit row; priorities recomputed, SLA dates kept; the next import leaves them where they are.
- Collisions are counted (K5a); an excluded target is refused; a failure writes nothing; the rule row is taken
  before the stream locks, as the import takes them.
- Undo returns everything and disables the rule; refused after an import into the target stream, after the finding
  moved again, or after its source scan was deleted (K6a).
- `dast_prefix=` lists exactly what a routing page row counts; a garbled value is a 400.
"""
import io
import json
import os
import sys
import unittest
from datetime import date, timedelta
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests.test_dast_01_import_routing import HOST, _zap
from tests.test_dast_02_routing_page import PAYLOAD, RoutingPageSetup
from tests import sql_counter

USERS = f'{HOST}/api/users/1'
INVOICES = f'{HOST}/api/billing/invoices'


class DastMoveTest(RoutingPageSetup, unittest.TestCase):

    def _base(self):
        return f'/product/{self.shop.id}/dast-routing'

    def _finding(self, url):
        from models.native import NativeFinding
        self.db.session.expire_all()
        return self.db.session.query(NativeFinding).filter_by(file_path=url).one()

    def _project_of(self, finding):
        return finding.test.environment.product_id

    def _create(self, prefix='/api/users', target=None, move=True):
        data = {'host': 'app.example.com', 'path_prefix': prefix, 'target_project_id': (target or self.billing).id,
                'enabled': 'on'}
        if move:
            data['move'] = 'on'
        return self.client.post(f'{self._base()}/rules', data=data)

    def _reimport(self, payload, build='2'):
        from services.import_service import ImportService
        return ImportService(self.db.session).reimport_scan(
            product_name='shop-gateway', project_name='dast', environment_name='dast', scan_type='ZAP Scan',
            file_obj=io.BytesIO(payload), filename='zap.xml', branch_tag='main', service='web',
            commit_hash=build * 40, build_id=build, scan_date=date.today())

    def _move(self):
        from models.native import NativeDastRouteMove
        self.db.session.expire_all()
        return self.db.session.query(NativeDastRouteMove).order_by(NativeDastRouteMove.id.desc()).first()

    def _audit(self, action):
        from models.dashboard import AuditLog
        return self.db.session.query(AuditLog).filter_by(action=action).all()

    # -- preview and move are one set ------------------------------------------------------------------------------

    def test_the_preview_counts_what_the_move_moves(self):
        from services import dast_route_move_service as moves
        plan = moves.plan_move(self.db.session, self.shop.id,
                               moves.draft_rule('app.example.com', '/api/users', self.billing.id))
        self.assertEqual([c.finding_id for c in plan.candidates], [self._finding(USERS).id])
        self.assertEqual((plan.count, plan.no_url, plan.collisions, plan.target_excluded), (1, 1, 0, False))
        self._login('pmaint')
        self.assertEqual(self._create().status_code, 302)
        self.assertEqual([item.finding_id for item in self._move().items], [c.finding_id for c in plan.candidates])

    def test_a_moved_finding_keeps_its_id_and_history_in_a_twin_of_its_run(self):
        from models.native import NativeFinding, NativeNote, NativeTest, NativeTestImport
        before = self._finding(USERS)
        fid, source_test_id = before.id, before.test_id
        before.sla_expiration_date = date.today() + timedelta(days=90)
        self.db.session.add(NativeNote(finding_id=fid, entry='triaged by a person'))
        self.db.session.commit()
        self._login('pmaint')
        self._create()
        after = self._finding(USERS)
        source = self.db.session.get(NativeTest, source_test_id)
        twin = after.test
        self.assertEqual(after.id, fid)
        self.assertEqual(self._project_of(after), self.billing.id)
        self.assertEqual(twin.environment.name, source.environment.name)
        for column in ('scan_tool_id', 'title', 'service', 'branch_tag', 'scan_date', 'build_id', 'commit_hash',
                       'created'):
            self.assertEqual(getattr(twin, column), getattr(source, column), column)
        (twin_import,) = self.db.session.query(NativeTestImport).filter_by(test_id=twin.id).all()
        (source_import,) = self.db.session.query(NativeTestImport).filter_by(test_id=source.id).all()
        self.assertEqual((twin_import.created, twin_import.status, twin_import.parent_import_id,
                          twin_import.findings_new), (source_import.created, 'ok', source_import.id, 0))
        rule = self._move().route_id
        self.assertEqual((after.dast_route_state, after.dast_route_id, after.dast_unrouted_reason),
                         ('routed', rule, None))
        self.assertEqual(after.sla_expiration_date, date.today() + timedelta(days=90))
        self.assertIsNotNone(after.priority)
        notes = [n.entry for n in self.db.session.query(NativeNote).filter_by(finding_id=fid).order_by(NativeNote.id)]
        self.assertEqual(notes[0], 'triaged by a person')
        self.assertIn('Moved from shop-gateway', notes[1])
        self.assertIn('app.example.com/api/users', notes[1])
        (audit,) = self._audit('dast_route_move')
        self.assertEqual((json.loads(audit.detail)['findings'], audit.user_email), (1, 'pmaint@example.com'))
        # Everything else stayed where it was.
        self.assertEqual(self._project_of(self._finding(f'{HOST}/home')), self.gateway.id)
        self.assertEqual(self.db.session.query(NativeFinding).count(), 6)

    def test_the_next_import_leaves_moved_findings_where_they_are(self):
        self._login('admin')
        self._create()
        moved = self._finding(USERS)
        second = self._reimport(PAYLOAD)
        self.db.session.expire_all()
        from models.native import NativeFinding
        copies = self.db.session.query(NativeFinding).filter_by(file_path=USERS).all()
        self.assertEqual([(f.id, f.active, self._project_of(f)) for f in copies], [(moved.id, True, self.billing.id)])
        billing = next(t for t in second.routing['targets'] if t['project_id'] == self.billing.id)
        self.assertEqual(billing['new'], 0)

    def test_a_longer_rule_takes_findings_a_shorter_rule_sent_elsewhere(self):
        """K4a: /api/billing -> billing routed the invoice; /api/billing/invoices -> gateway now takes it back."""
        from services import dast_route_move_service as moves
        plan = moves.plan_move(self.db.session, self.shop.id,
                               moves.draft_rule('app.example.com', '/api/billing/invoices', self.gateway.id))
        self.assertEqual([(c.state, c.route_id, c.project_id) for c in plan.candidates],
                         [('routed', self.rule.id, self.billing.id)])
        self._login('admin')
        self._create('/api/billing/invoices', target=self.gateway)
        self.assertEqual(self._project_of(self._finding(INVOICES)), self.gateway.id)
        self.assertEqual(self._project_of(self._finding(f'{HOST}/api/billingx')), self.gateway.id)

    def test_a_collision_is_counted(self):
        invoice, users = self._finding(INVOICES), self._finding(USERS)
        invoice.hash_code = users.hash_code
        self.db.session.commit()
        from services import dast_route_move_service as moves
        plan = moves.plan_move(self.db.session, self.shop.id,
                               moves.draft_rule('app.example.com', '/api/users', self.billing.id))
        self.assertEqual(plan.collisions, 1)
        self._login('admin')
        self._create()
        self.assertEqual(self._move().collisions, 1)

    def test_a_risk_accepted_copy_in_the_target_is_not_a_collision(self):
        """Open is the robust definition in the target too: an accepted identity is not a second open finding."""
        invoice, users = self._finding(INVOICES), self._finding(USERS)
        invoice.hash_code = users.hash_code
        invoice.risk_accepted = True                  # still active: only the robust definition leaves it out
        self.db.session.commit()
        from services import dast_route_move_service as moves
        plan = moves.plan_move(self.db.session, self.shop.id,
                               moves.draft_rule('app.example.com', '/api/users', self.billing.id))
        self.assertEqual((plan.count, plan.collisions), (1, 0))

    # -- a twin's import row is bookkeeping, not a scan (review) ------------------------------------------------------

    def _regular_stream(self, project, runs=9, last_days_ago=5):
        """`runs` daily ZAP runs of the moved stream's identity in `project`'s environment 'dast', the last one
        `last_days_ago` days ago: a regular stream, late now."""
        from datetime import datetime, timezone
        from models.native import NativeEnvironment, NativeScanTool, NativeTest, NativeTestImport
        environment = NativeEnvironment(product_id=project.id, name='dast')
        self.db.session.add(environment)
        self.db.session.flush()
        tool = self.db.session.query(NativeScanTool).filter_by(name='ZAP Scan').one()
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        for k in range(runs):
            at = now - timedelta(days=last_days_ago + k)
            test = NativeTest(environment_id=environment.id, scan_tool_id=tool.id, title=None, service='web',
                              branch_tag='main', scan_date=at.date(), build_id=str(100 - k), created=at)
            self.db.session.add(test)
            self.db.session.flush()
            self.db.session.add(NativeTestImport(test_id=test.id, created=at, status='ok'))
        self.db.session.commit()

    def test_a_move_adds_no_scan_to_the_target(self):
        """The twin's import row carries the moved run's position for run ordering (created, status). The target's
        coverage, late streams, scan history, stream panel and scanner health read it as no scan: after the move
        they are what they were before it."""
        from models.native import NativeProject
        from services.coverage_service import get_scan_coverage_matrix, get_scanner_health_metrics
        from services.findings_service import FindingsService
        from services.stream_cadence_service import LateParams, late_streams
        users = NativeProject(name='shop-users', prod_type_id=self.shop.id)
        self.db.session.add(users)
        self.db.session.commit()
        self._regular_stream(users)

        def readers():
            session = self.db.session
            session.expire_all()
            findings = FindingsService(session)
            return {
                'coverage': get_scan_coverage_matrix(session, product_ids=[users.id], raise_errors=True),
                'late': [(row['key'], row['last_run'])
                         for row in late_streams(session, project_ids=[users.id], params=LateParams())],
                'history': [row['id'] for row in findings.get_test_imports(users.id)],
                'stream_panel': [row['id'] for row in findings.get_stream_coverage(users.id)],
                'health': get_scanner_health_metrics(session, product_ids=[users.id], raise_errors=True),
            }
        before = readers()
        self.assertEqual(len(before['late']), 1)
        self._login('admin')
        self.assertEqual(self._create(target=users).status_code, 302)
        self.assertEqual((self._move().target_project_id, self._move().finding_count), (users.id, 1))
        self.assertEqual(self._project_of(self._finding(USERS)), users.id)
        self.assertEqual(readers(), before)

    def test_the_last_routed_upload_is_an_upload_not_a_move(self):
        """A twin's import row has `routing` too ({'dast_route_move': id}) and the moved run's time. The routing page's
        "last routed upload" names the last real routed upload even when a moved run is newer."""
        from models.native import NativeTestImport
        (routed,) = self.db.session.query(NativeTestImport).filter(NativeTestImport.routing.isnot(None)).all()
        routed_at = routed.created
        self._login('admin')
        self.client.post(f'{self._base()}/rules/{self.rule.id}/toggle')      # no enabled rule: the next run is not routed
        self._reimport(_zap(USERS, f'{HOST}/api/users/2', f'{HOST}/home'))
        self.assertEqual(self._create().status_code, 302)                     # /api/users -> billing, both runs move
        self.assertEqual(self._move().finding_count, 2)
        self.assertEqual(self._overview()['last_routed'], {'at': routed_at, 'visited_urls': None})

    # -- refusals ---------------------------------------------------------------------------------------------------

    def test_an_excluded_target_is_refused_and_nothing_is_written(self):
        from services.project_policy_service import ProjectPolicyService
        billing = self.billing.id
        self._login('admin')
        with patch.object(ProjectPolicyService, 'evaluate_project_id',
                          side_effect=lambda session, pid, *a, **k: SimpleNamespace(is_excluded=pid == billing)):
            response = self._create()
        self.assertEqual(response.status_code, 400)
        self.assertIn('excluded from scans', response.get_data(as_text=True))
        self.assertIsNone(self._move())
        from models.native import NativeDastRoute
        self.assertIsNone(self.db.session.query(NativeDastRoute).filter_by(path_prefix='/api/users').first())
        self.assertEqual(self._project_of(self._finding(USERS)), self.gateway.id)

    def test_a_failure_writes_nothing(self):
        from models.native import NativeDastRoute, NativeTest
        tests_before = self.db.session.query(NativeTest).count()
        self._login('admin')
        with patch('services.dast_route_move_service._recompute', side_effect=RuntimeError('boom')):
            response = self._create()
        self.assertEqual(response.status_code, 500)
        self.assertNotIn('boom', response.get_data(as_text=True))
        self.assertIsNone(self._move())
        self.assertIsNone(self.db.session.query(NativeDastRoute).filter_by(path_prefix='/api/users').first())
        self.assertEqual(self.db.session.query(NativeTest).count(), tests_before)
        self.assertEqual(self._project_of(self._finding(USERS)), self.gateway.id)

    def _statements(self, action):
        with sql_counter.statements(self.db.engine) as statements:
            action()
        return statements.records

    def test_a_move_takes_its_locks_before_it_writes_the_rule(self):
        """Writing a rule checks its foreign key: a key-share lock on the target Project's row, which an import's
        commit barrier (FOR UPDATE, after its stream locks) waits for. So a move takes its environment-name and
        stream locks first and writes the rule after them, taking no new lock after it. An existing rule's row is
        locked before them all, as the import reads the rules (FOR SHARE) before its own locks (DAST-02 review)."""
        self._login('admin')
        created = self._statements(self._create)
        edited = self._statements(lambda: self.client.post(f'{self._base()}/rules/{self.rule.id}', data={
            'host': 'app.example.com', 'path_prefix': '/api', 'target_project_id': self.billing.id, 'enabled': 'on',
            'move': 'on'}))
        self.assertEqual(self._move().finding_count, 1)          # the edit moved /api/billingx: its locks were real
        for statements, write in ((created, 'INSERT INTO n_dast_route '), (edited, 'UPDATE n_dast_route ')):
            with self.subTest(write=write):
                locks = [(i, tuple(sorted(params.items()))) for i, (sql, params) in enumerate(statements)
                         if 'pg_advisory_xact_lock' in sql]
                at = next(i for i, (sql, _p) in enumerate(statements) if sql.lstrip().startswith(write))
                before = {key for i, key in locks if i < at}
                self.assertTrue(before)
                self.assertLessEqual({key for i, key in locks if i > at}, before)
        rule_lock = next(i for i, (sql, _p) in enumerate(edited) if 'FROM n_dast_route' in sql and 'FOR UPDATE' in sql)
        self.assertLess(rule_lock, next(i for i, (sql, _p) in enumerate(edited) if 'pg_advisory_xact_lock' in sql))

    # -- undo -------------------------------------------------------------------------------------------------------

    def test_undo_returns_everything_and_disables_the_rule(self):
        from models.native import NativeDastRoute, NativeTest, NativeTestImport
        source_test = self._finding(USERS).test_id
        self._login('admin')
        self._create()
        move = self._move()
        twin = move.items[0].twin_test_id
        response = self.client.post(f'{self._base()}/moves/{move.id}/undo')
        self.assertEqual(response.status_code, 302)
        back = self._finding(USERS)
        self.assertEqual((back.test_id, back.dast_route_state, back.dast_route_id, back.dast_unrouted_reason),
                         (source_test, 'unrouted', None, 'no_matching_rule'))
        self.assertIsNone(self.db.session.get(NativeTest, twin))
        self.assertEqual(self.db.session.query(NativeTestImport).filter_by(test_id=twin).count(), 0)
        self.assertFalse(self.db.session.get(NativeDastRoute, move.route_id).enabled)
        self.assertIsNotNone(self._move().undone_at)
        self.assertEqual(len(self._audit('dast_route_move_undo')), 1)
        # A second undo is refused.
        self.client.post(f'{self._base()}/moves/{move.id}/undo')
        self.assertEqual(len(self._audit('dast_route_move_undo')), 1)

    def test_undo_is_refused_once_the_target_stream_was_scanned(self):
        self._login('admin')
        self._create()
        move = self._move()
        self._reimport(PAYLOAD)
        response = self.client.post(f'{self._base()}/moves/{move.id}/undo', follow_redirects=True)
        self.assertIn('has been scanned since the move', response.get_data(as_text=True))
        self.assertEqual(self._project_of(self._finding(USERS)), self.billing.id)
        self.assertIsNone(self._move().undone_at)

    def test_undo_is_refused_once_a_source_stream_was_scanned_again(self):
        """With the rule disabled after the move, the next scan of the stream the findings came from decides on their
        identities without them (here it opens a fresh copy). Returning them would put them beside that run, so undo
        is refused; before that scan it was open."""
        from models.native import NativeFinding
        from services import dast_route_move_service as moves
        self._login('admin')
        self._create()
        move = self._move()
        moved = self._finding(USERS).id
        self.assertIsNone(moves.undo_blocker(self.db.session, move))
        self.client.post(f'{self._base()}/rules/{move.route_id}/toggle')          # /api/users off; /api/billing on
        self._reimport(_zap(USERS, f'{HOST}/home'))                               # the gateway stream only
        response = self.client.post(f'{self._base()}/moves/{move.id}/undo', follow_redirects=True)
        self.assertIn('shop-gateway, where these findings came from, has been scanned since the move. The move can '
                      'no longer be undone.', response.get_data(as_text=True))
        self.db.session.expire_all()
        self.assertEqual(self._project_of(self.db.session.get(NativeFinding, moved)), self.billing.id)
        self.assertIsNone(self._move().undone_at)

    def test_undo_is_refused_once_a_finding_moved_again(self):
        self._login('admin')
        self._create()
        first = self._move()
        self._create('/api/users/1', target=self.gateway)
        self.assertEqual(self._project_of(self._finding(USERS)), self.gateway.id)
        response = self.client.post(f'{self._base()}/moves/{first.id}/undo', follow_redirects=True)
        self.assertIn('moved again since', response.get_data(as_text=True))

    def test_undo_is_refused_once_the_source_scan_is_deleted(self):
        from services import dast_route_move_service as moves
        from services.finding_deletion_service import delete_environments
        source_env = self._finding(USERS).test.environment_id
        self._login('admin')
        self._create()
        delete_environments(self.db.session, [source_env])
        self.db.session.commit()
        move = self._move()
        self.assertIn('was deleted', moves.undo_blocker(self.db.session, move))
        self.assertEqual(self._project_of(self._finding(USERS)), self.billing.id)

    def test_deleting_the_target_project_takes_its_moves(self):
        from models.native import NativeDastRouteMove, NativeDastRouteMoveItem
        from services.finding_deletion_service import delete_product
        self._login('admin')
        self._create()
        delete_product(self.db.session, self.billing.id)
        self.db.session.commit()
        self.assertEqual((self.db.session.query(NativeDastRouteMove).count(),
                          self.db.session.query(NativeDastRouteMoveItem).count()), (0, 0))

    # -- the form and its preview -----------------------------------------------------------------------------------

    def test_the_form_offers_the_move_with_its_count(self):
        self._login('pmaint')
        html = self.client.get(f'{self._base()}/rules/new?host=app.example.com&prefix=/api&target={self.billing.id}'
                               ).get_data(as_text=True)
        self.assertIn('Move the 2 findings this rule covers now', html)
        self.assertIn('Create rule and move 2 findings', html)
        self.assertIn('Not moved: findings under longer rules (/api/billing).', html)
        self.assertIn('Unrouted: no matching rule', html)

    def test_the_preview_endpoint(self):
        self._login('pmaint')
        body = self.client.get(f'{self._base()}/preview?host=App.Example.com&path_prefix=/api/users/'
                               f'&target_project_id={self.billing.id}').get_json()
        self.assertEqual((body['ok'], body['count'], body['movable']), (True, 1, True))
        self.assertIn('shop-gateway', body['html'])
        bad = self.client.get(f'{self._base()}/preview?host=a b&target_project_id={self.billing.id}').get_json()
        self.assertFalse(bad['ok'])
        self.assertIn('Enter a host name', bad['html'])
        self._login('pdev')
        self.assertEqual(self.client.get(f'{self._base()}/preview?host=app.example.com').status_code, 403)

    def test_the_edit_page_lists_the_rule_s_moves_with_undo(self):
        self._login('admin')
        self._create()
        move = self._move()
        html = self.client.get(f'{self._base()}/rules/{move.route_id}').get_data(as_text=True)
        self.assertIn(f'/moves/{move.id}/undo', html)
        self.assertIn('1 finding to shop-billing', html)

    # -- the findings filter ----------------------------------------------------------------------------------------

    def test_dast_prefix_lists_exactly_the_row(self):
        from routes.dashboard import read_finding_filters
        from services.findings_service import FindingsService
        from werkzeug.datastructures import MultiDict
        overview = self._overview()
        api = next(r for r in overview['hosts'][0]['rows'] if r['path'] == '/api')
        with self.app.test_request_context():
            filters = read_finding_filters(MultiDict({'dast_route': 'unrouted', 'dast_prefix': 'APP.example.com:443/api/',
                                                      'product_type_id': str(self.shop.id)}), self.users['admin'])
        self.assertEqual(filters['dast_prefix'], 'app.example.com/api')
        found = FindingsService(self.db.session).get_all_findings(limit=None, **filters)
        self.assertEqual(sorted(f['id'] for f in found),
                         sorted([self._finding(f'{HOST}/api/billingx').id, self._finding(USERS).id]))
        self.assertEqual(len(found), api['count'])

    def test_the_findings_page_shows_the_chip_and_refuses_a_garbled_prefix(self):
        self._login('admin')
        html = self.client.get(f'/findings?dast_route=unrouted&dast_prefix=app.example.com/api/users'
                               f'&product_type_id={self.shop.id}').get_data(as_text=True)
        self.assertIn('DAST path: app.example.com/api/users', html)
        self.assertIn('Issue at https://app.example.com/api/users/1', html)
        self.assertNotIn('Issue at https://app.example.com/home', html)
        self.assertEqual(self.client.get('/findings?dast_prefix=https://app.example.com/api').status_code, 400)


if __name__ == '__main__':
    unittest.main()
