"""DAST-07: move a whole scan to another Project of the same Product, without a rule (internal plan DAST-REVIEW-1).

- The preview and the move are one set (`plan_scan_move`): every finding of every test of the scan's stream, open or
  closed, whatever the scanner.
- The rows move into twin tests carrying the source run's position; ids, notes and decisions stay; a timeline note and
  an audit row; the move is `kind` 'scan' with no rule.
- Same Product only, enforced by the service even when another Product's Project is posted.
- The right is the two Projects' (maintainer, owner, admin, sec_admin on both), not the Product's rules right.
- Undo returns everything, until either side is scanned again; the rule page's undo does not reach a scan move.
- Migration 264 can run again.
"""
import io
import os
import sys
import unittest
from datetime import date
from sqlalchemy import text

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests.test_dast_02_routing_page import PAYLOAD, RoutingPageSetup


class ScanMoveTest(RoutingPageSetup, unittest.TestCase):

    def setUp(self):
        super().setUp()
        from models.native import NativeProduct, NativeProject
        self.other_product = NativeProduct(name='elsewhere')
        self.db.session.add(self.other_product)
        self.db.session.flush()
        self.stranger = NativeProject(name='elsewhere-api', prod_type_id=self.other_product.id)
        self.db.session.add(self.stranger)
        self.db.session.commit()

    # -- helpers -------------------------------------------------------------------------------------------------

    def _scan(self, project=None):
        """The scan's (latest) test in `project` (the gateway by default)."""
        from models.native import NativeEnvironment, NativeTest
        self.db.session.expire_all()
        return (self.db.session.query(NativeTest).join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)
                .filter(NativeEnvironment.product_id == (project or self.gateway).id)
                .order_by(NativeTest.id.desc()).first())

    def _findings_of(self, project):
        from models.native import NativeEnvironment, NativeFinding, NativeTest
        self.db.session.expire_all()
        return (self.db.session.query(NativeFinding.id)
                .join(NativeTest, NativeFinding.test_id == NativeTest.id)
                .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)
                .filter(NativeEnvironment.product_id == project.id).order_by(NativeFinding.id).all())

    def _url(self, test=None, project=None):
        project = project or self.gateway
        return f'/project/{project.id}/scans/{(test or self._scan(project)).id}/move'

    def _move_scan(self, target=None, **extra):
        data = {'target_project_id': (target or self.billing).id}
        data.update(extra)
        return self.client.post(self._url(), data=data)

    def _last_move(self):
        from models.native import NativeDastRouteMove
        self.db.session.expire_all()
        return self.db.session.query(NativeDastRouteMove).order_by(NativeDastRouteMove.id.desc()).first()

    def _audit(self, action):
        from models.dashboard import AuditLog
        return self.db.session.query(AuditLog).filter_by(action=action).all()

    def _reimport(self, build='2'):
        from services.import_service import ImportService
        return ImportService(self.db.session).reimport_scan(
            product_name='shop-gateway', project_name='dast', environment_name='dast', scan_type='ZAP Scan',
            file_obj=io.BytesIO(PAYLOAD), filename='zap.xml', branch_tag='main', service='web',
            commit_hash=build * 40, build_id=build, scan_date=date.today())

    def _grant(self, uid, project, level):
        from models.native import NativeProjectMember
        self.db.session.add(NativeProjectMember(product_id=project.id, user_id=uid, access_level=level))
        self.db.session.commit()

    # -- preview and move are one set --------------------------------------------------------------------------

    def test_the_preview_counts_what_the_move_moves(self):
        from services import dast_route_move_service as moves
        before = [fid for (fid,) in self._findings_of(self.gateway)]
        self.assertGreater(len(before), 1)
        plan = moves.plan_scan_move(self.db.session, self._scan(), self.billing.id)
        self.assertEqual(sorted(c.finding_id for c in plan.candidates), before)
        self.assertEqual((plan.count, plan.collisions, plan.test_count, plan.target_excluded, plan.kind),
                         (len(before), 0, 1, False, 'scan'))
        self.assertEqual(plan.hosts, ['app.example.com'])
        self._login('admin')
        page = self.client.get(self._url() + f'?target_project_id={self.billing.id}')
        self.assertEqual(page.status_code, 200)
        body = page.get_data(as_text=True)
        self.assertIn('data-scan-move-counts', body)
        self.assertIn(f'<b class="m">{len(before)}</b>', body)
        self.assertIn('data-scan-move-next-upload', body)
        self.assertIn('data-scan-move-rule-link', body)      # a DAST scan: the link to the rule form, host prefilled
        self.assertIn('host=app.example.com', body)
        self._move_scan()
        self.assertEqual([item.finding_id for item in self._last_move().items], [c.finding_id for c in plan.candidates])

    def test_a_scan_moves_with_its_history_in_twins_of_its_runs(self):
        from models.native import NativeFinding, NativeNote, NativeTest, NativeTestImport
        source = self._scan()
        source_id = source.id
        ids = [fid for (fid,) in self._findings_of(self.gateway)]
        decided = self.db.session.get(NativeFinding, ids[0])
        decided.risk_accepted = True
        decided.sla_expiration_date = date.today()
        closed = self.db.session.get(NativeFinding, ids[1])
        closed.active = False
        self.db.session.add(NativeNote(finding_id=ids[0], entry='accepted by the owner'))
        self.db.session.commit()
        marks = {f.id: (f.dast_route_state, f.dast_route_id) for f in
                 self.db.session.query(NativeFinding).filter(NativeFinding.id.in_(ids))}
        self._login('pmaint')
        response = self._move_scan()
        self.assertEqual(response.status_code, 302)
        self.assertIn(f'/product/{self.shop.id}/scan-moves', response.headers['Location'])
        self.db.session.expire_all()
        self.assertTrue(set(ids) <= {fid for (fid,) in self._findings_of(self.billing)})
        self.assertEqual(self._findings_of(self.gateway), [])
        moved = {f.id: f for f in self.db.session.query(NativeFinding).filter(NativeFinding.id.in_(ids))}
        self.assertTrue(moved[ids[0]].risk_accepted)
        self.assertFalse(moved[ids[1]].active)                     # the closed ones go too
        self.assertEqual(moved[ids[0]].sla_expiration_date, date.today())
        self.assertEqual({fid: (f.dast_route_state, f.dast_route_id) for fid, f in moved.items()}, marks)
        twin = moved[ids[0]].test
        self.assertNotEqual(twin.id, source_id)
        self.assertEqual(twin.environment.product_id, self.billing.id)
        source = self.db.session.get(NativeTest, source_id)
        self.assertEqual(twin.environment.name, source.environment.name)
        for column in ('scan_tool_id', 'title', 'service', 'branch_tag', 'scan_date', 'build_id', 'commit_hash',
                       'created'):
            self.assertEqual(getattr(twin, column), getattr(source, column), column)
        (twin_import,) = self.db.session.query(NativeTestImport).filter_by(test_id=twin.id).all()
        (source_import,) = self.db.session.query(NativeTestImport).filter_by(test_id=source_id).all()
        self.assertEqual((twin_import.created, twin_import.parent_import_id), (source_import.created, source_import.id))
        self.assertEqual(twin_import.routing, {'dast_route_move': self._last_move().id})
        move = self._last_move()
        self.assertEqual((move.kind, move.route_id, move.finding_count, move.target_project_id),
                         ('scan', None, len(ids), self.billing.id))
        self.assertTrue(move.rule_label.startswith('scan moved by hand'))
        notes = [n.entry for n in self.db.session.query(NativeNote).filter_by(finding_id=ids[0]).order_by(NativeNote.id)]
        self.assertEqual(notes[0], 'accepted by the owner')
        self.assertIn('Moved from shop-gateway', notes[1])
        self.assertIn('by hand', notes[1])
        (audit,) = self._audit('dast_scan_move')
        self.assertEqual(audit.user_email, 'pmaint@example.com')
        self.assertIn('"kind": "scan"', audit.detail)
        self.assertEqual(self._audit('dast_route_move'), [])
        # The billing scan that was already there stayed.
        self.assertEqual(len(self._findings_of(self.billing)), len(ids) + 1)

    def test_a_scan_of_any_scanner_moves_not_only_dast(self):
        from models.native import NativeEnvironment, NativeFinding, NativeScanTool, NativeTest
        tool = NativeScanTool(name='Trivy Scan')
        env = NativeEnvironment(name='ci', product_id=self.gateway.id)
        self.db.session.add_all([tool, env])
        self.db.session.flush()
        test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, title='Trivy Scan', scan_date=date.today())
        self.db.session.add(test)
        self.db.session.flush()
        finding = NativeFinding(test_id=test.id, title='openssl CVE', severity='High', active=True, hash_code='h1',
                                file_path='Dockerfile')
        self.db.session.add(finding)
        self.db.session.commit()
        self._login('admin')
        page = self.client.get(self._url(test) + f'?target_project_id={self.billing.id}')
        self.assertNotIn('data-scan-move-rule-link', page.get_data(as_text=True))
        response = self.client.post(self._url(test), data={'target_project_id': self.billing.id})
        self.assertEqual(response.status_code, 302)
        self.db.session.expire_all()
        moved = self.db.session.get(NativeFinding, finding.id)
        self.assertEqual((moved.test.environment.product_id, moved.test.environment.name), (self.billing.id, 'ci'))

    def test_a_chosen_environment_takes_the_scan(self):
        from models.native import NativeEnvironment
        chosen = NativeEnvironment(name='nightly', product_id=self.billing.id)
        self.db.session.add(chosen)
        self.db.session.commit()
        self._login('admin')
        self.assertEqual(self._move_scan(environment_id=chosen.id).status_code, 302)
        move = self._last_move()
        from models.native import NativeFinding
        finding = self.db.session.get(NativeFinding, move.items[0].finding_id)
        self.assertEqual(finding.test.environment_id, chosen.id)

    # -- same Product only -------------------------------------------------------------------------------------

    def test_another_products_project_is_refused_on_the_server_even_when_posted(self):
        from services import dast_route_move_service as moves
        ids = self._findings_of(self.gateway)
        with self.assertRaises(moves.DastRouteError):
            moves.execute_scan_move(self.db.session, self._scan().id, self.stranger.id)
        self.db.session.rollback()
        self._login('admin')       # an admin may manage both; the Product rule still refuses
        response = self._move_scan(target=self.stranger)
        # SELECTOR-STD-01: another Product's Project is outside the set the page drew, so it is a 403 before anything is read
        self.assertEqual(response.status_code, 403)
        self.assertEqual(self._findings_of(self.gateway), ids)
        self.assertIsNone(self._last_move())
        page = self.client.get(self._url() + f'?target_project_id={self.stranger.id}')
        body = page.get_data(as_text=True)
        self.assertNotIn('data-scan-move-counts', body)
        self.assertNotIn(f'<option value="{self.stranger.id}"', body)     # not offered

    def test_a_project_in_no_product_has_nowhere_to_move(self):
        from models.native import NativeProject
        from services import dast_route_move_service as moves
        loose = NativeProject(name='loose')
        self.db.session.add(loose)
        self.db.session.flush()
        self.assertEqual(moves.scan_move_targets(self.db.session, loose), [])
        with self.assertRaises(moves.DastRouteError):
            moves.check_scan_move_target(loose, self.billing)
        with self.assertRaises(moves.DastRouteError):
            moves.check_scan_move_target(self.gateway, self.gateway)

    # -- the pickers (SELECTOR-STD-01) ----------------------------------------------------------------------------

    def _environment(self, project, name='nightly'):
        from models.native import NativeEnvironment
        env = NativeEnvironment(name=name, product_id=project.id)
        self.db.session.add(env)
        self.db.session.commit()
        return env

    def test_both_choices_are_scope_selects_over_the_pages_own_rows(self):
        chosen = self._environment(self.billing)
        self._login('admin')
        body = self.client.get(self._url() + f'?target_project_id={self.billing.id}&environment_id={chosen.id}'
                               ).get_data(as_text=True)
        self.assertEqual(body.count('data-scope-select'), 2)
        self.assertIn('name="target_project_id"', body)
        self.assertIn('name="environment_id"', body)
        self.assertIn(f'<option value="{self.billing.id}"', body)
        self.assertIn(f'<option value="{chosen.id}" data-project="{self.billing.id}" selected', body)
        self.assertNotIn(f'<option value="{self.gateway.id}"', body)       # the Project the scan is in is not a target
        self.assertIn('Same name as now (dast); created if it is missing', body)
        self.assertIn('data-optional="1"', body)                            # the Environment is an optional choice

    def test_a_posted_project_outside_the_set_is_refused_before_anything_is_written(self):
        ids = self._findings_of(self.gateway)
        self._login('admin')
        self.assertEqual(self._move_scan(target=self.gateway).status_code, 403)       # the Project the scan is in
        self.assertEqual(self.client.post(self._url(), data={'target_project_id': '987654'}).status_code, 404)
        self.assertEqual(self.client.post(self._url(), data={'target_project_id': 'abc'}).status_code, 404)
        self.assertEqual(self.client.post(self._url(), data={'target_project_id': '99999999999'}).status_code, 404)
        self._login('projmaint')            # maintainer of the gateway only: the billing Project is outside its set
        self.assertEqual(self._move_scan().status_code, 403)
        self.assertEqual(self._findings_of(self.gateway), ids)
        self.assertIsNone(self._last_move())

    def test_an_empty_project_is_the_pages_own_refusal_not_an_error(self):
        self._login('admin')
        response = self.client.post(self._url(), data={'target_project_id': ''})
        self.assertEqual(response.status_code, 302)
        self.assertIsNone(self._last_move())
        with self.client.session_transaction() as sess:
            flashed = [message for _category, message in sess.get('_flashes', [])]
        self.assertTrue(any('Choose the Project to move the scan to' in message for message in flashed), flashed)

    def test_a_posted_environment_outside_the_targets_is_refused_before_anything_is_written(self):
        ids = self._findings_of(self.gateway)
        foreign = self._environment(self.gateway, 'gateway-only')
        stranger_env = self._environment(self.stranger, 'elsewhere-env')
        self._login('admin')
        for env_id in (foreign.id, stranger_env.id):
            self.assertEqual(self._move_scan(environment_id=env_id).status_code, 403, env_id)
        self.assertEqual(self._move_scan(environment_id=987654).status_code, 404)
        self.assertEqual(self._move_scan(environment_id='abc').status_code, 404)
        self.assertEqual(self._findings_of(self.gateway), ids)
        self.assertIsNone(self._last_move())
        # an empty Environment is "same name as now": the move goes through
        self.assertEqual(self._move_scan(environment_id='').status_code, 302)
        self.assertIsNotNone(self._last_move())

    # -- the right is both Projects' -----------------------------------------------------------------------------

    def test_permission_is_needed_on_both_projects(self):
        ids = self._findings_of(self.gateway)
        self._login('projmaint')           # maintainer of the gateway only
        self.assertEqual(self.client.get(self._url()).status_code, 200)
        self.assertEqual(self._move_scan().status_code, 403)       # not of the target
        page = self.client.get(self._url()).get_data(as_text=True)
        self.assertNotIn('shop-billing', page)                     # a Project it may not manage is not offered
        self.assertEqual(self._findings_of(self.gateway), ids)
        self._grant('projmaint', self.billing, 'developer')
        self.assertEqual(self._move_scan().status_code, 403)       # developer is not enough
        self._grant('billdev', self.gateway, 'developer')
        self._login('billdev')             # developer on both
        self.assertEqual(self.client.get(self._url()).status_code, 403)
        self._login('pdev')
        self.assertEqual(self.client.get(self._url()).status_code, 403)
        self._login('outsider')
        self.assertEqual(self._move_scan().status_code, 403)
        self.assertEqual(self._findings_of(self.gateway), ids)
        self.assertIsNone(self._last_move())

    def test_maintainer_on_both_roles_and_admins_may_move(self):
        self._grant('projmaint', self.billing, 'maintainer')
        for uid in ('projmaint', 'powner', 'sec'):
            from models.native import NativeDastRouteMove
            self._login(uid)
            self.assertEqual(self._move_scan().status_code, 302, uid)
            move = self._last_move()
            self.assertEqual(move.kind, 'scan', uid)
            self.assertIsNotNone(move.created_by, uid)
            self.client.post(f'/product/{self.shop.id}/scan-moves/{move.id}/undo')
            self.db.session.expire_all()
            self.assertIsNotNone(self.db.session.get(NativeDastRouteMove, move.id).undone_at, uid)

    # -- twin handling ---------------------------------------------------------------------------------------------

    def test_a_finding_already_open_in_the_target_is_counted_and_both_move_in(self):
        from models.native import NativeFinding
        from services import dast_route_move_service as moves
        ids = [fid for (fid,) in self._findings_of(self.gateway)]
        theirs = self.db.session.get(NativeFinding, ids[0])
        invoice = (self.db.session.query(NativeFinding).filter(NativeFinding.file_path.like('%/api/billing/invoices'))
                   .one())
        invoice.hash_code = theirs.hash_code           # the same identity open in the target's stream
        self.db.session.commit()
        plan = moves.plan_scan_move(self.db.session, self._scan(), self.billing.id)
        self.assertEqual(plan.collisions, 1)
        self._login('admin')
        page = self.client.get(self._url() + f'?target_project_id={self.billing.id}').get_data(as_text=True)
        self.assertIn('data-scan-move-collisions', page)
        self._move_scan()
        self.assertEqual(self._last_move().collisions, 1)
        self.db.session.expire_all()
        both = self.db.session.query(NativeFinding).filter_by(hash_code=theirs.hash_code).all()
        self.assertEqual(len(both), 2)
        self.assertEqual({f.test.environment.product_id for f in both}, {self.billing.id})
        self.assertEqual(len({f.test_id for f in both}), 2)

    # -- undo ---------------------------------------------------------------------------------------------------------

    def test_undo_returns_everything_and_removes_the_twins(self):
        from models.native import NativeFinding, NativeNote, NativeTest
        source_id = self._scan().id
        ids = [fid for (fid,) in self._findings_of(self.gateway)]
        self._login('admin')
        self._move_scan()
        move = self._last_move()
        twins = {item.twin_test_id for item in move.items}
        response = self.client.post(f'/product/{self.shop.id}/scan-moves/{move.id}/undo')
        self.assertEqual(response.status_code, 302)
        self.db.session.expire_all()
        self.assertEqual([fid for (fid,) in self._findings_of(self.gateway)], ids)
        self.assertEqual(self.db.session.query(NativeTest).filter(NativeTest.id.in_(twins)).count(), 0)
        self.assertEqual(self.db.session.get(NativeFinding, ids[0]).test_id, source_id)
        self.assertIsNotNone(self._last_move().undone_at)
        self.assertEqual(len(self._audit('dast_scan_move_undo')), 1)
        notes = [n.entry for n in self.db.session.query(NativeNote).filter_by(finding_id=ids[0])]
        self.assertTrue(any('was undone' in entry for entry in notes))
        page = self.client.get(f'/product/{self.shop.id}/scan-moves')
        self.assertEqual(page.status_code, 200)
        self.assertIn('data-scan-move-row', page.get_data(as_text=True))

    def test_undo_is_refused_once_the_source_stream_is_scanned_again(self):
        from services import dast_route_move_service as moves
        ids = [fid for (fid,) in self._findings_of(self.gateway)]
        self._login('admin')
        self._move_scan()
        move = self._last_move()
        self.assertIsNone(moves.undo_blocker(self.db.session, move))
        self._reimport()
        self.db.session.expire_all()
        self.assertIn('has been scanned since the move', moves.undo_blocker(self.db.session, self._last_move()))
        self.client.post(f'/product/{self.shop.id}/scan-moves/{move.id}/undo')
        self.db.session.expire_all()
        self.assertIsNone(self._last_move().undone_at)
        # Nothing went back: the moved findings are still in billing (the gateway holds the new upload's copies).
        self.assertTrue(set(ids) <= {fid for (fid,) in self._findings_of(self.billing)})

    def test_the_rule_pages_undo_does_not_reach_a_scan_move_and_the_reverse(self):
        from services import dast_route_move_service as moves
        self._login('admin')
        self._move_scan()
        move = self._last_move()
        with self.assertRaises(moves.DastRouteError):
            moves.undo_move(self.db.session, self.shop.id, move.id)       # a rule's undo: kind 'rule' by default
        self.db.session.rollback()
        self.client.post(f'/product/{self.shop.id}/dast-routing/moves/{move.id}/undo')
        self.db.session.expire_all()
        self.assertIsNone(self._last_move().undone_at)
        self.assertEqual(self.client.post(f'/product/{self.other_product.id}/scan-moves/{move.id}/undo').status_code, 404)

    def test_undo_needs_the_right_on_every_project_the_move_touched(self):
        self._login('admin')
        self._move_scan()
        move = self._last_move()
        self._grant('projmaint', self.billing, 'developer')
        self._login('projmaint')
        self.assertEqual(self.client.post(f'/product/{self.shop.id}/scan-moves/{move.id}/undo').status_code, 403)
        page = self.client.get(f'/product/{self.shop.id}/scan-moves').get_data(as_text=True)
        self.assertNotIn('data-scan-move-row', page)               # not listed to a person who may not manage both

    def test_a_rule_move_still_works_through_the_shared_writer(self):
        """DAST-02's path runs through the same `_apply_move`: kind 'rule', its rule, its audit action."""
        from models.native import NativeDastRouteMove
        self._login('pmaint')
        response = self.client.post(f'/product/{self.shop.id}/dast-routing/rules', data={
            'host': 'app.example.com', 'path_prefix': '/api/users', 'target_project_id': self.billing.id, 'enabled': 'on',
            'move': 'on'})
        self.assertEqual(response.status_code, 302)
        self.db.session.expire_all()
        move = self.db.session.query(NativeDastRouteMove).order_by(NativeDastRouteMove.id.desc()).first()
        self.assertEqual((move.kind, move.route_id is not None), ('rule', True))
        self.assertEqual(len(self._audit('dast_route_move')), 1)
        self.assertEqual(self._audit('dast_scan_move'), [])

    # -- migration 264 -------------------------------------------------------------------------------------------

    def test_migration_264_runs_twice_and_leaves_old_rows_as_rule_moves(self):
        from services.migration_service import _migrate_264_dast_route_move_kind as migrate
        with self.db.engine.begin() as conn:
            conn.execute(text(
                "INSERT INTO n_dast_route_move (product_id, rule_label, target_project_id, finding_count, collisions, "
                "created_at) VALUES (:p, 'app.example.com/', :t, 1, 0, now())"), {'p': self.shop.id, 't': self.billing.id})
        self.assertFalse(migrate(self.app))                     # the schema build already has it: nothing to do
        with self.db.engine.begin() as conn:
            conn.execute(text('ALTER TABLE n_dast_route_move DROP COLUMN kind'))
        self.assertTrue(migrate(self.app))                      # added
        self.assertFalse(migrate(self.app))                     # a second run changes nothing
        with self.db.engine.connect() as conn:
            kinds = [row[0] for row in conn.execute(text('SELECT kind FROM n_dast_route_move'))]
            column = conn.execute(text(
                "SELECT is_nullable, column_default FROM information_schema.columns "
                "WHERE table_name = 'n_dast_route_move' AND column_name = 'kind' AND table_schema = current_schema()")
            ).one()
        self.assertEqual(kinds, ['rule'])
        self.assertEqual(column[0], 'NO')
        self.assertIn("'rule'", column[1])
        import inspect
        from services import migration_service
        self.assertEqual(inspect.getsource(migration_service).count("('264_dast_route_move_kind',"), 1)


if __name__ == '__main__':
    unittest.main()
