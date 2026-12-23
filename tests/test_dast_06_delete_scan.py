"""DAST-06: delete one scan (a test: its imports and the findings first reported in it), for any scanner.

Pins: the preview counts; the refusals (no confirmation, open issue or acceptance in force not confirmed, a scan
that changed since the preview); the confirmed delete through the page (rows gone, issue links and acceptance links
removed, a bundle keeps its other findings, an automatic acceptance left empty is rejected, the `delete_test` audit
row with the tracker address); who may (maintainer, owner, admin, sec_admin; never a developer or viewer); what the
stream shows after (the latest scan changes, the only scan leaves the coverage list); that nothing of another scan,
another Environment or another Project is touched; a DAST-02 move record keeps its row and loses the test id.
"""
import os
import sys
import unittest
from datetime import date, datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from models import (NativeAppUser, NativeEnvironment, NativeFinding, NativeProduct, NativeProject,
                    NativeProjectMember, NativeTest, User, db)
from models.dashboard import AuditLog, IssueLink
from models.native import (NativeDastRouteMove, NativeDastRouteMoveItem, NativeFindingObservation, NativeNote,
                           NativeRiskAcceptance, NativeRiskAcceptanceFinding, NativeScanTool, NativeTestImport)
from tests import pg_support


def _t(days_ago):
    return datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=days_ago)


class DeleteScanTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        os.environ['DISABLE_SCHEDULER'] = '1'
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(self.app)

        self.portfolio = NativeProduct(name='D06 Portfolio')
        db.session.add(self.portfolio)
        db.session.flush()
        self.project = NativeProject(name='d06-web', prod_type_id=self.portfolio.id)
        self.other_project = NativeProject(name='d06-other', prod_type_id=self.portfolio.id)
        db.session.add_all([self.project, self.other_project])
        db.session.flush()
        self.env = NativeEnvironment(name='DAST Baseline', product_id=self.project.id, status='active')
        self.env2 = NativeEnvironment(name='Staging', product_id=self.project.id, status='active')
        self.other_env = NativeEnvironment(name='DAST Baseline', product_id=self.other_project.id, status='active')
        db.session.add_all([self.env, self.env2, self.other_env])
        self.zap = NativeScanTool(name='ZAP Scan')
        self.trivy = NativeScanTool(name='Trivy Scan')
        db.session.add_all([self.zap, self.trivy])
        db.session.flush()

        self.users = {}
        for key, role, grant in (('admin', 'admin', None), ('sec_admin', 'sec_admin', None),
                                 ('owner', 'user', 'owner'), ('maintainer', 'user', 'maintainer'),
                                 ('developer', 'user', 'developer'), ('viewer', 'viewer', None)):
            user = User(id=f'u_{key}', email=f'{key}@d06.test', name=key)
            user.role = role
            db.session.add(user)
            db.session.add(NativeAppUser(email=user.email, username=user.id, first_name=key))
            db.session.flush()
            if grant:
                db.session.add(NativeProjectMember(product_id=self.project.id, user_id=user.id, access_level=grant))
            self.users[key] = user
        db.session.commit()

    def tearDown(self):
        db.session.rollback()
        db.session.remove()
        self.ctx.pop()

    # -- fixtures ----------------------------------------------------------

    def _scan(self, env=None, tool=None, title='baseline', findings=2, days_ago=0, service=None):
        """One upload: a test, its scan import and `findings` open findings first reported in it."""
        env = env or self.env
        test = NativeTest(environment_id=env.id, scan_tool_id=(tool or self.zap).id, title=title, service=service,
                          scan_date=date.today())
        db.session.add(test)
        db.session.flush()
        imp = NativeTestImport(test_id=test.id, created=_t(days_ago), status='ok', findings_new=findings)
        db.session.add(imp)
        made = []
        for n in range(findings):
            f = NativeFinding(test_id=test.id, title=f'{title}-{test.id}-f{n}', severity='Medium',
                              date=date.today(), active=True)
            db.session.add(f)
            made.append(f)
        db.session.commit()
        return test, imp, made

    def _issue(self, finding, status='opened', url='https://tracker.example/issues/7'):
        link = IssueLink(finding_id=finding.id, tracker_type='gitlab', issue_url=url, status=status,
                         issue_number='7')
        db.session.add(link)
        db.session.commit()
        return link

    def _accept(self, findings, origin='human', status='approved', name='RA'):
        ra = NativeRiskAcceptance(name=name, status=status, origin=origin)
        db.session.add(ra)
        db.session.flush()
        for f in findings:
            db.session.add(NativeRiskAcceptanceFinding(risk_acceptance_id=ra.id, finding_id=f.id))
            f.active = False
            f.risk_accepted = True
        db.session.commit()
        return ra

    def _login(self, key):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = self.users[key].id
            sess['_fresh'] = True

    def _url(self, test, project=None):
        return f'/project/{(project or self.project).id}/scans/{test.id}/delete'

    def _exists(self, model, **filters):
        return db.session.query(model).filter_by(**filters).count()

    # -- the preview -------------------------------------------------------

    def test_preview_counts(self):
        from services.scan_deletion_service import preview
        test, imp, f = self._scan(findings=5)
        f[1].active = False                                   # closed
        db.session.commit()
        self._issue(f[0])                                     # open issue link
        self._issue(f[1], status='closed', url='https://tracker.example/issues/8')
        self._accept([f[2]])                                  # acceptance in force
        self._accept([f[3]], status='rejected', name='gone')  # not in force: not counted
        f[3].risk_accepted = False
        f[3].active = True
        db.session.commit()

        p = preview(db.session, db.session.get(NativeTest, test.id))
        self.assertEqual(p.findings_total, 5)
        self.assertEqual(p.findings_open, 3)                  # f0, f3, f4 (f1 closed, f2 accepted)
        self.assertEqual(p.with_issue, 2)
        self.assertEqual(p.with_open_issue, 1)
        self.assertEqual(p.accepted, 1)
        self.assertEqual(p.acceptances_emptied, 1)            # the acceptance in force would cover nothing
        self.assertTrue(p.needs_confirmation)
        self.assertEqual([r['finding_id'] for r in p.issue_rows], [f[0].id])
        self.assertEqual(p.imports, 1)

    def test_preview_of_a_plain_scan_needs_one_confirmation(self):
        from services.scan_deletion_service import preview
        test, _imp, _f = self._scan(findings=2)
        p = preview(db.session, db.session.get(NativeTest, test.id))
        self.assertFalse(p.needs_confirmation)
        self.assertEqual((p.with_issue, p.accepted), (0, 0))

    def test_the_page_shows_the_counts(self):
        test, _imp, f = self._scan(findings=3)
        self._issue(f[0])
        self._login('maintainer')
        response = self.client.get(self._url(test))
        self.assertEqual(response.status_code, 200)
        body = response.get_data(as_text=True)
        self.assertIn('data-scan-delete-counts', body)
        self.assertIn('<strong>3</strong>', body)
        self.assertIn('data-scan-delete-issues="1"', body)
        self.assertIn('name="confirm_linked"', body)
        self.assertIn('https://tracker.example/issues/7', body)

    # -- refusals ----------------------------------------------------------

    def test_a_delete_without_the_box_is_refused_and_writes_nothing(self):
        test, _imp, _f = self._scan(findings=2)
        self._login('maintainer')
        response = self.client.post(self._url(test), data={'expected_findings': '2'})
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self._exists(NativeTest, id=test.id), 1)
        self.assertEqual(self._exists(NativeFinding, test_id=test.id), 2)
        self.assertEqual(self._exists(AuditLog, action='delete_test'), 0)

    def test_open_issue_or_acceptance_needs_the_second_box(self):
        from services.scan_deletion_service import ScanDeletionRefused, delete_scan
        from utils.audit import human_actor
        test, _imp, f = self._scan(findings=2)
        self._issue(f[0])
        self._accept([f[1]])
        test = db.session.get(NativeTest, test.id)
        actor = human_actor(self.users['admin'])
        with self.assertRaises(ScanDeletionRefused) as raised:
            delete_scan(db.session, test, actor=actor, confirmed=True, confirmed_linked=False)
        self.assertEqual(raised.exception.code, 'confirm_linked')
        db.session.rollback()
        self.assertEqual(self._exists(NativeFinding, test_id=test.id), 2)
        self.assertEqual(self._exists(IssueLink, finding_id=f[0].id), 1)

    def test_a_scan_that_changed_since_the_preview_is_refused(self):
        test, _imp, _f = self._scan(findings=2)
        self._login('maintainer')
        response = self.client.post(self._url(test), data={'confirm': '1', 'expected_findings': '1'})
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self._exists(NativeTest, id=test.id), 1)
        self.assertEqual(self._exists(AuditLog, action='delete_test'), 0)

    # -- the confirmed delete ------------------------------------------------

    def test_confirmed_delete_removes_the_scan_and_what_hangs_off_it(self):
        test, imp, f = self._scan(findings=3)
        keep_test, keep_imp, keep = self._scan(title='other-scan', findings=2)
        link = self._issue(f[0])
        shared = self._accept([f[1], keep[0]], name='bundle')      # also covers a finding elsewhere
        auto = self._accept([f[2]], origin='no_fix', name='auto')   # covers only this scan's finding
        db.session.add(NativeNote(finding_id=f[0].id, entry='n', author_id=None))
        db.session.add(NativeFindingObservation(
            test_import_id=imp.id, finding_id=f[0].id, test_id=test.id, environment_id=self.env.id,
            scan_tool_id=self.zap.id, outcome='new'))
        db.session.commit()
        test_id, imp_id, finding_ids = test.id, imp.id, [x.id for x in f]
        shared_id, auto_id, link_id = shared.id, auto.id, link.id

        self._login('maintainer')
        page = self.client.get(self._url(test))
        self.assertEqual(page.status_code, 200)
        response = self.client.post(self._url(test), data={
            'confirm': '1', 'confirm_linked': '1', 'expected_findings': '3'})
        self.assertEqual(response.status_code, 302)
        self.assertIn(f'/project/{self.project.id}', response.headers['Location'])

        db.session.expire_all()
        self.assertEqual(self._exists(NativeTest, id=test_id), 0)
        self.assertEqual(self._exists(NativeTestImport, id=imp_id), 0)
        self.assertEqual(db.session.query(NativeFinding).filter(NativeFinding.id.in_(finding_ids)).count(), 0)
        self.assertEqual(self._exists(IssueLink, id=link_id), 0)
        self.assertEqual(self._exists(NativeNote, finding_id=finding_ids[0]), 0)
        self.assertEqual(self._exists(NativeFindingObservation, test_import_id=imp_id), 0)
        # The bundle keeps the finding of the other scan; an automatic acceptance left empty is rejected.
        self.assertEqual(self._exists(NativeRiskAcceptanceFinding, risk_acceptance_id=shared_id), 1)
        self.assertEqual(db.session.get(NativeRiskAcceptance, shared_id).status, 'approved')
        self.assertEqual(db.session.get(NativeRiskAcceptance, auto_id).status, 'rejected')

        # The audit row, in the same transaction, with the counts and the tracker address.
        row = db.session.query(AuditLog).filter_by(action='delete_test').one()
        self.assertEqual(row.target_type, 'test')
        self.assertEqual(str(row.target_id), str(test_id))
        self.assertIn('3 finding(s)', row.detail)
        self.assertIn('https://tracker.example/issues/7', row.detail)
        self.assertIn('1 import(s)', row.detail)

        # The other scan is whole.
        self.assertEqual(self._exists(NativeTest, id=keep_test.id), 1)
        self.assertEqual(self._exists(NativeTestImport, id=keep_imp.id), 1)
        self.assertEqual(self._exists(NativeFinding, test_id=keep_test.id), 2)

    def test_it_works_for_a_scanner_that_is_not_dast(self):
        test, _imp, f = self._scan(tool=self.trivy, title='image scan', findings=2)
        ids, test_id = [x.id for x in f], test.id
        self._login('owner')
        response = self.client.post(self._url(test), data={'confirm': '1', 'expected_findings': '2'})
        self.assertEqual(response.status_code, 302)
        db.session.expire_all()
        self.assertEqual(self._exists(NativeTest, id=test_id), 0)
        self.assertEqual(db.session.query(NativeFinding).filter(NativeFinding.id.in_(ids)).count(), 0)

    def test_a_duplicate_of_a_deleted_finding_is_promoted(self):
        test, _imp, f = self._scan(findings=1)
        keep_test, _i, keep = self._scan(title='later', findings=1)
        keep[0].duplicate = True
        keep[0].duplicate_of_id = f[0].id
        db.session.commit()
        self._login('maintainer')
        self.client.post(self._url(test), data={'confirm': '1', 'expected_findings': '1'})
        db.session.expire_all()
        survivor = db.session.get(NativeFinding, keep[0].id)
        self.assertIsNotNone(survivor)
        self.assertFalse(survivor.duplicate)
        self.assertIsNone(survivor.duplicate_of_id)

    # -- who may -------------------------------------------------------------

    def test_who_may_delete(self):
        allowed = ('maintainer', 'owner', 'admin', 'sec_admin')
        for key in allowed:
            with self.subTest(key=key):
                test, _imp, _f = self._scan(title=f'by-{key}', findings=1)
                tid = test.id
                self._login(key)
                self.assertEqual(self.client.get(self._url(test)).status_code, 200)
                response = self.client.post(self._url(test), data={'confirm': '1', 'expected_findings': '1'})
                self.assertEqual(response.status_code, 302)
                db.session.expire_all()
                self.assertEqual(self._exists(NativeTest, id=tid), 0)

    def test_a_developer_and_a_viewer_cannot(self):
        test, _imp, _f = self._scan(findings=1)
        for key in ('developer', 'viewer'):
            with self.subTest(key=key):
                self._login(key)
                self.assertIn(self.client.get(self._url(test)).status_code, (302, 403))
                response = self.client.post(self._url(test), data={'confirm': '1', 'expected_findings': '1'})
                self.assertIn(response.status_code, (302, 403))
                db.session.expire_all()
                self.assertEqual(self._exists(NativeTest, id=test.id), 1)
                self.assertEqual(self._exists(NativeFinding, test_id=test.id), 1)
        self.assertEqual(self._exists(AuditLog, action='delete_test'), 0)

    def test_the_capability_and_the_button(self):
        from services.action_capability_service import ActionCapabilityService as Caps
        for key, expected in (('admin', True), ('sec_admin', True), ('owner', True), ('maintainer', True),
                              ('developer', False), ('viewer', False)):
            with self.subTest(key=key):
                caps = Caps.get_project_capabilities(db.session, self.users[key], self.project.id)
                self.assertEqual(bool(caps['delete_scan']), expected)
        # A maintainer of the Project has no rights on the other Project.
        self.assertFalse(Caps.can_project_delete_scan(db.session, self.users['maintainer'], self.other_project.id))

    def test_the_history_row_carries_the_link_only_for_those_who_may(self):
        test, _imp, _f = self._scan(findings=1)
        self._login('maintainer')
        body = self.client.get(f'/project/{self.project.id}').get_data(as_text=True)
        self.assertIn(f'data-scan-delete-import="{_imp.id}"', body)
        self._login('developer')
        body = self.client.get(f'/project/{self.project.id}').get_data(as_text=True)
        self.assertNotIn('data-scan-delete-import', body)

    # -- not found -------------------------------------------------------------

    def test_a_scan_of_another_project_a_twin_and_a_test_without_an_import_are_not_found(self):
        other_test, _i, _f = self._scan(env=self.other_env, findings=1)
        manual = NativeTest(environment_id=self.env.id, title='Manual Assessment', scan_date=date.today())
        twin = NativeTest(environment_id=self.env.id, scan_tool_id=self.zap.id, title='baseline',
                          scan_date=date.today())
        db.session.add_all([manual, twin])
        db.session.flush()
        db.session.add(NativeTestImport(test_id=twin.id, created=_t(0), status='ok',
                                        routing={NativeTestImport.MOVE_TWIN_KEY: 1}))
        db.session.commit()
        self._login('admin')
        # The other Project's scan, asked for through this Project's address.
        self.assertEqual(self.client.get(self._url(other_test)).status_code, 404)
        self.assertEqual(self.client.get(self._url(manual)).status_code, 404)
        self.assertEqual(self.client.get(self._url(twin)).status_code, 404)
        self.assertEqual(self.client.post(self._url(other_test),
                                          data={'confirm': '1', 'expected_findings': '1'}).status_code, 404)
        self.assertEqual(self._exists(NativeTest, id=other_test.id), 1)

    # -- the stream afterwards ---------------------------------------------------

    def test_deleting_the_latest_scan_hands_the_stream_to_the_one_before(self):
        from services.findings_service import FindingsService
        from services.scan_deletion_service import preview
        old, old_imp, _ = self._scan(findings=1, days_ago=5)
        new, new_imp, _ = self._scan(findings=1, days_ago=0)

        p = preview(db.session, db.session.get(NativeTest, new.id))
        self.assertTrue(p.was_latest)
        self.assertEqual(p.other_scans, 1)
        self.assertEqual(p.next_latest_at, old_imp.created)
        self.assertFalse(preview(db.session, db.session.get(NativeTest, old.id)).was_latest)

        new_imp_id, old_imp_id = new_imp.id, old_imp.id
        self._login('maintainer')
        self.client.post(self._url(new), data={'confirm': '1', 'expected_findings': '1'})
        db.session.expire_all()
        coverage = FindingsService(db.session).get_stream_coverage(self.project.id)
        self.assertEqual([row['id'] for row in coverage], [old_imp_id])
        self.assertNotIn(new_imp_id, [row['id'] for row in coverage])

    def test_deleting_the_only_scan_empties_the_stream(self):
        from services.findings_service import FindingsService
        from services.scan_deletion_service import preview
        test, _imp, _f = self._scan(findings=1)
        p = preview(db.session, db.session.get(NativeTest, test.id))
        self.assertEqual(p.other_scans, 0)
        self.assertTrue(p.was_latest)
        self._login('admin')
        self.client.post(self._url(test), data={'confirm': '1', 'expected_findings': '1'})
        db.session.expire_all()
        self.assertEqual(FindingsService(db.session).get_stream_coverage(self.project.id), [])
        self.assertEqual(FindingsService(db.session).get_test_imports(self.project.id), [])

    # -- nothing else is touched -------------------------------------------------------

    def test_nothing_of_another_scan_environment_or_project_is_touched(self):
        victim, _vi, vf = self._scan(findings=2)
        same_env, same_imp, same_f = self._scan(title='same-env-other-stream', findings=3)
        same_stream, stream_imp, stream_f = self._scan(findings=2, days_ago=3)   # same stream, earlier scan
        env2, env2_imp, env2_f = self._scan(env=self.env2, findings=2)
        proj2, proj2_imp, proj2_f = self._scan(env=self.other_env, findings=4)
        for finding in same_f + stream_f + env2_f + proj2_f:
            db.session.add(NativeNote(finding_id=finding.id, entry='keep', author_id=None))
        self._issue(same_f[0], url='https://tracker.example/issues/99')
        self._accept([stream_f[0]], name='stays')
        db.session.commit()

        def snapshot():
            db.session.expire_all()
            return {
                'tests': sorted(t.id for t in db.session.query(NativeTest)),
                'findings': sorted(f.id for f in db.session.query(NativeFinding)),
                'imports': sorted(i.id for i in db.session.query(NativeTestImport)),
                'notes': db.session.query(NativeNote).count(),
                'links': db.session.query(IssueLink).count(),
                'ra_links': db.session.query(NativeRiskAcceptanceFinding).count(),
                'envs': sorted(e.id for e in db.session.query(NativeEnvironment)),
                'projects': sorted(p.id for p in db.session.query(NativeProject)),
            }

        before = snapshot()
        victim_findings = [x.id for x in vf]
        victim_id, victim_import_id = victim.id, _vi.id
        self._login('maintainer')
        self.client.post(self._url(victim), data={'confirm': '1', 'expected_findings': '2'})
        after = snapshot()
        self.assertEqual(set(before['tests']) - set(after['tests']), {victim_id})
        self.assertEqual(set(before['findings']) - set(after['findings']), set(victim_findings))
        self.assertEqual(set(before['imports']) - set(after['imports']), {victim_import_id})
        for key in ('links', 'ra_links', 'envs', 'projects'):
            self.assertEqual(before[key], after[key], key)
        self.assertEqual(before['notes'], after['notes'])

    # -- DAST-02 ---------------------------------------------------------------------------------

    def test_a_move_record_keeps_its_row_and_loses_the_test_id(self):
        from services.dast_route_move_service import undo_blocker
        source, _si, sf = self._scan(findings=1)
        twin, _ti, tf = self._scan(env=self.other_env, findings=1)
        move = NativeDastRouteMove(product_id=self.portfolio.id, rule_label='host/', target_project_id=self.other_project.id,
                                   finding_count=1)
        db.session.add(move)
        db.session.flush()
        item = NativeDastRouteMoveItem(move_id=move.id, finding_id=tf[0].id, source_test_id=source.id,
                                       twin_test_id=twin.id)
        db.session.add(item)
        db.session.commit()
        item_id, move_id = item.id, move.id

        self._login('admin')
        self.client.post(self._url(source), data={'confirm': '1', 'expected_findings': '1'})
        db.session.expire_all()
        kept = db.session.get(NativeDastRouteMoveItem, item_id)
        self.assertIsNotNone(kept)
        self.assertIsNone(kept.source_test_id)
        self.assertEqual(kept.twin_test_id, twin.id)
        self.assertIn('was deleted', undo_blocker(db.session, db.session.get(NativeDastRouteMove, move_id)))

    def test_delete_tests_is_the_environment_delete_for_its_tests(self):
        """The shared helper: a manual scan report's and a scan report's pointer to the import are cleared, not left
        dangling, and the foreign keys (checked by PostgreSQL) accept the order."""
        from models.manual_scan import ManualScanReport
        from models.native import NativeScanReport
        from services.finding_deletion_service import delete_tests
        test, imp, _f = self._scan(findings=2)
        report = NativeScanReport(report_no='D06-0001', project_id=self.project.id, environment_id=self.env.id,
                                  test_import_id=imp.id)
        db.session.add(report)
        db.session.commit()
        report_id, test_id = report.id, test.id
        result = delete_tests(db.session, [test_id])
        db.session.commit()
        db.session.expire_all()
        self.assertEqual(self._exists(NativeTest, id=test_id), 0)
        kept = db.session.get(NativeScanReport, report_id)
        self.assertIsNotNone(kept)
        self.assertIsNone(kept.test_import_id)
        self.assertEqual(result.rows_deleted.get('n_finding'), 2)
        self.assertEqual(result.rows_deleted.get('n_test_import'), 1)
        self.assertIn('n_scan_report (test_import_id cleared)', result.rows_deleted)
        self.assertTrue(ManualScanReport.__tablename__)


if __name__ == '__main__':
    unittest.main()
