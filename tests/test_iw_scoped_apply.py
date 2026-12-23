"""SBOM-01 K13 (owner decision 2026-10-23): the RETRO kind `inventory_matches` applies and undoes for one chosen Project
or Environment while INVENTORY_MATCH_FINDINGS_ENABLED is off (the pilot); everything else keeps following the switch.

Plan: internal plan SBOM-01. Run with
`vm_pytest.sh --guard-lite <wt> iwscope-1 tests/test_iw_scoped_apply.py -q -n 2`.

- a scoped apply with the switch off opens findings only in its scope;
- an unscoped apply with the switch off is refused (`start_apply`, and the kind's own `apply`);
- the nightly sweep, `create_findings` and the import trigger open nothing with the switch off, also after a pilot;
- undo of a scoped pilot works, with the switch off;
- the run's audit row and the findings' audit rows say the switch was off, with the scope;
- the page shows Apply for a scoped preview and the pilot line, and preview-only text for an unscoped one;
- the switch confirmation quotes the newest unscoped preview only, never a pilot's scoped one;
- with the switch on nothing changes (an unscoped run applies, its audit row has no pilot note).
"""
import inspect
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests.test_inventory_watch_staged_apply import KIND, _Staged

NOTE = 'INVENTORY_MATCH_FINDINGS_ENABLED was off'


class _Off(_Staged):
    def setUp(self):
        super().setUp()
        self._switch(False)


class PilotApplyTest(_Off):

    def test_a_scoped_apply_with_the_switch_off_opens_only_in_scope(self):
        from models.retro import RetroRun
        run = self._preview({'project_ids': [self.project1]})
        self.assertEqual(run.eligible_count, 1)
        self._apply(run)
        self.assertEqual(self._environments_of_findings(), [self.env1])
        self.assertEqual(self.db.session.get(RetroRun, run.id).applied_count, 1)
        self.assertFalse(self.inv.enabled(self.settings), 'the pilot does not touch the switch')

    def test_an_environment_scope_is_enough(self):
        run = self._preview({'environment_ids': [self.env2]})
        self._apply(run)
        self.assertEqual(self._environments_of_findings(), [self.env2])

    def test_an_unscoped_apply_with_the_switch_off_is_refused(self):
        from services import retro_service
        run = self._preview()
        self.assertEqual(run.eligible_count, 2)
        with self.app.test_request_context('/'):
            with self.assertRaises(retro_service.RetroRefused) as caught:
                retro_service.start_apply(run.id, self.admin, run.eligible_count)
        self.assertEqual(caught.exception.code, 'preview_only')
        self.assertEqual(self._environments_of_findings(), [])

    def test_the_kinds_apply_refuses_without_a_scope_while_off(self):
        from models.native import NativeScanComponent
        from services import retro_service
        from services.retro_service import RunContext
        from utils.audit import system_actor
        kind = retro_service.get_kind(KIND)
        component = self.db.session.query(NativeScanComponent).first()
        ctx = RunContext(run_id=0, admin_email='a@b', actor=system_actor(kind.system_actor_name))
        with self.assertRaises(RuntimeError):
            kind.apply(self.db.session, component, {}, ctx)
        self.assertEqual(self._environments_of_findings(), [])

    def test_a_scope_that_names_nothing_is_not_everywhere(self):
        run = self._preview({'project_ids': [999999]})
        self.assertEqual(run.eligible_count, 0)
        self.assertEqual(self._environments_of_findings(), [])

    def test_turning_the_switch_on_after_a_scoped_preview_expires_it(self):
        from services import retro_service
        run = self._preview({'project_ids': [self.project1]})
        self._switch(True)
        with self.app.test_request_context('/'):
            with self.assertRaises(retro_service.RetroRefused) as caught:
                retro_service.start_apply(run.id, self.admin, run.eligible_count)
        self.assertEqual(caught.exception.code, 'settings_changed')


class SwitchOffStillBindsTest(_Off):

    def test_the_sweep_opens_nothing_with_the_switch_off(self):
        self.inv.run_pass(self.db.session, settings=self.settings)
        self.assertEqual(self._environments_of_findings(), [])

    def test_the_sweep_after_a_pilot_opens_nothing_more(self):
        self._apply(self._preview({'project_ids': [self.project1]}))
        self.assertEqual(self._environments_of_findings(), [self.env1])
        created = self.inv.create_findings(self.db.session, settings=self.settings)
        self.assertEqual((created['enabled'], created['created']), (False, 0))
        self.inv.run_pass(self.db.session, settings=self.settings, trigger='import')
        self.assertEqual(self._environments_of_findings(), [self.env1], 'the other project gets nothing')

    def test_open_target_reads_no_switch_so_only_its_callers_gate(self):
        """The sweep and the import check gate in `create_findings`; the RETRO kind gates in `start_apply`/`apply`."""
        self.assertNotIn('enabled(', inspect.getsource(self.inv.open_target))
        self.assertIn('enabled(settings)', inspect.getsource(self.inv.create_findings))


class PilotUndoAndAuditTest(_Off):

    def test_undo_of_a_scoped_pilot_with_the_switch_off(self):
        from services import retro_service
        run = self._preview({'project_ids': [self.project1]})
        self._apply(run)
        with self.app.test_request_context('/'):
            retro_service.start_undo(run.id, self.admin)
        retro_service.execute_undo(self.app, run.id)
        self.db.session.expire_all()
        self.assertEqual([f.derived_kind for f in self._findings()], [self.inv.KIND_WITHDRAWN])

    def test_the_audit_rows_say_the_switch_was_off_and_the_scope(self):
        from models.dashboard import AuditLog
        run = self._preview({'project_ids': [self.project1]})
        self._apply(run)
        started = self.db.session.query(AuditLog).filter_by(action='retro_run_started', target_id=str(run.id)).one()
        self.assertIn(NOTE, started.detail)
        self.assertIn(f'scope: projects [{self.project1}]', started.detail)
        opened = [row for row in self.db.session.query(AuditLog).all()
                  if row.detail and 'Inventory Watch finding' in row.detail and f'run #{run.id}' in row.detail]
        self.assertEqual(len(opened), 1)
        self.assertIn(NOTE, opened[0].detail)
        self.assertIn(f'Scope: projects [{self.project1}]', opened[0].detail)

    def test_with_the_switch_on_the_audit_rows_have_no_pilot_note(self):
        from models.dashboard import AuditLog
        self._switch(True)
        run = self._preview()
        self._apply(run)
        self.assertEqual(self._environments_of_findings(), [self.env1, self.env2])
        started = self.db.session.query(AuditLog).filter_by(action='retro_run_started', target_id=str(run.id)).one()
        self.assertNotIn(NOTE, started.detail)


class SwitchConfirmationQuoteTest(_Off):

    def _text(self):
        with self.app.test_request_context('/'):
            return str(self.inv.switch_confirmation('true'))

    def test_a_scoped_preview_is_not_quoted_as_the_installation(self):
        self._preview({'project_ids': [self.project1]})
        self.assertIsNone(self.inv.latest_preview(self.db.session))
        self.assertIn('No recent preview', self._text())

    def test_the_newest_unscoped_preview_is_quoted_past_a_newer_scoped_one(self):
        self._preview()
        self._preview({'project_ids': [self.project1]})
        quote = self.inv.latest_preview(self.db.session)
        self.assertEqual(quote['eligible'], 2)
        self.assertIn('counted 2 findings to open in 2 projects', self._text())


class PilotPageTest(_Off):

    def setUp(self):
        super().setUp()
        self.client = self.app.test_client()
        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(self.admin.id)

    def _card(self):
        resp = self.client.get('/config/retroactive-actions/')
        self.assertEqual(resp.status_code, 200)
        page = resp.get_data(as_text=True)
        return page.split(f'data-retro-kind="{KIND}"', 1)[1].split('data-retro-kind="', 1)[0]

    def test_the_pilot_line_is_next_to_the_picker(self):
        card = self._card()
        self.assertIn('data-retro-switch-off-note', card)
        self.assertIn('Switch off: apply works for one Project or Environment at a time (pilot)', card)

    def test_a_scoped_preview_offers_apply_an_unscoped_one_does_not(self):
        self._preview({'project_ids': [self.project1]})
        card = self._card()
        self.assertIn('name="confirm_count"', card)
        self.assertNotIn('data-retro-preview-only', card)
        self._preview()
        card = self._card()
        self.assertNotIn('name="confirm_count"', card)
        self.assertIn('data-retro-preview-only', card)

    def test_with_the_switch_on_the_pilot_line_is_gone(self):
        self._switch(True)
        self.assertNotIn('data-retro-switch-off-note', self._card())


if __name__ == '__main__':
    unittest.main()
