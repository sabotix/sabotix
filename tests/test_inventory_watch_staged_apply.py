"""SBOM-01 (Inventory Watch): the staged first apply -- the RETRO kind `inventory_matches` previewed and applied to
selected Projects and/or Environments first.

Plan: internal plan SBOM-01 (risks, "Volume on first apply"). Run with
`vm_pytest.sh --guard-lite <wt> <label> tests/test_inventory_watch_staged_apply.py tests/test_retro_inventory_matches.py
-q -n 2`.

- the preview is scoped (Projects, Environments, both = their union, neither = everywhere) and records its scope;
- an apply in scope opens only those; one out of scope opens none, and the kind's own apply refuses a target outside the
  scope even if the evaluation returned one;
- undo stays per run;
- the other RETRO kinds ignore a scope;
- the run's audit row and the findings' audit rows carry the scope;
- the Retroactive actions page draws the pickers for this kind only, and names the scope of a preview and of a run;
- the Relocated risk page's "Withdraw all" takes back the relocation kinds only, leaves Inventory Watch findings
  open, and its text says so; a row's own Withdraw still withdraws an Inventory Watch finding.
"""
import json
import os
import sys
import unittest
from datetime import timedelta
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests.inventory_match_support import now
from tests.test_inventory_match_lifecycle import CVE, _Base

KIND = 'inventory_matches'


class _Staged(_Base):
    """left-pad 1.0.0 in the current component list of both environments (s01-one / Main, s01-two / Main) and one
    advisory for it: two targets, one per project."""

    def setUp(self):
        super().setUp()
        self.admin.locale = 'en'
        self.db.session.commit()
        self.scan([('npm', '', 'left-pad', '1.0.0')], env=self.env1)
        self.scan([('npm', '', 'left-pad', '1.0.0')], env=self.env2)
        self.advisory('GHSA-7001', CVE, 'npm', 'left-pad', created_at=now() - timedelta(days=10))

    def _preview(self, scope=None):
        from services import retro_service
        with self.app.test_request_context('/'):
            return retro_service.preview(KIND, self.admin, scope=scope)

    def _apply(self, run):
        from services import retro_service
        with self.app.test_request_context('/'):
            retro_service.start_apply(run.id, self.admin, run.eligible_count)
        retro_service.execute_apply(self.app, run.id)
        self.db.session.expire_all()

    def _environments_of_findings(self):
        from models.native import NativeFinding, NativeTest
        rows = (self.db.session.query(NativeTest.environment_id)
                .join(NativeFinding, NativeFinding.test_id == NativeTest.id)
                .filter(NativeFinding.derived_kind == self.inv.KIND).all())
        return sorted(env for (env,) in rows)

    def _item_environments(self, run):
        from models.native import NativeScanComponent, NativeTest
        from models.retro import RetroRunItem
        ids = [i.finding_id for i in self.db.session.query(RetroRunItem).filter_by(run_id=run.id)]
        rows = (self.db.session.query(NativeTest.environment_id).join(NativeScanComponent,
                NativeScanComponent.test_id == NativeTest.id).filter(NativeScanComponent.id.in_(ids)).all())
        return sorted(env for (env,) in rows)


class ScopedPreviewTest(_Staged):

    def test_no_scope_previews_everywhere(self):
        run = self._preview()
        self.assertEqual(run.eligible_count, 2)
        self.assertIsNone(json.loads(run.metrics_json)['scope'])

    def test_a_project_scope_previews_only_its_environments(self):
        run = self._preview({'project_ids': [self.project1]})
        metrics = json.loads(run.metrics_json)
        self.assertEqual((run.eligible_count, metrics['eligible'], metrics['projects'], metrics['environments']),
                         (1, 1, 1, 1))
        self.assertEqual(self._item_environments(run), [self.env1])
        self.assertEqual(metrics['lists'], 1, 'only the scope\'s lists are read')
        self.assertEqual(metrics['scope']['project_ids'], [self.project1])
        self.assertEqual(metrics['scope']['resolved_environments'], 1)
        self.assertEqual(metrics['scope']['project_names'], ['s01-one'])

    def test_an_environment_scope_previews_only_that_environment(self):
        run = self._preview({'environment_ids': [self.env2]})
        self.assertEqual(self._item_environments(run), [self.env2])
        self.assertEqual(json.loads(run.metrics_json)['scope']['environment_names'], ['s01-two / Main'])

    def test_projects_and_environments_together_add_up(self):
        # a ticked Project covers its Environments, a ticked Environment of another Project is added to them
        run = self._preview({'project_ids': [self.project1], 'environment_ids': [self.env2]})
        self.assertEqual(run.eligible_count, 2)
        self.assertEqual(self._item_environments(run), sorted([self.env1, self.env2]))
        self.assertEqual(json.loads(run.metrics_json)['scope']['resolved_environments'], 2)
        # an Environment inside a chosen Project adds nothing new
        self.assertEqual(self._preview({'project_ids': [self.project1, self.project2],
                                        'environment_ids': [self.env2]}).eligible_count, 2)

    def test_ids_that_match_nothing_preview_nothing_not_everything(self):
        run = self._preview({'project_ids': [self.project2 + 1000]})
        self.assertEqual((run.candidate_count, run.eligible_count), (0, 0))

    def test_empty_and_junk_scopes_mean_everywhere(self):
        from services import retro_service
        kind = retro_service.get_kind(KIND)
        self.assertIsNone(kind.normalize_scope({'project_ids': [], 'environment_ids': []}))
        self.assertIsNone(kind.normalize_scope({'project_ids': ['x', '', None, '-3']}))
        self.assertEqual(kind.normalize_scope({'project_ids': ['2', 1, '2'], 'environment_ids': ['7']}),
                         {'project_ids': [1, 2], 'environment_ids': [7]})
        self.assertEqual(self._preview({'project_ids': ['junk']}).eligible_count, 2)

    def test_the_run_keeps_its_scope(self):
        from services import retro_service
        run = self._preview({'project_ids': [self.project1]})
        scope = retro_service.run_scope(run)
        self.assertEqual(scope['project_ids'], [self.project1])
        self.assertIsNone(retro_service.run_scope(self._preview()))


class ScopedApplyTest(_Staged):

    def setUp(self):
        super().setUp()
        self._switch(True)

    def test_an_apply_in_scope_opens_only_those(self):
        run = self._preview({'project_ids': [self.project1]})
        self._apply(run)
        self.assertEqual(self._environments_of_findings(), [self.env1])
        from models.retro import RetroRun
        self.assertEqual(self.db.session.get(RetroRun, run.id).applied_count, 1)

    def test_an_apply_whose_scope_holds_no_list_opens_none(self):
        self.db.session.execute(self.db.text('DELETE FROM n_scan_component WHERE test_id IN '
                                             '(SELECT id FROM n_test WHERE environment_id = :e)'), {'e': self.env2})
        self.db.session.commit()
        run = self._preview({'project_ids': [self.project2]})
        self.assertEqual(run.eligible_count, 0)
        self._apply(run)
        self.assertEqual(self._environments_of_findings(), [])

    def test_the_kinds_apply_refuses_a_target_outside_the_scope(self):
        """Even if the evaluation returned a target of another environment, a scoped run never opens it."""
        from models.native import NativeScanComponent, NativeTest
        from services import retro_service
        from services.retro_service import RunContext
        from utils.audit import system_actor
        kind = retro_service.get_kind(KIND)
        scope = kind.normalize_scope({'project_ids': [self.project1]})
        component = (self.db.session.query(NativeScanComponent).join(NativeTest, NativeTest.id == NativeScanComponent.test_id)
                     .filter(NativeTest.environment_id == self.env2).one())
        ctx = RunContext(run_id=0, admin_email='a@b', actor=system_actor(kind.system_actor_name))
        ctx.memo['scope'] = scope
        memo = kind._evaluation(self.db.session, ctx.memo)
        # Put the other environment's target into the scoped evaluation, as a bug in the evaluation would.
        unscoped = self.inv.evaluate(self.db.session)
        memo['by_component'][component.id] = [t for t in unscoped['targets'].values() if t['environment_id'] == self.env2]
        kind.apply(self.db.session, component, {}, ctx)
        self.db.session.commit()
        self.assertEqual(self._environments_of_findings(), [])

    def test_undo_is_per_run(self):
        from models.native import NativeFinding
        from services import retro_service
        first = self._preview({'project_ids': [self.project1]})
        self._apply(first)
        second = self._preview({'project_ids': [self.project2]})
        self._apply(second)
        self.assertEqual(self._environments_of_findings(), [self.env1, self.env2])
        with self.app.test_request_context('/'):
            retro_service.start_undo(first.id, self.admin)
        retro_service.execute_undo(self.app, first.id)
        self.db.session.expire_all()
        kinds = {f.derived_kind for f in self.db.session.query(NativeFinding).filter(NativeFinding.derived_kind.isnot(None))}
        self.assertEqual(kinds, {self.inv.KIND, 'inventory_match_withdrawn'})
        open_ones = [f for f in self._findings(self.inv.KIND) if self._open(f)]
        self.assertEqual(len(open_ones), 1, 'the other run\'s finding stays open')

    def test_the_audit_rows_carry_the_scope(self):
        from models.dashboard import AuditLog
        run = self._preview({'project_ids': [self.project1], 'environment_ids': [self.env1]})
        self._apply(run)
        started = self.db.session.query(AuditLog).filter_by(action='retro_run_started', target_id=str(run.id)).one()
        self.assertIn(f'scope: projects [{self.project1}], environments [{self.env1}]', started.detail)
        self.assertIn('resolved to 1 environment(s)', started.detail)
        opened = [row for row in self.db.session.query(AuditLog).all()
                  if row.detail and 'Inventory Watch finding' in row.detail and f'run #{run.id}' in row.detail]
        self.assertEqual(len(opened), 1)
        self.assertIn(f'Scope: projects [{self.project1}]', opened[0].detail)

    def test_an_unscoped_apply_has_no_scope_in_its_audit_row(self):
        from models.dashboard import AuditLog
        run = self._preview()
        self._apply(run)
        started = self.db.session.query(AuditLog).filter_by(action='retro_run_started', target_id=str(run.id)).one()
        self.assertNotIn('scope:', started.detail)
        self.assertEqual(self._environments_of_findings(), [self.env1, self.env2])


class OtherKindsTest(_Staged):

    def test_another_kind_ignores_a_scope(self):
        from services import retro_service
        self.scan([('npm', '', 'evil', '1.0.0')], env=self.env1)
        self.advisory('MAL-2024-0001', '', 'npm', 'evil', rng=None)
        with self.app.test_request_context('/'):
            plain = retro_service.preview('malicious_packages', self.admin)
            scoped = retro_service.preview('malicious_packages', self.admin,
                                           scope={'project_ids': [self.project2], 'environment_ids': [self.env2]})
        self.assertEqual((scoped.candidate_count, scoped.eligible_count), (plain.candidate_count, plain.eligible_count))
        self.assertEqual(scoped.eligible_count, 1, 'env1 is outside the scope and still previews')
        self.assertIsNone(retro_service.run_scope(scoped))
        self.assertFalse(getattr(retro_service.get_kind('malicious_packages'), 'supports_scope', False))


class StagedPageTest(_Staged):

    def setUp(self):
        super().setUp()
        self.client = self.app.test_client()
        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(self.admin.id)
        self._tidy = []     # rows a test made: removed before the app context closes (addCleanup runs after it)

    def tearDown(self):
        for undo in reversed(self._tidy):
            undo()
        super().tearDown()

    def _card(self, page, kind):
        return page.split(f'data-retro-kind="{kind}"', 1)[1].split('data-retro-kind="', 1)[0]

    def _page(self):
        resp = self.client.get('/config/retroactive-actions/')
        self.assertEqual(resp.status_code, 200)
        return resp.get_data(as_text=True)

    def test_the_pickers_are_on_this_kinds_card_only(self):
        page = self._page()
        card = self._card(page, KIND)
        self.assertIn('data-retro-scope', card)
        # one scope_select (scope mode): Projects with their Environments under them, posted under the fixed names
        self.assertIn('data-scope-select', card)
        self.assertIn('id="retro-scope-inventory_matches"', card)
        self.assertIn(f'name="project_ids" value="{self.project1}"', card)
        self.assertIn(f'name="environment_ids" value="{self.env1}"', card)
        self.assertIn(f'form="retro-preview-{KIND}"', card)
        self.assertIn('data-name="s01-one › Main"', card)
        self.assertNotIn('name="product_type_ids"', card)
        self.assertIn('id="retro-preview-inventory_matches"', card)
        self.assertNotIn('<select multiple', card)
        self.assertNotIn('retroInvProjectPicker', page)
        self.assertIn('data-retro-scope-note', card)
        self.assertIn('the nightly run and every import', card)
        self.assertEqual(page.count('data-retro-scope>'), 1)
        self.assertNotIn('data-scope-select', page.replace(card, ''))
        self.assertNotIn('data-retro-scope', self._card(page, 'malicious_packages'))

    def test_the_control_offers_what_holds_a_current_list_and_no_more(self):
        from models.native import NativeEnvironment, NativeProject
        extra = NativeProject(name='s01-empty')
        self.db.session.add(extra)
        self.db.session.flush()
        bare = NativeEnvironment(name='Bare', product_id=extra.id)
        self.db.session.add(bare)
        self.db.session.commit()
        self._tidy.append(lambda ids=(bare.id, extra.id): self._drop(*ids))
        card = self._card(self._page(), KIND)
        for project in (self.project1, self.project2):
            self.assertIn(f'name="project_ids" value="{project}"', card)
        for environment in (self.env1, self.env2):
            self.assertIn(f'name="environment_ids" value="{environment}"', card)
        self.assertNotIn(f'name="project_ids" value="{extra.id}"', card)
        self.assertNotIn(f'name="environment_ids" value="{bare.id}"', card)

    def _drop(self, environment_id, project_id):
        from models.native import NativeEnvironment, NativeProject
        self.db.session.rollback()
        self.db.session.query(NativeEnvironment).filter_by(id=environment_id).delete()
        self.db.session.query(NativeProject).filter_by(id=project_id).delete()
        self.db.session.commit()

    def test_the_preview_route_takes_the_scope_and_the_page_shows_counts_for_it(self):
        from models.retro import RetroRun
        resp = self.client.post(f'/config/retroactive-actions/{KIND}/preview',
                                data={'project_ids': [str(self.project1)], 'environment_ids': []})
        self.assertEqual(resp.status_code, 302)
        run = self.db.session.query(RetroRun).filter_by(kind=KIND).order_by(RetroRun.id.desc()).first()
        self.assertEqual(json.loads(run.metrics_json)['scope']['project_ids'], [self.project1])
        card = self._card(self._page(), KIND)
        self.assertIn('data-retro-latest-scope', card)
        self.assertIn('1 project', card)
        opened = card.split('data-retro-block="opened"', 1)[1][:600]
        self.assertIn('<td class="text-end">1</td>', opened)

    def _runs(self):
        from models.retro import RetroRun
        self.db.session.expire_all()
        return self.db.session.query(RetroRun).filter_by(kind=KIND).count()

    def _other_project(self):
        """A Project and an Environment that hold no component list: real rows the control does not offer."""
        from models.native import NativeEnvironment, NativeProject
        extra = NativeProject(name='s01-nolist')
        self.db.session.add(extra)
        self.db.session.flush()
        bare = NativeEnvironment(name='Bare', product_id=extra.id)
        self.db.session.add(bare)
        self.db.session.commit()
        self._tidy.append(lambda ids=(bare.id, extra.id): self._drop(*ids))
        return extra.id, bare.id

    def test_the_preview_asks_every_posted_id_before_a_run_is_written(self):
        project, environment = self._other_project()
        url = f'/config/retroactive-actions/{KIND}/preview'
        before = self._runs()
        refused = (
            (403, {'project_ids': [str(self.project1), str(project)]}),         # one offered, one outside the set
            (403, {'environment_ids': [str(environment)]}),
            (404, {'project_ids': ['987654']}),
            (404, {'environment_ids': ['987654']}),
            (404, {'project_ids': ['abc']}),
            (404, {'environment_ids': ['-1']}),
            (404, {'project_ids': ['']}),
        )
        for status, data in refused:
            self.assertEqual(self.client.post(url, data=data).status_code, status, data)
            self.assertEqual(self._runs(), before, f'{data} wrote a run')
        offered = self.client.post(url, data={'project_ids': [str(self.project1)],
                                              'environment_ids': [str(self.env2)]})
        self.assertEqual(offered.status_code, 302)
        self.assertEqual(self._runs(), before + 1)

    def test_a_preview_with_nothing_chosen_is_everywhere_and_asks_nothing(self):
        before = self._runs()
        self.assertEqual(self.client.post(f'/config/retroactive-actions/{KIND}/preview').status_code, 302)
        self.assertEqual(self._runs(), before + 1)

    def test_another_kind_ignores_posted_ids_as_before(self):
        from models.retro import RetroRun
        def runs():
            self.db.session.expire_all()
            return self.db.session.query(RetroRun).filter_by(kind='malicious_packages').count()
        before = runs()
        resp = self.client.post('/config/retroactive-actions/malicious_packages/preview',
                                data={'project_ids': ['987654']})
        self.assertEqual(resp.status_code, 302, 'a kind without a scope does not ask the posted ids')
        self.assertEqual(runs(), before + 1)

    def test_a_person_who_is_not_staff_gets_no_run_and_no_page(self):
        from models import User
        user = User(id='s01_plain', name='s01_plain', email='s01_plain@test.com')
        user.role = 'user'
        self.db.session.add(user)
        self.db.session.commit()
        self._tidy.append(lambda: (self.db.session.query(User).filter_by(id='s01_plain').delete(),
                                   self.db.session.commit()))
        with self.client.session_transaction() as sess:
            sess['_user_id'] = 's01_plain'
        before = self._runs()
        self.assertEqual(self.client.get('/config/retroactive-actions/').status_code, 302)
        self.assertEqual(self.client.post(f'/config/retroactive-actions/{KIND}/preview',
                                          data={'project_ids': [str(self.project1)]}).status_code, 302)
        self.assertEqual(self._runs(), before)

    def test_the_apply_confirmation_names_the_scope_and_the_scoped_count(self):
        self._switch(True)
        self._preview({'project_ids': [self.project1]})
        card = self._card(self._page(), KIND)
        self.assertIn('Type 1 to apply to these findings, in the chosen scope only (1 project)', card)

    def test_an_unscoped_preview_keeps_the_plain_confirmation(self):
        self._switch(True)
        self._preview()
        card = self._card(self._page(), KIND)
        self.assertIn('Type 2 to apply to these findings', card)
        self.assertNotIn('chosen scope only', card)
        self.assertNotIn('data-retro-latest-scope', card)

    def test_a_scoped_run_names_its_scope_in_the_history(self):
        self._switch(True)
        run = self._preview({'project_ids': [self.project1], 'environment_ids': [self.env1]})
        self._apply(run)
        card = self._card(self._page(), KIND)
        self.assertIn('data-retro-run-scope', card)
        self.assertIn('1 project · 1 environment', card)


class WithdrawAllTest(_Staged):
    """The Relocated risk page's "Withdraw all" is about the relocation kinds; Inventory Watch rows keep their own
    Withdraw."""

    def setUp(self):
        super().setUp()
        self.client = self.app.test_client()
        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(self.admin.id)
        self._switch(True)
        self.inv.create_findings(self.db.session, settings=self.settings)

    def _page(self, rows=None):
        from services import derived_finding_service as derived
        real = derived.derived_findings_rows
        if rows is None:
            return self.client.get('/advisory/relocated-risk').get_data(as_text=True)
        with mock.patch.object(derived, 'derived_findings_rows',
                               lambda session, scope, project_id=None: rows(real(session, scope, project_id=project_id))):
            return self.client.get('/advisory/relocated-risk').get_data(as_text=True)

    def _message(self, page):
        import html
        head = page.split('name="scope" value="all"', 1)[0].rsplit('data-confirm-message="', 1)[1]
        return html.unescape(head.split('">', 1)[0])

    def _make_one_a_relocation_finding(self):
        """The ADV-28 kind needs nothing a test would have to build; flip one of the two findings to it."""
        from models.native import NativeFinding
        from services import derived_finding_service as derived
        finding = self._findings(self.inv.KIND)[0]
        finding.derived_kind = derived.DERIVED_KIND_ABSENT
        self.db.session.commit()
        return finding.id

    def test_with_inventory_watch_findings_only_there_is_no_withdraw_all_but_each_row_has_its_own(self):
        page = self._page()
        self.assertNotIn('data-withdraw-all', page)
        self.assertIn('data-withdraw-one', page)

    # DERIVED-WITHDRAW-01: the button counts the installation's relocation findings (not the page's rows) and says
    # that it covers every Project; Inventory Watch findings are always excluded.
    def test_with_only_relocation_findings_the_count_covers_every_project(self):
        from services import derived_finding_service as derived
        for finding in self._findings(self.inv.KIND):
            finding.derived_kind = derived.DERIVED_KIND_ABSENT
        self.db.session.commit()
        message = self._message(self._page())
        self.assertIn('Withdraw all 2 relocation-derived findings across every Project', message)
        self.assertIn('findings on the wrong package become the only record of their CVE again', message)
        self.assertIn('Inventory Watch findings are excluded.', message)

    def test_with_both_kinds_only_the_relocation_finding_is_counted(self):
        self._make_one_a_relocation_finding()
        message = self._message(self._page())
        self.assertIn('Withdraw all 1 relocation-derived findings across every Project', message)
        self.assertIn('Inventory Watch findings are excluded.', message)

    def test_withdrawn_rows_do_not_count_for_the_button(self):
        page = self._page(lambda rows: [dict(rows[0], inventory_match=False, withdrawn=True)] + rows)
        self.assertNotIn('data-withdraw-all', page)

    def test_withdraw_all_leaves_the_inventory_watch_findings_open(self):
        from services import derived_finding_service as derived
        relocation_id = self._make_one_a_relocation_finding()
        resp = self.client.post('/advisory/relocated-risk/withdraw', data={'scope': 'all'})
        self.assertEqual(resp.status_code, 302)
        self.db.session.expire_all()
        from models.native import NativeFinding
        by_id = {f.id: f for f in self.db.session.query(NativeFinding).filter(NativeFinding.derived_kind.isnot(None))}
        self.assertEqual(by_id[relocation_id].derived_kind, derived.DERIVED_KIND_ABSENT_WITHDRAWN)
        others = [f for fid, f in by_id.items() if fid != relocation_id]
        self.assertEqual(len(others), 1)
        self.assertEqual(others[0].derived_kind, derived.DERIVED_KIND_INVENTORY)
        self.assertTrue(self._open(others[0]), 'an Inventory Watch finding stays open')

    def test_a_rows_own_withdraw_still_withdraws_an_inventory_watch_finding(self):
        from services import derived_finding_service as derived
        finding = self._findings(self.inv.KIND)[0]
        result = derived.withdraw_derived_findings(self.db.session, self.admin, finding_id=finding.id)
        self.assertEqual(result['withdrawn'], 1)
        self.db.session.expire_all()
        self.assertEqual(self.db.session.get(type(finding), finding.id).derived_kind,
                         derived.DERIVED_KIND_INVENTORY_WITHDRAWN)


if __name__ == '__main__':
    unittest.main()
