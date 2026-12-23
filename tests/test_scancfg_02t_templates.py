"""SCANCFG-02 part 1: a Product's scan definition templates (migration 252, resolution, run path, schedules, K3).

Plan: internal plan SCANCFG-02 (part 1). Not run by the implementer on a laptop: the VM runs it
(`vm_pytest.sh --guard-lite <wt> scancfg02-p1 tests/test_scancfg_02t_templates.py tests/test_scancfg_02_run_path.py
tests/test_scancfg_01_definitions.py -q -n 2`).

- migration 252 adds `product_type_id`, opens `project_id` to NULL, adds and validates the two checks and the two
  indexes, changes only what is missing (a NOT VALID check is validated) and is a no-op when run again;
- the checks: exactly one owner, and no environment on a template; a template's name is unique within its Product
  among live templates, and a Project row may share it (that is an override);
- resolution, the same for a run, a schedule and CI: the Project's live row of the name (turned on: override; turned
  off: opt-out), else its Product's live template, else nothing; `effective_definitions` lists that per name;
- `resolve_for_run` runs a template only in a Project of its Product and only while the Project has no row of the
  name (that row is resolved instead); `find_for_api` agrees by name and by id;
- a run from a template freezes `definition_source` = product (and the Product's name), `run_summary` stores it and
  `definition_label` says "(product template)"; a Project row's run stores what it always did;
- K4: a schedule names its definition again at run time; a deleted row whose name still resolves is replaced by the
  row it resolves to (audited); an opt-out skips the run; nothing resolving turns the schedule off;
- K3: a Product's maintainer or owner (directly or through a team), an admin or a sec_admin writes templates; a
  Product viewer and a Project maintainer do not, and nothing is written;
- a pod of the previous release reads only Project rows (`list_definitions`, `list_for_api`).
"""
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from services import scan_definition_service as sds
from tests.manual_scan_test_utils import ManualScanTestBase


def _sqlstate(exc):
    orig = getattr(exc, 'orig', None)
    return getattr(orig, 'pgcode', None) or getattr(orig, 'sqlstate', None)


class TemplateTest(ManualScanTestBase):

    def setUp(self):
        super().setUp()
        from models import db
        from models.native import NativeEnvironment, NativeProduct, NativeProject
        self.db = db
        self.admin = self.make_user('tpl-admin', role='admin')
        # A second Project of the same Product, and a Project of another Product.
        self.sibling = NativeProject(name='demo-sibling', prod_type_id=self.portfolio.id)
        self.other_product = NativeProduct(name='OtherPortfolio')
        db.session.add_all([self.sibling, self.other_product])
        db.session.flush()
        self.foreign = NativeProject(name='other-service', prod_type_id=self.other_product.id)
        db.session.add(self.foreign)
        db.session.flush()
        self.sibling_env = NativeEnvironment(name='Main', product_id=self.sibling.id,
                                             source_code_management_uri='https://gitlab.example.com/secops/sibling')
        self.foreign_env = NativeEnvironment(name='Main', product_id=self.foreign.id,
                                             source_code_management_uri='https://gitlab.example.com/secops/other')
        db.session.add_all([self.sibling_env, self.foreign_env])
        db.session.commit()

    # -- helpers ------------------------------------------------------------------------------------------------------

    def template(self, name='trivy-default', product_type_id=None, user=None, **kwargs):
        kwargs.setdefault('scanner', 'Trivy')
        return sds.create_definition(self.db.session, user or self.admin, name=name,
                                     product_type_id=product_type_id or self.portfolio.id, **kwargs)

    def project_row(self, name='trivy-default', project_id=None, user=None, **kwargs):
        kwargs.setdefault('scanner', 'Trivy')
        return sds.create_definition(self.db.session, user or self.admin, name=name,
                                     project_id=project_id or self.project.id, **kwargs)

    def count(self, table='scan_definition'):
        return self.db.session.execute(text(f'SELECT count(*) FROM {table}')).scalar()


class MigrationTest(TemplateTest):

    def _catalog(self):
        with self.db.engine.begin() as conn:
            def notnull(column):
                return conn.execute(text(
                    "SELECT attnotnull FROM pg_attribute WHERE attrelid = 'scan_definition'::regclass "
                    'AND attname = :c AND NOT attisdropped'), {'c': column}).first()
            checks = dict(conn.execute(text(
                "SELECT conname, convalidated FROM pg_constraint WHERE conrelid = 'scan_definition'::regclass "
                "AND conname IN ('ck_scan_definition_owner', 'ck_scan_definition_template_no_env')")).all())
            indexes = {name: conn.execute(text('SELECT to_regclass(:n)'), {'n': name}).scalar() is not None
                       for name in ('uq_scan_definition_product_name', 'idx_scan_definition_product_type')}
            return notnull('product_type_id'), notnull('project_id'), checks, indexes

    def test_migration_252_changes_only_what_is_missing_and_is_a_no_op_when_run_again(self):
        from services.migration_service import _migrate_252_scan_definition_templates as m252
        self.assertFalse(m252(self.app), 'the model built everything already')
        self.db.session.remove()
        with self.db.engine.begin() as conn:
            conn.execute(text('DROP INDEX uq_scan_definition_product_name'))
            conn.execute(text('DROP INDEX idx_scan_definition_product_type'))
            conn.execute(text('ALTER TABLE scan_definition DROP CONSTRAINT ck_scan_definition_owner, '
                              'DROP CONSTRAINT ck_scan_definition_template_no_env'))
            conn.execute(text('ALTER TABLE scan_definition DROP COLUMN product_type_id'))
            conn.execute(text('ALTER TABLE scan_definition ALTER COLUMN project_id SET NOT NULL'))
        product_type, project, checks, indexes = self._catalog()
        self.assertIsNone(product_type)
        self.assertTrue(project[0])
        self.assertEqual(checks, {})
        self.assertFalse(any(indexes.values()))
        self.assertTrue(m252(self.app))
        self.assertFalse(m252(self.app))
        product_type, project, checks, indexes = self._catalog()
        self.assertFalse(product_type[0], 'product_type_id is nullable')
        self.assertFalse(project[0], 'project_id is nullable now')
        self.assertEqual(checks, {'ck_scan_definition_owner': True, 'ck_scan_definition_template_no_env': True})
        self.assertTrue(all(indexes.values()), indexes)

    def test_a_check_left_not_valid_is_validated_on_the_next_run(self):
        from services.migration_service import _migrate_252_scan_definition_templates as m252
        self.db.session.remove()
        with self.db.engine.begin() as conn:
            conn.execute(text('ALTER TABLE scan_definition DROP CONSTRAINT ck_scan_definition_owner'))
            conn.execute(text('ALTER TABLE scan_definition ADD CONSTRAINT ck_scan_definition_owner '
                              'CHECK ((project_id IS NULL) <> (product_type_id IS NULL)) NOT VALID'))
        self.assertEqual(self._catalog()[2]['ck_scan_definition_owner'], False)
        self.assertTrue(m252(self.app))
        self.assertEqual(self._catalog()[2]['ck_scan_definition_owner'], True)
        self.assertFalse(m252(self.app))

    def test_the_migration_is_listed_under_its_number_and_251_stays_unused(self):
        from services import migration_service
        names = [name for name, _ in migration_service._migration_list()]
        self.assertEqual([name for name in names if name.startswith('252_')], ['252_scan_definition_templates'])
        self.assertEqual([name for name in names if name.startswith('251_')], [])


class ShapeTest(TemplateTest):

    def _insert(self, **kwargs):
        from models.manual_scan import ScanDefinition
        row = ScanDefinition(name=kwargs.pop('name', 'raw'), scanner='Trivy', options={}, extra_args=[],
                             scope_paths=[], enabled=True, version=1, **kwargs)
        try:
            with self.db.session.begin_nested():
                self.db.session.add(row)
                self.db.session.flush()
        except IntegrityError as exc:
            return _sqlstate(exc)
        return None

    def test_a_row_has_exactly_one_owner_and_a_template_no_environment(self):
        self.assertEqual(self._insert(), '23514', 'no owner')
        self.assertEqual(self._insert(project_id=self.project.id, product_type_id=self.portfolio.id), '23514')
        self.assertEqual(self._insert(product_type_id=self.portfolio.id, environment_id=self.environment.id), '23514')
        self.assertIsNone(self._insert(name='ok-template', product_type_id=self.portfolio.id))
        self.assertIsNone(self._insert(name='ok-project', project_id=self.project.id,
                                       environment_id=self.environment.id))

    def test_a_template_name_is_unique_within_its_product_and_may_be_shared_by_a_project_row(self):
        first = self.template('trivy-default')
        self.assertTrue(sds.is_template(first))
        self.assertIsNone(first.project_id)
        with self.assertRaises(sds.ScanDefinitionConflict) as caught:
            self.template('TRIVY-default')
        self.assertEqual(caught.exception.i18n['msgid'], 'This product already has a scan template called %(name)s.')
        self.project_row('trivy-default')                                     # an override, not a conflict
        self.template('trivy-default', product_type_id=self.other_product.id)  # another Product's
        sds.delete_definition(self.db.session, self.admin, first.id)
        self.template('trivy-default')                                        # a deleted name is free again
        self.assertEqual(self.count(), 4)

    def test_a_template_is_never_bound_to_an_environment(self):
        with self.assertRaises(sds.ScanDefinitionError):
            self.template(environment_id=self.environment.id)
        row = self.template()
        with self.assertRaises(sds.ScanDefinitionError):
            sds.update_definition(self.db.session, self.admin, row.id, environment_id=self.environment.id)
        with self.assertRaises(sds.ScanDefinitionError):
            sds.create_definition(self.db.session, self.admin, name='both', scanner='Trivy',
                                  project_id=self.project.id, product_type_id=self.portfolio.id)

    def test_a_template_write_is_versioned_and_audited_naming_its_product(self):
        from models.dashboard import AuditLog
        row = self.template(options={'severity': ['CRITICAL']})
        row = sds.update_definition(self.db.session, self.admin, row.id, options={'severity': ['HIGH', 'CRITICAL']})
        self.assertEqual(row.version, 2)
        self.assertEqual([revision.version for revision in sds.revisions(self.db.session, row.id)], [1, 2])
        details = [entry.detail for entry in self.db.session.query(AuditLog)
                   .filter(AuditLog.action.like('scan_definition%')).order_by(AuditLog.id)]
        self.assertEqual(len(details), 2)
        self.assertTrue(all('template of product DemoPortfolio' in detail for detail in details), details)


class ResolutionTest(TemplateTest):

    def test_the_resolution_order_in_four_cases(self):
        template = self.template('trivy-default')
        # 1. inherited: the Project has no row of that name.
        self.assertEqual(sds.resolve_by_name(self.db.session, self.project, 'Trivy-Default').id, template.id)
        # 2. override: the Project's own row of that name wins.
        override = self.project_row('trivy-default', options={'severity': ['CRITICAL']})
        self.assertEqual(sds.resolve_by_name(self.db.session, self.project.id, 'trivy-default').id, override.id)
        # 3. opt-out: a turned-off row of the Project wins too (it is refused later, at run time).
        opt_out = self.project_row('trivy-default', project_id=self.sibling.id, enabled=False)
        resolved = sds.resolve_by_name(self.db.session, self.sibling, 'trivy-default')
        self.assertEqual((resolved.id, resolved.enabled), (opt_out.id, False))
        # 4. nothing: another Product's Project, an unknown name, an empty name.
        self.assertIsNone(sds.resolve_by_name(self.db.session, self.foreign, 'trivy-default'))
        self.assertIsNone(sds.resolve_by_name(self.db.session, self.project, 'unknown'))
        self.assertIsNone(sds.resolve_by_name(self.db.session, self.project, '  '))
        # Deleting the override brings the template back.
        sds.delete_definition(self.db.session, self.admin, override.id)
        self.assertEqual(sds.resolve_by_name(self.db.session, self.project, 'trivy-default').id, template.id)

    def test_effective_definitions_lists_each_name_once_with_its_source(self):
        template = self.template('trivy-default')
        inherited = self.template('semgrep-default', scanner='Semgrep')
        gone = self.template('gone-template')
        sds.delete_definition(self.db.session, self.admin, gone.id)
        override = self.project_row('trivy-default')
        own = self.project_row('own-row')
        self.template('foreign-template', product_type_id=self.other_product.id)
        rows = [(row.id, source) for row, source in sds.effective_definitions(self.db.session, self.project.id)]
        self.assertEqual(rows, [(own.id, sds.SOURCE_PROJECT), (inherited.id, sds.SOURCE_PRODUCT),
                                (override.id, sds.SOURCE_PROJECT)])
        opt_out = self.project_row('trivy-default', project_id=self.sibling.id, enabled=False)
        off_own = self.project_row('off-own', project_id=self.sibling.id, enabled=False)
        rows = [(row.id, source) for row, source in sds.effective_definitions(self.db.session, self.sibling)]
        self.assertEqual(rows, [(off_own.id, sds.SOURCE_PROJECT), (inherited.id, sds.SOURCE_PRODUCT),
                                (opt_out.id, sds.SOURCE_OPT_OUT)])
        self.assertNotIn(template.id, [row_id for row_id, _ in rows])
        self.assertEqual(sds.effective_definitions(self.db.session, 999999), [])

    def test_find_for_api_agrees_by_name_and_by_id(self):
        template = self.template('trivy-default')
        foreign = self.template('foreign-template', product_type_id=self.other_product.id)
        self.assertEqual(sds.find_for_api(self.db.session, self.environment, 'trivy-default').id, template.id)
        self.assertEqual(sds.find_for_api(self.db.session, self.environment, template.id).id, template.id)
        self.assertEqual(sds.find_for_api(self.db.session, self.environment, str(template.id)).id, template.id)
        for reference in (foreign.id, 'foreign-template', str(foreign.id)):
            with self.subTest(reference=reference), self.assertRaises(sds.ScanDefinitionNotFound):
                sds.find_for_api(self.db.session, self.environment, reference)
        override = self.project_row('trivy-default')
        self.assertEqual(sds.find_for_api(self.db.session, self.environment, 'trivy-default').id, override.id)
        self.assertEqual(sds.find_for_api(self.db.session, self.environment, template.id).id, override.id,
                         'the template id resolves to the override, as its name does')
        sds.delete_definition(self.db.session, self.admin, template.id)
        self.assertEqual(sds.find_for_api(self.db.session, self.environment, 'trivy-default').id, override.id)
        with self.assertRaises(sds.ScanDefinitionNotFound):
            sds.find_for_api(self.db.session, self.environment, template.id)

    def test_resolve_for_run_checks_the_product_and_resolves_an_override_or_opt_out(self):
        template = self.template('trivy-default')
        self.assertEqual(sds.resolve_for_run(self.db.session, template.id, self.environment).id, template.id)
        with self.assertRaises(sds.ScanDefinitionError):
            sds.resolve_for_run(self.db.session, template.id, self.foreign_env)
        with self.assertRaises(sds.ScanDefinitionError):
            sds.resolve_for_run(self.db.session, template.id, None)
        override = self.project_row('trivy-default')
        self.assertEqual(sds.resolve_for_run(self.db.session, template.id, self.environment).id, override.id)
        self.project_row('trivy-default', project_id=self.sibling.id, enabled=False)
        with self.assertRaises(sds.ScanDefinitionError) as caught:
            sds.resolve_for_run(self.db.session, template, self.sibling_env)
        self.assertIn('turned off', str(caught.exception))
        # A turned-off template is off everywhere, except where a Project overrides it.
        sds.update_definition(self.db.session, self.admin, template.id, enabled=False)
        self.assertEqual(sds.resolve_for_run(self.db.session, template.id, self.environment).id, override.id)
        with self.assertRaises(sds.ScanDefinitionError):
            sds.resolve_for_run(self.db.session, template.id, self.sibling_env)

    def test_a_pod_of_the_previous_release_reads_only_project_rows(self):
        self.template('trivy-default')
        own = self.project_row('own-row')
        self.assertEqual([row.id for row in sds.list_definitions(self.db.session, self.project.id)], [own.id])
        # Since SCANCFG-02 part 3 (K6 a) `list_for_api` is the effective list, so the template appears too, but only as
        # `source` `product` on the Projects of its Product: its NULL `project_id` is never read as a Project's own row.
        rows, total = sds.list_for_api(self.db.session, None, limit=50, offset=0)
        template = next(row[0] for row in rows if row[0].project_id is None)
        self.assertEqual([row[0].id for row in rows if row[4] == 'project'], [own.id])
        self.assertEqual(sorted((row[0].id, row[1], row[4]) for row in rows if row[0].project_id is None),
                         sorted([(template.id, self.project.id, 'product'), (template.id, self.sibling.id, 'product')]))
        self.assertEqual(total, 3)


class AccessTest(TemplateTest):

    def test_k3_who_writes_a_products_templates(self):
        from models.native import NativeProductMember, NativeProductTeam, NativeTeam, NativeTeamMember
        secadmin = self.make_user('tpl-secadmin', role='sec_admin')
        users = {level: self.make_user(f'tpl-product-{level}') for level in ('owner', 'maintainer', 'developer')}
        for level, user in users.items():
            self.db.session.add(NativeProductMember(product_type_id=self.portfolio.id, user_id=user.id,
                                                    access_level=level))
        team_owner = self.make_user('tpl-team-owner')
        team = NativeTeam(name='tpl-team')
        self.db.session.add(team)
        self.db.session.flush()
        self.db.session.add(NativeTeamMember(team_id=team.id, user_id=team_owner.id, role='member'))
        self.db.session.add(NativeProductTeam(product_type_id=self.portfolio.id, team_id=team.id,
                                              access_level='owner'))
        viewer = self.make_user('tpl-viewer')
        self.db.session.commit()
        allowed = [self.admin, secadmin, users['owner'], users['maintainer'], team_owner]
        refused = [users['developer'], viewer, self.maintainer]     # self.maintainer: the Project's maintainer
        for user in allowed:
            with self.subTest(user=user.id):
                self.assertTrue(sds.can_manage_template(user, self.portfolio.id))
                self.assertFalse(sds.can_manage_template(user, None))
        for user in refused:
            with self.subTest(user=user.id):
                self.assertFalse(sds.can_manage_template(user, self.portfolio.id))
                with self.assertRaises(sds.ScanDefinitionForbidden):
                    self.template(f'by-{user.id}', user=user)
        self.assertEqual(self.count(), 0, 'a refused write leaves nothing behind')
        row = self.template(user=users['maintainer'])
        with self.assertRaises(sds.ScanDefinitionForbidden):
            sds.update_definition(self.db.session, self.maintainer, row.id, enabled=False)
        with self.assertRaises(sds.ScanDefinitionForbidden):
            sds.delete_definition(self.db.session, self.maintainer, row.id)
        # The Project's maintainer overrides the template in their Project instead.
        override = self.project_row(row.name, user=self.maintainer)
        self.assertEqual(sds.resolve_by_name(self.db.session, self.project, row.name).id, override.id)


class TemplateRunTest(TemplateTest):

    def setUp(self):
        super().setUp()
        self.enable_manual_scans(MANUAL_SCAN_SCANNERS='Trivy,Semgrep')

    def run_from(self, definition, environment=None):
        from utils.audit import system_actor
        return self.enqueue(environment=environment, definition=definition, requested_by=self.maintainer,
                            audit_action='manual_scan_enqueued', audit_actor=system_actor('SCANCFG-02 test'))

    def test_a_run_from_a_template_records_its_source(self):
        from models.dashboard import AuditLog
        from services import scan_left_out
        template = self.template('trivy-default', options={'severity': ['CRITICAL']})
        job = self.run_from(template.id)
        self.assertEqual((job.definition_id, job.definition_version), (template.id, 1))
        snapshot = job.config_snapshot
        self.assertEqual((snapshot['definition_source'], snapshot['definition_owner']), ('product', 'DemoPortfolio'))
        self.assertEqual(snapshot['trivy_severity'], 'CRITICAL')
        summary = sds.run_summary(snapshot)
        self.assertEqual(summary['definition_source'], 'product')
        audit = self.db.session.query(AuditLog).filter(AuditLog.action == 'manual_scan_enqueued').one()
        self.assertTrue(audit.detail.endswith('definition=trivy-default v1 source=product'), audit.detail)
        with self.app.test_request_context():
            self.assertEqual(scan_left_out.definition_label(summary), 'trivy-default v1 (product template)')
            self.assertEqual(scan_left_out.definition_label({'definition_name': 'x', 'definition_version': 2}), 'x v2')

    def test_a_run_from_a_project_row_stores_what_it_always_did(self):
        row = self.project_row('trivy-own', options={'severity': ['CRITICAL']})
        job = self.run_from(row.id)
        self.assertEqual(job.config_snapshot['definition_source'], 'project')
        self.assertNotIn('definition_owner', job.config_snapshot)
        self.assertNotIn('definition_source', sds.run_summary(job.config_snapshot))

    def test_a_run_named_by_the_template_id_runs_the_projects_override(self):
        template = self.template('trivy-default')
        override = self.project_row('trivy-default', options={'severity': ['HIGH']})
        job = self.run_from(template.id)
        self.assertEqual(job.definition_id, override.id)
        self.assertEqual(job.config_snapshot['definition_source'], 'project')
        self.project_row('trivy-default', project_id=self.sibling.id, enabled=False)
        jobs_before = self.db.session.execute(text('SELECT count(*) FROM manual_scan_job')).scalar()
        with self.assertRaises(sds.ScanDefinitionError):
            self.run_from(template.id, environment=self.sibling_env)
        self.assertEqual(self.db.session.execute(text('SELECT count(*) FROM manual_scan_job')).scalar(), jobs_before)

    # -- schedules (K4) -----------------------------------------------------------------------------------------------

    def _record_import(self, environment):
        from models.native import NativeScanTool, NativeTest, NativeTestImport
        tool = NativeScanTool(name='CI scanner')
        self.db.session.add(tool)
        self.db.session.flush()
        test = NativeTest(environment_id=environment.id, scan_tool_id=tool.id, title='CI scan',
                          branch_tag='release/current')
        self.db.session.add(test)
        self.db.session.flush()
        self.db.session.add(NativeTestImport(test_id=test.id, created=datetime(2026, 9, 22, 10, 0), status='ok'))
        self.db.session.commit()

    def _schedule(self, definition, now):
        from models.manual_scan import ScanSchedule
        schedule = ScanSchedule(product_id=self.portfolio.id, project_id=self.project.id, enabled=True,
                                cadence='daily', local_time='10:30', timezone='Europe/Istanbul', scanners=['Trivy'],
                                scope_paths=[], definition_id=definition.id,
                                next_run_at=now.replace(tzinfo=None) - timedelta(minutes=1))
        self.db.session.add(schedule)
        self.db.session.commit()
        return schedule.id

    def _run(self, now):
        from services.scan_schedule_service import run_due_schedules
        with patch('services.scan_schedule_service.scm.prepare_and_enqueue') as enqueue:
            summary = run_due_schedules(self.app, session=self.db.session, now=now)
        return summary, enqueue

    def _schedule_row(self, schedule_id):
        from models.manual_scan import ScanSchedule
        self.db.session.expire_all()
        return self.db.session.get(ScanSchedule, schedule_id)

    def _schedule_audits(self):
        from models.dashboard import AuditLog
        return self.db.session.query(AuditLog).filter(AuditLog.action == 'scan_schedule_updated').all()

    NOW = datetime(2026, 9, 23, 8, 0, tzinfo=timezone.utc)

    def test_a_schedule_on_a_template_runs_an_override_added_later_and_keeps_its_row(self):
        self._record_import(self.environment)
        template = self.template('trivy-default')
        schedule_id = self._schedule(template, self.NOW)
        override = self.project_row('trivy-default')
        summary, enqueue = self._run(self.NOW)
        self.assertEqual(summary['queued'], 1)
        self.assertEqual(enqueue.call_args.kwargs['definition'], override.id)
        self.assertEqual(self._schedule_row(schedule_id).definition_id, template.id, 'K4: no row changes')
        self.assertEqual(self._schedule_audits(), [])

    def test_a_deleted_row_whose_name_still_resolves_repoints_the_schedule(self):
        self._record_import(self.environment)
        template = self.template('trivy-default')
        override = self.project_row('trivy-default')
        schedule_id = self._schedule(override, self.NOW)
        sds.delete_definition(self.db.session, self.admin, override.id)
        summary, enqueue = self._run(self.NOW)
        self.assertEqual(summary['queued'], 1)
        self.assertEqual(enqueue.call_args.kwargs['definition'], template.id)
        schedule = self._schedule_row(schedule_id)
        self.assertEqual((schedule.definition_id, schedule.enabled), (template.id, True))
        audits = self._schedule_audits()
        self.assertEqual(len(audits), 1)
        self.assertIn(f'#{override.id} was deleted and the name still resolves', audits[0].detail)
        self.assertIn('source=product', audits[0].detail)

    def test_an_opt_out_skips_the_run_and_leaves_the_schedule_on(self):
        self._record_import(self.environment)
        template = self.template('trivy-default')
        schedule_id = self._schedule(template, self.NOW)
        self.project_row('trivy-default', enabled=False)
        summary, enqueue = self._run(self.NOW)
        enqueue.assert_not_called()
        self.assertEqual(summary['skipped'], 1)
        schedule = self._schedule_row(schedule_id)
        self.assertTrue(schedule.enabled)
        self.assertEqual(schedule.definition_id, template.id)
        self.assertEqual(schedule.last_error, sds.SCHEDULE_DEFINITION_DISABLED % {'name': 'trivy-default'})

    def test_a_deleted_template_with_nothing_left_turns_the_schedule_off(self):
        self._record_import(self.environment)
        template = self.template('trivy-default')
        schedule_id = self._schedule(template, self.NOW)
        sds.delete_definition(self.db.session, self.admin, template.id)
        summary, enqueue = self._run(self.NOW)
        enqueue.assert_not_called()
        schedule = self._schedule_row(schedule_id)
        self.assertFalse(schedule.enabled)
        self.assertEqual(schedule.last_error, sds.SCHEDULE_DEFINITION_DELETED % {'name': 'trivy-default'})
        self.assertEqual(len(self._schedule_audits()), 1)
