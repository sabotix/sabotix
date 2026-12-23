"""RETRO-01 part 3: run the Auto Risk Acceptance rules now, with a preview and an undo.

The rules already run daily over every open finding; this lets an admin see what they would accept now, accept it
now, and take it back. One selection and one claim for both paths:
- the candidates are each active rule's own query (`_rule_candidate_query`, which the daily engine uses);
- a finding goes to the first active rule, by id, that `_acceptance_refusal` lets accept it -- the check the daily
  engine re-runs at its acceptance boundary -- and is claimed with the same conditional UPDATE (`_claim_for_rule`);
- refusals carry a code, while their text (which the audit detail quotes) is unchanged.
Apply builds one pre-approved bundle per rule per run. Undo takes the finding out of that bundle and revokes the
bundle once it is empty; a finding a person changed since is left as it is.
A preview and an apply each read the rules and parse their scopes once, whatever the number of findings, and a rule
edited while an apply runs is never applied as a mix of its two versions.
"""
import ast
import inspect
import json
import os
import sys
import textwrap
import unittest
from datetime import date, datetime, timedelta, timezone
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from sqlalchemy import text

from tests import pg_support
from tests import sql_counter

KIND = 'auto_risk_acceptance'


class RetroAutoRaTestCase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config['TESTING'] = True
        cls.app.config['WTF_CSRF_ENABLED'] = False
        with cls.app.app_context():
            from services.migration_service import run_migrations
            run_migrations(cls.app)
            from models import db, User
            from models.native import NativeEnvironment, NativeProduct, NativeProject, NativeScanTool, NativeTest
            for uid, role in (('rra_admin', 'admin'), ('rra_person', 'user')):
                user = User(id=uid, name=uid, email=f'{uid}@test.com')
                user.role = role
                db.session.add(user)
            ids = {}
            for name in ('a', 'b'):
                portfolio = NativeProduct(name=f'RetroRaPortfolio-{name}')
                db.session.add(portfolio)
                db.session.flush()
                project = NativeProject(name=f'retrora-{name}', prod_type_id=portfolio.id)
                db.session.add(project)
                db.session.flush()
                env = NativeEnvironment(name='Tag Release', product_id=project.id)
                tool = NativeScanTool(name=f'Trivy Scan {name}')
                db.session.add_all([env, tool])
                db.session.flush()
                test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
                db.session.add(test)
                db.session.flush()
                ids[name] = (project.id, test.id)
            db.session.commit()
            cls.project_a, cls.test_a = ids['a']
            cls.project_b, cls.test_b = ids['b']

    def setUp(self):
        from models import db, User
        from services import retro_service
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db
        self.service = retro_service
        with db.engine.begin() as conn:
            for table in ('retro_run_item', 'retro_run', 'auto_risk_acceptance_rule',
                          'n_risk_acceptance_finding', 'n_risk_acceptance_revision', 'n_risk_acceptance',
                          'n_finding_lifecycle_event', 'n_note', 'n_finding'):
                conn.execute(text(f'DELETE FROM {table}'))
            conn.execute(text("DELETE FROM audit_log WHERE action IN ('auto_risk_accept', 'remove_finding_from_ra')"))
        self.admin = db.session.get(User, 'rra_admin')

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    # -- fixtures -----------------------------------------------------------------------------------------------------

    def _finding(self, test_id=None, severity='Low', risk_level='low', cve='CVE-2024-0001', **extra):
        from models.native import NativeFinding
        finding = NativeFinding(test_id=test_id or self.test_a, title=f'{severity} {cve}', severity=severity,
                                date=date.today(), active=True, false_p=False, duplicate=False, out_of_scope=False,
                                risk_accepted=False, risk_level=risk_level, cve=cve,
                                component_name='lodash', **extra)
        self.db.session.add(finding)
        self.db.session.commit()
        return finding

    def _rule(self, name, **values):
        from models.dashboard import AutoRiskAcceptanceRule
        values.setdefault('target_type', 'global')
        if 'cve' not in values and 'component_name' not in values:
            values['component_name'] = 'lodash'     # ARG-7: a rule names a CVE or a component; _finding's component
        rule = AutoRiskAcceptanceRule(rule_name=name, is_active=True, created_by_email='rra_admin@test.com',
                                      created_by_name='rra_admin', **values)
        self.db.session.add(rule)
        self.db.session.commit()
        return rule

    def _apply(self, run):
        self.service.start_apply(run.id, self.admin, confirm_count=run.eligible_count)
        with patch('utils.async_sync.trigger_finding_sync'):
            self.service.execute_apply(self.app, run.id)
        return self._run(run.id)

    def _run(self, run_id):
        from models.retro import RetroRun
        self.db.session.expire_all()
        return self.db.session.get(RetroRun, run_id)

    def _finding_now(self, finding_id):
        from models.native import NativeFinding
        self.db.session.expire_all()
        return self.db.session.get(NativeFinding, finding_id)

    # -- one selection, one claim -------------------------------------------------------------------------------------

    def test_a_secret_or_licence_finding_is_refused_by_the_preview_and_the_apply(self):
        """ARG-7: the retroactive run decides through _acceptance_refusal like the daily engine, so a finding whose
        class is secret or licence is refused with its own reason even when the rule's component matches it."""
        from services.retro_auto_ra import AutoRiskAcceptanceKind
        package = self._finding()
        secret = self._finding(tags=['secret'])
        licence = self._finding(tags=['license'])
        self._rule('Low lodash', component_name='lodash', max_severity='Low')
        run = self.service.preview(KIND, self.admin)
        self.assertEqual((run.candidate_count, run.eligible_count), (3, 1))
        self.assertEqual(json.loads(run.reasons_json), {'never_auto_accepted': 2})
        self.assertEqual(str(AutoRiskAcceptanceKind().reason_label('never_auto_accepted')),
                         'Secret and licence findings are never auto-accepted')
        run = self._apply(run)
        self.assertEqual((run.status, run.applied_count), ('applied', 1))
        self.assertTrue(self._finding_now(package.id).risk_accepted)
        self.assertFalse(self._finding_now(secret.id).risk_accepted)
        self.assertFalse(self._finding_now(licence.id).risk_accepted)

    def test_a_stored_rule_without_cve_or_component_accepts_nothing(self):
        """ARG-7: _parse_rule refuses it, so it selects no candidate."""
        self._finding()
        self._rule('Stored before ARG-7', cve='', component_name=None, max_severity='Low')
        run = self.service.preview(KIND, self.admin)
        self.assertEqual((run.candidate_count, run.eligible_count), (0, 0))

    def test_the_daily_engine_and_the_kind_share_the_selection_and_the_claim(self):
        from services import retro_auto_ra, risk_approval_service as ras

        def called(fn):
            tree = ast.parse(textwrap.dedent(inspect.getsource(fn)))
            return {n.func.attr if isinstance(n.func, ast.Attribute) else n.func.id
                    for n in ast.walk(tree) if isinstance(n, ast.Call)
                    and isinstance(n.func, (ast.Attribute, ast.Name))}

        self.assertIn('_rule_candidate_query', called(ras.run_auto_risk_acceptance_rules))
        self.assertIn('_claim_for_rule', called(ras.create_pre_approved))
        self.assertIn('_new_auto_rule_bundle', called(ras.create_pre_approved))
        self.assertIn('_rule_candidate_query', called(retro_auto_ra.AutoRiskAcceptanceKind.candidates))
        self.assertIn('_accepting_rule', called(retro_auto_ra.AutoRiskAcceptanceKind.decide))
        self.assertIn('_acceptance_refusal', called(ras._accepting_rule))
        self.assertIn('_claim_for_rule', called(retro_auto_ra.AutoRiskAcceptanceKind.apply))

    def test_refusal_text_is_unchanged_and_carries_a_code(self):
        from services.risk_approval_service import _acceptance_refusal, parse_rule_scope, rule_severity_allowlist
        rule = self._rule('Low only', max_severity='Low')
        high = self._finding(severity='High')
        refusal = _acceptance_refusal(self.db.session, high, rule, *parse_rule_scope(rule),
                                      rule_severity_allowlist(rule), None)
        self.assertEqual(refusal, "severity 'High' above the rule's limit")
        self.assertEqual(refusal.code, 'severity_above_limit')

    # -- preview ------------------------------------------------------------------------------------------------------

    def test_preview_counts_what_the_rules_would_accept_now(self):
        accepted = self._finding()
        high = self._finding(severity='High')
        urgent = self._finding(risk_level='urgent')
        other_cve = self._finding(cve='CVE-2024-9999')
        outside = self._finding(test_id=self.test_b)
        self._rule('Low lodash in A', target_type='project', target_ids=str(self.project_a),
                   cve='CVE-2024-0001', max_severity='Medium')
        run = self.service.preview(KIND, self.admin)
        self.assertEqual(run.eligible_count, 1)
        self.assertEqual([row['id'] for row in json.loads(run.sample_json)], [accepted.id])
        self.assertEqual(json.loads(run.sample_json)[0]['rule'], 'Low lodash in A')
        self.assertEqual(json.loads(run.reasons_json), {'urgent': 1})   # the rule's own query left `high` out
        self.assertFalse(self._finding_now(accepted.id).risk_accepted)
        self.assertNotIn(other_cve.id, [i.finding_id for i in run.items])
        self.assertNotIn(outside.id, [i.finding_id for i in run.items])
        self.assertNotIn(high.id, [i.finding_id for i in run.items])
        self.assertNotIn(urgent.id, [i.finding_id for i in run.items])

    def test_a_rule_change_after_the_preview_refuses_the_apply(self):
        self._finding()
        rule = self._rule('Low', max_severity='Low')
        run = self.service.preview(KIND, self.admin)
        rule.max_severity = 'Medium'
        self.db.session.commit()
        with self.assertRaises(self.service.RetroRefused) as caught:
            self.service.start_apply(run.id, self.admin, confirm_count=1)
        self.assertEqual(caught.exception.code, 'settings_changed')

    def test_a_corrupt_rule_accepts_nothing(self):
        self._finding()
        self._rule('Broken', target_type='product', target_ids='1,corrupt')
        run = self.service.preview(KIND, self.admin)
        self.assertEqual((run.candidate_count, run.eligible_count), (0, 0))

    # -- apply --------------------------------------------------------------------------------------------------------

    def test_apply_builds_one_bundle_per_rule_like_the_daily_engine(self):
        from models import AuditLog
        from models.native import NativeRiskAcceptance, NativeRiskAcceptanceFinding
        first, second = self._finding(), self._finding()
        medium = self._finding(cve='CVE-2024-0002', severity='Medium')
        self._rule('Low', max_severity='Low')
        self._rule('Also low', max_severity='Low')             # a later rule: never reached for these
        self._rule('One CVE', cve='CVE-2024-0002')
        run = self._apply(self.service.preview(KIND, self.admin))
        self.assertEqual((run.status, run.applied_count), ('applied', 3))
        bundles = self.db.session.query(NativeRiskAcceptance).order_by(NativeRiskAcceptance.id).all()
        self.assertEqual(len(bundles), 2)
        self.assertTrue(all(b.status == 'approved' and b.origin == 'auto_rule' for b in bundles))
        self.assertEqual(bundles[0].name, f"Auto-Rule: Low (retroactive run #{run.id})")
        members = {b.id: sorted(l.finding_id for l in self.db.session.query(NativeRiskAcceptanceFinding)
                                .filter_by(risk_acceptance_id=b.id)) for b in bundles}
        self.assertEqual(members[bundles[0].id], sorted([first.id, second.id]))
        self.assertEqual(members[bundles[1].id], [medium.id])
        self.assertTrue(all(self._finding_now(f.id).risk_accepted for f in (first, second, medium)))
        from models.native import NativeRiskAcceptanceRevision
        revision = (self.db.session.query(NativeRiskAcceptanceRevision)
                    .filter_by(risk_acceptance_id=bundles[0].id).one())
        self.assertEqual(sorted(revision.finding_ids), sorted([first.id, second.id]))
        entries = self.db.session.query(AuditLog).filter_by(action='auto_risk_accept').all()
        self.assertEqual(len(entries), 3)
        self.assertTrue(all(e.user_name == 'Auto risk acceptance rule' for e in entries))
        self.assertTrue(all(f'retroactive run #{run.id}' in e.detail and 'rra_admin@test.com' in e.detail
                            for e in entries))

    def test_a_rule_creator_without_a_user_row_does_not_break_the_batch(self):
        """The creator lookup creates a missing user and commits; that must happen before any item's savepoint."""
        from models.native import NativeAppUser, NativeRiskAcceptance
        self._finding(), self._finding()
        self._rule('Low', max_severity='Low')
        self.db.session.query(NativeAppUser).filter_by(email='rra_admin@test.com').delete()
        self.db.session.commit()
        run = self._apply(self.service.preview(KIND, self.admin))
        self.assertEqual((run.status, run.applied_count), ('applied', 2))
        ra = self.db.session.query(NativeRiskAcceptance).one()
        approver = self.db.session.get(NativeAppUser, ra.approved_by_id)
        self.assertEqual(approver.email, 'rra_admin@test.com')

    def test_apply_skips_a_finding_decided_since_the_preview(self):
        from models.native import NativeFinding
        finding = self._finding()
        self._rule('Low', max_severity='Low')
        run = self.service.preview(KIND, self.admin)
        self.db.session.get(NativeFinding, finding.id).severity = 'High'
        self.db.session.commit()
        run = self._apply(run)
        self.assertEqual((run.applied_count, run.skipped_count), (0, 1))
        self.assertEqual(run.items.one().reason_code, 'severity_above_limit')

    # -- the rules are read once per preview and per apply (ultrareview, 2026-09-30) ----------------------------------

    def _rule_reads(self, fn):
        """(fn's result, queries on the rule table, rule parses) while fn runs."""
        from services import risk_approval_service as ras
        with sql_counter.statements(self.db.engine, where=lambda s, p: 'FROM auto_risk_acceptance_rule' in s) as statements:
            with patch.object(ras, '_parse_rule', wraps=ras._parse_rule) as parse:
                result = fn()
        return result, len(statements), parse.call_count

    def _two_rules(self):
        self._rule('Low in A', target_type='project', target_ids=str(self.project_a), max_severity='Low')
        self._rule('One CVE', cve='CVE-2024-0002')

    def test_a_preview_reads_the_rules_a_constant_number_of_times(self):
        self._two_rules()
        for _ in range(2):
            self._finding()
        small, small_queries, small_parses = self._rule_reads(lambda: self.service.preview(KIND, self.admin))
        for _ in range(8):
            self._finding()
        large, large_queries, large_parses = self._rule_reads(lambda: self.service.preview(KIND, self.admin))
        self.assertEqual((small.eligible_count, large.eligible_count), (2, 10))
        self.assertEqual({row['rule'] for row in json.loads(large.sample_json)}, {'Low in A'})
        self.assertEqual((large_queries, large_parses), (small_queries, small_parses))
        self.assertLessEqual(large_queries, 3)      # the fingerprint, the candidates, the decisions

    def _creator_user_row(self):
        """The rules' creator as a native user. An apply looks it up before its first item and creates it when missing,
        and that commit makes the session reload every rule it holds (one read per rule, once). Whether the row exists
        depends on which test of the class ran before (the class keeps its n_app_user rows), so a test that counts
        rule reads creates it first: it measures the growth with the findings, not the one-off of a missing row."""
        self.app.config['DOJO_SERVICE'].resolve_native_user_id('rra_admin@test.com', display_name='rra_admin')

    def test_an_apply_reads_the_rules_a_constant_number_of_times(self):
        self._two_rules()
        self._creator_user_row()
        reads = []
        for count in (2, 8):
            for _ in range(count):
                self._finding()
            preview = self.service.preview(KIND, self.admin)
            run, queries, parses = self._rule_reads(lambda: self._apply(preview))
            self.assertEqual((run.status, run.applied_count), ('applied', count))
            reads.append((queries, parses))
        self.assertEqual(reads[0], reads[1])

    def test_a_rule_edited_during_an_apply_is_never_applied_as_a_mix(self):
        """The run reads the rule once. Were its columns reloaded after a batch commit, under limits parsed from the
        old row, the rule below would accept `moved` -- which neither its old version (another CVE) nor its new one
        (Info only) accepts."""
        from models.native import NativeFinding
        from services import retro_auto_ra
        first_id, moved_id = self._finding().id, self._finding().id
        rule_id = self._rule('One CVE, low', cve='CVE-2024-0001', max_severity='Low').id
        run = self.service.preview(KIND, self.admin)
        self.db.session.get(NativeFinding, moved_id).cve = 'CVE-2024-5555'
        self.db.session.commit()
        original = retro_auto_ra.AutoRiskAcceptanceKind.apply

        def edits_the_rule_after_the_first(kind, session, finding, snapshot, ctx):
            ref = original(kind, session, finding, snapshot, ctx)
            if finding.id == first_id:
                with self.db.engine.begin() as conn:
                    conn.execute(text("UPDATE auto_risk_acceptance_rule SET cve = NULL, component_name = 'lodash', "
                                      "max_severity = 'Info' WHERE id = :id"), {'id': rule_id})
            return ref

        with patch.object(self.service, 'BATCH_SIZE', 1), \
                patch.object(retro_auto_ra.AutoRiskAcceptanceKind, 'apply', edits_the_rule_after_the_first):
            run = self._apply(run)
        self.assertEqual((run.status, run.applied_count, run.skipped_count), ('applied', 1, 1))
        self.assertTrue(self._finding_now(first_id).risk_accepted)
        self.assertFalse(self._finding_now(moved_id).risk_accepted)

    # -- undo ---------------------------------------------------------------------------------------------------------

    def test_undo_takes_findings_out_and_revokes_the_empty_bundle(self):
        from models.native import NativeRiskAcceptance
        first, second = self._finding(), self._finding()
        self._rule('Low', max_severity='Low')
        run = self._apply(self.service.preview(KIND, self.admin))
        self.service.start_undo(run.id, self.admin)
        with patch('utils.async_sync.trigger_finding_sync'):
            self.service.execute_undo(self.app, run.id)
        run = self._run(run.id)
        self.assertEqual((run.status, run.undone_count), ('undone', 2))
        for finding in (first, second):
            now = self._finding_now(finding.id)
            self.assertEqual((now.risk_accepted, now.active), (False, True))
        self.assertEqual(self.db.session.query(NativeRiskAcceptance).one().status, 'revoked')

    def test_undo_leaves_what_a_person_changed(self):
        from models.native import NativeRiskAcceptance
        from services.finding_state_service import manual_expire_risk_acceptance
        from utils.audit import human_actor
        kept = self._finding()
        self._rule('Low', max_severity='Low')
        run = self._apply(self.service.preview(KIND, self.admin))
        ra = self.db.session.query(NativeRiskAcceptance).one()
        person = self.db.session.get(__import__('models').User, 'rra_person')
        ok, _msg, _ids = manual_expire_risk_acceptance(self.db.session, ra.id, actor_email=person.email,
                                                       actor_name=person.name, actor=human_actor(person))
        self.assertTrue(ok)
        self.service.start_undo(run.id, self.admin)
        self.service.execute_undo(self.app, run.id)
        run = self._run(run.id)
        self.assertEqual((run.undone_count, run.undo_skipped_count), (0, 1))
        self.assertEqual(self._run(run.id).items.one().state, 'undo_skipped')
        self.assertEqual(self.db.session.query(NativeRiskAcceptance).one().status, 'expired')
        self.assertTrue(self._finding_now(kept.id).active)

    # -- the shared path stays whole ----------------------------------------------------------------------------------

    def test_remove_finding_can_join_a_callers_transaction(self):
        from models.native import NativeRiskAcceptance
        from services.finding_state_service import remove_finding_from_risk_acceptance
        from utils.audit import system_actor
        finding = self._finding()
        self._rule('Low', max_severity='Low')
        self._apply(self.service.preview(KIND, self.admin))
        ra_id = self.db.session.query(NativeRiskAcceptance.id).scalar()
        ok, _ = remove_finding_from_risk_acceptance(self.db.session, ra_id, finding.id,
                                                    actor=system_actor('test'), commit=False)
        self.assertTrue(ok)
        self.db.session.rollback()
        self.assertTrue(self._finding_now(finding.id).risk_accepted)

    def test_the_page_offers_it(self):
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = 'rra_admin'
            sess['_fresh'] = True
        body = client.get('/config/retroactive-actions/').get_data(as_text=True)
        self.assertIn('data-retro-kind="auto_risk_acceptance"', body)
        self.assertIn('Auto risk acceptance rules', body)


if __name__ == '__main__':
    unittest.main()
