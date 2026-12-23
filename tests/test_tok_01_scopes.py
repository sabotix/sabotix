"""TOK-01 part 1: known scopes, the scope table, migration 174 and the one decision function.

- A scope outside KNOWN_SCOPES is refused when a token is made; `admin` is no longer a super-scope (K5).
- `api_token_scope` holds exactly one of project / portfolio per row; `api_token.all_projects` is the explicit
  "every project" mark (K1).
- `token_allows_project` is the one place that says whether a token may act on a project for a scope; `scan` and
  `scan_logs` need a project or portfolio row even on an all-projects token (K2 recommendation, PROJECT_SCOPED_ONLY).
- Migration 174: table, CHECK, column; existing tokens get the named default (K2, one constant); an `admin` token
  is rewritten to read,import,gate only, never scan (K5); runs twice without undoing an admin's later choice.
- Review fixes (2026-09-30): the shared key is recognised by type, not by a `legacy-` name; an import that moves a
  project needs the destination portfolio too; a resource with no project passes an all-projects token.
"""
import logging
import os
import unittest
from unittest import mock

from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from tests import pg_support

os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')


class TokenScopeTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import db
        from models.native import NativeProduct, NativeProject
        self.db = db
        self.portfolio = NativeProduct(name='contoso')
        self.other_portfolio = NativeProduct(name='driftwood')
        db.session.add_all([self.portfolio, self.other_portfolio])
        db.session.flush()
        self.project = NativeProject(name='contoso-engine', prod_type_id=self.portfolio.id)
        self.sibling = NativeProject(name='contoso-gateway', prod_type_id=self.portfolio.id)
        self.other = NativeProject(name='driftwood-api', prod_type_id=self.other_portfolio.id)
        db.session.add_all([self.project, self.sibling, self.other])
        db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    # -- known scopes (K5) ------------------------------------------------------------------------------------------

    def test_an_unknown_scope_is_refused(self):
        from services.api_token_service import UnknownScopeError, generate_api_token
        for scopes in ('read,bogus', 'admin', 'read, Admin'):
            with self.subTest(scopes=scopes), self.assertRaises(UnknownScopeError):
                generate_api_token(f'bad-{scopes}', scopes=scopes)
        from models import ApiToken
        self.assertEqual(self.db.session.query(ApiToken).count(), 0)

    def test_scopes_are_normalised(self):
        from services.api_token_service import generate_api_token
        token, _ = generate_api_token('ok', scopes=' read , import,read ', all_projects=True)
        self.assertEqual(token.scopes, 'read,import')

    def test_admin_is_not_a_super_scope(self):
        from models import ApiToken
        from services.api_token_service import token_has_scope
        token = ApiToken(name='old-admin', token_hash='x' * 64, token_prefix='sec_live_x', scopes='admin')
        self.assertFalse(token_has_scope(token, 'scan'))
        self.assertFalse(token_has_scope(token, 'read'))

    # -- the table (K1) -----------------------------------------------------------------------------------------------

    def test_a_row_names_exactly_one_of_project_and_portfolio(self):
        from models import ApiTokenScope
        from services.api_token_service import generate_api_token
        token, _ = generate_api_token('t', scopes='read')
        for kwargs in ({}, {'project_id': self.project.id, 'portfolio_id': self.portfolio.id}):
            with self.subTest(kwargs=kwargs):
                self.db.session.add(ApiTokenScope(api_token_id=token.id, **kwargs))
                with self.assertRaises(IntegrityError):
                    self.db.session.commit()
                self.db.session.rollback()

    def test_rows_go_with_their_token_and_project(self):
        from models import ApiToken, ApiTokenScope
        from services.api_token_service import generate_api_token
        token, _ = generate_api_token('t', scopes='read', project_ids=[self.other.id])
        self.assertEqual(self.db.session.query(ApiTokenScope).count(), 1)
        self.db.session.delete(self.other)
        self.db.session.commit()
        self.assertEqual(self.db.session.query(ApiTokenScope).count(), 0)
        token2, _ = generate_api_token('t2', scopes='read', portfolio_ids=[self.portfolio.id])
        self.db.session.delete(self.db.session.get(ApiToken, token2.id))
        self.db.session.commit()
        self.assertEqual(self.db.session.query(ApiTokenScope).count(), 0)

    # -- the decision (K1, K2) -----------------------------------------------------------------------------------------

    def test_a_project_row_allows_that_project_only(self):
        from services.api_token_service import generate_api_token, token_allows_project
        token, _ = generate_api_token('t', scopes='read,import,scan', project_ids=[self.project.id])
        for scope in ('read', 'import', 'scan'):
            self.assertTrue(token_allows_project(token, self.project.id, scope), scope)
            self.assertFalse(token_allows_project(token, self.sibling.id, scope), scope)
            self.assertFalse(token_allows_project(token, self.other.id, scope), scope)
        self.assertFalse(token_allows_project(token, None, 'read'))

    def test_a_portfolio_row_allows_its_projects(self):
        from services.api_token_service import generate_api_token, token_allows_project
        token, _ = generate_api_token('t', scopes='scan', portfolio_ids=[self.portfolio.id])
        self.assertTrue(token_allows_project(token, self.project.id, 'scan'))
        self.assertTrue(token_allows_project(token, self.sibling.id, 'scan'))
        self.assertFalse(token_allows_project(token, self.other.id, 'scan'))

    def test_all_projects_opens_read_import_gate_but_not_scanning(self):
        from services.api_token_service import (generate_api_token, project_scope_missing,
                                                token_allows_project)
        token, _ = generate_api_token('t', scopes='read,import,gate,scan,scan_logs', all_projects=True)
        for scope in ('read', 'import', 'gate'):
            self.assertTrue(token_allows_project(token, self.other.id, scope), scope)
        for scope in ('scan', 'scan_logs'):
            self.assertFalse(token_allows_project(token, self.other.id, scope), scope)
            self.assertTrue(project_scope_missing(token, scope), scope)
        self.assertFalse(project_scope_missing(token, 'read'))

    def test_the_scanning_rule_is_one_switch(self):
        from services import api_token_service as svc
        token, _ = svc.generate_api_token('t', scopes='scan', all_projects=True)
        with mock.patch.object(svc, 'PROJECT_SCOPED_ONLY', frozenset()):
            self.assertTrue(svc.token_allows_project(token, self.other.id, 'scan'))
            self.assertFalse(svc.project_scope_missing(token, 'scan'))

    def test_the_shared_api_key_reads_imports_and_gates_but_never_scans(self):
        """TOK-01 K6 (user, 2026-09-30): the shared API_KEY keeps read, import and gate on every project and nothing
        else; it used to pass every scope check, scanning and `admin` included."""
        from services.api_token_service import (LegacyTokenWrapper, allowed_project_ids, token_allows_project,
                                                token_has_scope)
        legacy = LegacyTokenWrapper()
        for scope in ('read', 'import', 'gate'):
            self.assertTrue(token_has_scope(legacy, scope), scope)
            self.assertTrue(token_allows_project(legacy, self.other.id, scope), scope)
        for scope in ('scan', 'scan_logs', 'admin'):
            self.assertFalse(token_has_scope(legacy, scope), scope)
        for scope in ('scan', 'scan_logs'):
            self.assertFalse(token_allows_project(legacy, self.other.id, scope), scope)
        self.assertIsNone(allowed_project_ids(legacy, 'read'))

    def test_a_new_project_in_a_portfolio(self):
        from services.api_token_service import generate_api_token, token_allows_new_project
        in_portfolio, _ = generate_api_token('p', scopes='import', portfolio_ids=[self.portfolio.id])
        one_project, _ = generate_api_token('q', scopes='import', project_ids=[self.project.id])
        everything, _ = generate_api_token('r', scopes='import', all_projects=True)
        self.assertTrue(token_allows_new_project(in_portfolio, self.portfolio.id, 'import'))
        self.assertFalse(token_allows_new_project(in_portfolio, self.other_portfolio.id, 'import'))
        self.assertFalse(token_allows_new_project(one_project, self.portfolio.id, 'import'))
        self.assertTrue(token_allows_new_project(everything, None, 'import'))       # a new portfolio too
        self.assertFalse(token_allows_new_project(in_portfolio, None, 'import'))

    # -- review fixes (2026-09-30) ------------------------------------------------------------------------------------

    def test_a_token_named_legacy_is_not_the_shared_key(self):
        """Fix 1: `_is_legacy` used to be `name.startswith('legacy-')`, so this token ignored its row."""
        from services.api_token_service import (allowed_project_ids, generate_api_token, project_scope_missing,
                                                token_allows_import, token_allows_new_project, token_allows_project)
        token, _ = generate_api_token('legacy-ci', scopes='read,import,gate,scan', project_ids=[self.project.id])
        for scope in ('read', 'import', 'gate', 'scan'):
            self.assertTrue(token_allows_project(token, self.project.id, scope), scope)
            self.assertFalse(token_allows_project(token, self.other.id, scope), scope)
        self.assertTrue(token_allows_import(self.db.session, token, 'contoso-engine', 'contoso'))
        self.assertFalse(token_allows_import(self.db.session, token, 'driftwood-api', 'driftwood'))
        self.assertFalse(token_allows_import(self.db.session, token, 'brand-new', 'contoso'))
        self.assertFalse(token_allows_new_project(token, None, 'import'))
        self.assertEqual(allowed_project_ids(token, 'read'), {self.project.id})
        unscoped, _ = generate_api_token('legacy-scanner', scopes='scan', all_projects=True)
        self.assertTrue(project_scope_missing(unscoped, 'scan'))

    def test_an_import_that_moves_a_project_needs_the_portfolio_it_leaves_too(self):
        from services.api_token_service import (IMPORT_MOVE_OUT_REFUSED, IMPORT_MOVE_REFUSED, LegacyTokenWrapper,
                                                generate_api_token, import_scope_refusal)
        s = self.db.session
        dest_only, _ = generate_api_token('d', scopes='import', project_ids=[self.project.id],
                                          portfolio_ids=[self.other_portfolio.id])
        both, _ = generate_api_token('b', scopes='import', project_ids=[self.project.id],
                                     portfolio_ids=[self.portfolio.id, self.other_portfolio.id])
        everything, _ = generate_api_token('e', scopes='import', all_projects=True)
        self.assertEqual(import_scope_refusal(s, dest_only, 'contoso-engine', 'driftwood'), IMPORT_MOVE_OUT_REFUSED)
        self.assertIsNone(import_scope_refusal(s, dest_only, 'contoso-engine', 'driftwood', moves_projects=False))
        self.assertIsNone(import_scope_refusal(s, dest_only, 'contoso-engine', 'contoso'))
        self.assertIsNone(import_scope_refusal(s, both, 'contoso-engine', 'driftwood'))
        self.assertEqual(import_scope_refusal(s, both, 'contoso-engine', 'brand-new'), IMPORT_MOVE_REFUSED)
        for token in (everything, LegacyTokenWrapper()):
            self.assertIsNone(import_scope_refusal(s, token, 'contoso-engine', 'driftwood'))

    def test_an_import_that_moves_a_project_needs_the_destination_too(self):
        """Fix 2: v2 moves an existing project to the portfolio it is sent with (ImportService._resolve_by_name)."""
        from services.api_token_service import LegacyTokenWrapper, generate_api_token, token_allows_import
        s = self.db.session
        one_project, _ = generate_api_token('p', scopes='import', project_ids=[self.project.id])
        in_portfolio, _ = generate_api_token('q', scopes='import', portfolio_ids=[self.portfolio.id])
        both, _ = generate_api_token('r', scopes='import', portfolio_ids=[self.portfolio.id, self.other_portfolio.id])
        everything, _ = generate_api_token('s', scopes='import', all_projects=True)
        for token in (one_project, in_portfolio):
            self.assertFalse(token_allows_import(s, token, 'contoso-engine', 'driftwood'), token.name)
            self.assertFalse(token_allows_import(s, token, 'contoso-engine', 'brand-new'), token.name)
            self.assertFalse(token_allows_import(s, token, 'contoso-engine', ' contoso'), token.name)  # a new one
            self.assertTrue(token_allows_import(s, token, 'contoso-engine', 'contoso'), token.name)
            self.assertTrue(token_allows_import(s, token, 'contoso-engine', None), token.name)
            self.assertFalse(token_allows_import(s, token, 'driftwood-api', 'driftwood'), token.name)
            # v3 never moves a project (409), so it asks without the move rule.
            self.assertTrue(token_allows_import(s, token, 'contoso-engine', 'driftwood', moves_projects=False))
        self.assertTrue(token_allows_import(s, both, 'contoso-engine', 'driftwood'))
        self.assertFalse(token_allows_import(s, both, 'contoso-engine', 'brand-new'))  # creating a portfolio
        for token in (everything, LegacyTokenWrapper()):
            self.assertTrue(token_allows_import(s, token, 'contoso-engine', 'driftwood'))
            self.assertTrue(token_allows_import(s, token, 'contoso-engine', 'brand-new'))

    def test_the_check_and_the_import_read_names_alike(self):
        """Fix 2: the token check and ImportService._resolve_by_name share one lookup (find_named_target), so the
        project and the portfolio the check judges are the ones the import writes."""
        from services.import_service import find_named_target
        s = self.db.session
        exact = find_named_target(s, 'contoso-engine', 'driftwood')
        self.assertEqual((exact.project.id, exact.portfolio.id, exact.moves_project),
                         (self.project.id, self.other_portfolio.id, True))
        self.assertFalse(find_named_target(s, 'contoso-engine', 'contoso').moves_project)
        self.assertFalse(find_named_target(s, 'contoso-engine', None).moves_project)
        spaced = find_named_target(s, 'contoso-engine', ' contoso')
        self.assertEqual((spaced.portfolio, spaced.moves_project), (None, True))
        self.assertIsNone(find_named_target(s, 'contoso-engine ', 'contoso').project)

    def test_a_resource_without_a_project_passes_an_all_projects_token_only(self):
        """Fix 4: a scan job whose environment has no project is outside every row, but not outside all projects."""
        from services.api_token_service import LegacyTokenWrapper, generate_api_token, token_allows_project
        everything, _ = generate_api_token('e', scopes='read,import,gate,scan', all_projects=True,
                                           project_ids=[self.project.id])
        rows, _ = generate_api_token('r', scopes='read,import,gate', project_ids=[self.project.id],
                                     portfolio_ids=[self.portfolio.id])
        for scope in ('read', 'import', 'gate'):
            self.assertTrue(token_allows_project(everything, None, scope), scope)
            self.assertTrue(token_allows_project(LegacyTokenWrapper(), None, scope), scope)
            self.assertFalse(token_allows_project(rows, None, scope), scope)
        self.assertFalse(token_allows_project(everything, None, 'scan'))       # scanning needs a project row

    # -- migration 174 ------------------------------------------------------------------------------------------------

    def _as_before_174(self):
        with self.db.engine.begin() as conn:
            conn.execute(text('DROP TABLE api_token_scope'))
            conn.execute(text('ALTER TABLE api_token DROP COLUMN all_projects'))
            for name, scopes in (('ci', 'read,import,gate'), ('old-admin', 'admin'),
                                 ('admin-and-logs', 'admin,scan_logs'), ('scanner', 'read,scan')):
                conn.execute(text("INSERT INTO api_token (name, token_hash, token_prefix, scopes, is_active, created_at) "
                                  "VALUES (:n, :h, 'sec_live_xx', :s, true, now())"),
                             {'n': name, 'h': name.ljust(64, 'x'), 's': scopes})

    def _tokens(self):
        with self.db.engine.connect() as conn:
            return {r.name: (r.scopes, r.all_projects)
                    for r in conn.execute(text('SELECT name, scopes, all_projects FROM api_token'))}

    def test_migration_174_marks_existing_tokens_and_rewrites_admin(self):
        from services import migration_service
        self._as_before_174()
        with self.assertLogs(migration_service.logger, logging.INFO) as logs:
            migration_service._migrate_174_api_token_scope(self.app)
        default = migration_service.EXISTING_TOKENS_ALL_PROJECTS_174
        self.assertEqual(self._tokens(), {
            'ci': ('read,import,gate', default),
            'old-admin': ('read,import,gate', default),
            'admin-and-logs': ('read,import,gate,scan_logs', default),
            'scanner': ('read,scan', default),
        })
        self.assertTrue(any('2 token(s)' in line for line in logs.output), logs.output)

    def test_migration_174_runs_twice_and_keeps_a_later_choice(self):
        from services import migration_service
        self._as_before_174()
        migration_service._migrate_174_api_token_scope(self.app)
        with self.db.engine.begin() as conn:
            conn.execute(text("UPDATE api_token SET all_projects = false WHERE name = 'ci'"))
        migration_service._migrate_174_api_token_scope(self.app)
        self.assertFalse(self._tokens()['ci'][1])
        with self.db.engine.begin() as conn:
            conn.execute(text("INSERT INTO api_token_scope (api_token_id, project_id, created_at) "
                              "SELECT id, :p, now() FROM api_token WHERE name = 'scanner'"), {'p': self.project.id})

    def test_migration_174_default_is_the_recommendation(self):
        from services import migration_service
        self.assertIs(migration_service.EXISTING_TOKENS_ALL_PROJECTS_174, True)

