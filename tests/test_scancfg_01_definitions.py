"""SCANCFG-01 phase 1: saved scan definitions of a Project (model, catalogue, validators, writes).

Plan: internal plan SCANCFG-01. Phase 2 changed two expectations here: a Gitleaks definition is
accepted (phase 3's adapter) and a list value with no letter or digit (`*`) is refused. Run with
`vm_pytest.sh --guard-lite <wt> scancfg-p1 tests/test_scancfg_01_definitions.py
tests/test_manual_scan_phase01_contracts.py tests/test_lifecycle_23_bulk_cascade_delete.py -q -n 2`.

- migration 250 creates the two tables, the three nullable columns and the index, and is a no-op when run again;
- every change is a new version with one append-only revision, committed with its audit row; a no-op is neither;
- K3: the Project's maintainer or owner, an admin or a sec_admin writes; a developer or a viewer is refused and
  nothing is written;
- the typed options of Semgrep, Trivy, Trivy Image and Gitleaks are accepted and normalized; unknown options and bad
  values are refused;
- K4: extra arguments are an allow-listed token list: protected and unknown flags, short flags, positional tokens,
  shell-ish tokens, addresses, paths outside /workspace/src, overlong and secret-shaped tokens are refused; the flags
  the argv builders write are all protected;
- `apply_definition` freezes the options under the keys the argv builders read;
- deleting an environment archives the definition bound to it instead of widening it.
"""
import os
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from sqlalchemy import text

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests import pg_support

DIGEST_REF = 'registry.example/app@sha256:' + 'a' * 64


class _Base(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        os.environ['DISABLE_SCHEDULER'] = '1'
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)
        with cls.app.app_context():
            from services.migration_service import run_migrations
            run_migrations(cls.app)
            from models import db, User
            from models.native import NativeEnvironment, NativeProduct, NativeProject, NativeProjectMember
            portfolio = NativeProduct(name='ScanCfgPortfolio')
            db.session.add(portfolio)
            db.session.flush()
            one = NativeProject(name='scancfg-one', prod_type_id=portfolio.id)
            two = NativeProject(name='scancfg-two', prod_type_id=portfolio.id)
            db.session.add_all([one, two])
            db.session.flush()
            env1 = NativeEnvironment(name='Main', product_id=one.id)
            env2 = NativeEnvironment(name='Main', product_id=two.id)
            db.session.add_all([env1, env2])
            for user_id, role in (('cfg_admin', 'admin'), ('cfg_secadmin', 'sec_admin'), ('cfg_maintainer', 'user'),
                                  ('cfg_owner', 'user'), ('cfg_developer', 'user'), ('cfg_viewer', 'user')):
                user = User(id=user_id, name=user_id, email=f'{user_id}@test.com')
                user.role = role
                db.session.add(user)
            db.session.flush()
            for user_id, level in (('cfg_maintainer', 'maintainer'), ('cfg_owner', 'owner'),
                                   ('cfg_developer', 'developer')):
                db.session.add(NativeProjectMember(product_id=one.id, user_id=user_id, access_level=level))
            cls.project1, cls.project2 = one.id, two.id
            cls.env1, cls.env2 = env1.id, env2.id
            db.session.commit()
            db.session.remove()

    def setUp(self):
        from models import db
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db
        with db.engine.begin() as conn:
            conn.execute(text('UPDATE manual_scan_job SET definition_id = NULL'))
            conn.execute(text('UPDATE scan_schedule SET definition_id = NULL'))
            conn.execute(text('DELETE FROM scan_definition_revision'))
            conn.execute(text('DELETE FROM scan_definition'))
            conn.execute(text("DELETE FROM audit_log WHERE action LIKE 'scan_definition%'"))
        from services import scan_definition_service as sds
        self.sds = sds

    def tearDown(self):
        self.db.session.rollback()
        self.db.session.remove()
        self.ctx.pop()

    def user(self, user_id):
        from models import User
        return self.db.session.get(User, user_id)

    def create(self, user_id='cfg_maintainer', **kwargs):
        kwargs.setdefault('project_id', self.project1)
        kwargs.setdefault('name', 'trivy-strict')
        kwargs.setdefault('scanner', 'Trivy')
        return self.sds.create_definition(self.db.session, self.user(user_id), **kwargs)

    def audits(self, action=None):
        from models.dashboard import AuditLog
        query = self.db.session.query(AuditLog).filter(AuditLog.action.like('scan_definition%'))
        if action:
            query = query.filter(AuditLog.action == action)
        return query.order_by(AuditLog.id).all()

    def count(self, table):
        return self.db.session.execute(text(f'SELECT count(*) FROM {table}')).scalar()


class MigrationTest(_Base):

    def _catalog(self):
        with self.db.engine.begin() as conn:
            tables = {table: conn.execute(text('SELECT to_regclass(:t)'), {'t': table}).scalar() is not None
                      for table in ('scan_definition', 'scan_definition_revision', 'idx_manual_scan_job_definition')}
            columns = {(table, column): bool(conn.execute(text(
                'SELECT 1 FROM pg_attribute WHERE attrelid = to_regclass(:t) AND attname = :c AND NOT attisdropped'),
                {'t': table, 'c': column}).scalar())
                for table, column in (('manual_scan_job', 'definition_id'), ('manual_scan_job', 'definition_version'),
                                      ('scan_schedule', 'definition_id'))}
        return tables, columns

    def test_migration_250_creates_everything_and_is_a_no_op_when_run_again(self):
        from services.migration_service import _migrate_250_scan_definitions as m250
        self.assertFalse(m250(self.app), 'the models built everything already')
        self.db.session.remove()
        with self.db.engine.begin() as conn:
            conn.execute(text('DROP INDEX idx_manual_scan_job_definition'))
            conn.execute(text('ALTER TABLE manual_scan_job DROP COLUMN definition_id, DROP COLUMN definition_version'))
            conn.execute(text('ALTER TABLE scan_schedule DROP COLUMN definition_id'))
            conn.execute(text('DROP TABLE scan_definition_revision'))
            conn.execute(text('DROP TABLE scan_definition'))
        tables, columns = self._catalog()
        self.assertFalse(any(tables.values()) or any(columns.values()))
        self.assertTrue(m250(self.app))
        self.assertFalse(m250(self.app))
        tables, columns = self._catalog()
        self.assertTrue(all(tables.values()), tables)
        self.assertTrue(all(columns.values()), columns)
        with self.db.engine.begin() as conn:
            nullable = conn.execute(text(
                "SELECT count(*) FROM information_schema.columns WHERE table_schema = current_schema() "
                "AND table_name IN ('manual_scan_job', "
                "'scan_schedule') AND column_name LIKE 'definition_%' AND is_nullable = 'YES'")).scalar()
            unique_name = conn.execute(text(
                "SELECT to_regclass('uq_scan_definition_project_name')")).scalar()
        self.assertEqual(nullable, 3)
        self.assertIsNotNone(unique_name, 'the model built the unique name index with the table')

    def test_the_migration_is_listed_under_its_number(self):
        from services import migration_service
        names = [name for name, _ in migration_service._migration_list()]
        self.assertEqual(names.count('250_scan_definitions'), 1)
        self.assertEqual([name for name in names if name.startswith('250_')], ['250_scan_definitions'])
        self.assertIn('250_scan_definitions', migration_service._applied_migrations())


class CatalogueTest(_Base):

    def test_pinned_constants(self):
        from routes.manual_scans import MAINTAINER_LEVELS
        from services import k8s_scan_job_service as k8s
        self.assertEqual(self.sds.DEFINITION_WRITE_LEVELS, MAINTAINER_LEVELS)
        self.assertEqual(self.sds.WORKSPACE_SOURCE, k8s.SOURCE_PATH)
        for scanner in ('Semgrep', 'Trivy', 'Trivy Image'):
            self.assertIn(scanner, k8s.SCANNER_ARGV_BUILDERS)
            self.assertIn(scanner, self.sds.SCANNER_OPTION_CATALOG)
        self.assertIn('Gitleaks', self.sds.SCANNER_OPTION_CATALOG)
        self.assertEqual(set(self.sds.SCANNER_OPTION_CATALOG['Gitleaks']),
                         {'exclude_paths', 'exclude_files', 'no_default_excludes', 'honor_repo_config'})

    def test_allow_lists_and_protected_flags_never_overlap(self):
        for scanner, allowed in self.sds.EXTRA_ARG_ALLOWLIST.items():
            self.assertFalse(set(allowed) & self.sds.protected_flags(scanner), scanner)
            if scanner != 'Grype':    # MS-GRYPE-01: Grype has no definition options (empty list, not in the catalogue)
                self.assertIn(scanner, self.sds.SCANNER_OPTION_CATALOG)

    def test_every_flag_an_argv_builder_writes_is_protected(self):
        from services import k8s_scan_job_service as k8s
        job = SimpleNamespace(config_snapshot={'feed_mode': True, 'trivy_timeout': '10m',
                                               'trivy_db_repository': 'registry.example/trivy-db:2',
                                               'feed_credential_secret': 'feed-login'})
        built = {
            'Trivy': k8s._trivy_argv('/workspace/.reports/r.json', ['app'], job=job),
            'Trivy Image': k8s._trivy_image_argv('/workspace/.reports/r.json', [DIGEST_REF], job=job),
            'Semgrep': k8s._semgrep_argv('/workspace/.reports/r.sarif', ['app'], job=SimpleNamespace(
                config_snapshot={'semgrep_exclude': 'vendor', 'semgrep_exclude_rules': 'a.b'})),
        }
        # RUNSCAN-07: `--skip-dirs` on filesystem Trivy is the one repeatable builder flag deliberately opened to
        # `extra_args` so a definition can override `TRIVY_DEFAULT_SKIP_DIRS` (`/workspace/.reports` always stays).
        allowed_builder_flags = {'Trivy': {'--skip-dirs'}}
        for scanner, argv in built.items():
            flags = {token.split('=')[0] for token in argv if token.startswith('--')}
            self.assertTrue(flags)
            self.assertFalse(flags - self.sds.protected_flags(scanner) - allowed_builder_flags.get(scanner, set()),
                             scanner)


class OptionValidatorTest(_Base):

    def test_typed_options_are_accepted_and_normalized(self):
        v = self.sds.validate_options
        self.assertEqual(v('Trivy', {'skip_dirs': ['vendor', './docs/'], 'severity': ['CRITICAL', 'HIGH', 'HIGH'],
                                     'ignore_unfixed': True, 'timeout_minutes': '30'}),
                         {'skip_dirs': ['docs', 'vendor'], 'severity': ['HIGH', 'CRITICAL'],
                          'ignore_unfixed': True, 'timeout_minutes': 30})
        self.assertEqual(v('Trivy Image', {'severity': 'LOW,MEDIUM', 'ignore_unfixed': False}),
                         {'severity': ['LOW', 'MEDIUM'], 'ignore_unfixed': False})
        self.assertEqual(v('Semgrep', {'exclude': ['tests/**', 'vendor'], 'exclude_rules': 'python.lang.x,go.y',
                                       'severity_min': 'WARNING'}),
                         {'exclude': ['tests/**', 'vendor'], 'exclude_rules': ['python.lang.x', 'go.y'],
                          'severity_min': 'WARNING'})
        self.assertEqual(v('Gitleaks', {'exclude_paths': ['node_modules'], 'exclude_files': ['*.min.js'],
                                        'honor_repo_config': False}),
                         {'exclude_paths': ['node_modules'], 'exclude_files': ['*.min.js'],
                          'honor_repo_config': False})
        self.assertEqual(v('Trivy', {'skip_dirs': [], 'severity': None}), {}, 'empty means the default')

    def test_semgrep_rulesets_go_through_the_installation_allow_list(self):
        from services import manual_scan_service as ms
        settings = object()
        with patch.object(ms, 'normalize_semgrep_rulesets', return_value=('p/ci',)) as normalize:
            self.assertEqual(self.sds.validate_options('Semgrep', {'rulesets': ['p/ci']}, settings),
                             {'rulesets': ['p/ci']})
        normalize.assert_called_once_with(['p/ci'], settings)
        with self.assertRaises(ms.ManualScanError):
            self.sds.validate_options('Semgrep', {'rulesets': ['https://evil.example/rules.yml']})

    def test_bad_options_are_refused(self):
        from services import manual_scan_service as ms
        refused = [
            ('Trivy', {'nope': True}),
            ('Trivy', {'severity': ['SEVERE']}),
            ('Trivy', {'ignore_unfixed': 'yes'}),
            ('Trivy', {'timeout_minutes': 0}),
            ('Trivy', {'timeout_minutes': self.sds.TRIVY_TIMEOUT_MAX_MINUTES + 1}),
            ('Trivy', {'timeout_minutes': True}),
            ('Trivy', {'skip_dirs': ['../etc']}),
            ('Trivy', {'skip_dirs': ['/etc']}),
            ('Trivy', {'skip_dirs': ['-rf']}),
            ('Semgrep', {'severity_min': 'CRITICAL'}),
            ('Semgrep', {'exclude': ['/abs/**']}),
            ('Semgrep', {'exclude': ['../up']}),
            ('Semgrep', {'exclude': ['--include=x']}),
            ('Semgrep', {'exclude': ['a b']}),
            ('Semgrep', {'exclude': ['x' * (self.sds.ITEM_MAX_LENGTH + 1)]}),
            ('Semgrep', {'exclude': [f'dir{i}' for i in range(self.sds.LIST_MAX_ITEMS + 1)]}),
            ('Semgrep', {'exclude_rules': ['rule/with/slash']}),
            ('Semgrep', {'exclude_rules': ['glpat-' + 'a' * 20]}),
            ('Gitleaks', {'exclude_paths': ['a/b']}),
            ('Gitleaks', {'exclude_files': ['x‮y']}),
            # SCANCFG-01 phase 2: a value with no letter or digit would leave every file out (a clean-looking scan).
            ('Gitleaks', {'exclude_files': ['*']}),
            ('Semgrep', {'exclude': ['**']}),
            ('OSV-Scanner', {}),
            ('Trivy', ['not', 'a', 'dict']),
        ]
        for scanner, options in refused:
            with self.subTest(scanner=scanner, options=options):
                with self.assertRaises(ms.ManualScanError):
                    self.sds.validate_options(scanner, options)


class ExtraArgsValidatorTest(_Base):

    def refused(self, scanner, tokens):
        with self.assertRaises(self.sds.ScanDefinitionError, msg=f'{scanner} {tokens!r}') as caught:
            self.sds.assert_extra_args_allowed(scanner, tokens)
        return str(caught.exception)

    def test_allowed_tokens_pass_unchanged(self):
        ok = self.sds.assert_extra_args_allowed
        tokens = ['--skip-files', 'vendor/*.js', '--include-dev-deps', '--pkg-types=os,library',
                  '--ignorefile', '/workspace/src/.trivyignore', '--parallel', '4']
        self.assertEqual(ok('Trivy', tokens), tokens)
        self.assertEqual(ok('Semgrep', ['--include=*.go', '--jobs', '2', '--scan-unknown-extensions']),
                         ['--include=*.go', '--jobs', '2', '--scan-unknown-extensions'])
        self.assertEqual(ok('Gitleaks', ['--max-target-megabytes', '5', '--enable-rule=aws-access-token']),
                         ['--max-target-megabytes', '5', '--enable-rule=aws-access-token'])
        self.assertEqual(ok('Trivy', None), [])
        self.assertEqual(ok('Trivy', []), [])

    def test_protected_flags_are_refused(self):
        cases = {
            'Trivy': ['--output', '--format', '--config', '--cache-dir', '--db-repository', '--server', '--token',
                      '--exit-code', '--quiet', '--severity', '--ignore-unfixed', '--timeout'],
            'Trivy Image': ['--output', '--config', '--skip-dirs', '--image-src', '--username', '--password'],
            'Semgrep': ['--output', '--sarif', '--json', '--config', '--metrics', '--pro', '--baseline-commit',
                        '--exit-code', '--exclude', '--exclude-rule', '--severity'],
            'Gitleaks': ['--report-path', '--report-format', '--config', '--exit-code', '--log-opts', '--source',
                         '--redact', '--verbose'],
        }
        for scanner, flags in cases.items():
            for flag in flags:
                with self.subTest(scanner=scanner, flag=flag):
                    self.assertIn('set by Sabotix', self.refused(scanner, [flag, 'x']))
                    self.assertIn('set by Sabotix', self.refused(scanner, [f'{flag}=x']))

    def test_unknown_short_and_positional_tokens_are_refused(self):
        self.assertIn('not an allowed extra argument', self.refused('Trivy', ['--new-dangerous-flag']))
        self.assertIn('short flag', self.refused('Trivy', ['-o', 'x']))
        self.assertIn('short flag', self.refused('Semgrep', ['-c', 'x']))
        self.assertIn('scan target', self.refused('Trivy', ['src']))
        self.assertIn('needs a value', self.refused('Trivy', ['--skip-files']))
        self.assertIn('needs a value', self.refused('Trivy', ['--skip-files', '--include-dev-deps']))
        self.assertIn('takes no value', self.refused('Trivy', ['--include-dev-deps=true']))
        self.assertIn('whole number', self.refused('Semgrep', ['--jobs', '99']))
        self.assertIn('one of', self.refused('Trivy', ['--detection-priority', 'reckless']))
        self.refused('Trivy', ['--pkg-types=os,os'])
        self.refused('Gitleaks', ['--enable-rule', 'a/b'])
        self.assertIn('takes no extra arguments', self.refused('OSV-Scanner', ['--offline']))

    def test_shell_ish_tokens_are_refused(self):
        for token in ('--skip-files=a;b', 'a|b', '&&', '$(id)', '`id`', 'a b', "'x'", '"x"', 'x\ny', '>out', '<in',
                      '~/x', 'a\\b', '!x', '#x'):
            with self.subTest(token=token):
                self.refused('Trivy', ['--skip-files', token] if not token.startswith('--') else [token])

    def test_paths_outside_the_repository_and_addresses_are_refused(self):
        for tokens in (['--skip-files', '/etc/passwd'], ['--ignorefile=/tmp/x'], ['--ignorefile', '/workspace/.reports/x'],
                       ['--ignorefile', '/workspace/srcx/a'], ['--skip-files', '../x'],
                       ['--skip-files', '/workspace/src/../etc'], ['--pkg-types=os,/etc']):
            with self.subTest(tokens=tokens):
                self.refused('Trivy', tokens)
        self.assertIn('address', self.refused('Semgrep', ['--include=https://evil.example/x']))

    def test_limits_and_secret_shapes(self):
        self.refused('Trivy', ['--skip-files', 'a' * (self.sds.EXTRA_ARG_MAX_LENGTH + 1)])
        self.refused('Trivy', ['--include-dev-deps'] * (self.sds.EXTRA_ARGS_MAX_TOKENS + 1))
        self.assertIn('list of tokens', self.refused('Trivy', '--include-dev-deps --parallel 2'))
        message = self.refused('Semgrep', ['--include', 'glpat-' + 'b' * 20])
        self.assertIn('secret', message)
        self.assertNotIn('glpat-', message, 'a refusal never echoes the value')
        self.refused('Trivy', ['--skip-files', ''])
        self.refused('Trivy', [7])


class SnapshotTest(_Base):

    def test_apply_definition_feeds_the_argv_builders(self):
        from services import k8s_scan_job_service as k8s
        semgrep = SimpleNamespace(id=7, name='semgrep-go', version=3, scanner='Semgrep',
                                  options={'exclude': ['tests/**', 'vendor'], 'exclude_rules': ['go.x'],
                                           'severity_min': 'WARNING'},
                                  extra_args=['--jobs', '2'])
        frozen = self.sds.apply_definition({'semgrep_exclude': 'install-wide'}, semgrep)
        self.assertEqual(frozen['semgrep_exclude'], 'tests/**,vendor', 'the definition replaces, never merges')
        self.assertEqual(frozen['semgrep_severity'], ['WARNING', 'ERROR'])
        self.assertEqual((frozen['definition_id'], frozen['definition_version']), (7, 3))
        self.assertEqual(frozen['definition_extra_args'], ['--jobs', '2'])
        argv = k8s._semgrep_argv('/workspace/.reports/r.sarif', [], job=SimpleNamespace(config_snapshot=frozen))
        self.assertIn('tests/**', argv)
        self.assertNotIn('install-wide', argv)
        self.assertEqual(argv[argv.index('--exclude-rule') + 1], 'go.x')

        trivy = SimpleNamespace(id=8, name='trivy', version=1, scanner='Trivy', options={'timeout_minutes': 30},
                                extra_args=[])
        argv = k8s._trivy_argv('/workspace/.reports/r.json', [],
                               job=SimpleNamespace(config_snapshot=self.sds.apply_definition({}, trivy)))
        self.assertEqual(argv[argv.index('--timeout') + 1], '30m')

        stale = SimpleNamespace(id=9, name='old', version=1, scanner='Trivy', options={}, extra_args=['--output', 'x'])
        with self.assertRaises(self.sds.ScanDefinitionError):
            self.sds.apply_definition({}, stale)


class ServiceTest(_Base):

    def test_create_writes_version_one_its_revision_and_its_audit_row(self):
        definition = self.create(options={'severity': ['HIGH', 'CRITICAL'], 'skip_dirs': ['vendor']},
                                 extra_args=['--include-dev-deps'], scope_paths=['app'])
        self.assertEqual(definition.version, 1)
        self.assertEqual(definition.options, {'severity': ['HIGH', 'CRITICAL'], 'skip_dirs': ['vendor']})
        revisions = self.sds.revisions(self.db.session, definition.id)
        self.assertEqual([(r.version, r.action) for r in revisions], [(1, 'created')])
        self.assertEqual(revisions[0].actor_email, 'cfg_maintainer@test.com')
        self.assertEqual(revisions[0].actor_type, 'human')
        self.assertIn('skip_dirs +vendor', revisions[0].change_summary)
        audits = self.audits('scan_definition_created')
        self.assertEqual(len(audits), 1)
        self.assertEqual((audits[0].target_type, audits[0].target_id), ('scan_definition', str(definition.id)))
        self.assertEqual(audits[0].user_email, 'cfg_maintainer@test.com')
        self.assertIn('severity +HIGH +CRITICAL', audits[0].detail)
        self.assertIn('extra_args +--include-dev-deps', audits[0].detail)

    def test_each_change_is_a_new_version_and_revisions_are_append_only(self):
        definition = self.create(options={'skip_dirs': ['vendor']})
        updated = self.sds.update_definition(self.db.session, self.user('cfg_owner'), definition.id,
                                             expected_version=1, options={'skip_dirs': ['docs']})
        self.assertEqual(updated.version, 2)
        disabled = self.sds.update_definition(self.db.session, self.user('cfg_admin'), definition.id, enabled=False)
        self.assertEqual(disabled.version, 3)
        same = self.sds.update_definition(self.db.session, self.user('cfg_admin'), definition.id,
                                          options={'skip_dirs': ['docs']}, enabled=False)
        self.assertEqual(same.version, 3, 'nothing changed: no new version')
        revisions = self.sds.revisions(self.db.session, definition.id)
        self.assertEqual([(r.version, r.action) for r in revisions],
                         [(1, 'created'), (2, 'updated'), (3, 'disabled')])
        self.assertEqual(revisions[0].options, {'skip_dirs': ['vendor']}, 'the first revision is left as written')
        self.assertEqual(revisions[1].change_summary, 'skip_dirs +docs -vendor')
        self.assertEqual([a.action for a in self.audits()],
                         ['scan_definition_created', 'scan_definition_updated', 'scan_definition_disabled'])
        with self.assertRaises(self.sds.ScanDefinitionConflict):
            self.sds.update_definition(self.db.session, self.user('cfg_owner'), definition.id, expected_version=2,
                                       enabled=True)
        with self.assertRaises(self.sds.ScanDefinitionError):
            self.sds.update_definition(self.db.session, self.user('cfg_owner'), definition.id,
                                       extra_args=['--output', '/tmp/x'])
        self.db.session.expire_all()
        self.assertEqual(self.sds.get_definition(self.db.session, definition.id).version, 3)
        self.assertEqual(len(self.audits()), 3, 'a refused change writes nothing')

    def test_delete_is_soft_versioned_audited_and_frees_the_name(self):
        definition = self.create()
        deleted = self.sds.delete_definition(self.db.session, self.user('cfg_secadmin'), definition.id)
        self.assertIsNotNone(deleted.deleted_at)
        self.assertFalse(deleted.enabled)
        self.assertEqual(deleted.version, 2)
        self.assertEqual(self.sds.list_definitions(self.db.session, self.project1), [])
        self.assertEqual(len(self.sds.list_definitions(self.db.session, self.project1, include_deleted=True)), 1)
        self.assertEqual(len(self.audits('scan_definition_deleted')), 1)
        with self.assertRaises(self.sds.ScanDefinitionNotFound):
            self.sds.update_definition(self.db.session, self.user('cfg_admin'), definition.id, enabled=True)
        again = self.create(name='TRIVY-STRICT')
        self.assertNotEqual(again.id, definition.id)

    def test_names_are_unique_per_project_and_slugs(self):
        self.create(name='trivy-strict')
        with self.assertRaises(self.sds.ScanDefinitionConflict):
            self.create(name='Trivy-Strict')
        self.create(name='trivy-strict', project_id=self.project2, user_id='cfg_admin')
        for name in ('', ' ', 'has space', '-lead', 'x' * 81, 'a‮b', 'semi;colon'):
            with self.subTest(name=name):
                with self.assertRaises(self.sds.ScanDefinitionError):
                    self.create(name=name)

    def test_scanner_environment_and_scope_rules(self):
        # Phase 3 gave Gitleaks a runner adapter (`scanner_is_supported('Gitleaks')`), so its definitions are accepted.
        gitleaks = self.create(name='gitleaks', scanner='Gitleaks', options={'exclude_paths': ['vendor']})
        self.assertEqual(gitleaks.options, {'exclude_paths': ['vendor']})
        with self.assertRaises(self.sds.ScanDefinitionError):
            self.create(name='osv', scanner='OSV-Scanner')
        with self.assertRaises(self.sds.ScanDefinitionError):
            self.create(name='image', scanner='Trivy Image', scope_paths=['app'])
        with self.assertRaises(self.sds.ScanDefinitionError):
            self.create(name='elsewhere', environment_id=self.env2)
        bound = self.create(name='bound', environment_id=self.env1)
        self.assertEqual(bound.environment_id, self.env1)
        self.assertEqual(self.count('scan_definition'), 2)


class RoleTest(_Base):

    def test_k3_writers(self):
        for user_id in ('cfg_maintainer', 'cfg_owner', 'cfg_admin', 'cfg_secadmin'):
            with self.subTest(user=user_id):
                self.assertTrue(self.sds.can_manage(self.user(user_id), self.project1))
                self.create(user_id=user_id, name=f'by-{user_id.replace("_", "-")}')
        self.assertFalse(self.sds.can_manage(self.user('cfg_maintainer'), self.project2),
                         'a maintainer of one project is not a writer of another')

    def test_developer_and_viewer_are_refused_and_nothing_is_written(self):
        definition = self.create()
        for user_id in ('cfg_developer', 'cfg_viewer'):
            with self.subTest(user=user_id):
                self.assertFalse(self.sds.can_manage(self.user(user_id), self.project1))
                with self.assertRaises(self.sds.ScanDefinitionForbidden):
                    self.create(user_id=user_id, name='mine')
                with self.assertRaises(self.sds.ScanDefinitionForbidden):
                    self.sds.update_definition(self.db.session, self.user(user_id), definition.id, enabled=False)
                with self.assertRaises(self.sds.ScanDefinitionForbidden):
                    self.sds.delete_definition(self.db.session, self.user(user_id), definition.id)
        self.db.session.expire_all()
        self.assertEqual(self.count('scan_definition'), 1)
        self.assertEqual(self.count('scan_definition_revision'), 1)
        self.assertEqual([a.action for a in self.audits()], ['scan_definition_created'])


class DeletionTest(_Base):

    def test_deleting_an_environment_archives_its_definition_instead_of_widening_it(self):
        from models.native import NativeEnvironment
        from services.finding_deletion_service import delete_environments
        env = NativeEnvironment(name='Throwaway', product_id=self.project1)
        self.db.session.add(env)
        self.db.session.commit()
        bound = self.create(name='bound', environment_id=env.id)
        free = self.create(name='free')
        delete_environments(self.db.session, [env.id])
        self.db.session.commit()
        self.db.session.expire_all()
        bound = self.sds.get_definition(self.db.session, bound.id, include_deleted=True)
        self.assertIsNone(bound.environment_id)
        self.assertIsNotNone(bound.deleted_at, 'archived, never "every environment"')
        self.assertFalse(bound.enabled)
        self.assertIsNone(self.sds.get_definition(self.db.session, free.id).deleted_at)


if __name__ == '__main__':
    unittest.main()
