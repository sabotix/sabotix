"""SEC-24 part A3: `flask settings-secrets status | seal | unseal | forget` (services/settings_secrets_cli.py) and the
service behind it (services/settings_secrets_service.py).

The commands run with Flask's `CliRunner` in this process against the test schema. Names, keys and values here are made
up. What is held:

- `status` prints the key state, names and counts, and never a value, a stored text or any part of a key; it writes
  nothing and leaves no audit row;
- `seal` encrypts the pending secret rows (by the `is_secret` column and by name), leaves empty values, non-secret rows
  and `updated_at` alone, re-seals the rows of the previous key with the current one, needs a key, leaves unreadable
  rows as they are, writes one audit row with names only, and a second run changes nothing and writes nothing;
- `unseal` writes the rows that open as plain text again (audit row, no value printed), leaves the ones that do not open
  and exits 1 for them, and a second run changes nothing;
- `forget` deletes only rows that are encrypted and cannot be read, by name or all of them; a readable row, a plain row
  and an unknown name are refused; a command line with neither or both of the two ways is a usage error;
- a row that fails, or that someone changed meanwhile, is reported and the others stand; a failed audit row rolls the
  whole command back; an unexpected failure prints a correlation ID and no exception text;
- (the review of release A, 2026-12-22) which row is a secret: a declared secret name is; a setting the settings pages
  print in a field is not, whatever its `is_secret` column says (an old save flagged `KEYCLOAK_URL` and others by a
  guess); any other name goes by its column. `seal` leaves a printed setting as plain text; text that starts with the
  marker in a setting that is not a secret is not counted as an unreadable secret, not sealed and not forgotten, and
  `status` names it apart;
- (the same review) the application starts, and `status`, `unseal` and `forget` run, on an installation where no
  stored value can be read.
"""
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from sqlalchemy import text  # noqa: E402

from app import create_app  # noqa: E402
from models import AuditLog, SystemSetting, db  # noqa: E402
from services import secret_seal  # noqa: E402
from services import settings_secrets_cli as cli  # noqa: E402
from services import settings_secrets_service as service  # noqa: E402

KEY_A = '0123456789abcdef' * 4          # made-up test keys
KEY_B = 'fedcba9876543210' * 4
TOKEN_NAME = 'INTEGRATION_CONNECTION_7_SECRET'      # secret by its name (a family), column false
FLAGGED_NAME = 'ZZ_TEST_FLAGGED_VALUE'              # secret by its column only
PLAIN_NAME = 'MAIL_PASSWORD'                        # secret by its name
OTHER_NAME = 'ZZ_TEST_PLAIN_SETTING'                # not secret
TOKEN = 'made-up-token-1111-not-real'
FLAGGED = 'made-up-flagged-2222-not-real'
MAIL = 'made-up-mail-3333-not-real'
VISIBLE = 'made-up-visible-4444'
BROKEN = 'sealed:v1:deadbeef:' + 'A' * 40       # carries the marker and names a key nobody has: `unknown_key`
FAR_PAST = datetime(2020, 1, 2, 3, 4, 5)


class SettingsSecretsCase(unittest.TestCase):

    def setUp(self):
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        db.create_all()
        self.runner = self.app.test_cli_runner()
        self.addCleanup(self._tear_down)
        self.addCleanup(secret_seal.load_keys)        # runs after the environment is restored
        patcher = mock.patch.dict(os.environ)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.use_keys(current=KEY_A)

    def _tear_down(self):
        db.session.remove()
        db.drop_all()
        self.ctx.pop()

    def use_keys(self, current=None, previous=None):
        os.environ.pop(secret_seal.KEY_ENV, None)
        os.environ.pop(secret_seal.PREVIOUS_KEY_ENV, None)
        if current is not None:
            os.environ[secret_seal.KEY_ENV] = current
        if previous is not None:
            os.environ[secret_seal.PREVIOUS_KEY_ENV] = previous
        return secret_seal.load_keys()

    def sealed_under(self, key, name, plain):
        """A stored value sealed under `key`, then back to the key the test runs with."""
        current = os.environ.get(secret_seal.KEY_ENV), os.environ.get(secret_seal.PREVIOUS_KEY_ENV)
        self.use_keys(current=key)
        stored = secret_seal.seal(name, plain)
        self.use_keys(current=current[0], previous=current[1])
        return stored

    # -- rows ----------------------------------------------------------------------------------------------------------

    def put(self, name, value, is_secret=False):
        db.session.add(SystemSetting(key=name, value=value, is_secret=is_secret, updated_at=FAR_PAST))
        db.session.commit()

    def value_of(self, name):
        db.session.expire_all()
        row = db.session.get(SystemSetting, name)
        return None if row is None else row.value

    def stamp_of(self, name):
        db.session.expire_all()
        return db.session.get(SystemSetting, name).updated_at

    def audits(self, action=None):
        db.session.expire_all()
        query = db.session.query(AuditLog)
        if action is not None:
            query = query.filter(AuditLog.action == action)
        return query.all()

    def seed(self):
        """Two pending rows (one by name, one by column), an empty secret row, a plain row, a sealed row and a broken one."""
        self.put(TOKEN_NAME, TOKEN)
        self.put(FLAGGED_NAME, FLAGGED, is_secret=True)
        self.put('INTEGRATION_CONNECTION_8_SECRET', '', is_secret=True)
        self.put(OTHER_NAME, VISIBLE)
        self.sealed_name = 'INTEGRATION_CONNECTION_9_SECRET'
        self.sealed_stored = secret_seal.seal(self.sealed_name, MAIL)
        self.put(self.sealed_name, self.sealed_stored, is_secret=True)
        self.broken_name = 'INTEGRATION_CONNECTION_10_SECRET'
        self.put(self.broken_name, BROKEN, is_secret=True)

    def run_cli(self, *args):
        return self.runner.invoke(args=['settings-secrets', *args])

    def assert_prints_none_of(self, result, *more):
        """No value, no stored text and no key (the output holds standard output and standard error)."""
        for secret in (KEY_A, KEY_B, TOKEN, FLAGGED, MAIL, BROKEN, 'sealed:v1:') + more:
            self.assertNotIn(secret, result.output)


class RegistrationTest(SettingsSecretsCase):

    def test_the_group_and_its_four_commands_are_registered(self):
        group = self.app.cli.commands['settings-secrets']
        self.assertEqual(set(group.commands), {'status', 'seal', 'unseal', 'forget'})


class StatusTest(SettingsSecretsCase):

    def test_prints_the_key_state_counts_and_names_and_nothing_secret(self):
        self.seed()
        before = len(self.audits())
        result = self.run_cli('status')
        self.assertEqual(result.exit_code, 0, result.output)
        lines = result.output.splitlines()
        kid = secret_seal.key_status().current_kid
        self.assertIn(f'settings encryption key: present (key ID {kid})', lines)
        self.assertIn('previous key: absent', lines)
        self.assertIn('encrypted and readable: 1', lines)
        self.assertIn('stored as plain text (pending): 2', lines)
        self.assertIn('cannot be read: 1', lines)
        pending = next(line for line in lines if line.startswith('pending: '))
        self.assertIn(TOKEN_NAME, pending)
        self.assertIn(FLAGGED_NAME, pending)
        self.assertNotIn('INTEGRATION_CONNECTION_8_SECRET', pending, 'an empty value is not pending')
        self.assertNotIn(OTHER_NAME, result.output, 'a row that is not secret is not listed')
        self.assertIn(f'cannot be read: {self.broken_name} (unknown_key)', lines)
        self.assert_prints_none_of(result, VISIBLE)
        self.assertEqual(len(self.audits()), before, 'status leaves no audit row')
        self.assertEqual(self.value_of(TOKEN_NAME), TOKEN, 'status writes nothing')

    def test_a_secret_by_name_with_the_column_false_is_counted(self):
        self.put(PLAIN_NAME, MAIL)
        self.assertIn('stored as plain text (pending): 1', self.run_cli('status').output)

    def test_an_absent_and_a_malformed_key_are_named_as_such(self):
        self.use_keys(current=None)
        self.assertIn('settings encryption key: absent', self.run_cli('status').output)
        self.use_keys(current='not-a-key')
        output = self.run_cli('status').output
        self.assertIn('settings encryption key: malformed', output)
        self.assertNotIn('not-a-key', output)

    def test_without_the_key_a_sealed_row_cannot_be_read_with_the_reason(self):
        name = 'INTEGRATION_CONNECTION_11_SECRET'
        self.put(name, secret_seal.seal(name, MAIL), is_secret=True)
        self.use_keys(current=None)
        output = self.run_cli('status').output
        self.assertIn(f'cannot be read: {name} (no_key)', output)

    def test_the_previous_key_is_counted_and_named_by_its_identifier(self):
        stored = self.sealed_under(KEY_B, TOKEN_NAME, TOKEN)
        self.use_keys(current=KEY_A, previous=KEY_B)
        self.put(TOKEN_NAME, stored, is_secret=True)
        lines = self.run_cli('status').output.splitlines()
        self.assertIn('encrypted and readable: 1', lines)
        self.assertIn('  of those, encrypted with the previous key: 1', lines)
        self.assertIn(f'previous key: present (key ID {secret_seal.key_status().previous_kid})', lines)


class SealTest(SettingsSecretsCase):

    def test_encrypts_the_pending_rows_and_only_those(self):
        self.seed()
        result = self.run_cli('seal')
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertTrue(result.output.startswith('encrypted: 2 ('), result.output)
        for name, plain in ((TOKEN_NAME, TOKEN), (FLAGGED_NAME, FLAGGED)):
            stored = self.value_of(name)
            self.assertTrue(stored.startswith('sealed:v1:'), name)
            self.assertEqual(secret_seal.open_value(name, stored), plain)
            self.assertTrue(db.session.get(SystemSetting, name).is_secret, 'the column is set too')
            self.assertEqual(self.stamp_of(name), FAR_PAST, 'updated_at is not moved')
        self.assertEqual(self.value_of('INTEGRATION_CONNECTION_8_SECRET'), '', 'an empty value stays empty')
        self.assertEqual(self.value_of(OTHER_NAME), VISIBLE, 'a row that is not secret is not touched')
        self.assertEqual(self.value_of(self.sealed_name), self.sealed_stored, 'a row sealed already is not sealed again')
        self.assertEqual(self.value_of(self.broken_name), BROKEN, 'an unreadable row is left as it is')
        self.assertIn(self.broken_name, result.output)
        self.assert_prints_none_of(result, VISIBLE)

    def test_writes_one_audit_row_with_names_and_no_value(self):
        self.seed()
        self.run_cli('seal')
        rows = self.audits('settings_secrets_sealed')
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual((row.actor_type, row.user_name, row.user_role), ('system', 'flask settings-secrets seal', 'system'))
        self.assertEqual(row.target_type, 'system_setting')
        self.assertIn(TOKEN_NAME, row.detail)
        self.assertIn('2 secret setting(s)', row.detail)
        for secret in (TOKEN, FLAGGED, MAIL, 'sealed:'):
            self.assertNotIn(secret, row.detail)

    def test_a_second_run_changes_nothing_and_writes_no_audit_row(self):
        self.seed()
        self.run_cli('seal')
        stored = {name: self.value_of(name) for name in (TOKEN_NAME, FLAGGED_NAME)}
        result = self.run_cli('seal')
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertTrue(result.output.startswith('encrypted: 0'), result.output)
        self.assertEqual({name: self.value_of(name) for name in stored}, stored)
        self.assertEqual(len(self.audits('settings_secrets_sealed')), 1)

    def test_a_dry_run_lists_the_names_and_changes_nothing(self):
        self.seed()
        result = self.run_cli('seal', '--dry-run')
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertTrue(result.output.startswith('would be encrypted: 2 ('), result.output)
        self.assertEqual(self.value_of(TOKEN_NAME), TOKEN)
        self.assertEqual(self.audits('settings_secrets_sealed'), [])

    def test_without_a_key_it_refuses_with_a_fixed_sentence_and_changes_nothing(self):
        self.seed()
        for current in (None, 'not-a-key'):
            with self.subTest(current=current):
                self.use_keys(current=current)
                result = self.run_cli('seal')
                self.assertEqual(result.exit_code, cli.EXIT_REFUSED)
                self.assertIn('has no settings encryption key', result.output)
                self.assertEqual(self.value_of(TOKEN_NAME), TOKEN)
                self.assertEqual(self.audits('settings_secrets_sealed'), [])

    def test_a_row_of_the_previous_key_is_sealed_again_with_the_current_key(self):
        stored = self.sealed_under(KEY_B, TOKEN_NAME, TOKEN)
        self.use_keys(current=KEY_A, previous=KEY_B)
        self.put(TOKEN_NAME, stored, is_secret=True)
        result = self.run_cli('seal')
        self.assertEqual(result.exit_code, 0, result.output)
        now = self.value_of(TOKEN_NAME)
        self.assertNotEqual(now, stored)
        self.assertEqual(secret_seal.kid_of(now), secret_seal.key_status().current_kid)
        self.assertEqual(secret_seal.open_value(TOKEN_NAME, now), TOKEN)

    def test_a_row_sealed_under_an_unknown_key_is_reported_and_left(self):
        stored = self.sealed_under(KEY_B, TOKEN_NAME, TOKEN)        # KEY_B is not loaded here
        self.put(TOKEN_NAME, stored, is_secret=True)
        result = self.run_cli('seal')
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertEqual(self.value_of(TOKEN_NAME), stored)
        self.assertIn(f'{TOKEN_NAME} (unknown_key)', result.output)
        self.assertNotIn(stored, result.output)

    def test_a_row_that_fails_is_reported_and_the_others_stand(self):
        self.seed()
        real = service._compare_and_set

        def fail_for_one(session, statement, params):
            if params.get('name') == TOKEN_NAME:
                raise RuntimeError(f'boom-text {TOKEN}')
            return real(session, statement, params)

        with mock.patch.object(service, '_compare_and_set', side_effect=fail_for_one):
            result = self.run_cli('seal')
        self.assertEqual(result.exit_code, cli.EXIT_REFUSED)
        self.assertIn(f'failed, not touched: {TOKEN_NAME}', result.output)
        self.assertNotIn('boom-text', result.output)
        self.assertEqual(self.value_of(TOKEN_NAME), TOKEN, 'the failed row is as it was')
        self.assertTrue(self.value_of(FLAGGED_NAME).startswith('sealed:v1:'), 'the other row was sealed')
        rows = self.audits('settings_secrets_sealed')
        self.assertEqual(len(rows), 1)
        self.assertIn(FLAGGED_NAME, rows[0].detail)
        self.assertNotIn(TOKEN_NAME, rows[0].detail)

    def test_a_row_someone_changed_meanwhile_is_left_alone(self):
        self.put(TOKEN_NAME, TOKEN)
        real_rows = service._rows

        def rows_then_a_writer_comes_in(session):
            rows = real_rows(session)
            session.execute(text("UPDATE system_setting SET value = :v WHERE key = :k"),
                            {'v': 'made-up-newer-value', 'k': TOKEN_NAME})
            return rows

        with mock.patch.object(service, '_rows', side_effect=rows_then_a_writer_comes_in):
            result = service.seal_pending(db.session)
        self.assertEqual(result.sealed, ())
        self.assertEqual(result.changed, (TOKEN_NAME,))
        self.assertEqual(self.value_of(TOKEN_NAME), 'made-up-newer-value', 'the newer value stands, unsealed')

    def test_a_failed_audit_row_rolls_the_whole_command_back(self):
        self.seed()
        with mock.patch('utils.audit.log_action', side_effect=RuntimeError('boom-text')):
            result = self.run_cli('seal')
        self.assertEqual(result.exit_code, cli.EXIT_FAILED)
        self.assertIn('correlation ID:', result.output)
        self.assertNotIn('boom-text', result.output)
        self.assertEqual(self.value_of(TOKEN_NAME), TOKEN)
        self.assertEqual(self.value_of(FLAGGED_NAME), FLAGGED)


class UnsealTest(SettingsSecretsCase):

    def seal_everything(self):
        self.seed()
        self.run_cli('seal')

    def test_writes_the_readable_rows_as_plain_text_and_prints_no_value(self):
        self.seal_everything()
        result = self.run_cli('unseal')
        self.assertTrue(result.output.startswith('written as plain text: 3 ('), result.output)
        self.assertEqual(self.value_of(TOKEN_NAME), TOKEN)
        self.assertEqual(self.value_of(FLAGGED_NAME), FLAGGED)
        self.assertEqual(self.value_of(self.sealed_name), MAIL)
        self.assertEqual(self.stamp_of(TOKEN_NAME), FAR_PAST, 'updated_at is not moved')
        self.assertEqual(self.value_of(self.broken_name), BROKEN, 'a row that does not open is left')
        self.assertEqual(result.exit_code, cli.EXIT_REFUSED, 'the unreadable row makes the run incomplete')
        self.assertIn(f'cannot be read, not touched: {self.broken_name} (unknown_key)', result.output)
        self.assert_prints_none_of(result, VISIBLE)

    def test_leaves_an_audit_row_with_names_and_no_value(self):
        self.seal_everything()
        self.run_cli('unseal')
        rows = self.audits('settings_secrets_unsealed')
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual((row.actor_type, row.user_name), ('system', 'flask settings-secrets unseal'))
        self.assertIn(TOKEN_NAME, row.detail)
        for secret in (TOKEN, FLAGGED, MAIL):
            self.assertNotIn(secret, row.detail)

    def test_a_second_run_changes_nothing_and_writes_no_audit_row(self):
        self.seal_everything()
        self.run_cli('unseal')
        self.run_cli('unseal')
        self.assertEqual(len(self.audits('settings_secrets_unsealed')), 1)
        self.assertEqual(self.value_of(TOKEN_NAME), TOKEN)

    def test_a_dry_run_changes_nothing(self):
        self.seal_everything()
        stored = self.value_of(TOKEN_NAME)
        result = self.run_cli('unseal', '--dry-run')
        self.assertTrue(result.output.startswith('would be written as plain text: 3 ('), result.output)
        self.assertEqual(self.value_of(TOKEN_NAME), stored)
        self.assertEqual(self.audits('settings_secrets_unsealed'), [])

    def test_without_the_key_every_sealed_row_is_reported_and_none_is_changed(self):
        self.seal_everything()
        stored = self.value_of(TOKEN_NAME)
        self.use_keys(current=None)
        result = self.run_cli('unseal')
        self.assertEqual(result.exit_code, cli.EXIT_REFUSED)
        self.assertIn(f'{TOKEN_NAME} (no_key)', result.output)
        self.assertEqual(self.value_of(TOKEN_NAME), stored)
        self.assertEqual(self.audits('settings_secrets_unsealed'), [])

    def test_nothing_sealed_is_nothing_to_do(self):
        self.put(TOKEN_NAME, TOKEN)
        result = self.run_cli('unseal')
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertTrue(result.output.startswith('written as plain text: 0'), result.output)


class ForgetTest(SettingsSecretsCase):

    def test_deletes_a_named_row_that_cannot_be_read_and_leaves_an_audit_row(self):
        self.seed()
        result = self.run_cli('forget', self.broken_name)
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertTrue(result.output.startswith(f'deleted: 1 ({self.broken_name})'), result.output)
        self.assertIsNone(self.value_of(self.broken_name))
        rows = self.audits('settings_secrets_forgotten')
        self.assertEqual(len(rows), 1)
        self.assertEqual((rows[0].actor_type, rows[0].user_name), ('system', 'flask settings-secrets forget'))
        self.assertIn(self.broken_name, rows[0].detail)
        self.assertNotIn(BROKEN, rows[0].detail)
        self.assert_prints_none_of(result, VISIBLE)

    def test_refuses_a_readable_row_a_plain_row_and_an_unknown_name(self):
        self.seed()
        result = self.run_cli('forget', self.sealed_name, TOKEN_NAME, 'ZZ_NO_SUCH_ROW')
        self.assertEqual(result.exit_code, cli.EXIT_REFUSED)
        for name in (self.sealed_name, TOKEN_NAME, 'ZZ_NO_SUCH_ROW'):
            self.assertIn(f'refused: {name}:', result.output)
        self.assertEqual(self.value_of(self.sealed_name), self.sealed_stored)
        self.assertEqual(self.value_of(TOKEN_NAME), TOKEN)
        self.assertEqual(self.audits('settings_secrets_forgotten'), [])

    def test_all_unreadable_deletes_every_unreadable_row_and_only_those(self):
        self.seed()
        stored = self.sealed_under(KEY_B, TOKEN_NAME, TOKEN)         # unknown key: unreadable too
        self.put('INTEGRATION_CONNECTION_12_SECRET', stored, is_secret=True)
        result = self.run_cli('forget', '--all-unreadable')
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertTrue(result.output.startswith('deleted: 2 ('), result.output)
        self.assertIsNone(self.value_of(self.broken_name))
        self.assertIsNone(self.value_of('INTEGRATION_CONNECTION_12_SECRET'))
        self.assertEqual(self.value_of(self.sealed_name), self.sealed_stored)
        self.assertEqual(self.value_of(TOKEN_NAME), TOKEN)
        again = self.run_cli('forget', '--all-unreadable')
        self.assertEqual(again.exit_code, 0)
        self.assertTrue(again.output.startswith('deleted: 0'), again.output)
        self.assertEqual(len(self.audits('settings_secrets_forgotten')), 1, 'the second run leaves no trace')

    def test_a_dry_run_deletes_nothing(self):
        self.seed()
        result = self.run_cli('forget', '--all-unreadable', '--dry-run')
        self.assertTrue(result.output.startswith(f'would be deleted: 1 ({self.broken_name})'), result.output)
        self.assertEqual(self.value_of(self.broken_name), BROKEN)
        self.assertEqual(self.audits('settings_secrets_forgotten'), [])

    def test_neither_a_name_nor_the_flag_and_both_are_usage_errors(self):
        self.seed()
        for args in ((), ('--all-unreadable', self.broken_name)):
            with self.subTest(args=args):
                result = self.run_cli('forget', *args)
                self.assertEqual(result.exit_code, 2, result.output)
        self.assertEqual(self.value_of(self.broken_name), BROKEN)


class ServiceTest(SettingsSecretsCase):

    def test_the_inventory_carries_names_counts_and_reasons_and_no_value(self):
        self.seed()
        inv = service.inventory(db.session)
        self.assertEqual(inv.sealed, 1)
        self.assertEqual(set(inv.pending), {TOKEN_NAME, FLAGGED_NAME})
        self.assertEqual(inv.unreadable, ((self.broken_name, secret_seal.UNKNOWN_KEY),))
        self.assertNotIn(TOKEN, repr(inv))
        self.assertNotIn(self.sealed_stored, repr(inv))
        self.assertNotIn(KEY_A, repr(inv))

    def test_the_service_writes_with_no_commit_of_its_own(self):
        self.seed()
        result = service.seal_pending(db.session)
        self.assertEqual(len(result.sealed), 2)
        db.session.rollback()
        self.assertEqual(self.value_of(TOKEN_NAME), TOKEN, 'the caller commits; a rollback undoes the pass')


class SecretRowRuleTest(SettingsSecretsCase):
    """Which row `seal`, `status` and `forget` take for a secret (`settings_secrets_service._is_secret_row`)."""

    MARKED = 'sealed:made-up-typed-text'            # what a person typed: the marker, and no sealed value behind it
    UNKNOWN_MARKED = 'ZZ_TEST_MARKED_PLAIN'         # a name the code does not know, column false

    def upsert(self, name, value, is_secret=False):
        """`put`, for a name a migration may have written a row for already."""
        row = db.session.get(SystemSetting, name)
        if row is None:
            db.session.add(SystemSetting(key=name, value=value, is_secret=is_secret, updated_at=FAR_PAST))
        else:
            row.value, row.is_secret = value, is_secret
        db.session.commit()

    def printed_names(self):
        """Settings the pages print in a field: the ones the old guess flagged, and one of the registry's."""
        from services import setting_registry
        registry_plain = sorted(spec.key for spec in setting_registry.SETTINGS.values() if not spec.secret)[0]
        return ('KEYCLOAK_URL', 'KEYCLOAK_REALM', 'KEYCLOAK_CLIENT_ID', 'OPENROUTER_MAX_TOKENS',
                'CUSTOM_OPENAI_MAX_TOKENS', registry_plain)

    def test_a_setting_the_pages_print_is_not_sealed_whatever_its_column_says(self):
        printed = self.printed_names()
        for name in printed:
            self.upsert(name, VISIBLE, is_secret=True)              # the flag an old save left
        self.upsert(FLAGGED_NAME, FLAGGED, is_secret=True)          # a name the code does not know: the column decides
        self.upsert(PLAIN_NAME, MAIL)                               # a declared secret with the column false
        pending = set(service.inventory(db.session).pending)
        self.assertLessEqual({FLAGGED_NAME, PLAIN_NAME}, pending)
        self.assertEqual(pending & set(printed), set())
        dry = service.seal_pending(db.session, dry_run=True)
        self.assertEqual(set(dry.sealed) & set(printed), set())
        result = self.run_cli('seal')
        self.assertEqual(result.exit_code, 0, result.output)
        for name in printed:
            self.assertEqual(self.value_of(name), VISIBLE, f'{name} is not a secret and stays as it was')
            self.assertNotIn(name, result.output)
        for name in (FLAGGED_NAME, PLAIN_NAME):
            self.assertTrue(secret_seal.is_sealed(self.value_of(name)), name)

    def test_marker_text_in_a_setting_that_is_not_a_secret_is_not_counted_sealed_or_forgotten(self):
        self.seed()
        self.upsert('FOOTER_TEXT', self.MARKED)                     # typed before the forms refused it
        self.upsert('KEYCLOAK_URL', BROKEN, is_secret=True)         # flagged by the old guess
        self.upsert(self.UNKNOWN_MARKED, BROKEN)
        plain = ['FOOTER_TEXT', 'KEYCLOAK_URL', self.UNKNOWN_MARKED]
        kept = {'FOOTER_TEXT': self.MARKED, 'KEYCLOAK_URL': BROKEN, self.UNKNOWN_MARKED: BROKEN}

        inv = service.inventory(db.session)
        self.assertEqual(inv.unreadable, ((self.broken_name, secret_seal.UNKNOWN_KEY),))
        self.assertEqual(set(inv.pending), {TOKEN_NAME, FLAGGED_NAME})
        self.assertEqual(sorted(service.marked_plain(db.session)), sorted(plain))

        status = self.run_cli('status')
        self.assertEqual(status.exit_code, 0, status.output)
        lines = status.output.splitlines()
        self.assertIn('cannot be read: 1', lines)
        self.assertIn(f'cannot be read: {self.broken_name} (unknown_key)', lines)
        apart = [line for line in lines if line.startswith('not secrets, ')]
        self.assertEqual(len(apart), 1, status.output)
        for name in plain:
            self.assertIn(name, apart[0])
        self.assertNotIn('made-up-typed-text', status.output)
        self.assertNotIn(BROKEN, status.output)

        sealed = self.run_cli('seal')
        self.assertEqual(sealed.exit_code, 0, sealed.output)
        everything = self.run_cli('forget', '--all-unreadable')
        self.assertEqual(everything.exit_code, 0, everything.output)
        self.assertTrue(everything.output.startswith(f'deleted: 1 ({self.broken_name})'), everything.output)
        named = self.run_cli('forget', *plain)
        self.assertEqual(named.exit_code, cli.EXIT_REFUSED)
        for name in plain:
            self.assertIn(f'refused: {name}: the setting is not a secret', named.output)
            self.assertEqual(self.value_of(name), kept[name], f'{name} is not a secret: not sealed, not deleted')
        self.assertIsNone(self.value_of(self.broken_name))
        self.assertEqual(len(self.audits('settings_secrets_forgotten')), 1)

    def test_no_line_apart_when_no_such_row_exists(self):
        self.seed()
        self.assertEqual(service.marked_plain(db.session), ())
        self.assertNotIn('not secrets', self.run_cli('status').output)

    def test_a_flagged_row_the_code_does_not_know_keeps_the_cautious_reading(self):
        self.upsert(FLAGGED_NAME, BROKEN, is_secret=True)
        self.assertEqual(service.inventory(db.session).unreadable, ((FLAGGED_NAME, secret_seal.UNKNOWN_KEY),))
        self.assertEqual(service.marked_plain(db.session), ())
        result = self.run_cli('forget', FLAGGED_NAME)
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertIsNone(self.value_of(FLAGGED_NAME))

    def test_a_value_that_opens_is_counted_and_unsealed_whatever_the_row_is_called(self):
        """A sealed value that opens was sealed by this installation for that row: nothing typed looks like it."""
        self.upsert('KEYCLOAK_URL', secret_seal.seal('KEYCLOAK_URL', VISIBLE), is_secret=True)
        self.assertEqual(service.inventory(db.session).sealed, 1)
        result = self.run_cli('unseal')
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertEqual(self.value_of('KEYCLOAK_URL'), VISIBLE)


class NothingReadableTest(SettingsSecretsCase):
    """The review's finding 1: an installation whose stored values cannot be read still starts, so the commands that
    repair it can run. `create_app()` used to stop in `setup_oauth` (`settings.get('KEYCLOAK_URL', default)` answered
    None for a row that did not open, and `.rstrip()` was called on it), before the command group was registered."""

    def test_the_application_starts_and_the_commands_run(self):
        from routes.config import SETTINGS_KEY_CATEGORY
        from services import setting_registry
        names = sorted(set(SETTINGS_KEY_CATEGORY) | set(setting_registry.SETTINGS)
                       | {TOKEN_NAME, 'PACKAGE_REGISTRY_3_SECRET', 'CLONE_TOKEN_PROJECT_5', 'DAST_LOGIN_2_SECRET'})
        present = {key for (key,) in db.session.query(SystemSetting.key).all()}
        for name in names:
            if name in present:
                db.session.get(SystemSetting, name).value = BROKEN
            else:
                db.session.add(SystemSetting(key=name, value=BROKEN, is_secret=True, updated_at=FAR_PAST))
        db.session.commit()

        app = create_app()                                  # the start itself is the first thing held
        app.config['TESTING'] = True
        runner = app.test_cli_runner()
        status = runner.invoke(args=['settings-secrets', 'status'])
        self.assertEqual(status.exit_code, 0, status.output)
        self.assertIn(f'{TOKEN_NAME} (unknown_key)', status.output)
        self.assertNotIn(BROKEN, status.output)
        unseal = runner.invoke(args=['settings-secrets', 'unseal', '--dry-run'])
        self.assertEqual(unseal.exit_code, cli.EXIT_REFUSED, unseal.output)      # it ran, and says what does not open
        self.assertIn('cannot be read, not touched', unseal.output)
        forget = runner.invoke(args=['settings-secrets', 'forget', '--all-unreadable', '--dry-run'])
        self.assertEqual(forget.exit_code, 0, forget.output)
        self.assertIn(TOKEN_NAME, forget.output)
        self.assertNotIn('KEYCLOAK_URL', forget.output, 'a setting that is not a secret is not forgotten')
        for result in (status, unseal, forget):
            self.assertNotIn('Traceback', result.output)

    def test_the_readers_of_the_start_answer_their_default_for_a_row_that_does_not_open(self):
        from services.settings_service import SettingsService
        for name in ('KEYCLOAK_URL', 'KEYCLOAK_REALM', 'MAIL_PORT'):
            row = db.session.get(SystemSetting, name)
            if row is None:
                db.session.add(SystemSetting(key=name, value=BROKEN, is_secret=True, updated_at=FAR_PAST))
            else:
                row.value = BROKEN
        db.session.commit()
        settings = SettingsService()
        self.assertEqual(settings.get('KEYCLOAK_URL', 'http://localhost:8080').rstrip('/'), 'http://localhost:8080')
        self.assertEqual(settings.get('KEYCLOAK_REALM', 'master'), 'master')
        self.assertEqual(int(settings.get('MAIL_PORT', 587)), 587)
        self.assertNotIn('sealed:', repr(settings.get_many(['KEYCLOAK_URL', 'MAIL_PORT'], {'MAIL_PORT': 587})))


if __name__ == '__main__':
    unittest.main()
