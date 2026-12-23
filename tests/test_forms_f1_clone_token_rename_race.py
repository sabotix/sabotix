"""FORMS-F1: the clone-token write no longer commits a pending Product rename early.

`update_product_detail` used to save the clone token with `SettingsService.set()`, which commits the whole session. A rename
that lost the unique-name race (another connection committed the same name after the pre-check) was then flushed outside the
guarded commit and answered 500. The token is now staged in the guarded transaction, so the race ends in the sentence a
rename caught by the pre-check gets, and only SQLSTATE 23505 becomes that sentence.

The race is real: a second connection (its own pooled connection, like `tests/test_manual_scan_postgresql.py`) commits the
competing name between the request's pre-check and its first write.
"""
import logging
import os
import sys
import unittest
from unittest.mock import patch

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests import pg_support

PORTFOLIO = 9500
TAKEN_NAME = 'Forms F1 Taken'
TOKEN_KEY = f'CLONE_TOKEN_PRODUCT_{PORTFOLIO}'
SENTENCE = f"A product named '{TAKEN_NAME}' already exists."


class _RaceAfterPrecheck:
    """Wraps the rename pre-check's query: after it answered "free", a second connection commits that name."""

    def __init__(self, query, compete):
        self._query = query
        self._compete = compete

    def filter(self, *args, **kwargs):
        return _RaceAfterPrecheck(self._query.filter(*args, **kwargs), self._compete)

    def first(self):
        answer = self._query.first()
        self._compete()
        return answer


class CloneTokenRenameRaceTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        os.environ['DISABLE_SCHEDULER'] = '1'
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.app.config['CACHE'] = None
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.addCleanup(self._cleanup)

        from services.migration_service import run_migrations
        run_migrations(self.app)

        from models import User, db
        from models.native import NativeAppUser, NativeProduct
        self.db = db

        admin = User(id='forms_f1_admin', name='Forms F1 Admin', email='forms_f1_admin@example.test')
        admin.role = 'admin'
        db.session.add(admin)
        db.session.add(NativeAppUser(email=admin.email, first_name='Forms', last_name='F1', username='forms_f1_admin'))
        db.session.add(NativeProduct(id=PORTFOLIO, name='Forms F1 Original'))
        db.session.commit()

        self.client = self.app.test_client()
        with self.client.session_transaction() as sess:
            sess['_user_id'] = admin.id
            sess['_fresh'] = True

    def _cleanup(self):
        self.db.session.remove()
        self.ctx.pop()

    def _compete(self):
        """Another connection commits the name the request is about to take."""
        from models.native import NativeProduct
        with Session(self.db.engine) as other:
            other.add(NativeProduct(name=TAKEN_NAME))
            other.commit()

    def _post_during_race(self, data):
        from models.native import NativeProduct
        real_query = self.db.session.query

        def hooked(*entities, **kw):
            # Only the rename pre-check reads exactly NativeProduct.id.
            if len(entities) == 1 and entities[0] is NativeProduct.id:
                return _RaceAfterPrecheck(real_query(NativeProduct.id), self._compete)
            return real_query(*entities, **kw)

        with patch.object(self.db.session, 'query', side_effect=hooked):
            return self.client.post(f'/product/{PORTFOLIO}/settings', data=data, follow_redirects=True)

    def _stored(self):
        from models import SystemSetting
        from models.native import NativeProduct
        self.db.session.expire_all()
        return (self.db.session.get(NativeProduct, PORTFOLIO).name,
                self.db.session.get(SystemSetting, TOKEN_KEY))

    def _assert_taken_sentence_and_nothing_stored(self, res):
        self.assertEqual(res.status_code, 200)
        text = res.get_data(as_text=True)
        self.assertIn('A product named', text)
        self.assertIn('already exists', text)
        self.assertNotIn('correlation ID', text)
        name, token = self._stored()
        self.assertEqual(name, 'Forms F1 Original')
        self.assertIsNone(token)

    def test_lost_rename_race_with_a_new_clone_token_is_the_taken_name_sentence(self):
        res = self._post_during_race({'name': TAKEN_NAME, 'clone_token': 'glpat-forms-f1-secret'})
        self._assert_taken_sentence_and_nothing_stored(res)
        self.assertNotIn('glpat-forms-f1-secret', res.get_data(as_text=True))

    def test_lost_rename_race_with_a_new_clone_token_and_sla_fields(self):
        # The SLA loop queries, so the rename is autoflushed there; that span is guarded too.
        res = self._post_during_race({'name': TAKEN_NAME, 'clone_token': 'glpat-forms-f1-secret',
                                      'sla_critical': '7', 'sla_high': '14'})
        self._assert_taken_sentence_and_nothing_stored(res)
        from models.native import SLAProductConfig
        self.assertEqual(self.db.session.query(SLAProductConfig).filter_by(product_type_id=PORTFOLIO).count(), 0)

    def test_lost_rename_race_with_clear_clone_token_keeps_the_existing_token(self):
        from models import SystemSetting
        self.db.session.add(SystemSetting(key=TOKEN_KEY, value='old-token', is_secret=True))
        self.db.session.commit()
        res = self._post_during_race({'name': TAKEN_NAME, 'clear_clone_token': '1'})
        self.assertEqual(res.status_code, 200)
        self.assertIn('already exists', res.get_data(as_text=True))
        name, token = self._stored()
        self.assertEqual(name, 'Forms F1 Original')
        self.assertIsNotNone(token)
        self.assertEqual(token.value, 'old-token')

    def test_clone_token_and_rename_are_saved_together_when_nothing_races(self):
        res = self.client.post(f'/product/{PORTFOLIO}/settings',
                               data={'name': 'Forms F1 Renamed', 'clone_token': 'glpat-forms-f1-secret'},
                               follow_redirects=True)
        self.assertEqual(res.status_code, 200)
        self.assertIn('configurations updated successfully', res.get_data(as_text=True))
        name, token = self._stored()
        self.assertEqual(name, 'Forms F1 Renamed')
        self.assertEqual(token.value, 'glpat-forms-f1-secret')
        self.assertTrue(token.is_secret)

    def test_clear_clone_token_removes_the_token_with_the_rename(self):
        from models import SystemSetting
        self.db.session.add(SystemSetting(key=TOKEN_KEY, value='old-token', is_secret=True))
        self.db.session.commit()
        res = self.client.post(f'/product/{PORTFOLIO}/settings',
                               data={'name': 'Forms F1 Renamed', 'clear_clone_token': '1'}, follow_redirects=True)
        self.assertEqual(res.status_code, 200)
        name, token = self._stored()
        self.assertEqual(name, 'Forms F1 Renamed')
        self.assertIsNone(token)

    TOKEN = 'glpat-forms-f1-secret'

    def _post_with_commit_hook(self, data, before_commit=None, error=None):
        """Posts the form with the settings form's own commit replaced: `before_commit` runs first (a competing
        write on another connection), then `error` is raised, or the real commit runs."""
        real_commit = self.db.session.commit

        def commit():
            from flask import has_request_context, request
            if has_request_context() and request.path == f'/product/{PORTFOLIO}/settings':
                if before_commit:
                    before_commit()
                if error is not None:
                    raise error
            return real_commit()

        with patch.object(self.db.session, 'commit', side_effect=commit):
            with self.assertLogs(level='DEBUG') as logs:
                # assertLogs needs one record; the failure path writes one, and a success writes nothing, so add one.
                logging.getLogger('forms_f1').debug('start')
                res = self.client.post(f'/product/{PORTFOLIO}/settings', data=data, follow_redirects=True)
        return res, logs.output

    def _assert_generic_failure_without_the_token(self, res, log_lines):
        self.assertEqual(res.status_code, 200)
        text = res.get_data(as_text=True)
        self.assertIn('Failed to update the product.', text)
        self.assertIn('correlation ID', text)
        self.assertNotIn('already exists', text)
        self.assertNotIn(self.TOKEN, text)
        self.assertFalse([line for line in log_lines if self.TOKEN in line], 'the token reached a log record')
        # The failure was logged, with its class and a reference, and without a traceback.
        failure = [line for line in log_lines if 'PRODUCT_SETTINGS_UPDATE' in line]
        self.assertEqual(len(failure), 1)
        self.assertIn('correlation_id=', failure[0])
        self.assertIn('IntegrityError', failure[0])
        self.assertNotIn('Traceback', failure[0])
        name, token = self._stored()
        self.assertEqual(name, 'Forms F1 Original')
        self.assertIsNone(token)

    def test_a_non_unique_integrity_error_is_not_the_taken_name_sentence(self):
        class _ForeignKeyViolation(Exception):
            pgcode = '23503'

        # The statement's parameters carry the token, as a real database error's text would.
        error = IntegrityError('INSERT INTO system_setting (key, value) VALUES (%(key)s, %(value)s)',
                               {'key': TOKEN_KEY, 'value': self.TOKEN}, _ForeignKeyViolation('fk'))
        res, log_lines = self._post_with_commit_hook(
            {'name': 'Forms F1 Renamed', 'clone_token': self.TOKEN}, error=error)
        self._assert_generic_failure_without_the_token(res, log_lines)

    def test_a_failure_that_is_not_an_integrity_error_logs_no_token_either(self):
        from sqlalchemy.exc import OperationalError
        error = OperationalError('INSERT INTO system_setting (key, value) VALUES (%(key)s, %(value)s)',
                                 {'key': TOKEN_KEY, 'value': self.TOKEN}, Exception('connection lost'))
        res, log_lines = self._post_with_commit_hook(
            {'name': 'Forms F1 Renamed', 'clone_token': self.TOKEN}, error=error)
        self.assertEqual(res.status_code, 200)
        text = res.get_data(as_text=True)
        self.assertIn('Failed to update the product.', text)
        self.assertNotIn(self.TOKEN, text)
        self.assertFalse([line for line in log_lines if self.TOKEN in line])
        self.assertTrue([line for line in log_lines if 'OperationalError' in line and 'correlation_id=' in line])

    def test_a_unique_violation_of_the_setting_key_is_not_the_taken_name_sentence(self):
        # Two first-time token saves for one Product at once: the other connection stores the setting between this
        # request's lookup and its commit, so the INSERT hits system_setting's primary key (23505, not the name's).
        from models import SystemSetting

        def other_save():
            with Session(self.db.engine) as other:
                other.add(SystemSetting(key=TOKEN_KEY, value='someone-elses-token', is_secret=True))
                other.commit()

        res, log_lines = self._post_with_commit_hook(
            {'name': 'Forms F1 Renamed', 'clone_token': self.TOKEN}, before_commit=other_save)
        self.assertEqual(res.status_code, 200)
        text = res.get_data(as_text=True)
        self.assertIn('Failed to update the product.', text)
        self.assertIn('correlation ID', text)
        self.assertNotIn('already exists', text)
        self.assertNotIn(self.TOKEN, text)
        self.assertFalse([line for line in log_lines if self.TOKEN in line])
        name, token = self._stored()
        self.assertEqual(name, 'Forms F1 Original')
        self.assertEqual(token.value, 'someone-elses-token')

    def test_without_a_token_a_non_unique_integrity_error_keeps_its_traceback_in_the_log(self):
        class _ForeignKeyViolation(Exception):
            pgcode = '23503'

        error = IntegrityError('UPDATE n_product_type SET name=%(name)s', {'name': 'x'}, _ForeignKeyViolation('fk'))
        res, log_lines = self._post_with_commit_hook({'name': 'Forms F1 Renamed'}, error=error)
        text = res.get_data(as_text=True)
        self.assertIn('Failed to update the product.', text)
        self.assertNotIn('already exists', text)
        self.assertTrue([line for line in log_lines if 'PRODUCT_SETTINGS_UPDATE' in line and 'Traceback' in line])

    def test_a_failed_rollback_with_a_token_staged_logs_no_token(self):
        """Review round 6, 1: a rollback that raises would carry the commit's error, parameters and all, into Flask's
        traceback log; with a token staged the rollback failure is logged by class and the page stays generic."""
        from sqlalchemy.exc import OperationalError
        error = OperationalError('INSERT INTO system_setting (key, value) VALUES (%(key)s, %(value)s)',
                                 {'key': TOKEN_KEY, 'value': self.TOKEN}, Exception('connection lost'))
        real_rollback = self.db.session.rollback

        def rollback():
            from flask import has_request_context, request
            if has_request_context() and request.path == f'/product/{PORTFOLIO}/settings':
                raise OperationalError('ROLLBACK', {}, Exception('connection lost during rollback'))
            return real_rollback()

        with patch.object(self.db.session, 'rollback', side_effect=rollback):
            res, log_lines = self._post_with_commit_hook(
                {'name': 'Forms F1 Renamed', 'clone_token': self.TOKEN}, error=error)
        self.assertEqual(res.status_code, 200)
        text = res.get_data(as_text=True)
        self.assertIn('Failed to update the product.', text)
        self.assertNotIn(self.TOKEN, text)
        self.assertFalse([line for line in log_lines if self.TOKEN in line], 'the token reached a log record')
        self.assertTrue([line for line in log_lines if 'PRODUCT_SETTINGS_UPDATE_ROLLBACK' in line
                         and 'OperationalError' in line and 'Traceback' not in line])

    def test_staging_a_project_policy_key_takes_the_policy_lock(self):
        """Review round 6, 2: `stage()`/`stage_delete()` serialise the policy keys as `set()`/`delete()` do."""
        from services.settings_service import SettingsService
        ss = SettingsService()
        with patch('services.project_policy_service.ProjectPolicyService.acquire_policy_mutation_lock') as lock:
            ss.stage(TOKEN_KEY, self.TOKEN, is_secret=True)
            self.assertEqual(lock.call_count, 0)
            ss.stage('EXCLUDED_TYPES', 'demo')
            ss.stage_delete('INCLUDED_PROJECTS')
            self.assertEqual(lock.call_count, 2)
        self.db.session.rollback()

    def test_the_name_constraint_is_the_one_the_route_reads(self):
        from sqlalchemy import text
        from routes.dashboard import PRODUCT_NAME_CONSTRAINT
        names = {row[0] for row in self.db.session.execute(text(
            "SELECT conname FROM pg_constraint WHERE conrelid = to_regclass('n_product_type') AND contype = 'u'"))}
        self.assertEqual(names, {PRODUCT_NAME_CONSTRAINT})


if __name__ == '__main__':
    unittest.main()
