"""SEC-24 release A: what the independent review of 2026-12-22 found, held as tests (internal review evidence SEC-24).

Each class is one finding; every test fails on the code the review read.

- 2: a stored SMTP password that cannot be read sends nothing: `get_mail_client()` does not fall back to the mail
  account the environment configured, and the weekly and the developer reports do not go out without authentication;
- 3: a stored time stamp server password that cannot be read sends no request (the seal is made without a time stamp,
  and the reason says why);
- 4: a stored `OPENAI_API_KEY` that cannot be read is not replaced by the older `OPENROUTER_API_KEY`; a key that is
  simply not set keeps that fallback;
- 5: a typed value that starts with the sealed marker is stored by no write path (the settings page, the registry, a
  connection on save and on test before save, a registry login, a DAST login, a clone token, the signing key's
  password, the service itself), each answering the one sentence; a row that already holds such text is corrected from
  its page;
- 6: a legacy `GITHUB_API_TOKEN` / `AZURE_DEVOPS_TOKEN` that cannot be read keeps its virtual connection, so the Legacy
  settings card still says what replaced it and offers no Clear while older issues read it;
- the request memo: a bulk DELETE or UPDATE of a `system_setting` row is seen by the next read in the same request.

Finding 1 (the answer for a row that does not open when the caller gave a default, the start of the application, and
which row is a secret) is in tests/test_sec_24_settings_read.py and tests/test_sec_24_cli.py; the walk for a secret read
with a default is in tests/test_sec_24_secret_seal.py. Keys, tokens and passwords here are made up.
"""
import io
import os
import sys
import unittest
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests.test_sec_24_reader_families import (  # noqa: E402
    FROM_ENVIRONMENT, HOST, PLAIN, SECRET_SENTENCE, _Case, _nothing_is_sent)

MARKER_SENTENCE = ('This value was not accepted: it starts with "sealed:", a prefix the application keeps for the '
                   'values it encrypts. Enter a different value.')
TYPED = 'sealed:made-up-typed-value'            # what a person typed: the marker, and no sealed value behind it
PLAIN_KEY = 'SEC24_REVIEW_PLAIN_SETTING'
#: Rows and environment names these tests use beyond the family tests' own.
_EXTRA = ('MAIL_USERNAME', 'MAIL_PORT', 'MANAGER_REPORT_RECIPIENTS', 'ENABLE_DEV_REPORTS', 'OPENAI_API_KEY',
          'OPENROUTER_API_KEY', 'SCAN_REPORT_TSA_URL', 'SCAN_REPORT_TSA_USERNAME', 'SCAN_REPORT_TSA_PASSWORD',
          'AZURE_DEVOPS_TOKEN', 'FOOTER_TEXT', PLAIN_KEY)


class _ReviewCase(_Case):
    """The family tests' application, signed-in administrator, Product and Project; these tests' rows cleaned too."""

    def setUp(self):
        super().setUp()
        for key in _EXTRA:                      # inside the family case's patched environment: restored after the test
            os.environ.pop(key, None)

    def _clean(self):
        from models import SystemSetting
        super()._clean()
        self.db.session.query(SystemSetting).filter(SystemSetting.key.in_(_EXTRA)).delete(synchronize_session=False)
        self.db.session.commit()

    def stored_value(self, key):
        from models import SystemSetting
        self.db.session.expire_all()
        row = self.db.session.get(SystemSetting, key)
        return None if row is None else row.value

    def flashed(self):
        with self.client.session_transaction() as session:
            return [str(message) for _category, message in session.get('_flashes', [])]

    def assert_sentence_flashed(self):
        messages = self.flashed()
        self.assertTrue(any(message.endswith(MARKER_SENTENCE) for message in messages), messages)


# -- finding 2 ---------------------------------------------------------------------------------------------------------

class MailPasswordTest(_ReviewCase):
    """`MAIL_PASSWORD` stored and not readable: not "no authentication", not "the environment's account"."""

    def mail_rows(self):
        self.put('MAIL_SERVER', 'smtp.sec24.example', secret=False)
        self.put('MAIL_USERNAME', 'made-up-sender@sec24.example', secret=False)
        stored = self.put_sealed('MAIL_PASSWORD')
        self.lose_the_key()
        os.environ['MAIL_PASSWORD'] = FROM_ENVIRONMENT
        return stored

    def test_the_mail_client_is_not_the_environments_and_never_connects(self):
        from services import email_service
        self.mail_rows()
        boot = SimpleNamespace(server='smtp.environment.example')       # what app.py built from the environment
        with mock.patch.dict(self.app.config, {'MAIL': boot}), self.app.test_request_context('/'):
            with mock.patch.object(email_service, 'current_mode', return_value='development'):
                client = email_service.get_mail_client()
                self.assertIsInstance(client, email_service._UnconfiguredMail)
                with self.assertRaises(RuntimeError) as refused:
                    client.send(object())
                self.assertNotIn(FROM_ENVIRONMENT, str(refused.exception))
                self.assertNotIn('sealed:', str(refused.exception))
            with mock.patch.object(email_service, 'current_mode', return_value='production'):
                self.assertIsNone(email_service.get_mail_client())      # the senders answer False for None

    def test_a_password_that_is_simply_not_set_keeps_the_fallback(self):
        from services import email_service
        self.put('MAIL_SERVER', 'smtp.sec24.example', secret=False)
        self.put('MAIL_USERNAME', 'made-up-sender@sec24.example', secret=False)
        boot = SimpleNamespace(server='smtp.environment.example')
        with mock.patch.dict(self.app.config, {'MAIL': boot}), self.app.test_request_context('/'):
            client = email_service.get_mail_client()
        self.assertIsInstance(client, email_service._TimedMail)

    def test_the_weekly_report_is_not_sent_and_says_why(self):
        from services import email_service
        from services.report_service import ReportService
        self.put('MANAGER_REPORT_RECIPIENTS', 'made-up-reader@sec24.example', secret=False)
        stored = self.mail_rows()
        with mock.patch.object(email_service, 'send_with_timeout', side_effect=_nothing_is_sent), \
                mock.patch('flask_mail.Mail', side_effect=_nothing_is_sent), self.app.test_request_context('/'):
            answer = ReportService(self.app).send_weekly_report(return_details=True)
            self.assertEqual(answer, (False, email_service.MAIL_PASSWORD_UNREADABLE, 0))
            self.assertIs(ReportService(self.app).send_weekly_report(), False)      # the scheduled job's call
        self.assert_no_sealed_text(repr(answer), stored)

    def test_the_developer_reports_are_not_sent(self):
        from services import email_service
        from services.report_service import ReportService
        self.put('ENABLE_DEV_REPORTS', 'true', secret=False)
        self.mail_rows()
        with mock.patch.object(email_service, 'send_with_timeout', side_effect=_nothing_is_sent), \
                mock.patch('flask_mail.Mail', side_effect=_nothing_is_sent), self.app.test_request_context('/'):
            self.assertIs(ReportService(self.app).send_all_developer_reports(), False)


# -- finding 3 ---------------------------------------------------------------------------------------------------------

class TimeStampPasswordTest(_ReviewCase):
    """`SCAN_REPORT_TSA_PASSWORD` stored and not readable: no request with the user name and an empty password."""

    def rows(self, username='made-up-tsa-user'):
        from services import scan_report_signing as signing
        self.put(signing.TSA_URL_KEY, 'https://tsa.sec24.example/tsa', secret=False)
        if username:
            self.put(signing.TSA_USERNAME_KEY, username, secret=False)
        return self.put_sealed(signing.TSA_PASSWORD_KEY)

    def test_no_request_is_sent_and_the_reason_says_why(self):
        from pyhanko.sign.timestamps.common_utils import TimestampRequestError
        from services import scan_report_signing as signing
        self.rows()
        timestamper, host = signing.configured_timestamper()
        self.assertEqual(host, 'tsa.sec24.example')
        self.assertIsNone(timestamper.refused, 'a password that opens is sent as before')
        self.assertEqual(tuple(timestamper.auth), ('made-up-tsa-user', PLAIN))

        self.lose_the_key()
        os.environ[signing.TSA_PASSWORD_KEY] = FROM_ENVIRONMENT
        timestamper, host = signing.configured_timestamper()
        self.assertEqual(host, 'tsa.sec24.example')
        self.assertEqual(timestamper.refused, signing.TSA_PASSWORD_UNREADABLE)
        self.assertNotIn(FROM_ENVIRONMENT, repr(timestamper.auth))
        with mock.patch.object(timestamper, '_exchange', side_effect=_nothing_is_sent), \
                self.assertRaises(TimestampRequestError):
            timestamper._post(b'made-up-request')
        self.assertEqual(timestamper.failure, signing.TSA_PASSWORD_UNREADABLE)
        with self.app.test_request_context('/'):
            self.assertIn('cannot be read', signing.tsa_reason_text(f'failed:{signing.TSA_PASSWORD_UNREADABLE}'))

    def test_without_a_user_name_the_password_is_not_sent_and_nothing_is_refused(self):
        from services import scan_report_signing as signing
        self.rows(username=None)
        self.lose_the_key()
        timestamper, _host = signing.configured_timestamper()
        self.assertIsNone(timestamper.refused)
        self.assertIsNone(timestamper.auth)


# -- finding 4 ---------------------------------------------------------------------------------------------------------

class OpenRouterKeyTest(_ReviewCase):
    """`OPENAI_API_KEY` stored and not readable: the older `OPENROUTER_API_KEY` does not take its place."""

    OLDER = 'made-up-older-openrouter-key'

    def test_the_older_key_is_used_only_while_the_newer_one_is_not_set(self):
        from services import ai_review_service
        from services.settings_service import SettingsService
        settings = SettingsService()
        self.assertEqual(ai_review_service.openrouter_api_key(settings), '')
        self.assertEqual(ai_review_service.openrouter_api_key(None), '')
        self.put('OPENROUTER_API_KEY', self.OLDER)
        self.assertEqual(ai_review_service.openrouter_api_key(settings), self.OLDER, 'not set: the fallback stays')
        self.put_sealed('OPENAI_API_KEY')
        self.assertEqual(ai_review_service.openrouter_api_key(settings), PLAIN)

        self.lose_the_key()
        os.environ['OPENAI_API_KEY'] = FROM_ENVIRONMENT
        self.assertEqual(ai_review_service.openrouter_api_key(settings), '')
        with mock.patch.object(ai_review_service, 'get_quota_cooldown_until', return_value=None):
            self.assertFalse(ai_review_service._openrouter_usable(settings))
        # The older name from the environment is another credential too.
        from models import SystemSetting
        self.db.session.query(SystemSetting).filter(SystemSetting.key == 'OPENROUTER_API_KEY').delete(
            synchronize_session=False)
        self.db.session.commit()
        os.environ['OPENROUTER_API_KEY'] = FROM_ENVIRONMENT
        self.assertEqual(ai_review_service.openrouter_api_key(settings), '')

    def test_the_test_button_says_the_sentence_and_sends_nothing(self):
        self.put('OPENROUTER_API_KEY', self.OLDER)
        self.put_sealed('OPENAI_API_KEY')
        self.lose_the_key()
        with mock.patch('requests.post', side_effect=_nothing_is_sent):
            for posted in ({}, {'OPENAI_API_KEY': '********'}):
                with self.subTest(posted=posted):
                    body = self.client.post('/config/test/ai-review', json=posted).get_json()
                    self.assertEqual((body['success'], body['message']), (False, SECRET_SENTENCE))


# -- finding 5 ---------------------------------------------------------------------------------------------------------

class SealedMarkerRefusedTest(_ReviewCase):
    """A typed value that starts with `sealed:` would be unreadable the moment it was stored: no write path stores it."""

    def test_what_carries_the_marker(self):
        from services.settings_service import carries_sealed_marker
        for value in (TYPED, 'sealed:', 'sealed:v1:deadbeef:AAAA', '  sealed:made-up', 'sealed:made-up\n'):
            self.assertTrue(carries_sealed_marker(value), value)
        for value in ('Sealed:made-up', 'unsealed:made-up', 'made-up sealed:', 'sealed', '', None, 7, b'sealed:'):
            self.assertFalse(carries_sealed_marker(value), value)

    def test_the_service_stores_no_such_value(self):
        from services.settings_service import SealedMarkerRefused, SettingsService
        settings = SettingsService()
        self.assertFalse(settings.set(PLAIN_KEY, TYPED))
        self.assertFalse(settings.set(PLAIN_KEY, TYPED, is_secret=True))
        with self.assertRaises(SealedMarkerRefused) as refused:
            settings.stage(PLAIN_KEY, TYPED)
        self.assertEqual(refused.exception.key, PLAIN_KEY)
        self.assertNotIn('made-up', str(refused.exception))
        self.db.session.rollback()
        self.assertIsNone(self.stored_value(PLAIN_KEY))
        self.assertTrue(settings.set(PLAIN_KEY, 'made-up-ordinary-value'))          # every other value as before
        self.assertEqual(self.stored_value(PLAIN_KEY), 'made-up-ordinary-value')

    def test_the_settings_page_refuses_it_for_a_plain_setting_and_for_a_secret(self):
        from services.settings_service import carries_sealed_marker
        before = self.stored_value('FOOTER_TEXT')
        response = self.client.post('/config/settings/update', data={
            'active_category': 'branding', 'FOOTER_TEXT': TYPED})
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.stored_value('FOOTER_TEXT'), before)
        self.assertFalse(carries_sealed_marker(before))
        self.assert_sentence_flashed()
        response = self.client.post('/config/settings/update', data={
            'active_category': 'mail', 'MAIL_PASSWORD': TYPED})
        self.assertEqual(response.status_code, 302)
        self.assertIsNone(self.stored_value('MAIL_PASSWORD'))

    def test_a_row_that_already_holds_such_text_is_corrected_from_the_page(self):
        # A setting the page prints: it shows as empty, and a save writes what the page showed over it.
        self.put('FOOTER_TEXT', TYPED, secret=False)
        self.client.post('/config/settings/update', data={'active_category': 'branding', 'FOOTER_TEXT': ''})
        self.assertEqual(self.stored_value('FOOTER_TEXT'), '')
        self.put('FOOTER_TEXT', TYPED, secret=False)
        self.client.post('/config/settings/update', data={
            'active_category': 'branding', 'FOOTER_TEXT': 'made-up footer text'})
        self.assertEqual(self.stored_value('FOOTER_TEXT'), 'made-up footer text')
        # A secret: its Clear box, or a new value typed over it.
        self.put('MAIL_PASSWORD', TYPED)
        self.client.post('/config/settings/update', data={
            'active_category': 'mail', 'MAIL_PASSWORD': '', 'clear_secret__MAIL_PASSWORD': '1'})
        self.assertEqual(self.stored_value('MAIL_PASSWORD'), '')
        self.put('MAIL_PASSWORD', TYPED)
        self.client.post('/config/settings/update', data={
            'active_category': 'mail', 'MAIL_PASSWORD': 'made-up-new-password'})
        self.assertEqual(self.stored_value('MAIL_PASSWORD'), 'made-up-new-password')

    def test_the_registry_refuses_it(self):
        from services import setting_registry
        spec = setting_registry.SETTINGS['NVD_API_KEY']
        with self.app.test_request_context('/'):
            result = setting_registry.save(spec.group, {'NVD_API_KEY': TYPED}, 'admin')
        self.assertEqual(result.errors.get('NVD_API_KEY'), MARKER_SENTENCE)
        self.assertEqual(result.saved, [])
        self.assertIsNone(self.stored_value('NVD_API_KEY'))

    def test_a_connection_credential_is_refused_on_save_and_on_test_before_save(self):
        from flask import url_for
        from models.native import NativeIntegrationConnection
        from services.integrations import connections
        from services.settings_service import SealedMarkerRefused
        with self.app.test_request_context('/'):
            save_address = url_for('integration_connections.new_connection')
            test_address = url_for('integration_connections.check_unsaved_connection')
            self.assertEqual(connections._one_line_problem(TYPED), MARKER_SENTENCE)     # the service-saved providers
        form = {'provider': 'gitlab', 'edition': 'self_hosted', 'name': 'sec24 marker', 'web_url': f'https://{HOST}',
                'auth_kind': 'private_token', 'secret': TYPED, 'scm_enabled': '1', 'enabled': '1'}
        response = self.client.post(save_address, data=form)
        self.assertEqual(response.status_code, 400)
        self.assertIn('This value was not accepted', response.get_data(as_text=True))
        self.assertEqual(self.db.session.query(NativeIntegrationConnection).count(), 0)
        with mock.patch.object(connections, 'run_test', side_effect=_nothing_is_sent):
            response = self.client.post(test_address, data=form)
        self.assertEqual(response.status_code, 400)
        self.assertIn(MARKER_SENTENCE, response.get_json()['problems'])
        # The stop behind the forms.
        with self.assertRaises(SealedMarkerRefused):
            connections.store_secret(SimpleNamespace(id=4242), TYPED)
        self.db.session.rollback()
        self.assertIsNone(self.stored_value('INTEGRATION_CONNECTION_4242_SECRET'))

    def test_a_registry_login_is_refused(self):
        from models.native import NativePackageRegistry
        from services import package_registry_service
        with mock.patch.object(package_registry_service, 'validate_registry_profile', return_value=(True, None)):
            response = self.client.post('/config/package-registries/save', data={
                'name': 'sec24-marker', 'ecosystem': 'maven', 'protocol': 'maven_layout',
                'base_url': 'https://repo.sec24.example/maven', 'auth_type': 'basic', 'username': 'made-up-user',
                'secret': TYPED, 'enabled': '1'})
        self.assertEqual(response.status_code, 302)
        self.db.session.rollback()
        self.assertEqual(self.db.session.query(NativePackageRegistry).count(), 0)
        self.assert_sentence_flashed()

    def test_a_dast_login_secret_is_refused(self):
        from services import dast_login_service
        from services.settings_service import SEALED_MARKER_MSGID
        with self.assertRaises(dast_login_service.DastLoginError) as refused:
            dast_login_service._normalize_secret(TYPED)
        self.assertEqual(refused.exception.msgid, SEALED_MARKER_MSGID)
        self.assertEqual(str(refused.exception), MARKER_SENTENCE)

    def test_a_clone_token_is_refused_and_the_stored_one_stays(self):
        project_key = f'CLONE_TOKEN_PROJECT_{self.project_id}'
        product_key = f'CLONE_TOKEN_PRODUCT_{self.product_id}'
        self.put(project_key, 'made-up-kept-token')
        response = self.client.post(f'/project/{self.project_id}/settings', data={'clone_token': TYPED})
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.stored_value(project_key), 'made-up-kept-token')
        self.assert_sentence_flashed()
        with self.client.session_transaction() as session:
            session.pop('_flashes', None)
        response = self.client.post(f'/product/{self.product_id}/settings', data={
            'name': 'Sec24Portfolio', 'clone_token': TYPED})
        self.assertEqual(response.status_code, 302)
        self.assertIsNone(self.stored_value(product_key))
        self.assert_sentence_flashed()

    def test_a_signing_key_password_is_refused_before_the_file_is_opened(self):
        from services import scan_report_signing as signing
        from services.settings_service import SealedMarkerRefused
        with mock.patch.object(signing, 'install_signing_key', side_effect=_nothing_is_sent):
            response = self.client.post('/config/scan-reports/signing-key', content_type='multipart/form-data', data={
                'signing_pkcs12': (io.BytesIO(b'made-up-bytes-not-a-key-file'), 'made-up.p12'),
                'signing_password': TYPED})
        self.assertEqual(response.status_code, 302)
        self.assert_sentence_flashed()
        self.assertIsNone(self.stored_value(signing.PASSWORD_KEY))
        # The stop behind the page: a key that opens with such a password is not installed either.
        opened = (SimpleNamespace(summary=SimpleNamespace(as_dict=dict, fingerprint_sha256='0' * 64, warnings=())),
                  signing.PASSWORD_TYPED)
        with mock.patch.object(signing, '_open_with', return_value=opened), self.assertRaises(SealedMarkerRefused):
            signing.install_signing_key(b'made-up-bytes-not-a-key-file', TYPED, actor=None, session=self.db.session)
        self.assertIsNone(self.stored_value(signing.PKCS12_KEY))
        self.assertIsNone(self.stored_value(signing.PASSWORD_KEY))


# -- finding 6 ---------------------------------------------------------------------------------------------------------

class LegacyTokenTest(_ReviewCase):
    """A legacy token that cannot be read is still the token the older issue links were opened with."""

    def github_row(self):
        from models.native import NativeIntegrationConnection
        row = NativeIntegrationConnection(
            provider='github', edition='cloud', name='github sec24', web_url='https://github.com', host='github.com',
            auth_kind='pat', enabled=True, scm_enabled=True, issues_enabled=True)
        self.db.session.add(row)
        self.db.session.commit()
        return row

    def card_row(self, saved):
        from services.integrations import connections
        rows = connections.legacy_setting_rows(saved=saved, counts={'github': 2})
        return next(row for row in rows if row['key'] == 'GITHUB_API_TOKEN')

    def test_the_card_keeps_the_token_that_older_issues_read(self):
        from services.integrations import connections
        self.assertIsNone(connections.legacy_github_connection(), 'not set: no virtual connection, as before')
        self.put_sealed('GITHUB_API_TOKEN', 'made-up-github-token')
        saved = [self.github_row()]
        expected = (connections.LEGACY_REPLACED, 2, connections.CLEAR_KEPT)
        row = self.card_row(saved)
        self.assertEqual((row['state'], row['kept'], row['offer']), expected)

        self.lose_the_key()
        row = self.card_row(saved)
        self.assertEqual((row['state'], row['kept'], row['offer']), expected)
        self.assertIsNone(row['value'])
        virtual = connections.legacy_github_connection()
        self.assertIsNotNone(virtual)
        self.assertIsNone(connections.secret_of(virtual), 'its calls find no credential: nothing is sent')
        self.assertEqual(connections.secret_state(virtual), connections.SECRET_UNREADABLE)

    def test_the_azure_devops_token_keeps_its_virtual_connection(self):
        from services.integrations import connections

        def providers_listed():
            return {virtual.provider for virtual in connections.legacy_virtual_connections(saved=[])}

        self.assertNotIn('azure_devops', providers_listed())
        self.put_sealed('AZURE_DEVOPS_TOKEN', 'made-up-azure-token')
        self.assertIn('azure_devops', providers_listed())
        self.lose_the_key()
        self.assertIn('azure_devops', providers_listed())


# -- the request memo --------------------------------------------------------------------------------------------------

class BulkWriteMemoTest(_ReviewCase):
    """`Query.delete()` / `Query.update()` on `system_setting` is not a flush of a row object, and it is how a
    connection's, a registry profile's and a DAST login's secret row is dropped."""

    def test_the_next_read_in_the_request_sees_a_bulk_update_and_a_bulk_delete(self):
        from models import SystemSetting
        from services.settings_service import SECRET_SET, SECRET_UNSET, SettingsService
        self.put(PLAIN_KEY, 'made-up-first-value', secret=False)
        settings = SettingsService()
        row = self.db.session.query(SystemSetting).filter(SystemSetting.key == PLAIN_KEY)
        with self.app.test_request_context('/'):
            self.assertEqual(settings.get(PLAIN_KEY), 'made-up-first-value')
            row.update({'value': 'made-up-second-value'}, synchronize_session=False)
            self.db.session.expire_all()
            self.assertEqual(settings.get(PLAIN_KEY), 'made-up-second-value')
            self.assertEqual(settings.secret_state(PLAIN_KEY), SECRET_SET)
            row.delete(synchronize_session=False)
            self.db.session.expire_all()
            self.assertIsNone(settings.get(PLAIN_KEY))
            self.assertEqual(settings.get_many([PLAIN_KEY]), {PLAIN_KEY: None})
            self.assertEqual(settings.secret_state(PLAIN_KEY), SECRET_UNSET)
            self.db.session.commit()


if __name__ == '__main__':
    unittest.main()
