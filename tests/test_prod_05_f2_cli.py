"""PROD-05-F2: `flask licence install <file>` and `flask licence status` (services/licence_cli.py).

The command installs through `licence_service.install_licence`, the call the licence page's upload makes, so these tests
hold what that call guarantees to the command: the verification, the audit row (with the system actor the command
names), "newer wins", and the fixed refusal text. The command is run with Flask's `CliRunner`, in this process, against
the test schema. A licence key and the licences are the test's own (`tests/prod_05_support.py`); no real key is read.
"""
import os
import sys
import tempfile
import unittest
from datetime import timedelta
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services import licence_service as ls
from tests.intel_feed_support import FeedSigner, LicenceBuilder
from tests.prod_05_support import Prod05Case, now


class LicenceCliTestCase(Prod05Case):

    def setUp(self):
        super().setUp()
        self.runner = self.app.test_cli_runner()
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)

    def write(self, data, name='licence.json'):
        path = os.path.join(self.directory.name, name)
        with open(path, 'wb') as handle:
            handle.write(data)
        return path

    def licence_file(self, **kwargs):
        return LicenceBuilder(**kwargs).file(self.licence_signer)

    def run_cli(self, *args, **kwargs):
        return self.runner.invoke(args=list(args), **kwargs)

    def install_file(self, data):
        return self.run_cli('licence', 'install', self.write(data))

    def stored_installed_by(self):
        return ls.licence_status(self.db.session)['installed_by']

    # -- install -------------------------------------------------------------------------------------------------------

    def test_installs_a_licence_with_the_flag_off_and_says_so(self):
        result = self.install_file(self.licence_file(kind='trial', limits={'projects': 3,
                                                                           'ai_reviews': {'count': 20,
                                                                                          'period': 'month'}}))
        self.assertEqual(result.exit_code, 0, result.output)
        lines = result.output.splitlines()
        self.assertEqual(lines[0], 'installed')
        self.assertIn('state: active', lines)
        self.assertIn('kind: trial', lines)
        self.assertIn('limits: projects 3, ai_reviews 20/month', lines)
        self.assertTrue(any(line.startswith('not_after: 20') for line in lines), lines)
        self.assertIn('enforced: no (SECOPS_LICENCE_REQUIRED is not set)', lines)
        state = ls.licence_status(self.db.session)
        self.assertEqual(state['status'], ls.ACTIVE)
        self.assertEqual(state['installed_source'], ls.SOURCE_UPLOAD, 'the page upload\'s source, not a new one')
        self.assertEqual(state['installed_by'], 'flask licence install')

    def test_writes_the_pages_audit_row_with_the_system_actor(self):
        self.install_file(self.licence_file())
        rows = self.audits('intel_licence_installed')
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual((row.actor_type, row.user_name, row.user_role), ('system', 'flask licence install', 'system'))
        self.assertEqual(row.target_type, 'intel_licence')
        self.assertEqual(row.target_id, 'LIC-2026-0007')
        self.assertIn('installed from upload', row.detail)

    def test_the_same_licence_again_changes_nothing_and_exits_zero(self):
        data = self.licence_file()
        self.install_file(data)
        result = self.install_file(data)
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertTrue(result.output.startswith('unchanged:'), result.output)
        self.assertEqual(len(self.audits('intel_licence_installed')), 1)

    def test_a_newer_licence_replaces_and_an_older_one_is_refused_with_its_fixed_text(self):
        first = now() - timedelta(hours=3)
        self.install_file(self.licence_file(licence_id='LIC-NEWER-1', issued_at=first + timedelta(hours=1)))
        result = self.install_file(self.licence_file(licence_id='LIC-OLDER-9999', issued_at=first))
        self.assertEqual(result.exit_code, 1, result.output)
        self.assertIn('refused: older_licence: The licence is not newer than the installed licence.', result.output)
        self.assertNotIn('LIC-OLDER-9999', result.output, 'the exception text names the licences; the answer does not')
        self.assertNotIn('LIC-NEWER-1', result.output)
        result = self.install_file(self.licence_file(licence_id='LIC-NEWEST-2', issued_at=now()))
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertEqual(len(self.audits('intel_licence_installed')), 2)

    def test_a_licence_signed_with_an_unknown_key_is_refused_and_nothing_is_installed(self):
        stranger = FeedSigner()
        result = self.install_file(LicenceBuilder().file(stranger))
        self.assertEqual(result.exit_code, 1, result.output)
        self.assertIn('refused: unknown_key: ', result.output)
        self.assertNotIn(stranger.key_id, result.output, 'the key id is in the log, not in the answer')
        self.assertEqual(ls.licence_status(self.db.session)['status'], ls.NOT_INSTALLED)
        self.assertEqual(self.audits('intel_licence_installed'), [])

    def test_an_expired_licence_and_a_file_that_is_not_a_licence_are_refused(self):
        result = self.install_file(self.licence_file(issued_at=now() - timedelta(days=400),
                                                     not_before=now() - timedelta(days=399),
                                                     not_after=now() - timedelta(days=1)))
        self.assertEqual(result.exit_code, 1, result.output)
        self.assertIn('refused: expired: ', result.output)
        result = self.install_file(b'definitely not a licence')
        self.assertEqual(result.exit_code, 1, result.output)
        self.assertIn('refused: not_a_licence: ', result.output)
        self.assertNotIn('definitely', result.output)

    def test_a_file_over_the_size_limit_is_refused_as_too_large(self):
        result = self.install_file(b'x' * (ls.MAX_FILE_BYTES + 10))
        self.assertEqual(result.exit_code, 1, result.output)
        self.assertIn('refused: too_large: The licence file is too large.', result.output)

    def test_a_missing_file_is_a_usage_error_with_exit_two(self):
        result = self.run_cli('licence', 'install', os.path.join(self.directory.name, 'nothing-here.json'))
        self.assertEqual(result.exit_code, 2, result.output)
        self.assertEqual(ls.licence_status(self.db.session)['status'], ls.NOT_INSTALLED)

    def test_standard_input_works_with_a_dash(self):
        result = self.run_cli('licence', 'install', '-', input=self.licence_file())
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertIn('state: active', result.output)

    def test_an_unexpected_failure_prints_a_reference_never_the_exception_text(self):
        with mock.patch.object(ls, 'install_licence', side_effect=RuntimeError('db-secret-password-text')), \
                self.assertLogs('utils.errors', 'ERROR'):
            result = self.install_file(self.licence_file())
        self.assertEqual(result.exit_code, 3, result.output)
        self.assertIn('could not be installed (correlation ID: ', result.output)
        self.assertNotIn('db-secret-password-text', result.output)

    def test_installing_opens_a_locked_installation(self):
        self.flag()
        self.assertEqual(ls.licence_status(self.db.session)['status'], ls.NOT_INSTALLED)
        result = self.install_file(self.licence_file(kind='trial', limits={'projects': 3}))
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertIn('state: active', result.output)
        self.assertIn('enforced: yes', result.output)

    # -- status --------------------------------------------------------------------------------------------------------

    def test_status_of_an_installation_without_a_licence(self):
        result = self.run_cli('licence', 'status')
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertEqual(result.output.splitlines(),
                         ['state: not_installed', 'enforced: no (SECOPS_LICENCE_REQUIRED is not set)'])

    def test_status_of_an_active_licence_prints_nothing_secret(self):
        self.install(kind='subscription', limits={'projects': 12})
        result = self.run_cli('licence', 'status')
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertIn('state: active', result.output)
        self.assertIn('kind: subscription', result.output)
        self.assertIn('limits: projects 12', result.output)
        for private in ('acme', 'ACME', 'LIC-2026-0007', self.licence_signer.key_id):
            self.assertNotIn(private, result.output)

    def test_status_names_why_a_licence_is_not_in_force(self):
        self.put_in_state('expired')
        result = self.run_cli('licence', 'status')
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertIn('state: expired', result.output)
        self.put_in_state('invalid')
        result = self.run_cli('licence', 'status')
        self.assertIn('state: invalid', result.output)
        self.assertIn('reason: unknown_key: The licence is signed with a key this version of the application does not '
                      'know.', result.output)
        self.put_in_state('inactive')
        result = self.run_cli('licence', 'status')
        self.assertIn('state: inactive', result.output)
        self.assertIn('reason: unpaid: ', result.output)

    def test_status_with_the_flag_on(self):
        self.flag()
        self.install(kind='trial', limits={'projects': 3})
        result = self.run_cli('licence', 'status')
        self.assertIn('enforced: yes', result.output)

    def test_status_reports_a_read_failure_with_a_reference(self):
        with mock.patch.object(ls, 'licence_status', side_effect=RuntimeError('statement with parameters')), \
                self.assertLogs('utils.errors', 'ERROR'):
            result = self.run_cli('licence', 'status')
        self.assertEqual(result.exit_code, 3, result.output)
        self.assertIn('correlation ID: ', result.output)
        self.assertNotIn('statement with parameters', result.output)

    def test_the_group_is_listed_by_the_applications_cli(self):
        result = self.run_cli('--help')
        self.assertIn('licence', result.output)


if __name__ == '__main__':
    unittest.main()
