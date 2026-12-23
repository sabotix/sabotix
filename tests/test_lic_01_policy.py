"""LIC-01 part 1: the open-source licence policy (migration 249, the service, the configuration page).

Plan: internal plan LIC-01 (decisions K1 a, K3 a, K4 a, K5 a). Not the product licence (PROD-05).

- Migration 249 creates `n_oss_licence_policy` (unique on `lower(licence_id)`) and the nullable `n_finding.license_name`,
  and a second run changes nothing.
- A verdict is by the whole name, in any letter case; a licence with no row has none; an empty policy says nothing.
- A finding's licence name is its column, else the name read from the Trivy title.
- Adding, changing and deleting a row commit together with their audit row; only staff may, and anyone else gets 403.
"""
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from models import db
from services import oss_licence_policy_service as svc
from tests.manual_scan_test_utils import ManualScanTestBase
from tests import pg_support
from utils.errors import AdminInputError

PAGE = '/config/oss-licence-policy'


class PolicyTestBase(ManualScanTestBase):

    def setUp(self):
        super().setUp()
        self.admin = self.make_user('lic-admin', role='admin')
        self.sec_admin = self.make_user('lic-sec-admin', role='sec_admin')
        self.manager = self.make_user('lic-manager', role='manager')
        self.member = self.make_user('lic-member', role='user')

    def rows(self):
        from models.native import NativeOssLicencePolicy
        db.session.expire_all()
        return db.session.query(NativeOssLicencePolicy).order_by(NativeOssLicencePolicy.id).all()

    def audit(self, action):
        from models.dashboard import AuditLog
        db.session.expire_all()
        return db.session.query(AuditLog).filter_by(action=action).order_by(AuditLog.id).all()


class MigrationTests(PolicyTestBase):

    def test_249_creates_the_table_and_the_column_and_runs_again_without_effect(self):
        from sqlalchemy import text

        from services.migration_service import _migrate_249_oss_licence_policy as migrate
        db.session.remove()
        with db.engine.begin() as conn:
            conn.execute(text('DROP TABLE n_oss_licence_policy'))
            conn.execute(text('ALTER TABLE n_finding DROP COLUMN license_name'))
        self.assertTrue(migrate(self.app))
        self.assertFalse(migrate(self.app))
        with db.engine.connect() as conn:
            column = conn.execute(text(
                "SELECT data_type, character_maximum_length, is_nullable, column_default FROM information_schema.columns "
                "WHERE table_schema = current_schema() AND table_name = 'n_finding' "
                "AND column_name = 'license_name'")).one()
            index = pg_support.index_definitions(conn, 'n_oss_licence_policy')['uq_oss_licence_policy_lower']
        self.assertEqual(tuple(column), ('character varying', 200, 'YES', None))
        self.assertIn('UNIQUE', index)
        self.assertIn('lower((licence_id)::text)', index)

    def test_249_adds_only_what_is_missing(self):
        from sqlalchemy import text

        from services.migration_service import _migrate_249_oss_licence_policy as migrate
        db.session.remove()
        with db.engine.begin() as conn:
            conn.execute(text('ALTER TABLE n_finding DROP COLUMN license_name'))
        self.assertTrue(migrate(self.app))
        self.assertFalse(migrate(self.app))

    def test_the_table_refuses_a_case_only_duplicate(self):
        from sqlalchemy.exc import IntegrityError

        from models.native import NativeOssLicencePolicy
        db.session.add(NativeOssLicencePolicy(licence_id='MIT', verdict='allow'))
        db.session.commit()
        db.session.add(NativeOssLicencePolicy(licence_id='mit', verdict='deny'))
        with self.assertRaises(IntegrityError) as caught:
            db.session.commit()
        db.session.rollback()
        self.assertEqual(caught.exception.orig.pgcode, '23505')


class VerdictTests(PolicyTestBase):

    def policy(self):
        for licence_id, verdict in (('GPL-3.0-only', 'deny'), ('LGPL-2.1-only', 'review'), ('MIT', 'allow')):
            svc.set_entry(db.session, self.admin, licence_id=licence_id, verdict=verdict)
        return svc.policy_map(db.session)

    def test_a_verdict_is_by_the_whole_name_in_any_letter_case(self):
        policy = self.policy()
        self.assertEqual(svc.verdict_for('GPL-3.0-only', policy), 'deny')
        self.assertEqual(svc.verdict_for('gpl-3.0-ONLY', policy), 'deny')
        self.assertEqual(svc.verdict_for('  mit ', policy), 'allow')
        self.assertEqual(svc.verdict_for('LGPL-2.1-only', policy), 'review')

    def test_a_licence_with_no_row_has_no_verdict(self):
        policy = self.policy()
        # GPL-3.0 and GPL-3.0-only are two rows; only the second is written.
        self.assertIsNone(svc.verdict_for('GPL-3.0', policy))
        self.assertIsNone(svc.verdict_for('GPL-3.0+', policy))
        self.assertIsNone(svc.verdict_for('Unknown license', policy))
        self.assertIsNone(svc.verdict_for('', policy))
        self.assertIsNone(svc.verdict_for(None, policy))

    def test_an_empty_policy_says_nothing(self):
        policy = svc.policy_map(db.session)
        self.assertEqual(policy, {})
        self.assertIsNone(svc.verdict_for('MIT', policy))
        self.assertIsNone(svc.verdict_for('MIT', None))


class LicenceNameTests(unittest.TestCase):

    def test_the_column_wins(self):
        finding = SimpleNamespace(license_name='GPL-3.0-only', title='GPL-2.0 license in readline')
        self.assertEqual(svc.licence_name_of(finding), 'GPL-3.0-only')

    def test_an_older_row_reads_the_name_from_its_title(self):
        for column in (None, '', '  '):
            finding = SimpleNamespace(license_name=column, title='GPL-3.0 license in copyleft-lib')
            self.assertEqual(svc.licence_name_of(finding), 'GPL-3.0')

    def test_a_title_without_a_package(self):
        self.assertEqual(svc.licence_name_from_title('Apache-2.0 license'), 'Apache-2.0')

    def test_the_unknown_licence_keeps_its_own_word(self):
        # The parser's name for a licence Trivy could not name is "Unknown license", so its title says it twice.
        self.assertEqual(svc.licence_name_from_title('Unknown license license in some-lib'), 'Unknown license')
        self.assertEqual(svc.licence_name_from_title('Unknown license license'), 'Unknown license')

    def test_a_name_with_spaces_and_a_package_with_dots(self):
        self.assertEqual(svc.licence_name_from_title('BSD 3-Clause License license in @scope/pkg.js'),
                         'BSD 3-Clause License')

    def test_a_title_of_no_known_shape_has_no_name(self):
        for title in (None, '', 'CVE-2024-1 in openssl', 'license'):
            self.assertEqual(svc.licence_name_from_title(title), '')
        self.assertEqual(svc.licence_name_of(SimpleNamespace(license_name=None, title='lodash is vulnerable')), '')

    def test_the_parser_title_and_the_reader_agree(self):
        import io
        import json

        from services.parsers.trivy import TrivyParser
        report = json.dumps({'SchemaVersion': 2, 'ArtifactName': 'requirements.txt', 'Results': [{
            'Target': 'requirements.txt', 'Class': 'lang-pkgs', 'Type': 'pip',
            'Licenses': [
                {'Name': 'LGPL-2.1-only', 'PkgName': 'glibc', 'Category': 'reciprocal', 'Severity': 'MEDIUM'},
                {'Name': 'Unknown license', 'PkgName': 'some-lib', 'Severity': 'UNKNOWN'},
                {'Name': 'MIT', 'Category': 'notice', 'Severity': 'LOW'},
            ]}]}).encode()
        findings = TrivyParser().parse_report(io.BytesIO(report), 'trivy.json').findings
        self.assertEqual([f.license_name for f in findings], ['LGPL-2.1-only', 'Unknown license', 'MIT'])
        for finding in findings:
            self.assertEqual(svc.licence_name_from_title(finding.title), finding.license_name)


class ValidationTests(PolicyTestBase):

    def refused(self, **fields):
        fields.setdefault('licence_id', 'MIT')
        fields.setdefault('verdict', 'allow')
        with self.assertRaises(AdminInputError):
            svc.set_entry(db.session, self.admin, **fields)
        self.assertEqual(self.rows(), [])

    def test_the_licence_id_is_one_to_a_hundred_of_the_allowed_characters(self):
        self.refused(licence_id='')
        self.refused(licence_id='   ')
        self.refused(licence_id='x' * 101)
        self.refused(licence_id='MIT; DROP TABLE n_finding')
        self.refused(licence_id='MIT/Apache')
        self.refused(licence_id='<b>MIT</b>')
        self.refused(licence_id='Lizenzä')

    def test_the_verdict_is_one_of_three(self):
        self.refused(verdict='')
        self.refused(verdict='maybe')
        self.refused(verdict=None)

    def test_the_note_is_at_most_five_hundred_characters(self):
        self.refused(note='n' * 501)

    def test_the_longest_and_the_odd_but_allowed_ids_are_saved(self):
        for licence_id in ('x' * 100, 'BSD 3-Clause License', 'GPL-3.0+', 'LGPL-2.1-or-later'):
            svc.set_entry(db.session, self.admin, licence_id=licence_id, verdict='review', note='n' * 500)
        self.assertEqual(len(self.rows()), 4)

    def test_spaces_inside_an_id_are_collapsed_and_the_ends_trimmed(self):
        row = svc.set_entry(db.session, self.admin, licence_id='  BSD   3-Clause  ', verdict='ALLOW')
        self.assertEqual((row.licence_id, row.verdict), ('BSD 3-Clause', 'allow'))


class ServiceWriteTests(PolicyTestBase):

    def test_adding_a_row_commits_with_its_audit_row(self):
        row = svc.set_entry(db.session, self.admin, licence_id='GPL-3.0-only', verdict='deny',
                            note='incompatible with distribution')
        self.assertEqual([(r.licence_id, r.verdict, r.note) for r in self.rows()],
                         [('GPL-3.0-only', 'deny', 'incompatible with distribution')])
        entries = self.audit(svc.ACTION_SET)
        self.assertEqual(len(entries), 1)
        self.assertEqual((entries[0].target_type, entries[0].target_id), (svc.TARGET_TYPE, str(row.id)))
        self.assertEqual(entries[0].user_id, self.admin.id)
        self.assertEqual(entries[0].actor_type, 'human')
        self.assertIn('GPL-3.0-only', entries[0].detail)
        self.assertIn('deny', entries[0].detail)

    def test_a_failed_audit_row_takes_the_change_back(self):
        with patch('utils.audit.log_action', side_effect=RuntimeError('audit down')):
            with self.assertRaises(RuntimeError):
                svc.set_entry(db.session, self.admin, licence_id='MIT', verdict='allow')
        self.assertEqual(self.rows(), [])
        self.assertEqual(self.audit(svc.ACTION_SET), [])

    def test_a_failed_audit_row_keeps_a_row_the_delete_did_not_commit(self):
        row = svc.set_entry(db.session, self.admin, licence_id='MIT', verdict='allow')
        with patch('utils.audit.log_action', side_effect=RuntimeError('audit down')):
            with self.assertRaises(RuntimeError):
                svc.delete_entry(db.session, self.admin, row.id)
        self.assertEqual([r.licence_id for r in self.rows()], ['MIT'])

    def test_a_licence_already_in_the_list_in_any_case_is_refused_on_add(self):
        svc.set_entry(db.session, self.admin, licence_id='MIT', verdict='allow')
        with self.assertRaises(AdminInputError):
            svc.set_entry(db.session, self.admin, licence_id='mit', verdict='deny')
        self.assertEqual([(r.licence_id, r.verdict) for r in self.rows()], [('MIT', 'allow')])
        self.assertEqual(len(self.audit(svc.ACTION_SET)), 1)

    def test_a_change_is_audited_with_what_it_was(self):
        row = svc.set_entry(db.session, self.admin, licence_id='MPL-2.0', verdict='review')
        svc.set_entry(db.session, self.sec_admin, entry_id=row.id, licence_id='MPL-2.0', verdict='allow', note='ok')
        self.assertEqual([(r.licence_id, r.verdict, r.note) for r in self.rows()], [('MPL-2.0', 'allow', 'ok')])
        last = self.audit(svc.ACTION_SET)[-1]
        self.assertEqual(last.user_id, self.sec_admin.id)
        self.assertIn('MPL-2.0 -> review', last.detail)
        self.assertIn('MPL-2.0 -> allow', last.detail)

    def test_a_change_may_rename_but_not_onto_another_row(self):
        first = svc.set_entry(db.session, self.admin, licence_id='GPL-3.0', verdict='deny')
        svc.set_entry(db.session, self.admin, licence_id='MIT', verdict='allow')
        svc.set_entry(db.session, self.admin, entry_id=first.id, licence_id='GPL-3.0-only', verdict='deny')
        self.assertEqual([r.licence_id for r in self.rows()], ['GPL-3.0-only', 'MIT'])
        with self.assertRaises(AdminInputError):
            svc.set_entry(db.session, self.admin, entry_id=first.id, licence_id='mit', verdict='deny')
        self.assertEqual([r.licence_id for r in self.rows()], ['GPL-3.0-only', 'MIT'])

    def test_a_change_to_the_same_id_in_another_case_is_its_own_row(self):
        row = svc.set_entry(db.session, self.admin, licence_id='mit', verdict='allow')
        svc.set_entry(db.session, self.admin, entry_id=row.id, licence_id='MIT', verdict='allow')
        self.assertEqual([r.licence_id for r in self.rows()], ['MIT'])

    def test_deleting_a_row_commits_with_its_audit_row(self):
        row = svc.set_entry(db.session, self.admin, licence_id='MIT', verdict='allow')
        svc.delete_entry(db.session, self.sec_admin, row.id)
        self.assertEqual(self.rows(), [])
        entries = self.audit(svc.ACTION_DELETE)
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0].target_id, str(row.id))
        self.assertIn('MIT', entries[0].detail)

    def test_an_unknown_row_is_a_lookup_error(self):
        with self.assertRaises(LookupError):
            svc.delete_entry(db.session, self.admin, 999999)
        with self.assertRaises(LookupError):
            svc.set_entry(db.session, self.admin, entry_id=999999, licence_id='MIT', verdict='allow')

    def test_only_staff_write(self):
        row = svc.set_entry(db.session, self.admin, licence_id='MIT', verdict='allow')
        for user in (self.manager, self.member, None):
            with self.assertRaises(PermissionError):
                svc.set_entry(db.session, user, licence_id='GPL-3.0-only', verdict='deny')
            with self.assertRaises(PermissionError):
                svc.delete_entry(db.session, user, row.id)
        self.assertEqual([r.licence_id for r in self.rows()], ['MIT'])


class PageTests(PolicyTestBase):

    def test_staff_open_the_page_and_an_empty_policy_says_so(self):
        for user in (self.admin, self.sec_admin):
            self.login(user.id)
            response = self.client.get(PAGE)
            self.assertEqual(response.status_code, 200)
            body = response.get_data(as_text=True)
            self.assertIn('data-oss-licence-policy', body)
            self.assertIn('data-policy-empty', body)

    def test_everyone_else_is_refused_on_every_endpoint(self):
        row = svc.set_entry(db.session, self.admin, licence_id='MIT', verdict='allow')
        for user in (self.manager, self.member):
            self.login(user.id)
            self.assertEqual(self.client.get(PAGE).status_code, 403)
            self.assertEqual(self.client.post(PAGE, data={'licence_id': 'GPL-3.0', 'verdict': 'deny'}).status_code, 403)
            self.assertEqual(self.client.post(f'{PAGE}/{row.id}/delete').status_code, 403)
        self.assertEqual([(r.licence_id, r.verdict) for r in self.rows()], [('MIT', 'allow')])
        self.assertEqual(len(self.audit(svc.ACTION_SET)), 1)
        self.assertEqual(self.audit(svc.ACTION_DELETE), [])

    def test_a_signed_out_visitor_is_sent_to_sign_in(self):
        for response in (self.client.get(PAGE), self.client.post(PAGE, data={'licence_id': 'MIT', 'verdict': 'allow'})):
            self.assertEqual(response.status_code, 302)
            self.assertNotIn('oss-licence-policy', response.headers['Location'].split('?')[0])
        self.assertEqual(self.rows(), [])

    def test_a_post_adds_a_row_and_its_audit_row_and_the_page_lists_it(self):
        self.login(self.sec_admin.id)
        response = self.client.post(PAGE, data={'licence_id': 'GPL-3.0-only', 'verdict': 'deny', 'note': 'no'})
        self.assertEqual(response.status_code, 302)
        self.assertEqual([(r.licence_id, r.verdict, r.note) for r in self.rows()], [('GPL-3.0-only', 'deny', 'no')])
        self.assertEqual(len(self.audit(svc.ACTION_SET)), 1)
        body = self.client.get(PAGE).get_data(as_text=True)
        self.assertIn('data-policy-row', body)
        self.assertIn('value="GPL-3.0-only"', body)
        self.assertNotIn('data-policy-empty', body)

    def test_a_refused_add_is_a_400_with_the_sentence_and_keeps_what_was_typed(self):
        self.login(self.admin.id)
        response = self.client.post(PAGE, data={'licence_id': 'MIT<script>', 'verdict': 'allow', 'note': 'keep me'})
        self.assertEqual(response.status_code, 400)
        body = response.get_data(as_text=True)
        self.assertIn('data-form-error', body)
        self.assertIn('keep me', body)
        self.assertNotIn('MIT<script>', body)
        response = self.client.post(PAGE, data={'licence_id': 'MIT', 'verdict': 'perhaps'})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(self.rows(), [])
        self.assertEqual(self.audit(svc.ACTION_SET), [])

    def test_a_duplicate_add_is_a_400(self):
        self.login(self.admin.id)
        self.client.post(PAGE, data={'licence_id': 'MIT', 'verdict': 'allow'})
        response = self.client.post(PAGE, data={'licence_id': 'Mit', 'verdict': 'deny'})
        self.assertEqual(response.status_code, 400)
        self.assertEqual([(r.licence_id, r.verdict) for r in self.rows()], [('MIT', 'allow')])

    def test_a_post_with_an_entry_id_changes_that_row(self):
        row = svc.set_entry(db.session, self.admin, licence_id='MPL-2.0', verdict='review')
        self.login(self.admin.id)
        response = self.client.post(PAGE, data={'entry_id': str(row.id), 'licence_id': 'MPL-2.0', 'verdict': 'allow',
                                                'note': ''})
        self.assertEqual(response.status_code, 302)
        self.assertEqual([(r.licence_id, r.verdict, r.note) for r in self.rows()], [('MPL-2.0', 'allow', None)])
        self.assertEqual(len(self.audit(svc.ACTION_SET)), 2)

    def test_an_entry_id_that_is_not_a_number_is_400_and_an_unknown_one_404(self):
        self.login(self.admin.id)
        for bad in ('abc', '1; DROP', '-1', '99999999999'):
            response = self.client.post(PAGE, data={'entry_id': bad, 'licence_id': 'MIT', 'verdict': 'allow'})
            self.assertEqual(response.status_code, 400, bad)
        response = self.client.post(PAGE, data={'entry_id': '999999', 'licence_id': 'MIT', 'verdict': 'allow'})
        self.assertEqual(response.status_code, 404)
        self.assertEqual(self.rows(), [])

    def test_a_delete_removes_the_row_and_audits_it(self):
        row = svc.set_entry(db.session, self.admin, licence_id='MIT', verdict='allow')
        self.login(self.sec_admin.id)
        self.assertEqual(self.client.post(f'{PAGE}/{row.id}/delete').status_code, 302)
        self.assertEqual(self.rows(), [])
        self.assertEqual(len(self.audit(svc.ACTION_DELETE)), 1)
        self.assertEqual(self.client.post(f'{PAGE}/{row.id}/delete').status_code, 404)

    def test_a_delete_is_post_only(self):
        row = svc.set_entry(db.session, self.admin, licence_id='MIT', verdict='allow')
        self.login(self.admin.id)
        self.assertEqual(self.client.get(f'{PAGE}/{row.id}/delete').status_code, 405)
        self.assertEqual(len(self.rows()), 1)

    def test_the_page_escapes_what_a_row_holds(self):
        svc.set_entry(db.session, self.admin, licence_id='MIT', verdict='allow', note='"><img src=x onerror=alert(1)>')
        self.login(self.admin.id)
        body = self.client.get(PAGE).get_data(as_text=True)
        self.assertNotIn('<img src=x', body)


if __name__ == '__main__':
    unittest.main()
