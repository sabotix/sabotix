"""NOTIF-01: who gets each project e-mail. Every sender x All / Custom / Off x general / project setting.

PostgreSQL (`pg_support`), the real app. The lists the senders are given are read from the functions that build them
(`_resolve_recipients`, `_get_product_contacts`, `recipients`, `send_all_developer_reports`), and `check_stale_scans` /
`check_sla_breaches` are run so the kind each one asks for is held too.
"""
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests import pg_support, sql_counter  # noqa: E402

KINDS = ('scan', 'stale', 'sla', 'reports')
#: Each project e-mail and the kind that switches it (None: only Off does).
SENDERS = {'scan': 'scan', 'stale': 'stale', 'sla': 'sla', 'awaiting_fix': None, 'malicious': None,
           'scheduled_report': 'reports', 'weekly': 'reports'}


class _Case(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config.update(TESTING=True)
        self.app.config['CACHE'] = None
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import db
        self.db = db
        self.addCleanup(self._close)
        db.create_all()
        self.settings = self.app.config['SETTINGS_SERVICE']
        for key, value in {'APP_MODE': 'production', 'DEFAULT_LOCALE': 'en', 'MAIL_SERVER': 'smtp.example.invalid',
                           'MAIL_USERNAME': 'secops@example.invalid', 'MAIL_PASSWORD': 'x',
                           'ENABLE_DEV_REPORTS': 'true', 'DASHBOARD_URL': 'https://secops.example.invalid'}.items():
            self.settings.set(key, value)
        self.sent = []
        patcher = patch('services.email_service.send_with_timeout',
                        side_effect=lambda mail, msg, timeout=None: self.sent.append(msg))
        patcher.start()
        self.addCleanup(patcher.stop)
        from models.native import NativeEnvironment, NativeProduct, NativeProject, NativeUserNotificationPref
        self.Pref = NativeUserNotificationPref
        portfolio = NativeProduct(name='rcpt-portfolio')
        db.session.add(portfolio)
        db.session.flush()
        self.project = NativeProject(name='rcpt-app', prod_type_id=portfolio.id)
        self.other = NativeProject(name='rcpt-other', prod_type_id=portfolio.id)
        db.session.add_all([self.project, self.other])
        db.session.flush()
        self.env = NativeEnvironment(name='Tag Release', product_id=self.project.id)
        db.session.add(self.env)
        for uid in ('ann', 'bob'):
            self.account(uid)
            self.grant(uid, self.project, 'owner')
        db.session.commit()
        self.pid, self.other_id = self.project.id, self.other.id

    def _close(self):
        self.db.session.remove()
        self.ctx.pop()

    # -- fixtures ------------------------------------------------------------------------------------------------

    def account(self, uid, email=None, role='user'):
        from models import User
        user = User(uid, uid.title(), email or f'{uid}@example.invalid')
        user.role, user.locale = role, 'en'
        self.db.session.add(user)
        self.db.session.commit()
        return user

    def grant(self, uid, project, level='developer'):
        from models.native import NativeProjectMember
        self.db.session.add(NativeProjectMember(product_id=project.id, user_id=uid, access_level=level))
        self.db.session.commit()

    def contact(self, field, email):
        from models.native import NativeAppUser
        person = NativeAppUser(username=f'{field}-{email}', first_name='Pat', last_name='Lee', email=email)
        self.db.session.add(person)
        self.db.session.flush()
        setattr(self.project, f'{field}_id', person.id)
        self.db.session.commit()

    def extra(self, *addresses):
        from models.native import NativeNotificationConfig
        self.db.session.add(NativeNotificationConfig(product_id=self.pid, extra_recipients=list(addresses)))
        self.db.session.commit()

    def choose(self, uid, level, kinds=(), project_id=None):
        """Store the setting as the page would, whatever was there before."""
        self.db.session.query(self.Pref).filter_by(user_id=uid, product_id=project_id).delete()
        if level is not None:
            self.db.session.add(self.Pref(user_id=uid, product_id=project_id, level=level,
                                          **{f'custom_{kind}': level != 'custom' or kind in kinds for kind in KINDS}))
        self.db.session.commit()

    # -- the lists -----------------------------------------------------------------------------------------------

    def scan_list(self):
        from services.notification_service import NotificationService
        self.db.session.expire_all()
        found = NotificationService._resolve_recipients(self.db.session, self.project)
        self.assertEqual(NotificationService.has_recipients(self.db.session, self.project), bool(found))
        return found

    def contacts(self, kind=None):
        from services.analytics import _get_product_contacts
        from services.findings_service import FindingsService
        self.db.session.expire_all()
        return _get_product_contacts(FindingsService(self.db.session), self.pid, kind=kind)

    def weekly(self):
        """{address: {project ids in its weekly developer report}} of one run."""
        from services.report_service import ReportService
        asked = []

        class Findings:
            session = self.db.session

            def get_findings_for_product(self, project_id, active_only=True):
                asked.append(project_id)
                return []

        service, reports = ReportService(), {}
        before = len(self.sent)

        def pdf(name, findings, red_zone, **_):
            reports[name] = set(asked)
            asked.clear()
            return b'%PDF-fake'

        with patch.dict(self.app.config, {'DOJO_SERVICE': Findings()}), \
                patch.object(service, 'generate_developer_report', side_effect=pdf):
            service.send_all_developer_reports()
        self.weekly_messages = self.sent[before:]
        addresses = [address for message in self.weekly_messages for address in message.recipients]
        self.assertEqual(sorted(a.split('@')[0].title() for a in addresses), sorted(reports))
        return {f'{name.lower()}@example.invalid': projects for name, projects in reports.items()}

    def lists(self):
        """{sender: the addresses it writes to now}, for `rcpt-app`."""
        from services import scan_report_schedule_service as schedules
        from services.findings_service import FindingsService
        from services.malicious_package_service import recipients_for
        emails = lambda people: {person['email'] for person in people}
        return {
            'scan': emails(self.scan_list()),
            'stale': emails(self.contacts('stale')),
            'sla': emails(self.contacts('sla')),
            'awaiting_fix': emails(self.contacts()),
            'malicious': emails(recipients_for(self.db.session, self.pid, FindingsService(self.db.session))),
            'scheduled_report': set(schedules.recipients(
                self.db.session, SimpleNamespace(project_id=self.pid, created_by_id='ann'))['emails']),
            'weekly': {address for address, projects in self.weekly().items() if self.pid in projects},
        }


class EverySenderTest(_Case):

    def expect(self, allowed, message):
        """`ann` is on exactly the lists whose kind `allowed(kind)` lets through; `bob` is on all of them."""
        for sender, found in self.lists().items():
            wanted = {'bob@example.invalid'} | ({'ann@example.invalid'} if allowed(SENDERS[sender]) else set())
            self.assertEqual(found, wanted, (message, sender))

    def test_the_general_and_the_project_setting(self):
        custom = lambda kinds: (lambda kind: kind is None or kind in kinds)
        everything, nothing = (lambda kind: True), (lambda kind: False)
        cases = [('no row', None, (), everything), ('global', 'global', (), everything),
                 ('watch', 'watch', (), everything), ('off', 'disabled', (), nothing),
                 ('custom, nothing ticked', 'custom', (), custom(()))]
        cases += [(f'custom {kind}', 'custom', (kind,), custom((kind,))) for kind in KINDS]
        for name, level, kinds, allowed in cases:
            for project_id in (None, self.pid):
                self.choose('ann', None)
                self.choose('ann', None, project_id=self.pid)
                self.choose('ann', level, kinds, project_id=project_id)
                with self.subTest(name=name, scope='general' if project_id is None else 'project'):
                    self.expect(allowed, name)

    def test_the_project_setting_wins_over_the_general_one(self):
        self.choose('ann', 'disabled')
        self.choose('ann', 'watch', project_id=self.pid)
        self.expect(lambda kind: True, 'general off, project all')
        self.choose('ann', 'global')
        self.choose('ann', 'disabled', project_id=self.pid)
        self.expect(lambda kind: False, 'general all, project off')

    def test_another_projects_setting_does_not_count_here(self):
        self.choose('ann', 'disabled', project_id=self.other_id)
        self.expect(lambda kind: True, 'other project off')

    def test_the_old_reports_switch_still_gets_the_rest(self):
        """The row RPT-04-F1 wrote for "report e-mails off", after migration 275."""
        self.db.session.add(self.Pref(user_id='ann', level='custom', custom_scan=True, custom_stale=True,
                                      custom_reports=False))
        self.db.session.commit()
        self.expect(lambda kind: kind != 'reports', 'reports off')


class ContactFieldTest(_Case):

    PROJECT_LISTS = ('scan', 'stale', 'sla', 'awaiting_fix', 'malicious')

    def test_with_no_row_the_lists_are_what_they_were(self):
        self.contact('product_manager', 'pat@example.invalid')
        self.contact('technical_contact', 'Ann@example.invalid')
        self.extra('team@example.invalid', 'ann@example.invalid', 'not-an-address')
        self.assertEqual([(p['email'], p['role']) for p in self.scan_list()],
                         [('pat@example.invalid', 'Product Manager'), ('Ann@example.invalid', 'Technical Contact'),
                          ('ann@example.invalid', 'Product Owner'), ('bob@example.invalid', 'Product Owner'),
                          ('team@example.invalid', 'Extra Recipient')])
        self.assertEqual([(p['email'], p['role']) for p in self.contacts('stale')],
                         [('pat@example.invalid', 'Product Manager'), ('Ann@example.invalid', 'Technical Contact'),
                          ('ann@example.invalid', 'Product Owner'), ('bob@example.invalid', 'Product Owner')])

    def test_a_contact_is_matched_to_their_account_whatever_the_case(self):
        for field in ('product_manager', 'technical_contact'):
            self.contact(field, 'ANN@Example.invalid')
        self.choose('ann', 'disabled')
        found = self.lists()
        for sender in self.PROJECT_LISTS:
            with self.subTest(sender=sender):
                self.assertEqual(found[sender], {'bob@example.invalid'})
        # A kind left out under Custom counts for the field too, on its own list only.
        self.choose('ann', 'custom', ('stale',))
        found = self.lists()
        for sender in self.PROJECT_LISTS:
            on = 'ann@example.invalid' in {address.lower() for address in found[sender]}
            self.assertEqual(on, sender in ('stale', 'awaiting_fix', 'malicious'), sender)

    def test_a_contact_with_no_grant_follows_their_own_setting(self):
        self.account('cat', 'cat@example.invalid')
        self.contact('product_manager', 'cat@example.invalid')
        self.assertIn('cat@example.invalid', self.lists()['scan'])
        self.choose('cat', 'disabled')
        found = self.lists()
        for sender in self.PROJECT_LISTS:
            self.assertNotIn('cat@example.invalid', found[sender], sender)

    def test_a_contact_without_an_account_always_gets_it(self):
        self.contact('product_manager', 'outside@example.invalid')
        self.choose('ann', 'disabled')
        found = self.lists()
        for sender in self.PROJECT_LISTS:
            self.assertEqual(found[sender], {'outside@example.invalid', 'bob@example.invalid'}, sender)

    def test_extra_recipients_are_not_filtered(self):
        self.extra('ann@example.invalid')
        self.choose('ann', 'disabled')
        self.choose('bob', 'disabled')
        self.assertEqual([(p['email'], p['role']) for p in self.scan_list()],
                         [('ann@example.invalid', 'Extra Recipient')])

    def test_nobody_left_is_no_recipient(self):
        self.choose('ann', 'disabled')
        self.choose('bob', 'custom', ('stale', 'sla', 'reports'))
        self.assertEqual(self.scan_list(), [])                  # has_recipients agrees (scan_list compares the two)

    def test_a_security_administrator_still_gets_the_malicious_package_alert(self):
        self.account('sec', role='sec_admin')
        self.grant('sec', self.project)
        self.choose('sec', 'disabled')
        found = self.lists()
        self.assertIn('sec@example.invalid', found['malicious'])
        for sender in ('scan', 'stale', 'sla', 'awaiting_fix', 'weekly'):
            self.assertNotIn('sec@example.invalid', found[sender], sender)


class NoKindSenderTest(_Case):
    """The AI review result and a project owner's upload-problem e-mail: only Off stops them."""

    def ai_review(self, decided_by='carol@example.invalid'):
        from services import ai_review_service
        finding = SimpleNamespace(id=5, title='T', severity='High', cve=None, component_name=None,
                                  component_version=None, file_path=None,
                                  test=SimpleNamespace(environment=SimpleNamespace(product=self.project)))
        before = len(self.sent)
        with self.app.test_request_context():
            ai_review_service._send_result_email(self.app, finding, 'false_p', 'confirmed', 'Because.', decided_by,
                                                 'Carol', 'rcpt-app', False)
        self.assertGreater(len(self.sent), before)
        self.assertIn('data-manage-notifications', self.sent[-1].html)
        return {address for message in self.sent[before:] for address in message.recipients}

    def upload(self):
        from services.stream_cadence_service import _owner_audience
        alerts = [{'project_id': self.pid, 'key': 'k1'}, {'project_id': self.other_id, 'key': 'k2'}]
        return {address: [a['key'] for a in owned]
                for addresses, owned in _owner_audience(self.db.session, alerts, []) for address in addresses}

    def test_the_ai_review_result(self):
        everybody = {'ann@example.invalid', 'bob@example.invalid', 'carol@example.invalid'}
        self.assertEqual(self.ai_review(), everybody)
        self.choose('ann', 'custom')
        self.assertEqual(self.ai_review(), everybody)
        self.choose('ann', 'disabled')
        self.assertEqual(self.ai_review(), everybody - {'ann@example.invalid'})
        self.assertEqual(self.ai_review(decided_by='ann@example.invalid'),
                         {'ann@example.invalid', 'bob@example.invalid'})

    def test_the_upload_problem_mail_of_an_owner(self):
        self.grant('ann', self.other, 'owner')
        both, first = ['k1', 'k2'], ['k1']
        self.assertEqual(self.upload(), {'ann@example.invalid': both, 'bob@example.invalid': first})
        self.choose('ann', 'custom')
        self.assertEqual(self.upload(), {'ann@example.invalid': both, 'bob@example.invalid': first})
        self.choose('ann', 'disabled', project_id=self.other_id)
        self.assertEqual(self.upload(), {'ann@example.invalid': first, 'bob@example.invalid': first})
        self.choose('ann', 'disabled')
        self.assertEqual(self.upload(), {'bob@example.invalid': first})

    def test_only_the_owners_upload_mail_has_the_link(self):
        from services import email_service
        for owners_only in (True, False):
            self.assertTrue(email_service.send_upload_health_digest(['ann@example.invalid'], [], [],
                                                                    owners_only=owners_only))
            self.assertEqual('data-manage-notifications' in self.sent[-1].html, owners_only)


class ScheduledSenderTest(_Case):

    def test_the_stale_and_sla_jobs_ask_for_their_own_kind(self):
        from services import analytics
        from services.findings_service import FindingsService
        self.choose('ann', 'custom', ('stale',))
        self.choose('bob', 'custom', ('sla',))

        class Dojo(FindingsService):
            def get_all_products(self, **_):
                return [{'info': {'id': 0, 'name': 'rcpt-app', 'type': 'rcpt-portfolio',
                                  'last_scan_date': datetime.now(timezone.utc) - timedelta(days=30)}}]

        dojo = Dojo(self.db.session)
        products = dojo.get_all_products()
        products[0]['info']['id'] = self.pid
        dojo.get_all_products = lambda **_: products
        with patch('services.analytics.send_stale_notification', return_value=True) as stale:
            analytics.check_stale_scans(dojo, [])
        self.assertEqual([p['email'] for p in stale.call_args.args[0]], ['ann@example.invalid'])

        overdue = {'id': 1, 'title': 'old', 'severity': 'High', 'product_id': self.pid, 'product_name': 'rcpt-app',
                   'date': (datetime.now(timezone.utc) - timedelta(days=90)).date(),
                   'sla_expiration_date': (datetime.now(timezone.utc) - timedelta(days=60)).date()}
        dojo.get_all_findings = lambda **_: [overdue]
        with patch('services.email_service.send_sla_breach_digest', return_value=True) as sla:
            analytics.check_sla_breaches(dojo)
        self.assertEqual([p['email'] for p in sla.call_args.args[0]], ['bob@example.invalid'])

    def test_the_failed_schedule_mail_follows_its_creator(self):
        from services.scan_report_schedule_service import creator_email
        schedule = SimpleNamespace(project_id=self.pid, created_by_id='ann')
        self.assertEqual(creator_email(self.db.session, schedule), 'ann@example.invalid')
        for level, kinds, wanted in (('custom', ('scan',), None), ('custom', ('reports',), 'ann@example.invalid'),
                                     ('disabled', (), None)):
            self.choose('ann', level, kinds)
            self.assertEqual(creator_email(self.db.session, schedule), wanted, (level, kinds))

    def test_the_skipped_list_says_which_choice_it_was(self):
        from services import scan_report_schedule_service as schedules
        self.choose('ann', 'disabled')
        self.choose('bob', 'custom', ('scan',))
        found = schedules.recipients(self.db.session, SimpleNamespace(project_id=self.pid, created_by_id='ann'))
        self.assertEqual(found['emails'], [])
        self.assertEqual({row['email']: row['reason'] for row in found['skipped']},
                         {'ann@example.invalid': schedules.SKIP_DISABLED,
                          'bob@example.invalid': schedules.SKIP_REPORTS_OFF})

    def test_the_manager_report_follows_the_general_setting(self):
        from services.report_service import manager_report_recipients
        self.account('meg', role='manager')
        self.choose('meg', 'disabled', project_id=self.pid)
        self.assertEqual(manager_report_recipients('Ann@example.invalid, out@example.invalid'),
                         ['Ann@example.invalid', 'out@example.invalid', 'meg@example.invalid'])
        self.choose('meg', 'custom', ('scan',))
        self.choose('ann', 'disabled')
        self.assertEqual(manager_report_recipients('Ann@example.invalid, out@example.invalid'),
                         ['out@example.invalid'])


class WeeklyDeveloperReportTest(_Case):

    def test_a_refused_project_is_left_out_and_nobody_left_is_no_report(self):
        self.grant('ann', self.other)
        both = {self.pid, self.other_id}
        self.assertEqual(self.weekly(), {'ann@example.invalid': both, 'bob@example.invalid': {self.pid}})
        self.choose('ann', 'custom', ('scan',), project_id=self.pid)
        self.assertEqual(self.weekly(), {'ann@example.invalid': {self.other_id}, 'bob@example.invalid': {self.pid}})
        self.choose('ann', 'disabled')
        self.assertEqual(self.weekly(), {'bob@example.invalid': {self.pid}})
        self.choose('ann', 'watch', project_id=self.other_id)
        self.assertEqual(self.weekly(), {'ann@example.invalid': {self.other_id}, 'bob@example.invalid': {self.pid}})
        self.choose('ann', 'disabled', project_id=self.other_id)
        self.choose('bob', 'disabled')
        self.assertEqual(self.weekly(), {})
        self.assertEqual(self.weekly_messages, [])


class QueryCountTest(_Case):

    def count(self, run):
        self.db.session.expire_all()
        with sql_counter.statements(self.db.engine, kinds=('select', 'with')) as seen:
            run()
        about = lambda table: len([s for s in seen if table in s])
        return about('n_user_notification_pref'), len(seen)

    def test_one_preference_query_however_many_people(self):
        from services.analytics import _get_product_contacts
        from services.findings_service import FindingsService
        from services.notification_service import NotificationService
        dojo = FindingsService(self.db.session)
        runs = {'scan': lambda: NotificationService._resolve_recipients(self.db.session, self.project),
                'contacts': lambda: _get_product_contacts(dojo, self.pid, kind='sla'),
                'has_recipients': lambda: NotificationService.has_recipients(self.db.session, self.project)}
        self.contact('product_manager', 'ann@example.invalid')
        few = {name: self.count(run) for name, run in runs.items()}
        for n in range(12):
            self.account(f'more{n}')
            self.grant(f'more{n}', self.project)
            self.choose(f'more{n}', 'custom', ('scan', 'sla'))
        for name, run in runs.items():
            with self.subTest(name=name):
                prefs, total = self.count(run)
                self.assertEqual(prefs, 1)
                self.assertEqual(total, few[name][1], 'the statements grow with the people')
        self.assertEqual(self.count(self.weekly)[0], 1)


class FooterTest(_Case):

    LINK = 'https://secops.example.invalid/profile/#email-notifications'

    def _send_all(self):
        """One of each project e-mail; {name: html}."""
        from services import email_service as mail
        users = [{'name': 'Ann', 'email': 'ann@example.invalid', 'role': 'Product Owner'}]
        finding = {'id': 5, 'title': 'T', 'severity': 'High', 'product_name': 'rcpt-app'}
        tracking = SimpleNamespace(package_name='left-pad', ecosystem='npm', installed_version='1', reopened_version='2',
                                   reopened_at=None, accepted_at=None, latest_version='2')
        scans = [{'scan_info': {'tool': 'Trivy', 'date': datetime(2026, 12, 1, 8, 0), 'engagement': 'Tag Release',
                                'branch': 'main', 'build_id': '12'},
                  'stats': {'new': 1, 'active': 3, 'critical': 0, 'high': 1, 'closed': 0},
                  'findings': [], 'closed_findings': []}]
        report = SimpleNamespace(report_no='SR-1', id=1, schedule_id=None, schedule=None, status='ready', project=None,
                                 environment=None, scan_tool=None, options={}, error=None, error_i18n=None)
        sends = {
            'scan': lambda: mail.send_scan_notification(users, self.pid, 'rcpt-app', scans),
            'stale': lambda: mail.send_stale_notification(users, self.pid, 'rcpt-app', datetime(2026, 11, 1)),
            'sla': lambda: mail.send_sla_breach_digest(users, 'rcpt-app', self.pid, [dict(finding,
                                                                                          sla_expiration_date=None)]),
            'reopened': lambda: mail.send_no_fix_reopened(users, finding, tracking),
            'retired': lambda: mail.send_no_fix_retired(users, finding, tracking, 'closed'),
            'digest': lambda: mail.send_no_fix_digest(users, 'rcpt-app', self.pid, [], []),
            'malicious': lambda: mail.send_malicious_package_alert(users, 'rcpt-app', self.pid, [
                {'id': 5, 'package': 'bad', 'version': '1', 'ecosystem': 'npm', 'advisory_id': 'MAL-1',
                 'environment': 'Tag Release'}]),
            'scheduled': lambda: mail.send_scheduled_scan_report(report, ['ann@example.invalid'], 'ready'),
            'schedule failed': lambda: mail.send_scheduled_scan_report(report, ['ann@example.invalid'], 'failed'),
        }
        found = {}
        for name, send in sends.items():
            before = len(self.sent)
            self.assertTrue(send(), name)
            self.assertEqual(len(self.sent), before + 1, name)
            found[name] = self.sent[-1].html
        self.assertTrue(self.weekly())
        found['weekly'] = self.weekly_messages[0].html
        return found

    def test_every_project_mail_ends_with_the_link(self):
        for name, html in self._send_all().items():
            with self.subTest(mail=name):
                self.assertEqual(html.count('data-manage-notifications'), 1)
                self.assertIn(f'href="{self.LINK}"', html)
                self.assertGreater(html.index('data-manage-notifications'), html.index('class="footer"'))
                self.assertNotIn('in your notification preferences', html)

    def test_without_a_dashboard_address_there_is_no_link(self):
        from services import email_service
        with patch.object(email_service, 'get_dashboard_url', side_effect=lambda *a, fallback='x', **k: fallback):
            self.assertIsNone(email_service.notification_settings_url())
            for name, html in self._send_all().items():
                self.assertNotIn('data-manage-notifications', html, name)


if __name__ == '__main__':
    unittest.main()
