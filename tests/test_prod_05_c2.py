"""PROD-05-C2: the daily e-mail to the administrators while the installation has no valid licence.

Plan: internal plan PROD-05. The CI recipes' 403 text is tests/test_cigen_01_generator.py.

- **nothing changes with the flag unset**: no query for a claim, no claim, no run in Job Health, no mail; an open
  installation (a valid licence) does the same;
- while locked, in every locked state (the five states and a clock that is behind): one mail to the administrators and
  security administrators, the day's claim taken, a `licence_lock_mail` run recorded; a second run the same day does
  nothing, the next day sends again, a day that passed while open used no slot;
- no administrator with an address, a send that fails and a licence that cannot be read are recorded, not retried and
  never shown as an exception;
- the message: one per recipient language, the state's own title and sentence, the way to the licence page, nothing
  else; suppressed outside production;
- the job is licence-exempt (the gate skips every other job while locked), has its trigger in the timetable at 08:30
  and is registered with Job Health as a conditional job.
"""
import os
import sys
import unittest
from datetime import date, timedelta
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services import job_health_service, licence_gate, licence_lock_mail_service as lock_mail, licence_service as ls
from services import schedule
from tests.prod_05_support import STATES, Prod05Case
from tests.prod_05_support import now as datetime_now

DAY = date(2030, 5, 6)
LOCKED = STATES + ('clock_rollback',)
LICENCE_URL = 'https://secops.example.com/licence/'


class FakeMail:
    def __init__(self):
        self.sent = []

    def send(self, message):
        self.sent.append(message)


class LockMailCase(Prod05Case):

    def setUp(self):
        super().setUp()
        self.addCleanup(self._remove_people_and_runs)
        self.admins()

    def _remove_people_and_runs(self):
        from models import User
        from models.dashboard import ScheduledJobClaim, ScheduledJobRun
        self.db.session.rollback()
        self.db.session.query(User).filter(User.id.like('c2-%')).delete(synchronize_session=False)
        self.db.session.query(ScheduledJobClaim).filter_by(job_name=lock_mail.JOB_NAME).delete()
        self.db.session.query(ScheduledJobRun).filter_by(job_name=lock_mail.JOB_NAME).delete()
        self.db.session.commit()

    def admins(self, *people):
        """Make these the only administrators: (id suffix, role, locale or None). Default: an admin, a security
        administrator, a product owner and a user."""
        from models import User
        people = people or (('admin', 'admin', None), ('sec', 'sec_admin', None), ('po', 'po', None),
                            ('user', 'user', None))
        self.db.session.rollback()
        self.db.session.query(User).filter(User.role.in_(lock_mail.ADMIN_ROLES)).delete(synchronize_session=False)
        self.db.session.query(User).filter(User.id.like('c2-%')).delete(synchronize_session=False)
        for suffix, role, locale in people:
            user = User(id=f'c2-{suffix}', name=f'c2 {suffix}', email=f'c2-{suffix}@example.com')
            user.role = role
            user.locale = locale
            self.db.session.add(user)
        self.db.session.commit()

    def lock(self, state):
        """Bring the installation to a locked state, with the flag on."""
        self.flag()
        if state == 'clock_rollback':
            from datetime import timedelta as _td
            self.put_in_state('active')
            self.addCleanup(self._drop_trusted_time)
            ls.note_trusted_time(datetime_now() + _td(days=3))
            current = ls.licence_status(self.db.session)
            self.assertEqual((current['status'], current['reason']), (ls.INVALID, ls.CLOCK_ROLLBACK))
        else:
            self.put_in_state(state)

    def _drop_trusted_time(self):
        from models import SystemSetting
        self.db.session.rollback()
        self.db.session.query(SystemSetting).filter_by(key=ls.TRUSTED_TIME_KEY).delete()
        self.db.session.commit()
        ls.invalidate_cache()

    def claims(self):
        from models.dashboard import ScheduledJobClaim
        self.db.session.expire_all()
        return self.db.session.query(ScheduledJobClaim).filter_by(job_name=lock_mail.JOB_NAME).all()

    def runs(self):
        from models.dashboard import ScheduledJobRun
        self.db.session.expire_all()
        return self.db.session.query(ScheduledJobRun).filter_by(job_name=lock_mail.JOB_NAME).order_by(
            ScheduledJobRun.id).all()

    def run_once(self, today=DAY, send=True):
        """One run with a recording send; returns (result, the calls of send)."""
        calls = []
        if send is True:
            def send(recipients, state):
                calls.append((recipients, state))
                return True
        result = lock_mail.run_daily(self.db.session, today=today, send=send)
        return result, calls


class NothingChangesTestCase(LockMailCase):

    def test_with_the_flag_unset_nothing_is_read_claimed_recorded_or_sent(self):
        self.put_in_state('expired')
        with mock.patch.object(licence_gate, 'locked', side_effect=AssertionError('asked')):
            result, calls = self.run_once()
        self.assertEqual((result, calls), (lock_mail.NOT_REQUIRED, []))
        self.assertEqual((self.claims(), self.runs()), ([], []))

    def test_an_open_installation_does_nothing_and_uses_no_slot(self):
        self.flag()
        self.put_in_state('active')
        result, calls = self.run_once()
        self.assertEqual((result, calls), (lock_mail.OPEN, []))
        self.assertEqual((self.claims(), self.runs()), ([], []))

    def test_no_trusted_key_leaves_the_gate_and_the_job_open(self):
        self.flag()
        self.put_in_state('not_installed')
        with mock.patch('services.licence_keys.LICENCE_KEYS', ()), self.assertLogs(licence_gate.logger, 'ERROR'):
            result, calls = self.run_once()
        self.assertEqual((result, calls), (lock_mail.OPEN, []))
        self.assertEqual(self.claims(), [])


class LockedTestCase(LockMailCase):

    def test_every_locked_state_sends_one_notice_to_the_administrators(self):
        for state in LOCKED:
            with self.subTest(state=state):
                self.lock(state)
                self._remove_runs_and_claims()
                result, calls = self.run_once()
                self.assertEqual(result, lock_mail.SENT)
                self.assertEqual(len(calls), 1)
                recipients, locked_state = calls[0]
                self.assertEqual(recipients, ['c2-admin@example.com', 'c2-sec@example.com'])
                self.assertEqual(locked_state['status'], ls.INVALID if state == 'clock_rollback' else state)
                self.assertEqual([c.last_run_date for c in self.claims()], [DAY])
                self.assertEqual([r.status for r in self.runs()], ['success'])

    def _remove_runs_and_claims(self):
        from models.dashboard import ScheduledJobClaim, ScheduledJobRun
        self.db.session.query(ScheduledJobClaim).filter_by(job_name=lock_mail.JOB_NAME).delete()
        self.db.session.query(ScheduledJobRun).filter_by(job_name=lock_mail.JOB_NAME).delete()
        self.db.session.commit()

    def test_a_second_run_the_same_day_does_nothing_and_the_next_day_sends_again(self):
        self.lock('expired')
        self.assertEqual(self.run_once()[0], lock_mail.SENT)
        result, calls = self.run_once()
        self.assertEqual((result, calls), (lock_mail.CLAIMED_ELSEWHERE, []))
        self.assertEqual(len(self.runs()), 1)
        result, calls = self.run_once(today=DAY + timedelta(days=1))
        self.assertEqual((result, len(calls)), (lock_mail.SENT, 1))
        self.assertEqual(len(self.runs()), 2)

    def test_a_day_that_passed_while_open_used_no_slot(self):
        self.flag()
        self.put_in_state('active')
        self.assertEqual(self.run_once()[0], lock_mail.OPEN)
        self.put_in_state('expired')
        self.assertEqual(self.run_once()[0], lock_mail.SENT)

    def test_a_licence_installed_stops_the_mail(self):
        self.lock('expired')
        self.assertEqual(self.run_once()[0], lock_mail.SENT)
        self.install()
        result, calls = self.run_once(today=DAY + timedelta(days=1))
        self.assertEqual((result, calls), (lock_mail.OPEN, []))

    def test_no_administrator_with_an_address_is_recorded_as_skipped(self):
        self.admins(('po', 'po', None), ('user', 'user', None))
        self.lock('expired')
        with self.assertLogs(lock_mail.logger, 'WARNING'):
            result, calls = self.run_once()
        self.assertEqual((result, calls), (lock_mail.NO_RECIPIENTS, []))
        (run,) = self.runs()
        self.assertEqual(run.status, 'success')

    def test_an_administrator_without_an_address_is_left_out(self):
        from models import User
        self.lock('expired')
        user = self.db.session.get(User, 'c2-admin')
        user.email = ''
        self.db.session.commit()
        self.assertEqual(self.run_once()[1][0][0], ['c2-sec@example.com'])

    def test_a_send_that_fails_is_recorded_as_failed_and_not_tried_again_that_day(self):
        self.lock('expired')
        result, calls = self.run_once(send=lambda recipients, state: False)
        self.assertEqual(result, lock_mail.FAILED)
        (run,) = self.runs()
        self.assertEqual(run.status, 'failed')
        self.assertIn('not sent', run.error)
        self.assertEqual(self.run_once()[0], lock_mail.CLAIMED_ELSEWHERE)

    def test_a_licence_that_cannot_be_read_sends_nothing_and_takes_no_slot(self):
        self.flag()
        with mock.patch.object(ls, 'licence_status', side_effect=RuntimeError('SECRET-DETAIL')), \
                self.assertLogs(lock_mail.logger, 'ERROR'):
            result, calls = self.run_once()
        self.assertEqual((result, calls), (lock_mail.UNREADABLE, []))
        self.assertEqual((self.claims(), self.runs()), ([], []))

    def test_an_exception_in_the_send_reaches_job_health_as_its_class_and_a_reference(self):
        self.lock('expired')

        def boom(recipients, state):
            raise RuntimeError('SECRET-DETAIL')

        with self.assertRaises(RuntimeError), self.assertLogs(level='ERROR'):
            lock_mail.run_daily(self.db.session, today=DAY, send=boom)
        (run,) = self.runs()
        self.assertEqual(run.status, 'failed')
        self.assertNotIn('SECRET-DETAIL', run.error)
        self.assertIn('RuntimeError', run.error)


class MessageTestCase(LockMailCase):
    """The real `send_licence_locked_notice`, with a recording mail client and production mode."""

    def setUp(self):
        super().setUp()
        self.mail = FakeMail()
        for target, value in (('services.email_service.get_mail_client', lambda: self.mail),
                              ('services.email_service.current_mode', lambda settings=None: 'production'),
                              ('services.email_service.get_dashboard_url',
                               lambda settings=None, **kw: 'https://secops.example.com')):
            patcher = mock.patch(target, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def notice(self, state_name, recipients=None):
        from services import email_service
        self.lock(state_name)
        state = licence_gate.locked(self.db.session)
        self.assertIsNotNone(state)
        recipients = recipients or ['c2-admin@example.com']
        return email_service.send_licence_locked_notice(recipients, state)

    def test_the_message_names_the_state_and_the_way_to_the_licence_page(self):
        titles = {'not_installed': 'No licence is installed', 'expired': 'The licence has expired',
                  'not_yet_valid': 'The licence is not valid yet', 'invalid': 'The installed licence is not valid',
                  'inactive': 'The licence is not active', 'clock_rollback': "The server's clock is wrong"}
        for state, title in titles.items():
            with self.subTest(state=state):
                self.mail.sent.clear()
                self.assertIs(self.notice(state), True)
                (message,) = self.mail.sent
                self.assertTrue(message.subject.endswith(f'Licence: {title}'), message.subject)
                self.assertEqual(message.recipients, ['c2-admin@example.com'])
                self.assertIn(f'<h2>{title.replace(chr(39), "&#39;")}</h2>', message.html)
                self.assertIn(f'href="{LICENCE_URL}"', message.html)
                self.assertIn('How to install a licence', message.html)
                self.assertIn('Your data is kept', message.html)

    def test_it_carries_no_exception_text_and_nothing_of_the_licence_file(self):
        self.assertIs(self.notice('expired'), True)
        html = self.mail.sent[0].html
        for text in ('Traceback', 'Error', 'Exception', 'customer_name', 'licence_id'):
            self.assertNotIn(text, html)

    def test_each_recipient_reads_it_in_their_own_language(self):
        self.admins(('en', 'admin', 'en'), ('tr', 'sec_admin', 'tr'))
        self.assertIs(self.notice('expired', ['c2-en@example.com', 'c2-tr@example.com']), True)
        by_recipient = {tuple(m.recipients): m for m in self.mail.sent}
        self.assertEqual(set(by_recipient), {('c2-en@example.com',), ('c2-tr@example.com',)})
        english, turkish = by_recipient[('c2-en@example.com',)], by_recipient[('c2-tr@example.com',)]
        self.assertIn('How to install a licence', english.html)
        self.assertNotIn('How to install a licence', turkish.html)
        self.assertNotIn('The licence has expired', turkish.html)
        self.assertIn(f'href="{LICENCE_URL}"', turkish.html)
        self.assertNotEqual(english.subject, turkish.subject)

    def test_outside_production_nothing_is_sent(self):
        with mock.patch('services.email_service.current_mode', lambda settings=None: 'development'):
            self.assertIs(self.notice('expired'), True)
        self.assertEqual(self.mail.sent, [])

    def test_no_mail_client_and_no_recipient_are_a_false_not_an_exception(self):
        with mock.patch('services.email_service.get_mail_client', lambda: None), \
                self.assertLogs('services.email_service', 'WARNING'):
            self.assertIs(self.notice('expired'), False)
        self.assertIs(self.notice('expired', recipients=['']), False)
        self.assertEqual(self.mail.sent, [])

    def test_a_failing_smtp_is_a_false(self):
        self.mail.send = mock.Mock(side_effect=OSError('smtp down'))
        with self.assertLogs('services.email_service', 'ERROR'):
            self.assertIs(self.notice('expired'), False)

    def test_the_whole_job_through_the_real_send(self):
        self.lock('expired')
        result = lock_mail.run_daily(self.db.session, today=DAY)
        self.assertEqual(result, lock_mail.SENT)
        recipients = sorted(r for m in self.mail.sent for r in m.recipients)
        self.assertEqual(recipients, ['c2-admin@example.com', 'c2-sec@example.com'])


class SchedulerTestCase(unittest.TestCase):

    def test_the_job_is_licence_exempt_and_gated_job_hands_back_the_function_itself(self):
        self.assertIn('licence_lock_mail_job', licence_gate.LICENCE_EXEMPT_JOBS)
        self.assertTrue(licence_gate.LICENCE_EXEMPT_JOBS['licence_lock_mail_job'].strip())

        def function():
            return 'ran'
        self.assertIs(licence_gate.gated_job(None, 'licence_lock_mail_job', function), function)

    def test_the_trigger_is_the_timetables_at_0830_turkey_time_and_it_catches_up(self):
        slot = schedule.TIMETABLE['licence_lock_mail_job']
        self.assertEqual((slot.hour, slot.minute, slot.day_of_week), ('8', '30', '*'))
        self.assertEqual(schedule.clock('licence_lock_mail_job'), '08:30')
        self.assertEqual(schedule.cadence('licence_lock_mail_job'), schedule.DAY)
        self.assertTrue(schedule.catches_up('licence_lock_mail_job'))
        self.assertEqual(slot.runs, (lock_mail.JOB_NAME,))

    def test_it_is_a_registered_conditional_job_with_a_reason(self):
        self.assertIn(lock_mail.JOB_NAME, job_health_service.KNOWN_DAILY_JOBS)
        self.assertTrue(job_health_service.CONDITIONAL_JOBS[lock_mail.JOB_NAME].strip())
        self.assertNotIn(lock_mail.JOB_NAME, job_health_service.BOOT_ONLY_JOBS)

    def test_app_registers_the_job_through_the_task_wrapper_and_the_service_claims_through_the_claim_service(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        app_source = open(os.path.join(root, 'app.py'), encoding='utf-8').read()
        self.assertIn("@_task('licence_lock_mail_job')", app_source)
        service_source = open(os.path.join(root, 'services', 'licence_lock_mail_service.py'), encoding='utf-8').read()
        self.assertIn('claim_date(session, JOB_NAME', service_source)
        self.assertIn('with job_run(JOB_NAME)', service_source)


if __name__ == '__main__':
    unittest.main()
