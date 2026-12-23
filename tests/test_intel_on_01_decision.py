"""INTEL-ON-01 part A: when the threat intelligence question is asked, and what an answer writes
(services/intel_onboarding_service.py).

Run with `vm_pytest.sh --guard-lite <wt> intel-on-01 tests/test_intel_on_01_decision.py
tests/test_intel_on_01_first_fetch.py tests/test_intel_on_01_card.py -q -n 2`.

What this file pins (plan section 5, part A):

* no decision, a switch off and the feed off: asked; both switches on, the feed on or a decision: no card;
* a setting that cannot be read gives no card and no exception; nobody else than an admin or a security admin costs a
  statement; the shared account of a public demo is never asked;
* "on" turns on only the switches that are off, writes a `settings_update` row for each and a
  `threat_intel_decision` row with a human actor, then the decision, and starts the first download;
* "off" leaves the switch rows as they are and starts nothing; a second answer changes nothing;
* a failed answer stores nothing at all, so the question stays open.
"""
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from sqlalchemy import text

from tests import sql_counter
from tests.test_onboard_01_checklist import ChecklistCase

FETCH = 'VULN_INTEL_AUTO_FETCH_ENABLED'
ADVISORY = 'VULN_INTEL_ADVISORY_AUTO_FETCH_ENABLED'
DECISION = 'THREAT_INTEL_DOWNLOADS_DECISION'
ROWS = (DECISION, FETCH, ADVISORY, 'INTEL_FEED_ENABLED', 'INTEL_FEED_URL', 'INTEL_FEED_LICENCE_KEY',
        'VULN_INTEL_EPSS_URL', 'VULN_INTEL_KEV_URL', 'VULN_INTEL_OSV_BASE_URL', 'VULN_INTEL_ADVISORY_ECOSYSTEMS')
JOBS = ('vuln_intel_fetch', 'advisory_intel_fetch')
START = 'services.intel_chain_service.start_first_fetch'


class IntelCase(ChecklistCase):
    """An installation with both download switches seeded off, as the migrations leave it, and nothing answered."""

    def setUp(self):
        super().setUp()
        self.setting(FETCH, 'false')
        self.setting(ADVISORY, 'false')
        self.first_audit = self._last_audit()

    def _wipe(self):
        super()._wipe()
        from models import SystemSetting
        from models.dashboard import ScheduledJobClaim, ScheduledJobRun
        from models.native import NativeVulnIntelIngestLog
        session = self.db.session
        session.query(SystemSetting).filter(SystemSetting.key.in_(ROWS)).delete(synchronize_session=False)
        session.query(NativeVulnIntelIngestLog).delete(synchronize_session=False)
        session.query(ScheduledJobRun).filter(ScheduledJobRun.job_name.in_(JOBS)).delete(synchronize_session=False)
        session.query(ScheduledJobClaim).filter(
            ScheduledJobClaim.job_name.in_(tuple(f'{name}_job' for name in JOBS))).delete(synchronize_session=False)
        session.commit()

    # -- helpers --------------------------------------------------------------------------------------------------

    def _last_audit(self):
        from models.dashboard import AuditLog
        row = self.db.session.query(AuditLog.id).order_by(AuditLog.id.desc()).first()
        return row[0] if row else 0

    def audits(self):
        """(action, target_id, actor_type, user_id) of the rows written since `setUp`, oldest first."""
        from models.dashboard import AuditLog
        self.db.session.expire_all()
        rows = self.db.session.query(AuditLog).filter(
            AuditLog.id > self.first_audit,
            AuditLog.action.in_(('settings_update', 'threat_intel_decision'))).order_by(AuditLog.id).all()
        return [(row.action, row.target_id, row.actor_type, row.user_id) for row in rows]

    def row(self, key):
        """(value, updated_at) of the stored row, or None."""
        from models import SystemSetting
        self.db.session.expire_all()
        found = self.db.session.get(SystemSetting, key)
        return None if found is None else (found.value, found.updated_at)

    def value(self, key):
        found = self.row(key)
        return None if found is None else found[0]

    def card(self, role='admin'):
        from services import intel_onboarding_service
        return intel_onboarding_service.card(self.db.session, self.user(role))

    def answer(self, choice, role='admin'):
        from services import intel_onboarding_service
        from utils.audit import human_actor
        return intel_onboarding_service.answer(choice, human_actor(self.user(role)))

    def feed_on(self):
        self.setting('INTEL_FEED_ENABLED', 'true')
        self.setting('INTEL_FEED_URL', 'https://feed.example.com')
        self.setting('INTEL_FEED_LICENCE_KEY', 'placeholder-licence-key-0123456789', secret=True)


class QuestionTest(IntelCase):

    def test_an_installation_with_nothing_answered_is_asked(self):
        for role in ('admin', 'sec_admin'):
            card = self.card(role)
            self.assertEqual(card.mode, 'ask', role)
            self.assertEqual([(s.key, s.switch_on, s.loaded_at) for s in card.sources],
                             [('epss', False, None), ('kev', False, None), ('osv', False, None)])
            self.assertFalse(card.has_data)

    def test_one_switch_off_is_enough_and_both_on_is_not_asked(self):
        self.setting(FETCH, 'true')
        card = self.card()
        self.assertEqual([s.switch_on for s in card.sources], [True, True, False])
        self.setting(ADVISORY, 'true')
        self.assertIsNone(self.card())

    def test_not_asked_while_the_intel_feed_is_on(self):
        self.feed_on()
        self.assertIsNone(self.card())

    def test_not_asked_once_answered_off(self):
        self.setting(DECISION, 'off')
        self.assertIsNone(self.card())

    def test_no_other_role_is_asked_and_none_costs_a_statement(self):
        from services import intel_onboarding_service
        for role in ('manager', 'po', 'user'):
            user = self.user(role)
            str(user.role), str(user.email)
            with sql_counter.statements(self.db.engine) as seen:
                self.assertIsNone(intel_onboarding_service.card(self.db.session, user), role)
            self.assertEqual(list(seen), [], role)

    def test_the_shared_demo_account_is_not_asked(self):
        with mock.patch.dict(os.environ, {'DEMO_SHARED_ACCOUNT': 'onb01-admin@example.com'}):
            self.assertIsNone(self.card('admin'))
            self.assertIsNotNone(self.card('sec_admin'))

    def test_a_setting_that_cannot_be_read_gives_no_card(self):
        from services import intel_onboarding_service
        from services.settings_service import SettingsService, SettingUnreadable
        with mock.patch.object(SettingsService, 'get_strict', side_effect=SettingUnreadable('down')):
            self.assertIsNone(self.card())
            with self.assertRaises(SettingUnreadable):
                intel_onboarding_service.question_is_open()


class AnswerTest(IntelCase):

    def test_on_turns_the_switches_on_records_it_and_starts_the_download(self):
        with mock.patch(START) as start:
            self.assertEqual(self.answer('on'), 'recorded')
        start.assert_called_once_with(self.app)
        self.assertEqual((self.value(FETCH), self.value(ADVISORY), self.value(DECISION)), ('true', 'true', 'on'))
        self.assertEqual(self.audits(), [
            ('settings_update', FETCH, 'human', 'onb01-admin'),
            ('settings_update', ADVISORY, 'human', 'onb01-admin'),
            ('threat_intel_decision', DECISION, 'human', 'onb01-admin')])

    def test_a_switch_that_is_on_is_not_written_again(self):
        self.setting(FETCH, 'true')
        before = self.row(FETCH)
        with mock.patch(START):
            self.answer('on', 'sec_admin')
        self.assertEqual(self.row(FETCH), before)
        self.assertEqual([(action, target) for action, target, _type, _user in self.audits()],
                         [('settings_update', ADVISORY), ('threat_intel_decision', DECISION)])

    def test_off_changes_no_switch_and_starts_nothing(self):
        before = (self.row(FETCH), self.row(ADVISORY))
        with mock.patch(START) as start:
            self.assertEqual(self.answer('off'), 'recorded')
        start.assert_not_called()
        self.assertEqual((self.row(FETCH), self.row(ADVISORY)), before)
        self.assertEqual(self.value(DECISION), 'off')
        self.assertEqual([action for action, *_rest in self.audits()], ['threat_intel_decision'])
        self.assertIsNone(self.card())

    def test_a_second_answer_changes_nothing(self):
        with mock.patch(START) as start:
            self.answer('off')
            self.assertEqual(self.answer('on'), 'already_answered')
            self.assertEqual(self.answer('off'), 'already_answered')
        start.assert_not_called()
        self.assertEqual((self.value(FETCH), self.value(ADVISORY), self.value(DECISION)), ('false', 'false', 'off'))
        self.assertEqual(len(self.audits()), 1)

    def test_an_answer_that_arrives_meanwhile_takes_the_staged_switches_back(self):
        from services import intel_onboarding_service as service
        real = service._switch

        def other_answer_first(settings, key):
            if key == FETCH:
                with self.db.engine.begin() as other:
                    other.execute(text("INSERT INTO system_setting (key, value, is_secret) "
                                       "VALUES (:key, 'off', false)"), {'key': DECISION})
            return real(settings, key)

        with mock.patch.object(service, '_switch', side_effect=other_answer_first), mock.patch(START) as start:
            self.assertEqual(self.answer('on'), 'already_answered')
        start.assert_not_called()
        self.assertEqual((self.value(FETCH), self.value(ADVISORY), self.value(DECISION)), ('false', 'false', 'off'))
        self.assertEqual(self.audits(), [])

    def test_a_failed_answer_stores_nothing_and_the_question_stays(self):
        with mock.patch('utils.audit.commit_audited_transaction', side_effect=RuntimeError('audit down')), \
                mock.patch(START) as start:
            with self.assertRaises(RuntimeError):
                self.answer('on')
        start.assert_not_called()
        self.assertEqual((self.value(FETCH), self.value(ADVISORY), self.row(DECISION)), ('false', 'false', None))
        self.assertEqual(self.audits(), [])
        self.assertEqual(self.card().mode, 'ask')

    def test_nothing_is_written_while_a_setting_cannot_be_read(self):
        from services.settings_service import SettingUnreadable
        with mock.patch('services.intel_feed_client.feed_enabled', side_effect=SettingUnreadable('down')), \
                mock.patch(START) as start:
            with self.assertRaises(SettingUnreadable):
                self.answer('on')
        start.assert_not_called()
        self.assertEqual((self.value(FETCH), self.value(ADVISORY), self.row(DECISION)), ('false', 'false', None))

    def test_nothing_is_written_while_the_intel_feed_is_on(self):
        self.feed_on()
        with mock.patch(START) as start:
            self.assertEqual(self.answer('on'), 'not_asked')
        start.assert_not_called()
        self.assertEqual((self.value(FETCH), self.value(ADVISORY), self.row(DECISION)), ('false', 'false', None))

    def test_a_download_that_cannot_start_leaves_the_answer_stored(self):
        with mock.patch(START, side_effect=RuntimeError("can't start new thread")):
            self.assertEqual(self.answer('on'), 'not_started')
        self.assertEqual(self.value(DECISION), 'on')

    def test_an_unknown_choice_is_refused(self):
        with self.assertRaises(ValueError):
            self.answer('maybe')
        self.assertIsNone(self.row(DECISION))


if __name__ == '__main__':
    unittest.main()
