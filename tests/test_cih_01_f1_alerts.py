"""CIH-01 F1 (owner decision 2026-10-23, K4 b): "CI uploads" lines in the existing daily upload-health digest.

A project and scanner pair whose uploads went stale (no accepted upload beyond `STALE_DAYS`) or were refused on
consecutive days is listed once, when it enters that state, and not again until it has left it. The admin mail lists
every new pair; each owner of a project with a new pair gets their own mail with their projects' pairs only. No
migration: the digest's own state (`UPLOAD_HEALTH_DIGEST_STATE`, a system setting) keeps the standing pairs under `ci`.

Fixtures are `tests/cih_support.py`: `cih-one` (owner `cih_owner`), `cih-two` (nobody owns it), admin `cih_admin`.
"""
import json
import unittest
from datetime import timedelta
from unittest import mock

from tests import cih_support as cih
from tests.cih_support import CihBase, GITLEAKS, TRIVY

STATE = 'UPLOAD_HEALTH_DIGEST_STATE'
ADMIN, OWNER = 'cih_admin@test.com', 'cih_owner@test.com'


class FakeSettings(dict):
    def get(self, key, default=None):
        value = super().get(key)
        return default if value is None else value

    def set(self, key, value, **_kw):
        self[key] = value


class AlertsDigestBase(CihBase):

    def setUp(self):
        super().setUp()
        self.settings = FakeSettings()
        self.sent = []

    def _send(self, recipients, late, rejections, reminder=False, ci_alerts=None, owners_only=False):
        self.sent.append({'recipients': recipients, 'late': late, 'rejections': rejections, 'reminder': reminder,
                          'ci_alerts': ci_alerts or [], 'owners_only': owners_only})
        return True

    def digest(self, days_later=0, send=None):
        from services.stream_cadence_service import upload_health_digest
        return upload_health_digest(self.db.session, now=cih.now() + timedelta(days=days_later),
                                    send=send or self._send, settings=self.settings)

    def admin_mails(self):
        return [m for m in self.sent if not m['owners_only']]

    def owner_mails(self):
        return [m for m in self.sent if m['owners_only']]


class StaleAlertTests(AlertsDigestBase):

    def test_a_pair_turning_stale_is_one_line_for_admins_and_one_mail_for_its_owner(self):
        self.imported(GITLEAKS, 9, env=self.env1)
        self.imported(TRIVY, 9, env=self.env2)
        result = self.digest()
        self.assertTrue(result['sent'])
        [admin] = self.admin_mails()
        self.assertEqual(sorted(admin['recipients']), [ADMIN])
        self.assertEqual([(a['project_name'], a['scanner'], a['kind'], a['days']) for a in admin['ci_alerts']],
                         [('cih-one', GITLEAKS, 'stale', 9), ('cih-two', TRIVY, 'stale', 9)])
        # Only the pair that turned stale is a line; a mail that is only CI alerts is no reminder.
        self.assertFalse(admin['reminder'])
        [owner] = self.owner_mails()
        self.assertEqual(owner['recipients'], [OWNER])
        self.assertEqual([a['project_name'] for a in owner['ci_alerts']], ['cih-one'])
        self.assertEqual((owner['late'], owner['rejections']), ([], []))

    def test_the_next_day_it_is_not_repeated(self):
        self.imported(GITLEAKS, 9, env=self.env1)
        self.digest()
        self.sent.clear()
        result = self.digest(days_later=1)
        self.assertEqual((result['sent'], result['reason']), (False, 'unchanged'))
        self.assertEqual(self.sent, [])
        self.assertEqual(len(json.loads(self.settings[STATE])['ci']), 1)
        # Not at the weekly reminder either: the reminder is for late streams, and there are none.
        self.assertEqual(self.digest(days_later=8)['reason'], 'unchanged')
        self.assertEqual(self.sent, [])

    def test_a_recovery_resets_it_so_the_next_stale_spell_is_news_again(self):
        self.imported(GITLEAKS, 9, env=self.env1)
        self.digest()
        self.imported(GITLEAKS, 0, env=self.env1)          # an accepted upload: recovered
        self.sent.clear()
        self.assertEqual(self.digest()['reason'], 'empty')
        self.assertEqual(self.settings[STATE], '')
        self.assertEqual(self.digest(days_later=8)['sent'], True)
        self.assertEqual(len(self.admin_mails()), 1)
        self.assertEqual(self.admin_mails()[0]['ci_alerts'][0]['days'], 8)
        self.assertEqual(len(self.owner_mails()), 1)

    def test_a_pair_inside_its_threshold_or_long_abandoned_is_no_line(self):
        self.imported(GITLEAKS, 3, env=self.env1)            # threshold 7 days
        self.imported(TRIVY, 100, env=self.env1)             # past ALERT_ABANDONED_DAYS
        result = self.digest()
        self.assertEqual((result['reason'], result['ci_alerts']), ('empty', 0))
        self.assertEqual(self.sent, [])

    def test_an_unknown_status_upload_is_accepted_so_a_quiet_pair_alerts_as_stale(self):
        # `unknown` (a SBOM: the parser cannot tell whether a scan ran) counts as the last accepted upload.
        self.imported(GITLEAKS, 3, 'unknown', env=self.env1)
        self.assertEqual(self.digest()['ci_alerts'], 0)
        self.assertEqual(self.digest(days_later=6)['ci_alerts'], 1)
        [admin] = self.admin_mails()
        self.assertEqual([(a['scanner'], a['kind']) for a in admin['ci_alerts']], [(GITLEAKS, 'stale')])

    def test_a_scanner_with_a_longer_threshold_is_judged_by_it(self):
        self.imported(cih.ZAP, 20, env=self.env1)            # ZAP: 30 days
        self.assertEqual(self.digest()['ci_alerts'], 0)
        self.assertEqual(self.digest(days_later=11)['ci_alerts'], 1)

    def test_a_stale_pair_is_still_one_line_while_it_has_failed_attempts(self):
        self.imported(GITLEAKS, 9, env=self.env1)
        self.imported(GITLEAKS, 1, status='format_invalid', env=self.env1)
        self.digest()
        [admin] = self.admin_mails()
        self.assertEqual([(a['scanner'], a['kind']) for a in admin['ci_alerts']], [(GITLEAKS, 'stale')])


class RefusedAlertTests(AlertsDigestBase):

    def test_refusals_on_consecutive_days_are_a_line_once(self):
        self.refused(GITLEAKS, days_ago=1, project=self.project1, env=self.env1)
        self.refused(GITLEAKS, days_ago=0, project=self.project1, env=self.env1)
        self.assertTrue(self.digest()['sent'])
        [admin] = self.admin_mails()
        [alert] = admin['ci_alerts']
        self.assertEqual((alert['project_name'], alert['scanner'], alert['kind'], alert['days']),
                         ('cih-one', GITLEAKS, 'refused', None))
        self.assertEqual([m['recipients'] for m in self.owner_mails()], [[OWNER]])
        self.sent.clear()
        self.assertEqual(self.digest(days_later=1)['reason'], 'unchanged')
        self.assertEqual(self.sent, [])

    def test_the_streak_ending_resets_it(self):
        self.refused(GITLEAKS, days_ago=1, project=self.project1, env=self.env1)
        self.refused(GITLEAKS, days_ago=0, project=self.project1, env=self.env1)
        self.digest()
        # Two days on, only today's refusal is inside the window: the streak is over.
        self.assertEqual(self.digest(days_later=2)['reason'], 'empty')
        self.assertEqual(self.settings[STATE], '')

    def test_one_day_a_gap_and_warnings_are_no_streak(self):
        self.refused(GITLEAKS, days_ago=0, project=self.project1, env=self.env1, n=40)   # many, one day
        self.refused(TRIVY, days_ago=2, project=self.project1, env=self.env1)
        self.refused(TRIVY, days_ago=0, project=self.project1, env=self.env1)              # a day missing between
        self.refused(cih.ZAP, days_ago=1, project=self.project1, env=self.env1, status=200, code='warning:source_root')
        self.refused(cih.ZAP, days_ago=0, project=self.project1, env=self.env1, status=200, code='warning:source_root')
        result = self.digest()
        # Today's refusals are new refusals for the digest's own section (fingerprints of the last 24 hours), so the
        # admin mail may go; what must not appear is a CI line or an owner mail.
        self.assertEqual(result['ci_alerts'], 0)
        self.assertEqual([m['ci_alerts'] for m in self.sent], [[] for _ in self.sent])
        self.assertEqual(self.owner_mails(), [])

    def test_an_unresolved_refusal_belongs_to_no_project_and_is_no_line(self):
        self.refused(GITLEAKS, days_ago=1, project=None)
        self.refused(GITLEAKS, days_ago=0, project=None)
        self.assertEqual(self.digest()['ci_alerts'], 0)

    def test_an_unknown_scan_type_is_named_as_sent_and_no_scan_type_has_no_scanner(self):
        for days_ago in (1, 0):
            self.refused('Mystery Scan', days_ago=days_ago, project=self.project1, env=self.env1)
            self.refused(None, days_ago=days_ago, project=self.project1, env=self.env1, code='missing_fields')
        self.digest()
        [admin] = self.admin_mails()
        self.assertEqual(sorted((a['scanner'] or '') for a in admin['ci_alerts']), ['', 'Mystery Scan'])


class AudienceAndFailureTests(AlertsDigestBase):

    def _grant(self, user_id, project_id, level='owner'):
        from models.native import NativeProjectMember
        member = NativeProjectMember(product_id=project_id, user_id=user_id, access_level=level)
        self.db.session.add(member)
        self.db.session.commit()
        self.addCleanup(self._revoke, project_id, user_id)

    def _revoke(self, project_id, user_id):
        # A cleanup runs after tearDown has popped the test's app context: it brings its own.
        from models.native import NativeProjectMember
        with self.app.app_context():
            self.db.session.query(NativeProjectMember).filter_by(product_id=project_id, user_id=user_id).delete()
            self.db.session.commit()
            self.db.session.remove()

    def test_an_owner_who_is_also_in_the_digests_audience_gets_the_admin_mail_only(self):
        self._grant('cih_admin', self.project1)
        self.imported(GITLEAKS, 9, env=self.env1)
        self.digest()
        self.assertEqual(len(self.admin_mails()), 1)
        self.assertEqual([m['recipients'] for m in self.owner_mails()], [[OWNER]])

    def test_configured_recipients_replace_the_admins_and_owners_still_get_their_projects(self):
        self.settings['UPLOAD_HEALTH_DIGEST_RECIPIENTS'] = 'ops@d.test'
        self.imported(GITLEAKS, 9, env=self.env1)
        self.digest()
        self.assertEqual(self.admin_mails()[0]['recipients'], ['ops@d.test'])
        self.assertEqual([m['recipients'] for m in self.owner_mails()], [[OWNER]])

    def test_a_viewer_or_a_non_owner_gets_no_mail_and_an_unowned_project_none_for_owners(self):
        self._grant('cih_nogrant', self.project1, level='viewer')
        self.imported(TRIVY, 9, env=self.env2)               # cih-two has no owner
        self.digest()
        self.assertEqual(len(self.admin_mails()), 1)
        self.assertEqual(self.owner_mails(), [])

    def test_owners_of_the_same_projects_share_one_mail_others_get_theirs(self):
        self._grant('cih_nogrant', self.project1)
        self._grant('cih_manager', self.project2)
        self.imported(GITLEAKS, 9, env=self.env1)
        self.imported(TRIVY, 9, env=self.env2)
        self.digest()
        mails = {tuple(m['recipients']): [a['project_name'] for a in m['ci_alerts']] for m in self.owner_mails()}
        self.assertEqual(mails, {('cih_nogrant@test.com', OWNER): ['cih-one'], ('cih_manager@test.com',): ['cih-two']})

    def test_a_failed_send_keeps_the_state_and_the_next_day_tries_again(self):
        self.imported(GITLEAKS, 9, env=self.env1)
        result = self.digest(send=lambda *a, **k: False)
        self.assertEqual((result['sent'], result['reason']), (False, 'send failed'))
        self.assertIsNone(self.settings.get(STATE))
        self.assertTrue(self.digest(days_later=1)['sent'])
        self.assertEqual(len(self.admin_mails()), 1)

    def test_a_failed_owner_mail_keeps_the_state_too(self):
        self.imported(GITLEAKS, 9, env=self.env1)

        def send(recipients, late, rejections, reminder=False, ci_alerts=None, owners_only=False):
            return not owners_only
        self.assertEqual(self.digest(send=send)['reason'], 'send failed')
        self.assertIsNone(self.settings.get(STATE))

    def test_late_streams_and_refusals_keep_their_own_state_beside_ci(self):
        self.imported(GITLEAKS, 9, env=self.env1)
        self.digest()
        state = json.loads(self.settings[STATE])
        self.assertEqual(set(state), {'late', 'rejections', 'sent_at', 'ci'})
        self.assertEqual(state['ci'], [f'stale:{self.project1}:{self.tools[GITLEAKS]}'])

    def test_the_digest_switch_off_sends_nothing(self):
        self.settings['UPLOAD_HEALTH_DIGEST_ENABLED'] = 'false'
        self.imported(GITLEAKS, 9, env=self.env1)
        self.assertEqual(self.digest()['reason'], 'disabled')
        self.assertEqual(self.sent, [])


class MailTextTests(AlertsDigestBase):
    """The section is rendered in each recipient's language, as the rest of the digest is."""

    ALERTS = [{'key': 'stale:1:2', 'kind': 'stale', 'project_id': 1, 'project_name': 'foxglove-frontend',
               'scanner': 'Gitleaks', 'days': 9},
              {'key': 'refused:1:x', 'kind': 'refused', 'project_id': 2, 'project_name': '<b>p</b>',
               'scanner': None, 'days': None}]

    def _mails(self, recipients, **kwargs):
        from models import User
        sent = []

        class Client:
            def send(self, message):
                sent.append(message)
        owner = self.db.session.get(User, 'cih_owner')
        owner.locale = 'tr'
        self.db.session.commit()
        self.addCleanup(self._reset_locale)
        with mock.patch('services.email_service.get_mail_client', return_value=Client()), \
                mock.patch('services.email_service.current_mode', return_value='production'), \
                self.app.test_request_context():
            from services.email_service import send_upload_health_digest
            self.assertTrue(send_upload_health_digest(recipients, kwargs.pop('late', []), kwargs.pop('rejections', []),
                                                      dashboard_url='https://d.test', ci_alerts=self.ALERTS,
                                                      **kwargs))
        return {m.recipients[0]: m for m in sent}

    def _reset_locale(self):
        # A cleanup runs after tearDown has popped the test's app context: it brings its own.
        from models import User
        with self.app.app_context():
            self.db.session.get(User, 'cih_owner').locale = None
            self.db.session.commit()
            self.db.session.remove()

    def test_the_line_is_in_the_recipients_language_and_escapes_what_a_ci_job_sent(self):
        mails = self._mails([OWNER, 'cih_nogrant@test.com'], owners_only=True)
        english, turkish = mails['cih_nogrant@test.com'], mails[OWNER]
        self.assertIn('no accepted upload for 9 days', english.html)
        self.assertIn('foxglove-frontend</a>:', english.html)
        self.assertIn('<code>Gitleaks</code>', english.html)
        self.assertIn('href="https://d.test/project/1/uploads"', english.html)
        self.assertIn('uploads refused on consecutive days', english.html)
        self.assertIn('&lt;b&gt;p&lt;/b&gt;', english.html)
        self.assertIn('2 CI upload alert(s)', english.subject)
        self.assertIn('9 gündür kabul edilen yükleme yok', turkish.html)
        self.assertIn('yüklemeler art arda günlerde reddedildi', turkish.html)
        self.assertIn('2 CI yükleme uyarısı', turkish.subject)
        self.assertNotIn('no accepted upload for', turkish.html)

    def test_an_owner_mail_has_no_link_to_the_operations_page_an_admin_mail_has_one(self):
        owner = self._mails(['cih_nogrant@test.com'], owners_only=True)['cih_nogrant@test.com']
        admin = self._mails(['cih_nogrant@test.com'])['cih_nogrant@test.com']
        self.assertNotIn('/metrics/operations', owner.html)
        self.assertIn('https://d.test/metrics/operations"', admin.html)

    def test_a_subject_with_late_streams_or_refusals_keeps_its_old_wording(self):
        from services.email_service import _upload_health_subject
        with self.app.test_request_context():
            self.assertEqual(_upload_health_subject([], [], False, self.ALERTS), '2 CI upload alert(s)')
            self.assertEqual(_upload_health_subject([1], [], False, self.ALERTS), '1 late scan stream(s)')
            self.assertEqual(_upload_health_subject([1], [], True), 'Reminder: 1 late scan stream(s)')


if __name__ == '__main__':
    unittest.main()
