"""NOFIX-REV-01-F4: one announce path for every end of an awaiting-fix acceptance (the No-Fix automatic risk acceptance).

C4: the timeline note, the e-mail, the chat message and the digest line of a reopen name the same version, the fix the
advisory names and the registry was proved to publish (`reopened_version`), not the registry's newest release; a reopen
whose registry answer had no newer release is announced too. C6 (owner decision Q-C): `unscored`, `stale_score` and
`intel_unavailable` no longer revoke an acceptance in force, the row backs off; KEV and urgent still revoke. U1: every
way the robot ends an acceptance (fix published, covering acceptance, terminal finding, threat-intel revoke, lost
eligibility) is announced once; a person's own end of it is not announced back to them.
"""
import os
import sys
import unittest
from datetime import date, datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from models.dashboard import AuditLog, User  # noqa: E402
from models.native import (  # noqa: E402
    NativeEnvironment,
    NativeFinding,
    NativeNoFixAutoRA,
    NativeNote,
    NativeNotificationConfig,
    NativeProduct,
    NativeProject,
    NativeRiskAcceptance,
    NativeRiskAcceptanceFinding,
    NativeScanTool,
    NativeTest,
)
from services import no_fix_retire_text  # noqa: E402
from services.findings_service import FindingsService  # noqa: E402
from services.registry_clients import RegistryCheckResult  # noqa: E402
from tests import pg_support  # noqa: E402


def _now():
    return datetime.now(timezone.utc)


class NoFixAnnounceTestCase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        os.environ["DISABLE_SCHEDULER"] = "1"
        os.environ["VALKEY_URL"] = ""
        os.environ["REDIS_URL"] = ""
        os.environ["CACHE_REDIS_URL"] = ""
        from app import create_app
        cls.app = create_app()
        cls.app.config["TESTING"] = True
        cls.app.config["WTF_CSRF_ENABLED"] = False
        cls.ctx = cls.app.app_context()
        cls.ctx.push()
        from models import db as _db
        cls.db = _db
        pt = NativeProduct(name="Type F4")
        cls.db.session.add(pt)
        cls.db.session.flush()
        prod = NativeProject(name="Prod F4", prod_type_id=pt.id)
        cls.db.session.add(prod)
        cls.db.session.flush()
        cls.project = prod
        env = NativeEnvironment(name="dev", product_id=prod.id)
        cls.db.session.add(env)
        cls.db.session.flush()
        tool = NativeScanTool(name="Trivy Scan F4")
        cls.db.session.add(tool)
        cls.db.session.flush()
        cls.test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
        cls.db.session.add(cls.test)
        cls.db.session.flush()
        admin = User(id="admin_f4", name="Admin F4", email="admin-f4@test.com")
        admin.role = "admin"
        cls.db.session.add(admin)
        cls.db.session.commit()
        cls.dojo_service = FindingsService(cls.db.session)

    @classmethod
    def tearDownClass(cls):
        cls.db.session.remove()
        cls.ctx.pop()

    def setUp(self):
        self.registry = RegistryCheckResult(ok=True, latest_version=None)
        self.patched_version = None
        self.fix_mails = []      # (package, reopened_version) per fix e-mail
        self.retired_mails = []  # (kind, reason, reopened_version) per other e-mail
        self.digests = []        # kwargs of every digest
        self.chat = []           # (title, message) per chat message
        self.chat_links = []
        patches = [
            patch('services.no_fix_auto_ra_service._check_registry', new=lambda *a, **k: self.registry),
            patch('services.no_fix_auto_ra_service._publication_checker', new=lambda *a, **k: (lambda v: True)),
            patch('services.advisory_evidence_service.collect_advisory_evidence', side_effect=self._advisory_for),
            patch('services.no_fix_auto_ra_service._get_product_contacts',
                  new=lambda *a, **k: [{'email': 'owner@f4.test', 'name': 'Owner'}]),
            patch('services.no_fix_auto_ra_service.send_no_fix_reopened', new=self._fix_mail),
            patch('services.no_fix_auto_ra_service.send_no_fix_retired', new=self._retired_mail),
            patch('services.no_fix_auto_ra_service.send_no_fix_digest', new=self._digest),
            patch('services.chat_notification_service.send_slack_notification', new=self._slack),
            patch('services.no_fix_auto_ra_service._probe_registries_for_ecosystem', new=lambda *a, **k: (None, None)),
            patch('services.no_fix_auto_ra_service._probe_maven_group_for_ecosystem',
                  new=lambda *a, **k: (None, None)),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    # -- doubles ------------------------------------------------------------------------------------------------

    def _fix_mail(self, users, finding_dict, row):
        self.fix_mails.append((row.package_name, row.reopened_version))
        return True

    def _retired_mail(self, users, finding_dict, row, kind, reason=None):
        self.retired_mails.append((kind, reason, row.reopened_version))
        return True

    def _digest(self, users, name, product_id, accepted, reopened, ended=None):
        self.digests.append({'accepted': accepted, 'reopened': reopened, 'ended': ended or []})
        return True

    def _slack(self, url, title, message, severity=None, link=None):
        self.chat.append((title, message))
        self.chat_links.append(link)
        return True

    def _advisory_for(self, cve, ecosystem, package_name, *args, **kwargs):
        github_ecosystem = {'pypi': 'pip', 'npm': 'npm', 'maven': 'maven', 'nuget': 'nuget'}
        return {
            'source': 'github_advisory_database', 'lookup_status': 'found',
            'package_match': True, 'advisory_ids': ['GHSA-f4'], 'advisory_urls': [],
            'affected_packages': [{
                'ecosystem': github_ecosystem.get(ecosystem, ecosystem),
                'name': package_name,
                'vulnerable_version_range': '< 1.0.1' if self.patched_version else '>= 0',
                'first_patched_version': self.patched_version,
            }],
            'machine_verified_package_mismatch': False,
            'fetched_at': _now().isoformat(),
        }

    def tearDown(self):
        self.db.session.rollback()
        self.db.session.query(NativeNotificationConfig).delete()
        self.db.session.query(NativeNote).delete()
        self.db.session.query(AuditLog).delete()
        self.db.session.query(NativeNoFixAutoRA).delete()
        self.db.session.query(NativeRiskAcceptanceFinding).delete()
        from models.native import NativeRiskAcceptanceRevision
        self.db.session.query(NativeRiskAcceptanceRevision).delete()
        self.db.session.query(NativeRiskAcceptance).delete()
        self.db.session.query(NativeFinding).delete()
        self.db.session.commit()

    # -- builders -----------------------------------------------------------------------------------------------

    def _create_finding(self, **kwargs):
        defaults = {
            'test_id': self.test.id, 'title': 'Vulnerability in test-pkg', 'severity': 'High',
            'active': False, 'risk_accepted': True, 'component_name': 'test-pkg', 'component_version': '1.0.0',
            'tags': ['sca'], 'mitigation': '', 'risk_level': 'high', 'cve': 'CVE-2026-0001',
            'date': date.today(),
        }
        defaults.update(kwargs)
        finding = NativeFinding(**defaults)
        self.db.session.add(finding)
        self.db.session.commit()
        return finding

    def _ra(self, finding, status='approved', origin='no_fix', name=None):
        ra = NativeRiskAcceptance(name=name or f"Auto: No Fix Available ({finding.component_name})", proof='x',
                                  status=status, approved_at=_now(), origin=origin)
        self.db.session.add(ra)
        self.db.session.flush()
        self.db.session.add(NativeRiskAcceptanceFinding(risk_acceptance_id=ra.id, finding_id=finding.id))
        self.db.session.commit()
        return ra

    def _held_row(self, finding, ra, **kw):
        """A row holding an acceptance in force, due tonight."""
        defaults = dict(finding_id=finding.id, ecosystem='pypi', package_name=finding.component_name,
                        installed_version=finding.component_version, status='active', risk_acceptance_id=ra.id,
                        outcome='confirmed_no_fix', last_success_at=_now() - timedelta(days=1),
                        last_checked_at=_now() - timedelta(days=1), next_check_at=_now() - timedelta(hours=1))
        defaults.update(kw)
        row = NativeNoFixAutoRA(**defaults)
        self.db.session.add(row)
        self.db.session.commit()
        return row

    def _night(self, row):
        from services.no_fix_auto_ra_service import run_no_fix_daily_job
        run_no_fix_daily_job(self.app, allow_new_acceptances=False)
        self.db.session.expire_all()
        return self.db.session.get(NativeNoFixAutoRA, row.id)

    def _notes(self):
        return [n.entry for n in self.db.session.query(NativeNote).all()]

    def _setup_held(self, **finding_kw):
        finding = self._create_finding(**finding_kw)
        ra = self._ra(finding)
        return finding, ra, self._held_row(finding, ra)

    # -- C4: one version everywhere -----------------------------------------------------------------------------

    def test_f4_reopen_names_the_verified_fix_in_note_mail_chat_and_digest(self):
        """The reviewer's F4: installed 1.0.0, the advisory's fix is 1.0.1, the registry's newest release is 3.0.0."""
        self.db.session.add(NativeNotificationConfig(
            product_id=self.project.id, channels_enabled=True, slack_webhook_url='https://hooks.invalid/x'))
        self.db.session.commit()
        finding, ra, row = self._setup_held()
        self.patched_version = '1.0.1'
        self.registry = RegistryCheckResult(ok=True, latest_version='3.0.0')
        with patch('services.settings_service.get_dashboard_url', return_value='https://sec.example.com'):
            row = self._night(row)
        self.assertEqual(row.status, 'reopened')
        self.assertEqual(row.reopened_version, '1.0.1')
        notes = self._notes()
        self.assertEqual(len(notes), 1, notes)
        self.assertIn('1.0.1', notes[0])
        self.assertNotIn('3.0.0', notes[0])
        self.assertEqual(self.fix_mails, [('test-pkg', '1.0.1')])
        self.assertEqual(len(self.chat), 1, self.chat)
        self.assertIn('1.0.1', self.chat[0][1])
        self.assertNotIn('3.0.0', self.chat[0][1])
        self.assertEqual(self.chat_links, [f'https://sec.example.com/finding/{finding.id}'])
        self.assertEqual(len(self.digests), 1)
        digest = self.digests[0]
        self.assertEqual([d['new_version'] for d in digest['reopened']], ['1.0.1'])
        self.assertEqual(digest['ended'], [])

    def test_f4_reopen_is_announced_when_the_registry_names_no_newer_release(self):
        """C4's third point: `res.latest_version` was the gate, so a feed that stopped short of the fix said nothing."""
        finding, ra, row = self._setup_held()
        self.patched_version = '1.0.1'
        self.registry = RegistryCheckResult(ok=True, latest_version=None)
        row = self._night(row)
        self.assertEqual(row.status, 'reopened')
        self.assertEqual(len(self._notes()), 1)
        self.assertIn('1.0.1', self._notes()[0])
        self.assertEqual(self.fix_mails, [('test-pkg', '1.0.1')])
        self.assertEqual([d['new_version'] for d in self.digests[0]['reopened']], ['1.0.1'])

    def test_f4_rendered_fix_mail_names_the_row_version(self):
        from services.email_service import send_no_fix_reopened
        finding, ra, row = self._setup_held()
        row.reopened_version = '1.0.1'
        self.db.session.commit()
        mail = MagicMock()
        with patch('services.email_service.get_mail_client', return_value=mail), \
                patch('services.email_service.current_mode', return_value='production'), \
                self.app.test_request_context('/'):
            sent = send_no_fix_reopened([{'email': 'owner@f4.test'}], {'id': finding.id, 'title': 'T',
                                                                        'severity': 'High', 'product_name': 'P'}, row)
        self.assertTrue(sent)
        message = mail.send.call_args[0][0]
        self.assertIn('1.0.1', message.subject)
        self.assertIn('1.0.1', message.html)

    # -- U1: every retire announces, once, with its own kind ------------------------------------------------------

    def test_f4_covering_acceptance_is_announced(self):
        finding, ra, row = self._setup_held()
        self._ra(finding, origin='manual', name='Manual acceptance')
        self.patched_version = '1.0.1'
        row = self._night(row)
        self.assertEqual(row.status, 'superseded')
        self.assertEqual(self.fix_mails, [])
        self.assertEqual(self.retired_mails, [(no_fix_retire_text.COVERED_ELSEWHERE, row.last_check_error, '1.0.1')])
        notes = self._notes()
        self.assertEqual(len(notes), 1)
        self.assertIn('1.0.1', notes[0])
        self.assertIn('another approved risk acceptance', notes[0])
        self.assertEqual([d['kind'] for d in self.digests[0]['ended']], ['covered_elsewhere'])

    def test_f4_terminal_finding_is_announced(self):
        finding, ra, row = self._setup_held(mitigated=_now())
        row = self._night(row)
        self.assertEqual(row.status, 'closed')
        self.assertEqual([k for k, _, _ in self.retired_mails], [no_fix_retire_text.CLOSED])
        self.assertEqual(len(self._notes()), 1)
        self.assertEqual([d['kind'] for d in self.digests[0]['ended']], ['closed'])

    def test_f4_urgent_still_revokes_and_is_announced(self):
        finding, ra, row = self._setup_held(risk_level='urgent')
        row = self._night(row)
        self.assertEqual(row.status, 'ineligible')
        self.db.session.refresh(ra)
        self.assertEqual(ra.status, 'rejected')
        self.assertIsNone(row.risk_acceptance_id)
        self.assertEqual([k for k, _, _ in self.retired_mails], [no_fix_retire_text.THREAT_INTEL])
        notes = self._notes()
        self.assertEqual(len(notes), 1)
        self.assertIn('Urgent', notes[0])
        self.assertEqual([d['kind'] for d in self.digests[0]['ended']], ['threat_intel'])

    def test_f4_kev_still_revokes_and_is_announced(self):
        finding, ra, row = self._setup_held()
        with patch('services.threat_intel_service.auto_action_blocker', return_value='kev_listed'):
            row = self._night(row)
        self.assertEqual(row.status, 'ineligible')
        self.db.session.refresh(ra)
        self.assertEqual(ra.status, 'rejected')
        self.assertEqual([k for k, _, _ in self.retired_mails], [no_fix_retire_text.THREAT_INTEL])
        self.assertIn('KEV', self._notes()[0])

    def test_f4_lost_eligibility_is_announced_with_its_reason(self):
        finding, ra, row = self._setup_held(mitigation='Upgrade to 2.0.0')
        row = self._night(row)
        self.assertEqual(row.status, 'ineligible')
        self.assertEqual([k for k, _, _ in self.retired_mails], [no_fix_retire_text.INELIGIBLE])
        self.assertIn('Mitigation instructions/version already provided', self._notes()[0])
        self.assertEqual([d['kind'] for d in self.digests[0]['ended']], ['ineligible'])

    def test_f4_each_retire_is_announced_once(self):
        finding, ra, row = self._setup_held(risk_level='urgent')
        row = self._night(row)
        self.db.session.query(NativeNoFixAutoRA).update({'next_check_at': _now() - timedelta(days=1)})
        self.db.session.commit()
        self._night(row)
        self.assertEqual(len(self._notes()), 1)
        self.assertEqual(len(self.retired_mails), 1)
        self.assertEqual(len(self.digests), 1)

    def test_f4_a_persons_end_of_the_acceptance_is_not_announced_back(self):
        finding = self._create_finding(active=True, risk_accepted=False)
        ra = self._ra(finding, status='expired')
        row = self._held_row(finding, ra)
        row = self._night(row)
        self.assertEqual(row.status, 'ineligible')
        self.assertEqual(self._notes(), [])
        self.assertEqual(self.retired_mails, [])
        self.assertEqual(self.fix_mails, [])
        self.assertEqual(self.digests, [])

    # -- C6 / Q-C: a transient blocker keeps the acceptance and backs the row off ---------------------------------

    def _assert_kept_and_backed_off(self, finding, ra, row):
        self.db.session.refresh(ra)
        self.db.session.refresh(finding)
        self.assertEqual(ra.status, 'approved')
        self.assertEqual(row.status, 'active')
        self.assertEqual(row.risk_acceptance_id, ra.id)
        self.assertTrue(finding.risk_accepted)
        self.assertFalse(finding.active)
        self.assertEqual(row.failure_streak, 1)
        self.assertGreater(row.next_check_at.replace(tzinfo=None),
                           _now().replace(tzinfo=None) + timedelta(days=1))
        self.assertTrue(row.last_check_error)
        self.assertEqual(self._notes(), [])
        self.assertEqual((self.fix_mails, self.retired_mails, self.digests), ([], [], []))

    def test_f4_unscored_keeps_the_acceptance(self):
        finding, ra, row = self._setup_held(risk_level='')
        row = self._night(row)
        self._assert_kept_and_backed_off(finding, ra, row)

    def test_f4_stale_score_keeps_the_acceptance(self):
        finding, ra, row = self._setup_held()
        with patch('services.threat_intel_service.auto_action_blocker', return_value='stale_score'):
            row = self._night(row)
        self._assert_kept_and_backed_off(finding, ra, row)

    def test_f4_intel_unavailable_keeps_the_acceptance(self):
        finding, ra, row = self._setup_held()
        with patch('services.threat_intel_service.auto_action_blocker', return_value='intel_unavailable'):
            row = self._night(row)
        self._assert_kept_and_backed_off(finding, ra, row)
        self.assertIn('threat-intel lookup failed', row.last_check_error)

    def test_f4_a_transient_blocker_still_stops_a_new_acceptance(self):
        """`auto_action_blocker` is unchanged: a row WITHOUT an acceptance is not accepted on an unscored finding."""
        from services.no_fix_auto_ra_service import is_no_fix_eligible
        finding = self._create_finding(active=True, risk_accepted=False, risk_level='')
        eligible, reason, blocker = is_no_fix_eligible(finding, session=self.db.session)
        self.assertFalse(eligible)
        self.assertEqual(blocker, 'unscored')

    # -- texts ------------------------------------------------------------------------------------------------

    def test_f4_every_kind_has_turkish_text(self):
        from flask_babel import force_locale
        with self.app.test_request_context('/'):
            for kind in no_fix_retire_text.RETIRE_KINDS:
                if kind == no_fix_retire_text.FIX_AVAILABLE:
                    continue
                en_head = no_fix_retire_text.retire_headline(kind)
                en_sentence = no_fix_retire_text.retire_sentence(kind, 'pkg', '1.0.1')
                with force_locale('tr'):
                    tr_head = no_fix_retire_text.retire_headline(kind)
                    tr_sentence = no_fix_retire_text.retire_sentence(kind, 'pkg', '1.0.1')
                self.assertNotEqual(en_head, tr_head, kind)
                self.assertNotEqual(en_sentence, tr_sentence, kind)
                self.assertIn('Düzeltme bekleyen kabul', tr_head)

    def test_f4_rendered_retired_mail_and_chat(self):
        from services.chat_notification_service import no_fix_retired_message
        from services.email_service import send_no_fix_retired
        finding, ra, row = self._setup_held()
        mail = MagicMock()
        with patch('services.email_service.get_mail_client', return_value=mail), \
                patch('services.email_service.current_mode', return_value='production'), \
                self.app.test_request_context('/'):
            sent = send_no_fix_retired([{'email': 'owner@f4.test'}],
                                       {'id': finding.id, 'title': 'T', 'severity': 'High', 'product_name': 'P'},
                                       row, no_fix_retire_text.THREAT_INTEL, 'Urgent risk level findings')
            title, text = no_fix_retired_message(no_fix_retire_text.THREAT_INTEL, 'test-pkg', 'pypi', None, 'T',
                                                 'High', 'Urgent risk level findings')
        self.assertTrue(sent)
        message = mail.send.call_args[0][0]
        self.assertIn('Awaiting-fix acceptance ended: test-pkg', message.subject)
        self.assertIn('Awaiting-fix acceptance revoked', message.html)
        self.assertIn('Urgent risk level findings', message.html)
        self.assertIn('Awaiting-fix acceptance revoked', text)
        self.assertIn('test-pkg', title)


if __name__ == '__main__':
    unittest.main()
