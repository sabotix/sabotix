"""INTG-SCM-TAB-RETIRE-01 part C: adopt the older GitLab issue links into the saved connection that serves their host.

Owner decision Q2 (2026-10-24): no button. This installation's older links move once, as a production data change the
owner runs through a production script (dry run first, then apply with the count the dry run printed).

Pinned here:
- The rule (`services.integrations.legacy_links`): `gitlab` links with `connection_id` NULL, linked or orphaned, open or
  closed, whose issue address names the host of an enabled saved GitLab connection with Issues on. A `creating` claim,
  an address on another host, no address, a disabled connection or one with Issues off, a link that already names a
  connection and every other tracker type stay as they are.
- The move: one `issue_links_adopted` audit row naming the owner as the human actor, committed with the change (an
  audit failure rolls the change back); a count that differs from the expected one refuses and writes nothing; a dry run
  writes nothing; a second run finds nothing.
- The script around it (its dry-run output, its refusals, that it prints no credential) is pinned in
  its own test, which is private with the script.
- The closed-links question: a closed link's tracker IS read again (the drift sweep stages the reopen of a closed link
  whose finding is active, `sync_single_finding` makes it through the legacy rule, the tracker poll reads recently
  closed links), so closed links count as "older issues still using the setting"; and what `GITLAB_URL` does for that
  read is only to pick the connection, which `select` otherwise takes as the one usable GitLab connection.
- With `GITLAB_URL` empty the application's bridge (`GitLabService.connection`) is served by that one usable GitLab
  connection (Renovate, the project list, the dashboard's mapping links), says "not configured" with none and "several
  connections" with two; and the Legacy settings card refuses to clear `GITLAB_URL` while a project mapping that no
  binding replaced still needs the address.
"""
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests import test_intg_15_legacy_settings_card as card  # noqa: E402
from tests import test_intg_legacy_row_kept as kept  # noqa: E402
from tests.intg02c_support import PartCCase  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LIST = '/config/integrations/'
HOST = 'gitlab.legacy.example'
ACTOR_EMAIL = 'intg03b-admin@test.example'


class _Case(card._Case):

    def setUp(self):
        super().setUp()
        self._wipe_adopted()
        self.legacy_gitlab()
        self.replace_gitlab()
        self.connection = self.only_connection()
        self.connection_id = self.connection.id
        from models import User
        from utils.audit import human_actor
        self.actor = human_actor(self.db.session.get(User, 'intg03b-admin'))

    def tearDown(self):
        self._wipe_adopted()
        super().tearDown()

    def _wipe_adopted(self):
        from models import AuditLog
        self.db.session.rollback()
        self.db.session.query(AuditLog).filter(AuditLog.action == 'issue_links_adopted').delete()
        self.db.session.commit()

    def gl(self, ref='grp/app', *, status='closed', host=HOST, link_state='linked', number=None, issue_url=True,
           gitlab_issue_url=None, tracker_type='gitlab', connection_id=None):
        """One issue link without a connection (the legacy rule), by default a closed one on the saved host."""
        from models import IssueLink
        type(self)._next_finding += 1
        number = number or str(type(self)._next_finding)
        link = IssueLink(finding_id=self._next_finding, tracker_type=tracker_type, issue_number=number,
                         tracker_project_ref=ref, status=status, link_state=link_state,
                         issue_url=f'https://{host}/{ref}/-/issues/{number}' if issue_url is True else issue_url,
                         gitlab_issue_url=gitlab_issue_url, connection_id=connection_id,
                         closed_at=datetime.now(timezone.utc) if status == 'closed' else None)
        self.db.session.add(link)
        self.db.session.commit()
        return link.id

    def connection_ids(self):
        from models import IssueLink
        self.db.session.expire_all()
        return {link_id: cid for link_id, cid in self.db.session.query(IssueLink.id, IssueLink.connection_id)}

    def audit_rows(self):
        from models import AuditLog
        self.db.session.expire_all()
        return AuditLog.query.filter_by(action='issue_links_adopted').order_by(AuditLog.id).all()

    def adopt(self, expected, apply=True):
        from services.integrations import legacy_links
        return legacy_links.adopt_gitlab_links(self.db.session, self.actor, expected, apply=apply)


class RuleTest(_Case):

    def test_open_closed_and_orphaned_links_of_the_saved_host_are_adopted(self):
        opened = self.gl(status='opened')
        closed = self.gl(status='closed')
        orphaned = self.gl(status='closed', link_state='orphaned')
        plan = self.adopt(3)
        self.assertEqual(plan.count, 3)
        self.assertEqual(plan.by_status, {'opened': 1, 'closed': 2})
        self.assertEqual(self.connection_ids(), {opened: self.connection_id, closed: self.connection_id,
                                                 orphaned: self.connection_id})

    def test_the_host_is_compared_as_connections_compare_it(self):
        mixed = self.gl(issue_url='https://GitLab.Legacy.Example:8443/grp/app/-/issues/9')
        fallback = self.gl(issue_url=None, gitlab_issue_url=f'https://{HOST}/grp/app/-/issues/10')
        plan = self.adopt(2)
        self.assertEqual(plan.link_ids, sorted([mixed, fallback]))

    def test_what_the_rule_leaves_stays_as_it_was(self):
        mine = self.gl()
        creating = self.gl(status='opened', link_state='creating', issue_url=None)
        other_host = self.gl(host='gitlab.elsewhere.example')
        no_address = self.gl(issue_url=None)
        unreadable = self.gl(issue_url='not an address')
        named = self.gl(connection_id=self.connection_id)
        github = self.gl(tracker_type='github')
        jira = self.gl(tracker_type='jira')
        azure = self.gl(tracker_type='azure_devops')
        before = self.connection_ids()
        plan = self.adopt(1)
        self.assertEqual(plan.link_ids, [mine])
        self.assertEqual(dict(plan.skipped), {'creating': 1, 'no_connection': 1, 'no_address': 2})
        after = self.connection_ids()
        self.assertEqual(after.pop(mine), self.connection_id)
        before.pop(mine)
        self.assertEqual(after, before)
        for untouched in (creating, other_host, no_address, unreadable, github, jira, azure):
            self.assertIsNone(after[untouched])
        self.assertEqual(after[named], self.connection_id)

    def test_a_connection_that_is_off_or_has_issues_off_adopts_nothing(self):
        self.gl()
        for change in ({'enabled': False}, {'issues_enabled': False}):
            row = self.only_connection()
            before = {key: getattr(row, key) for key in change}
            for key, value in change.items():
                setattr(row, key, value)
            self.db.session.commit()
            plan = self.adopt(0, apply=False)
            self.assertEqual((plan.count, dict(plan.skipped)), (0, {'not_usable': 1}), change)
            for key, value in before.items():
                setattr(row, key, value)
            self.db.session.commit()
        self.assertEqual(self.adopt(1, apply=False).count, 1)

    def test_a_host_no_saved_connection_has_is_not_adopted_even_when_the_legacy_setting_names_it(self):
        """`GITLAB_URL` alone makes a virtual connection, never a saved one: its links stay legacy."""
        self.setting('GITLAB_URL', 'https://gitlab.virtual.example/')
        self.gl(host='gitlab.virtual.example')
        plan = self.adopt(0, apply=False)
        self.assertEqual(dict(plan.skipped), {'no_connection': 1})

    def test_the_per_repository_counts(self):
        for ref, times in (('grp/a', 3), ('grp/b', 1), ('grp/sub/c', 2)):
            for _ in range(times):
                self.gl(ref)
        self.gl(None, issue_url=f'https://{HOST}/x/-/issues/1')
        plan = self.adopt(7, apply=False)
        self.assertEqual(dict(plan.by_repository[self.connection_id]),
                         {'grp/a': 3, 'grp/b': 1, 'grp/sub/c': 2, '(no repository)': 1})

    def test_links_to_two_saved_connections_each_go_to_the_one_with_their_host(self):
        self.assertEqual(self.save_new(web_url='https://gitlab.second.example', name='Second').status_code, 302)
        from models.native import NativeIntegrationConnection
        second = self.db.session.query(NativeIntegrationConnection).filter_by(name='Second').one().id
        first_link = self.gl()
        second_link = self.gl(host='gitlab.second.example', ref='other/app')
        plan = self.adopt(2)
        self.assertEqual(plan.moves, {self.connection_id: [first_link], second: [second_link]})
        self.assertEqual(self.connection_ids(), {first_link: self.connection_id, second_link: second})
        (audit,) = self.audit_rows()
        self.assertIsNone(audit.target_id, 'two connections: the detail names both')
        self.assertIn(f'connection #{self.connection_id} (Legacy host, saved)', audit.detail)
        self.assertIn(f'connection #{second} (Second)', audit.detail)


class MoveTest(_Case):

    def test_one_audit_row_names_the_owner_and_carries_the_ids_and_no_credential(self):
        ids = [self.gl('grp/a'), self.gl('grp/a', status='opened'), self.gl('grp/b')]
        self.gl(host='gitlab.elsewhere.example')
        self.adopt(3)
        (audit,) = self.audit_rows()
        self.assertEqual((audit.target_type, audit.target_id), ('integration_connection', str(self.connection_id)))
        self.assertEqual((audit.actor_type, audit.user_id, audit.user_email, audit.user_role),
                         ('human', 'intg03b-admin', ACTOR_EMAIL, 'admin'))
        self.assertIn('Adopted 3 older GitLab issue link(s)', audit.detail)
        self.assertIn('(2 closed, 1 opened)', audit.detail)
        self.assertIn(f'connection #{self.connection_id} (Legacy host, saved): grp/a (2), grp/b (1)', audit.detail)
        self.assertIn('Link ids: ' + ', '.join(str(i) for i in sorted(ids)) + '.', audit.detail)
        self.assertIn('Left as they were: 1 no saved GitLab connection has its host.', audit.detail)
        for secret in (kept.base.LEGACY_TOKEN, kept.base.TOKEN):
            self.assertNotIn(secret, audit.detail)
        self.assertNotIn('https://', audit.detail)

    def test_a_dry_run_writes_nothing(self):
        link = self.gl()
        plan = self.adopt(1, apply=False)
        self.assertEqual(plan.count, 1)
        self.assertIsNone(self.connection_ids()[link])
        self.assertEqual(self.audit_rows(), [])
        plan = self.adopt(None, apply=False)
        self.assertEqual(plan.count, 1, 'a dry run may ask without a count')

    def test_a_different_count_refuses_and_writes_nothing(self):
        from services.integrations.legacy_links import CountMismatch
        link = self.gl()
        self.gl()
        for expected in (1, 3, 0):
            with self.assertRaises(CountMismatch) as raised:
                self.adopt(expected)
            self.assertEqual((raised.exception.found, raised.exception.expected), (2, expected))
        self.assertIsNone(self.connection_ids()[link])
        self.assertEqual(self.audit_rows(), [])

    def test_an_apply_needs_the_expected_count(self):
        link = self.gl()
        with self.assertRaises(ValueError):
            self.adopt(None)
        self.assertIsNone(self.connection_ids()[link])

    def test_a_failed_audit_row_rolls_the_move_back(self):
        link = self.gl()
        with patch('utils.audit.log_action', side_effect=RuntimeError('audit down')):
            with self.assertRaises(RuntimeError):
                self.adopt(1)
        self.assertIsNone(self.connection_ids()[link])
        self.assertEqual(self.audit_rows(), [])

    def test_a_second_run_finds_nothing_and_writes_no_second_row(self):
        from services.integrations.legacy_links import CountMismatch
        link = self.gl()
        self.adopt(1)
        with self.assertRaises(CountMismatch):
            self.adopt(1)
        self.assertEqual(self.adopt(0).count, 0)
        self.assertEqual(self.connection_ids()[link], self.connection_id)
        self.assertEqual(len(self.audit_rows()), 1)

    def test_no_older_link_means_nothing_to_do(self):
        self.assertEqual(self.adopt(0).count, 0)
        self.assertEqual(self.audit_rows(), [])

    def test_the_other_trackers_keep_the_legacy_credential(self):
        """Not built for GitHub, Jira or Azure DevOps (module docstring): their links are never adopted here."""
        ids = [self.gl(tracker_type=kind, host='github.com') for kind in ('github', 'jira', 'azure_devops')]
        self.assertEqual(self.adopt(0).count, 0)
        self.assertEqual({self.connection_ids()[i] for i in ids}, {None})


class AfterTheMoveTest(_Case):

    def test_the_kept_row_and_the_note_go_and_the_count_is_zero(self):
        from services.integrations import connections
        for _ in range(3):
            self.gl()
        page = self.page(LIST)
        self.assertIn('Used by 3 older issues', self.row(page, 'legacy:gitlab'))
        self.assertEqual(connections.legacy_link_counts(), {'gitlab': 3})
        self.adopt(3)
        page = self.page(LIST)
        self.assertIsNone(self.row(page, 'legacy:gitlab'))
        self.assertEqual(connections.legacy_link_counts(), {})
        self.assertEqual(connections.legacy_kept_keys(), {})


class RecordingTracker:
    """Records the writes `sync_single_finding` makes; every one succeeds."""

    SUPPORTS_DUE_DATE = True

    def __init__(self):
        self.calls = []

    def close_issue(self, project_ref, number):
        self.calls.append(('close', number))
        return True, ''

    def reopen_issue(self, project_ref, number):
        self.calls.append(('reopen', number))
        return True, ''

    def add_comment(self, project_ref, number, body):
        return True, ''


class ClosedLinksAreReadAgainTest(PartCCase):
    """The closed-links question (plan, Part C): does anything read a closed older link's tracker again? Yes, so the
    older-issue count keeps counting closed links."""

    def setUp(self):
        super().setUp()
        self.use_fake_findings_service()
        from models.native import NativeIntegrationConnection
        self.saved = NativeIntegrationConnection(
            provider='gitlab', edition='self_hosted', name='Saved GitLab', web_url='https://gitlab.example.com',
            host='gitlab.example.com', auth_kind='private_token', issues_enabled=True, scm_enabled=True, enabled=True)
        self.db.session.add(self.saved)
        self.db.session.commit()

    def test_the_drift_sweep_and_the_sync_reopen_a_closed_link_of_an_active_finding(self):
        from services.issue_drift_service import drifted_links
        from services.issue_sync_service import sync_single_finding
        finding = self.finding('reactivated', active=True)
        link_id = self.link(finding, status='closed')
        self.assertIsNone(self.link_of(finding).connection_id, 'an older link: no connection of its own')
        self.assertEqual([(lid, fid, wanted) for lid, fid, wanted in drifted_links(self.db.session)],
                         [(link_id, finding, 'opened')])
        tracker, keys = RecordingTracker(), []

        def factory(key):
            keys.append(key)
            return tracker

        sync_single_finding(self.app, finding, tracker_factory=factory)
        self.assertEqual(keys, ['gitlab'], 'the legacy key: the tracker type, no saved connection')
        self.assertEqual([call[0] for call in tracker.calls], ['reopen'])
        self.assertEqual(self.link_of(finding).status, 'opened')

    def test_the_tracker_poll_reads_a_recently_closed_older_link_and_not_an_old_one(self):
        from services.tracker_poll_service import links_for
        recent = self.link(self.finding('recent'), status='closed')
        long_closed = self.link(self.finding('long closed'), status='closed')
        from models.dashboard import IssueLink
        self.db.session.query(IssueLink).filter_by(id=long_closed).update(
            {'closed_at': datetime.now(timezone.utc) - timedelta(days=90)})
        self.db.session.commit()
        read = [link.id for link in links_for(self.db.session, self.saved, legacy_owner=True)]
        self.assertEqual(read, [recent])
        self.assertEqual(links_for(self.db.session, self.saved, legacy_owner=False), [],
                         'only the connection the legacy rule names reads the links without one')

    def test_the_legacy_address_only_picks_the_connection_and_the_one_usable_connection_is_the_fallback(self):
        from services.integrations import connections
        connection, reason = connections.select('gitlab', 'issues')
        self.assertEqual((connection.id, reason), (self.saved.id, None), 'GITLAB_URL names the saved connection')
        with patch.object(connections, 'legacy_gitlab_host', return_value=None):
            connection, reason = connections.select('gitlab', 'issues')
            self.assertEqual((connection.id, reason), (self.saved.id, None), 'no address: the one GitLab connection')
            from models.native import NativeIntegrationConnection
            self.db.session.add(NativeIntegrationConnection(
                provider='gitlab', edition='self_hosted', name='Second GitLab', web_url='https://gitlab.second.example',
                host='gitlab.second.example', auth_kind='private_token', issues_enabled=True, scm_enabled=True,
                enabled=True))
            self.db.session.commit()
            self.assertEqual(connections.select('gitlab', 'issues'), (None, connections.SELECT_AMBIGUOUS),
                             'several connections and no address: an older link cannot be served')


class BridgeWithoutAddressTest(_Case):
    """`GITLAB_URL` empty (as after the Clear): the bridge's direct users still work with one saved GitLab connection."""

    def setUp(self):
        super().setUp()
        self.setting('GITLAB_URL', '')
        self.bridge = self.app.config['GITLAB_SERVICE']

    def test_one_saved_connection_serves_the_bridge(self):
        from services.gitlab_service import service_for
        self.assertEqual(self.bridge.connection().id, self.connection_id)
        self.assertEqual(self.bridge.gitlab_url, 'https://gitlab.legacy.example')
        self.assertTrue(self.bridge.api_url.endswith('/api/v4'))
        self.assertTrue(self.bridge.is_configured('scm'))
        self.assertTrue(self.bridge.is_configured('issues'))
        self.assertEqual(self.bridge.get_app_token(), kept.base.TOKEN, "the saved connection's own credential")
        self.assertIs(service_for(self.connection, bridge=self.bridge), self.bridge)

    def test_no_connection_is_not_configured(self):
        from models.native import NativeIntegrationConnection
        from services.gitlab_service import NOT_CONFIGURED_SENTENCE, GitLabNotConfigured
        self.db.session.query(NativeIntegrationConnection).delete()
        self.db.session.commit()
        self.assertIsNone(self.bridge.connection())
        self.assertEqual(self.bridge.gitlab_url, '')
        self.assertFalse(self.bridge.is_configured())
        with self.assertRaises(GitLabNotConfigured) as refused:
            self.bridge._usable_connection('scm')
        self.assertEqual(str(refused.exception), NOT_CONFIGURED_SENTENCE)

    def test_a_disabled_only_connection_is_not_configured(self):
        row = self.only_connection()
        row.enabled = False
        self.db.session.commit()
        self.assertIsNone(self.bridge.connection())
        self.assertFalse(self.bridge.is_configured())

    def test_two_connections_are_ambiguous_and_each_gets_its_own_service(self):
        from services.gitlab_service import AMBIGUOUS_SENTENCE, GitLabNotConfigured, service_for
        self.assertEqual(self.save_new(web_url='https://gitlab.second.example', name='Second').status_code, 302)
        self.assertIsNone(self.bridge.connection())
        self.assertFalse(self.bridge.is_configured())
        with self.assertRaises(GitLabNotConfigured) as refused:
            self.bridge._usable_connection('issues')
        self.assertEqual(str(refused.exception), AMBIGUOUS_SENTENCE)
        own = service_for(self.connection, bridge=self.bridge)
        self.assertIsNot(own, self.bridge)
        self.assertEqual(own.connection().id, self.connection_id)

    def test_a_legacy_address_still_wins_over_the_fallback(self):
        self.assertEqual(self.save_new(web_url='https://gitlab.second.example', name='Second').status_code, 302)
        self.setting('GITLAB_URL', 'https://gitlab.legacy.example/')
        self.assertEqual(self.bridge.connection().id, self.connection_id)

    def test_the_project_list_page_reads_through_the_one_connection(self):
        """`routes/config.py` index: the bridge's token and project list."""
        from unittest.mock import patch
        with patch('services.gitlab_service.GitLabService.list_projects', return_value=['grp/x']) as listing:
            response = self.admin().get('/config')
        self.assertEqual(response.status_code, 200)
        listing.assert_called_once_with(kept.base.TOKEN)

    def test_the_project_list_page_asks_nothing_without_a_connection(self):
        from unittest.mock import patch
        from models.native import NativeIntegrationConnection
        self.db.session.query(NativeIntegrationConnection).delete()
        self.db.session.commit()
        self.setting('GITLAB_API_TOKEN', '', secret=True)
        with patch('services.gitlab_service.GitLabService.list_projects', return_value=['grp/x']) as listing:
            response = self.admin().get('/config')
        self.assertEqual(response.status_code, 200)
        listing.assert_not_called()

    def test_the_renovate_refresh_reads_the_mapping_address_from_the_one_connection(self):
        from unittest.mock import MagicMock, patch
        from routes import renovate
        findings = MagicMock()
        findings.get_all_products.return_value = []
        with patch.dict(self.app.config, {'FINDINGS_SERVICE': findings, 'DOJO_SERVICE': findings}):
            with patch.object(renovate, 'renovate_refresh_enabled', return_value=True):
                with patch('services.gitlab_service.GitLabService.get_renovate_mrs', return_value=[]) as reading:
                    self.assertTrue(renovate.refresh_renovate_cache(self.app))
        findings.get_all_products.assert_called_once_with(gitlab_url='https://gitlab.legacy.example')
        self.assertEqual(reading.call_count, 1, 'the bridge and the connection are one service, read once')
        self.assertEqual(reading.call_args.args[0], kept.base.TOKEN)

    def test_the_renovate_refresh_with_no_connection_reads_nothing(self):
        from unittest.mock import MagicMock, patch
        from models.native import NativeIntegrationConnection
        from routes import renovate
        self.db.session.query(NativeIntegrationConnection).delete()
        self.db.session.commit()
        self.setting('GITLAB_API_TOKEN', '', secret=True)
        findings = MagicMock()
        with patch.dict(self.app.config, {'FINDINGS_SERVICE': findings, 'DOJO_SERVICE': findings}):
            with patch.object(renovate, 'renovate_refresh_enabled', return_value=True):
                with patch('services.gitlab_service.GitLabService.get_renovate_mrs', return_value=[]) as reading:
                    self.assertFalse(renovate.refresh_renovate_cache(self.app))
        reading.assert_not_called()

    def test_the_mapping_link_address_falls_back_to_the_one_connection(self):
        from routes.dashboard import _product_link_gitlab_url
        settings = self.app.config['SETTINGS_SERVICE']
        self.assertEqual(_product_link_gitlab_url(settings), 'https://gitlab.legacy.example')
        self.assertEqual(self.save_new(web_url='https://gitlab.second.example', name='Second').status_code, 302)
        self.assertFalse(_product_link_gitlab_url(settings), 'two connections and no address: no guess')
        self.setting('GITLAB_URL', 'https://gitlab.legacy.example/')
        self.assertEqual(_product_link_gitlab_url(settings), 'https://gitlab.legacy.example')


class ClearNeedsNoUnconvertedMappingTest(_Case):
    """The Clear of `GITLAB_URL` is refused while a project mapping that no binding replaced still needs the address."""

    def mapping(self, name='map-app', path='grp/app', *, tracker_type='gitlab', project=True):
        from models import ProjectMapping
        from models.native import NativeProduct, NativeProject
        if project:
            portfolio = NativeProduct(name=f'portfolio-{name}')
            self.db.session.add(portfolio)
            self.db.session.flush()
            self.db.session.add(NativeProject(name=name, prod_type_id=portfolio.id))
        self.db.session.add(ProjectMapping(product_name=name, gitlab_path=path, project_ref=path,
                                           tracker_type=tracker_type))
        self.db.session.commit()

    def tearDown(self):
        self.drop_mappings()
        super().tearDown()

    def drop_mappings(self):
        from models import ProjectMapping
        from models.native import NativeProduct, NativeProject
        self.db.session.rollback()
        self.db.session.query(ProjectMapping).delete()
        self.db.session.query(NativeProject).delete()
        self.db.session.query(NativeProduct).delete()
        self.db.session.commit()

    def url_line(self):
        return self.line(self.page(LIST), 'GITLAB_URL')

    def test_offered_with_no_mapping(self):
        self.assertIn('data-legacy-clear="allowed"', self.url_line())

    def test_an_unconverted_gitlab_mapping_refuses_the_clear_in_the_page_and_by_the_post(self):
        self.mapping()
        line = self.url_line()
        self.assertIn('data-clear-unavailable="mappings"', line)
        self.assertIn('1 project mapping is not converted to an issue target yet and still needs this address', line)
        self.assertIn('Project mappings (legacy)', line)
        self.assertNotIn('<details', line)
        page = self.clear('GITLAB_URL', follow=True).get_data(as_text=True)
        self.assertIn('Project mappings that are not converted yet still need this address', page)
        self.assertEqual(self.stored('GITLAB_URL'), card.GITLAB_URL)
        self.assertEqual(self.audits(), [])

    def test_the_count_is_plural_for_two(self):
        self.mapping('map-a')
        self.mapping('map-b', 'grp/b')
        self.assertIn('2 project mappings are not converted to issue targets yet', self.url_line())

    def test_a_converted_mapping_does_not_need_the_address(self):
        from unittest.mock import patch
        self.mapping()
        with patch('services.issue_binding_service.binding_for', return_value=object()):
            self.assertIn('data-legacy-clear="allowed"', self.url_line())

    def test_mappings_that_cannot_be_converted_anyway_do_not_block(self):
        self.mapping('map-no-project', project=False)
        self.mapping('map-jira', 'SEC', tracker_type='jira')
        self.mapping('map-bad-path', 'not a path!')
        self.assertIn('data-legacy-clear="allowed"', self.url_line())
        self.assertEqual(self.clear('GITLAB_URL').status_code, 302)
        self.assertEqual(self.stored('GITLAB_URL'), '')

    def test_the_other_refusals_come_first(self):
        self.mapping()
        self.links('gitlab', 1)
        self.assertIn('data-clear-unavailable="kept"', self.url_line())


if __name__ == '__main__':
    unittest.main()
