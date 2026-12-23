"""INTG-14 part A: the token scope matrix (`services/integrations/scopes.py`), pure data and pure functions.

- Every SCM provider the form offers has a row for every credential kind it takes, and each row has the features every
  SCM connection uses; a provider without an issue tracker (Bitbucket) has no Issues rows.
- The copyable checklist follows the Issues box: GitLab asks for `read_api` + `read_repository`, and for `api` +
  `read_repository` once Issues is on (the broad scope takes the narrow one's place).
- `feature_availability` never says `ok` without proof: a scope list that has the scope, or a probe that answered. A
  provider that cannot report scopes gives `unknown`, an Issues feature with Issues off is `off`, and `missing` is only
  what the provider said.
- `least_privilege` and `expiry_warning` return sentences, never a refusal (K41 a).
"""
import os
import re
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from services.integrations import providers, scopes  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
BASE_FEATURES = (scopes.DISCOVERY, scopes.REFS_TREE_FILE, scopes.CLONE, scopes.DEPENDENCY_UPDATES, scopes.WEBHOOK)
#: Every (provider, credential kind) of the table, with the Azure DevOps and GitHub kinds that exist.
KINDS = [(provider, kind) for provider, kinds in scopes.PROFILES.items() for kind in kinds]


def states(provider, kind, issues, detected):
    return {item.feature: item for item in scopes.feature_availability(provider, kind, issues, detected)}


class TableTest(unittest.TestCase):

    def test_every_scm_provider_and_credential_kind_of_the_form_has_a_row(self):
        for name, spec in providers.PROVIDERS.items():
            if 'scm' not in spec.capabilities:
                continue
            for auth_kind in spec.auth_kinds:
                with self.subTest(provider=name, kind=auth_kind):
                    self.assertIn(scopes.canonical_kind(name, auth_kind), scopes.PROFILES[name])

    def test_gitlab_bearer_and_the_legacy_bridge_are_the_private_token_row(self):
        for kind in ('bearer', 'auto', 'private_token'):
            self.assertEqual(scopes.canonical_kind('gitlab', kind), 'private_token')
        self.assertIs(scopes.profile('gitlab', 'auto'), scopes.profile('gitlab', 'private_token'))

    def test_an_unknown_provider_or_kind_is_refused_not_guessed(self):
        with self.assertRaises(ValueError):
            scopes.canonical_kind('jira', 'pat')
        with self.assertRaises(ValueError):
            scopes.canonical_kind('gitlab', 'github_app')

    def test_each_row_has_the_features_every_scm_connection_uses_in_the_fixed_order(self):
        for provider, kind in KINDS:
            with self.subTest(provider=provider, kind=kind):
                rows = [item.feature for item in scopes.REQUIREMENTS[provider][kind]]
                for feature in BASE_FEATURES:
                    self.assertIn(feature, rows)
                self.assertEqual(rows, [key for key in scopes.FEATURE_KEYS if key in rows])
                self.assertEqual(len(rows), len(set(rows)))

    def test_a_provider_without_an_issue_tracker_has_no_issue_rows(self):
        for provider, kind in KINDS:
            has_issues = providers.PROVIDERS[provider].tracker_class is not None
            rows = {item.feature for item in scopes.REQUIREMENTS[provider][kind]}
            with self.subTest(provider=provider, kind=kind):
                self.assertEqual(scopes.ISSUES in rows, has_issues)
                if not has_issues:
                    self.assertFalse(rows & {scopes.READBACK, scopes.USER_LOOKUP})

    def test_gitlab_rows_follow_the_plan(self):
        rows = {item.feature: item for item in scopes.REQUIREMENTS['gitlab']['private_token']}
        self.assertEqual(rows[scopes.DISCOVERY].scopes, ('read_api',))
        self.assertEqual(rows[scopes.DISCOVERY].alternatives, ('api',))
        self.assertEqual(rows[scopes.CLONE].scopes, ('read_repository',))
        self.assertEqual(rows[scopes.ISSUES].scopes, ('api',))
        self.assertEqual(rows[scopes.WEBHOOK].scopes, ())

    def test_azure_devops_has_no_assignee_lookup_because_the_adapter_has_none(self):
        for kind in ('basic_pat', 'entra_secret', 'entra_certificate'):
            self.assertIsNone(scopes.requirement('azure_devops', kind, scopes.USER_LOOKUP))

    def test_the_entra_kinds_are_one_row_with_no_scopes_and_a_role(self):
        self.assertIs(scopes.PROFILES['azure_devops']['entra_secret'], scopes.PROFILES['azure_devops']['entra_certificate'])
        for item in scopes.REQUIREMENTS['azure_devops']['entra_secret']:
            self.assertEqual(item.scopes, ())
        self.assertTrue(scopes.requirement('azure_devops', 'entra_secret', scopes.DISCOVERY).role)

    def test_every_form_block_kind_is_a_credential_kind_of_its_provider_and_every_kind_has_a_block(self):
        for provider in scopes.supported_providers():
            form_kinds = {kind for block, _ in scopes.form_checklists(provider) for kind in block.auth_kinds}
            self.assertEqual(form_kinds, set(providers.PROVIDERS[provider].auth_kinds), provider)

    def test_the_module_sends_nothing_and_reads_nothing(self):
        source = (ROOT / 'services/integrations/scopes.py').read_text(encoding='utf-8')
        for word in ('import requests', 'urllib.request', 'IntegrationHttp', 'db.session', 'SettingsService'):
            self.assertNotIn(word, source)


class ChecklistTest(unittest.TestCase):

    def test_gitlab_with_issues_off_asks_for_read_api_and_read_repository(self):
        checklist = scopes.checklist('gitlab', 'self_hosted', 'private_token', False)
        self.assertEqual(checklist.scopes, ('read_api', 'read_repository'))
        self.assertNotIn(scopes.ISSUES, [line.feature for line in checklist.lines])
        self.assertIn('read_api', checklist.text)
        self.assertIn('read_repository', checklist.text)
        self.assertNotRegex(checklist.text, r'(?m)^  api$')

    def test_gitlab_with_issues_on_asks_for_api_in_place_of_read_api(self):
        checklist = scopes.checklist('gitlab', None, 'bearer', True)
        self.assertEqual(checklist.scopes, ('api', 'read_repository'))
        self.assertIn(scopes.ISSUES, [line.feature for line in checklist.lines])
        self.assertRegex(checklist.text, r'(?m)^  api$')
        self.assertNotIn('read_api', checklist.text)

    def test_gitlab_says_reporter_and_lists_what_to_leave_out(self):
        checklist = scopes.checklist('gitlab', None, 'private_token', False)
        self.assertIn('Reporter', str(checklist.role_rule))
        self.assertIn('Reporter', checklist.text)
        self.assertIn('sudo', checklist.avoid)

    def test_the_text_is_where_scopes_and_role(self):
        text = scopes.checklist('gitlab', None, 'private_token', False).text.splitlines()
        self.assertTrue(text[0].startswith('Create it at: '))
        self.assertEqual(text[1], 'Scopes:')
        self.assertEqual(text[2:4], ['  read_api', '  read_repository'])
        self.assertTrue(text[4].startswith('Role: '))

    def test_github_lists_the_permissions_the_app_needs_and_issues_when_on(self):
        off = scopes.checklist('github', 'cloud', 'github_app', False).scopes
        on = scopes.checklist('github', 'cloud', 'github_app', True).scopes
        self.assertEqual(off, ('Metadata: read', 'Contents: read', 'Pull requests: read'))
        self.assertEqual(on, off + ('Issues: read and write',))

    def test_a_classic_token_is_repo_and_says_public_repo_is_not_enough(self):
        checklist = scopes.checklist('github', 'cloud', 'pat_classic', True)
        self.assertEqual(checklist.scopes, ('repo',))
        self.assertIn('public_repo', str(scopes.requirement('github', 'pat_classic', scopes.DISCOVERY).note))

    def test_azure_devops_names_its_scopes_and_the_edition_changes_only_the_place(self):
        cloud = scopes.checklist('azure_devops', 'cloud', 'basic_pat', True)
        server = scopes.checklist('azure_devops', 'self_hosted', 'basic_pat', True)
        self.assertEqual(cloud.scopes, ('vso.project', 'vso.code', 'vso.work_write'))
        self.assertEqual(cloud.scopes, server.scopes)
        self.assertNotEqual(str(cloud.where), str(server.where))
        self.assertEqual(scopes.scope_label('azure_devops', 'vso.code').__str__(), 'Code (Read)')

    def test_entra_has_no_scopes_and_gains_a_group_with_issues(self):
        off = scopes.checklist('azure_devops', 'cloud', 'entra_secret', False)
        on = scopes.checklist('azure_devops', 'cloud', 'entra_certificate', True)
        self.assertEqual(off.scopes, ())
        self.assertIsNone(off.role_extra)
        self.assertIn('Contributors', str(on.role_extra))
        self.assertIn('Contributors', on.text)
        self.assertNotIn('Scopes:', on.text)

    def test_bitbucket_api_token_names_all_five_read_scopes(self):
        checklist = scopes.checklist('bitbucket', 'cloud', 'bitbucket_api_token', True)
        self.assertEqual(set(checklist.scopes), {
            'read:repository:bitbucket', 'read:project:bitbucket', 'read:workspace:bitbucket',
            'read:user:bitbucket', 'read:pullrequest:bitbucket'})
        self.assertEqual(scopes.checklist('bitbucket', 'cloud', 'bitbucket_api_token', False).scopes, checklist.scopes)

    def test_bitbucket_access_token_and_data_center_token(self):
        self.assertEqual(scopes.checklist('bitbucket', 'cloud', 'bitbucket_access_token', False).scopes,
                         ('repository', 'pullrequest'))
        self.assertEqual(scopes.checklist('bitbucket', 'self_hosted', 'bitbucket_http_token', False).scopes,
                         ('Project: Read', 'Repository: Read'))

    def test_form_checklists_give_both_issue_states_and_github_pat_has_its_classic_variant(self):
        blocks = {block.auth_kinds: drawn for block, drawn in scopes.form_checklists('github')}
        variants = blocks[('pat',)]
        self.assertEqual([key for key, _title, _off, _on in variants], ['pat', 'pat_classic'])
        for _key, _title, off, on in variants:
            self.assertFalse(off.issues_enabled)
            self.assertTrue(on.issues_enabled)
        self.assertEqual(scopes.form_checklists('jira'), [])


class AvailabilityTest(unittest.TestCase):

    def test_issues_features_are_off_while_issues_is_off(self):
        for provider, kind in KINDS:
            got = states(provider, kind, False, {'scopes': ['read_api', 'api']})
            for feature in (scopes.ISSUES, scopes.READBACK, scopes.USER_LOOKUP):
                if feature in got:
                    with self.subTest(provider=provider, kind=kind, feature=feature):
                        self.assertEqual(got[feature].state, scopes.OFF)

    def test_a_token_whose_scopes_are_unknown_is_never_ok(self):
        for provider, kind in KINDS:
            for detected in (None, {}, {'scopes': None}):
                got = states(provider, kind, True, detected)
                for feature, item in got.items():
                    with self.subTest(provider=provider, kind=kind, feature=feature, detected=detected):
                        self.assertNotIn(item.state, (scopes.OK, scopes.MISSING))
                        self.assertIn(item.state, (scopes.UNKNOWN, scopes.INFO))

    def test_the_webhook_row_is_information_whatever_the_token_has(self):
        for provider, kind in KINDS:
            for detected in (None, {'scopes': []}):
                self.assertEqual(states(provider, kind, True, detected)[scopes.WEBHOOK].state, scopes.INFO)

    def test_a_feature_without_a_scope_is_unknown_even_with_a_full_scope_list(self):
        got = states('github', 'pat_classic', True, {'scopes': ['repo']})
        self.assertEqual(got[scopes.DISCOVERY].state, scopes.OK)
        got = states('azure_devops', 'entra_secret', True, {'scopes': ['anything']})
        self.assertEqual(got[scopes.DISCOVERY].state, scopes.UNKNOWN)

    def test_gitlab_read_api_alone_misses_the_clone_and_the_issues(self):
        got = states('gitlab', 'private_token', True, {'scopes': ['read_api']})
        self.assertEqual(got[scopes.DISCOVERY].state, scopes.OK)
        self.assertEqual(got[scopes.DEPENDENCY_UPDATES].state, scopes.OK)
        self.assertEqual(got[scopes.CLONE].state, scopes.MISSING)
        self.assertIn('read_repository', str(got[scopes.CLONE].reason))
        self.assertEqual(got[scopes.ISSUES].state, scopes.MISSING)
        self.assertIn('api', str(got[scopes.ISSUES].reason))

    def test_gitlab_api_covers_every_row_including_the_clone(self):
        got = states('gitlab', 'bearer', True, {'scopes': ['api']})
        for feature in (scopes.DISCOVERY, scopes.REFS_TREE_FILE, scopes.CLONE, scopes.DEPENDENCY_UPDATES, scopes.ISSUES,
                        scopes.READBACK, scopes.USER_LOOKUP):
            self.assertEqual(got[feature].state, scopes.OK, feature)

    def test_a_scope_list_without_the_scope_is_missing_with_the_scope_named(self):
        got = states('bitbucket', 'bitbucket_api_token', False, {'scopes': ['read:repository:bitbucket']})
        self.assertEqual(got[scopes.REFS_TREE_FILE].state, scopes.OK)
        self.assertEqual(got[scopes.DEPENDENCY_UPDATES].state, scopes.MISSING)
        self.assertIn('read:pullrequest:bitbucket', str(got[scopes.DEPENDENCY_UPDATES].reason))

    def test_a_probe_is_proof_either_way_and_beats_the_scope_list(self):
        got = states('azure_devops', 'basic_pat', True, {'scopes': None, 'probes': {scopes.ISSUES: True,
                                                                                       scopes.DISCOVERY: False}})
        self.assertEqual(got[scopes.ISSUES].state, scopes.OK)
        self.assertEqual(got[scopes.DISCOVERY].state, scopes.MISSING)
        self.assertEqual(got[scopes.CLONE].state, scopes.UNKNOWN)
        got = states('gitlab', 'private_token', False, {'scopes': ['read_api'], 'probes': {scopes.CLONE: True}})
        self.assertEqual(got[scopes.CLONE].state, scopes.OK)
        self.assertIsNone(got[scopes.CLONE].reason)

    def test_public_repo_alone_is_missing_with_the_public_only_sentence(self):
        got = states('github', 'pat_classic', False, {'scopes': ['public_repo']})
        self.assertEqual(got[scopes.DISCOVERY].state, scopes.MISSING)
        self.assertIn('public repositories only', str(got[scopes.DISCOVERY].reason))

    def test_the_result_is_a_tuple_of_feature_state_reason(self):
        feature, state, reason = scopes.feature_availability('gitlab', 'private_token', False, None)[0]
        self.assertEqual((feature, state), (scopes.DISCOVERY, scopes.UNKNOWN))
        self.assertTrue(reason)

    def test_github_permissions_become_scope_names_with_the_lower_levels_implied(self):
        self.assertEqual(scopes.github_permission_scopes({'contents': 'read', 'pull_requests': 'read'}),
                         ['Contents: read', 'Pull requests: read'])
        self.assertEqual(scopes.github_permission_scopes({'issues': 'write'}),
                         ['Issues: read', 'Issues: read and write'])
        self.assertEqual(scopes.github_permission_scopes(None), [])
        got = states('github', 'github_app', True, {'scopes': scopes.github_permission_scopes({
            'metadata': 'read', 'contents': 'read', 'pull_requests': 'read', 'issues': 'write'})})
        self.assertTrue(all(item.state in (scopes.OK, scopes.INFO, scopes.UNKNOWN) for item in got.values()))
        self.assertEqual(got[scopes.ISSUES].state, scopes.OK)
        self.assertEqual(got[scopes.USER_LOOKUP].state, scopes.UNKNOWN)


class LeastPrivilegeTest(unittest.TestCase):

    def test_gitlab_api_with_issues_off_says_read_api_would_do(self):
        warnings = scopes.least_privilege('gitlab', 'private_token', False, {'scopes': ['api', 'read_repository']})
        self.assertEqual(len(warnings), 1)
        self.assertIn('read_api', warnings[0])

    def test_gitlab_api_with_issues_on_is_the_right_scope(self):
        self.assertEqual(scopes.least_privilege('gitlab', 'private_token', True, {'scopes': ['api']}), [])

    def test_gitlab_scopes_the_connection_never_needs_are_named(self):
        warnings = scopes.least_privilege('gitlab', 'private_token', True,
                                          {'scopes': ['api', 'sudo', 'write_repository', 'read_user']})
        self.assertEqual(len(warnings), 1)
        self.assertIn('sudo', warnings[0])
        self.assertIn('write_repository', warnings[0])
        self.assertNotIn('read_user', warnings[0])

    def test_nothing_known_is_no_warning(self):
        for provider, kind in KINDS:
            for detected in (None, {}, {'scopes': None}, {'scopes': []}):
                self.assertEqual(scopes.least_privilege(provider, kind, True, detected), [])

    def test_a_token_with_exactly_what_it_needs_gets_none(self):
        for provider, kind in KINDS:
            for issues in (False, True):
                needed = list(scopes.checklist(provider, None, kind, issues).scopes)
                if provider == 'github' and kind != 'pat_classic':
                    needed = scopes.github_permission_scopes({'metadata': 'read', 'contents': 'read',
                                                              'pull_requests': 'read'}) + (
                        scopes.github_permission_scopes({'issues': 'write'}) if issues else [])
                with self.subTest(provider=provider, kind=kind, issues=issues):
                    self.assertEqual(scopes.least_privilege(provider, kind, issues, {'scopes': needed}), [])

    def test_github_classic_admin_delete_workflow_and_write_scopes(self):
        warnings = scopes.least_privilege('github', 'pat_classic', True,
                                          {'scopes': ['repo', 'admin:org', 'workflow', 'delete_repo', 'write:packages',
                                                      'read:user']})
        self.assertEqual(len(warnings), 1)
        for name in ('admin:org', 'workflow', 'delete_repo', 'write:packages'):
            self.assertIn(name, warnings[0])
        self.assertNotIn('read:user', warnings[0])

    def test_a_github_app_with_more_than_it_needs_is_named(self):
        granted = scopes.github_permission_scopes({'metadata': 'read', 'contents': 'write', 'pull_requests': 'read',
                                                   'administration': 'read'})
        warnings = scopes.least_privilege('github', 'github_app', False, {'scopes': granted})
        self.assertEqual(len(warnings), 1)
        self.assertIn('Contents: read and write', warnings[0])
        self.assertIn('Administration: read', warnings[0])

    def test_a_github_app_with_issues_write_while_issues_is_off_is_named_but_not_while_on(self):
        granted = scopes.github_permission_scopes({'metadata': 'read', 'contents': 'read', 'pull_requests': 'read',
                                                   'issues': 'write'})
        self.assertEqual(len(scopes.least_privilege('github', 'github_app', False, {'scopes': granted})), 1)
        self.assertEqual(scopes.least_privilege('github', 'github_app', True, {'scopes': granted}), [])

    def test_bitbucket_write_scopes_of_either_spelling(self):
        api = scopes.least_privilege('bitbucket', 'bitbucket_api_token', False,
                                     {'scopes': ['read:repository:bitbucket', 'write:repository:bitbucket']})
        access = scopes.least_privilege('bitbucket', 'bitbucket_access_token', False,
                                        {'scopes': ['repository', 'repository:write', 'pullrequest:admin']})
        self.assertIn('write:repository:bitbucket', api[0])
        self.assertIn('repository:write', access[0])
        self.assertIn('pullrequest:admin', access[0])

    def test_the_sentences_are_plain_text_not_lazy_strings(self):
        warning = scopes.least_privilege('gitlab', 'private_token', True, {'scopes': ['<b>sudo</b>', 'sudo']})[0]
        self.assertIs(type(warning), str)


class ExpiryTest(unittest.TestCase):
    NOW = datetime(2026, 10, 7, 12, 0, tzinfo=timezone.utc)

    def test_a_token_with_days_to_spare_gets_no_warning(self):
        self.assertIsNone(scopes.expiry_warning(self.NOW + timedelta(days=scopes.TOKEN_EXPIRY_WARN_DAYS + 1), self.NOW))
        self.assertIsNone(scopes.expiry_warning(None, self.NOW))

    def test_a_token_that_expires_soon_says_when(self):
        sentence = scopes.expiry_warning(self.NOW + timedelta(days=10, hours=3), self.NOW)
        self.assertIn('2026-10-17', sentence)
        self.assertIn('10 days', sentence)

    def test_the_boundary_is_the_constant(self):
        self.assertEqual(scopes.TOKEN_EXPIRY_WARN_DAYS, 14)
        self.assertIsNotNone(scopes.expiry_warning(self.NOW + timedelta(days=13, hours=23), self.NOW))
        self.assertIsNone(scopes.expiry_warning(self.NOW + timedelta(days=14), self.NOW))

    def test_an_expired_token_says_so(self):
        self.assertEqual(scopes.expiry_warning(self.NOW - timedelta(seconds=1), self.NOW), 'The token has expired.')

    def test_a_naive_time_is_utc(self):
        naive = datetime(2026, 10, 12, 12, 0)
        self.assertIn('2026-10-12', scopes.expiry_warning(naive, self.NOW))
        self.assertIsNotNone(scopes.expiry_warning(naive, self.NOW.replace(tzinfo=None)))


if __name__ == '__main__':
    unittest.main()
