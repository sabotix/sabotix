"""KC-NEST: role groups that are nested (`/Dashboard/admin`), matched and changed the way the sign-in reads them.

Round 1 (LOGIN-01b-F1 rehearsal, finding 1): on a realm whose only admin group is `/Dashboard/admin` the sign-in
(`utils/role_mapping`, last path segment) gave the admin role, while Add user and role changes failed with "group does
not exist", because `_get_group_id` matched only the top-level entries of Keycloak's search answer.

Round 2 (organizer, authorization): the lookup is case-insensitive on the last segment like the sign-in; a role change
removes before it adds, highest role first, adds the target group only after every removal worked, reads the groups
back and reports a change Keycloak did not confirm as a failure with a `role_change_unverified` audit row, the local
role kept.

Round 3 (organizer decision (b)): a role change removes the person only from the groups the dashboard itself resolves
for the role group names. A membership whose last segment is a role group's name but which is not such a group
(`/GitLab/admin`) is foreign: nothing at all is written to Keycloak, the error names the paths, the audit row too.

`NestedKeycloak` answers `GET /groups?search=<name>&exact=...` the way Keycloak 26.5 does (checked against a local
26.5.7 container, internal review evidence): the top-level groups whose subtree holds a match, `subGroups`
filled along the matching branches only; `exact=true` is a case-sensitive equality, `exact=false` a case-insensitive
substring. Memberships are kept by group id. The rest of the Admin API is `FakeKeycloak` from the KC-01 tests.
"""
import os
import re
import sys
import unittest
import uuid
from unittest.mock import MagicMock, patch
from urllib.parse import urlparse

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests.test_kc_01_user_provisioning import (ADMIN_PREFIX, FakeKeycloak, FakeResponse, FakeSettings,
                                                ProvisioningTestBase)


class NestedKeycloak(FakeKeycloak):
    """`FakeKeycloak` with a group tree: `paths` such as `/Dashboard/admin` (every ancestor is created too)."""

    def __init__(self, paths):
        super().__init__(groups=())
        self.nodes = {}                     # path -> id
        for path in paths:
            segments = path.strip('/').split('/')
            for depth in range(1, len(segments) + 1):
                self.nodes.setdefault('/' + '/'.join(segments[:depth]), str(uuid.uuid4()))
        self.path_by_id = {gid: path for path, gid in self.nodes.items()}
        self.searches = []

    def id_of(self, path):
        return self.nodes[path]

    def join(self, kc_id, *paths):
        self.members.setdefault(kc_id, set()).update(self.nodes[p] for p in paths)

    def member_paths(self, kc_id):
        return sorted(self.path_by_id[g] for g in self.members.get(kc_id, ()))

    def token_groups(self, kc_id):
        """The `groups` claim with full paths, as the group-membership mapper sends it."""
        return self.member_paths(kc_id)

    def deleted_paths(self, kc_id):
        """The groups a DELETE membership call named, in order."""
        prefix = f'{ADMIN_PREFIX}/users/{kc_id}/groups/'
        return [self.path_by_id[p[len(prefix):]] for m, p, _t in self.calls if m == 'DELETE' and p.startswith(prefix)]

    def search(self, name, exact):
        name = name or ''
        if exact:
            matched = [p for p in self.nodes if p.rsplit('/', 1)[-1] == name]
        else:
            matched = [p for p in self.nodes if name.lower() in p.rsplit('/', 1)[-1].lower()]
        tops, reps = [], {}
        for path in sorted(matched):
            segments = path.strip('/').split('/')
            parent = None
            for depth in range(1, len(segments) + 1):
                sub = '/' + '/'.join(segments[:depth])
                if sub not in reps:
                    reps[sub] = {'id': self.nodes[sub], 'name': segments[depth - 1], 'path': sub, 'subGroups': [],
                                 'subGroupCount': sum(1 for p in self.nodes if p.rsplit('/', 1)[0] == sub)}
                    if parent is None:
                        tops.append(reps[sub])
                    else:
                        parent['subGroups'].append(reps[sub])
                parent = reps[sub]
        return sorted(tops, key=lambda g: g['name'])

    def handle(self, method, url, params=None, **kw):
        path = urlparse(url).path
        if method == 'GET' and path == f'{ADMIN_PREFIX}/groups':
            self.calls.append((method, path, kw.get('timeout')))
            self.searches.append(dict(params or {}))
            return FakeResponse(200, self.search((params or {}).get('search'), (params or {}).get('exact') == 'true'))
        m = re.fullmatch(rf'{re.escape(ADMIN_PREFIX)}/users/([^/]+)/groups(?:/([^/]+))?', path)
        if m and m.group(1) in self.users:
            self.calls.append((method, path, kw.get('timeout')))
            for f_method, pattern in self.forbidden:
                if f_method == method and re.fullmatch(pattern, path):
                    return FakeResponse(403, {'error': 'unknown_error'})
            kc_id, gid = m.group(1), m.group(2)
            if gid is None and method == 'GET':
                return FakeResponse(200, [{'id': g, 'name': self.path_by_id[g].rsplit('/', 1)[-1],
                                           'path': self.path_by_id[g]}
                                          for g in sorted(self.members.get(kc_id, ()), key=self.path_by_id.get)])
            if gid in self.path_by_id and method == 'PUT':
                self.members.setdefault(kc_id, set()).add(gid)
                return FakeResponse(204)
            if gid in self.path_by_id and method == 'DELETE':
                self.members.setdefault(kc_id, set()).discard(gid)
                return FakeResponse(204)
            return FakeResponse(404)
        return super().handle(method, url, params=params, **kw)


class _Resolver(unittest.TestCase):

    def realm(self, *paths):
        from services.keycloak_service import KeycloakService
        self.kc = NestedKeycloak(paths)
        for p in self.kc.patches():
            p.start()
            self.addCleanup(p.stop)
        self.service = KeycloakService(FakeSettings())
        return self.service


class GroupLookupTest(_Resolver):

    def test_a_top_level_group_is_found_with_the_same_single_request_as_before(self):
        kc = self.realm('/admin', '/sec-admin', '/Dashboard/admin')
        self.assertEqual(kc._get_group_id('admin'), self.kc.id_of('/admin'))
        self.assertEqual(self.kc.searches, [{'search': 'admin', 'exact': 'true'}])

    def test_a_nested_group_is_found_by_its_name(self):
        kc = self.realm('/Dashboard/admin')
        self.assertEqual(kc._get_group_id('admin'), self.kc.id_of('/Dashboard/admin'))
        self.assertEqual(self.kc.searches, [{'search': 'admin', 'exact': 'true'},
                                            {'search': 'admin', 'exact': 'false'}])

    def test_a_deeply_nested_group_is_found(self):
        kc = self.realm('/Org/Apps/Dashboard/product-owner')
        self.assertEqual(kc._get_group_id('product-owner'), self.kc.id_of('/Org/Apps/Dashboard/product-owner'))

    def test_the_last_segment_is_compared_without_case_like_the_sign_in(self):
        for path, name in (('/Case/Manager', 'manager'), ('/Dashboard/ADMIN', 'admin'), ('/Sec-Admin', 'sec-admin')):
            with self.subTest(path=path):
                kc = self.realm(path)
                self.assertEqual(kc._get_group_id(name), self.kc.id_of(path))

    def test_a_substring_is_not_a_match(self):
        from services.keycloak_service import KeycloakGroupMissing
        kc = self.realm('/sysadmin', '/Team/admins', '/admin-team/members')
        with self.assertRaises(KeycloakGroupMissing):
            kc._get_group_id('admin')

    def test_a_nested_group_is_found_by_its_path(self):
        kc = self.realm('/Dashboard/admin', '/Other/admin')
        self.assertEqual(kc._get_group_id('/Dashboard/admin'), self.kc.id_of('/Dashboard/admin'))

    def test_a_top_level_group_is_found_by_its_path_too(self):
        kc = self.realm('/admin', '/Dashboard/admin')
        self.assertEqual(kc._get_group_id('/admin'), self.kc.id_of('/admin'))

    def test_a_path_keeps_its_parent_exact_and_its_last_segment_without_case(self):
        from services.keycloak_service import KeycloakGroupMissing
        kc = self.realm('/Dashboard/admin')
        self.assertEqual(kc._get_group_id('/Dashboard/ADMIN'), self.kc.id_of('/Dashboard/admin'))
        for value in ('/Other/admin', '/dashboard/admin', '/Dashboard/admin/', '/admin', '/'):
            with self.subTest(value=value), self.assertRaises(KeycloakGroupMissing):
                kc._get_group_id(value)

    def test_a_top_level_group_wins_over_a_nested_one_of_the_same_name(self):
        kc = self.realm('/X/product-owner', '/product-owner', '/Y/product-owner')
        self.assertEqual(kc._get_group_id('product-owner'), self.kc.id_of('/product-owner'))

    def test_a_top_level_group_of_another_case_wins_over_a_nested_one(self):
        kc = self.realm('/Admin', '/Dashboard/admin')
        self.assertEqual(kc._get_group_id('admin'), self.kc.id_of('/Admin'))

    def test_the_exact_case_wins_among_top_level_groups(self):
        kc = self.realm('/Manager', '/manager')
        self.assertEqual(kc._get_group_id('manager'), self.kc.id_of('/manager'))

    def test_top_level_groups_that_differ_only_by_case_are_refused(self):
        from services.keycloak_service import KeycloakGroupAmbiguous
        kc = self.realm('/Manager', '/MANAGER')
        with self.assertRaises(KeycloakGroupAmbiguous) as caught:
            kc._get_group_id('manager')
        self.assertEqual(caught.exception.paths, ['/MANAGER', '/Manager'])

    def test_two_nested_groups_of_the_same_name_are_refused(self):
        from services.keycloak_service import KeycloakGroupAmbiguous
        kc = self.realm('/B/sec-admin', '/A/Sec-Admin')
        with self.assertRaises(KeycloakGroupAmbiguous) as caught:
            kc._get_group_id('sec-admin')
        self.assertEqual(caught.exception.group_name, 'sec-admin')
        self.assertEqual(caught.exception.paths, ['/A/Sec-Admin', '/B/sec-admin'])
        self.assertNotIn('sec-admin', kc._group_cache, 'an ambiguous answer is not cached')

    def test_the_message_names_at_most_three_paths(self):
        from services.keycloak_service import KeycloakGroupAmbiguous
        self.assertEqual(KeycloakGroupAmbiguous('admin', ['/B/admin', '/A/admin']).shown_paths(), '/A/admin, /B/admin')
        many = KeycloakGroupAmbiguous('admin', [f'/P{i}/admin' for i in range(5)])
        self.assertEqual(many.shown_paths(), '/P0/admin, /P1/admin, /P2/admin, …')

    def test_a_missing_group_raises_as_before(self):
        from services.keycloak_service import KeycloakGroupMissing
        kc = self.realm('/Dashboard/sec-admin', '/manager-tools')
        with self.assertRaises(KeycloakGroupMissing) as caught:
            kc._get_group_id('admin')
        self.assertEqual(caught.exception.group_name, 'admin')
        self.assertEqual(str(caught.exception), "Keycloak group 'admin' not found in realm. "
                                                "Please create it in the Keycloak admin console.")

    def test_a_resolved_nested_group_is_cached(self):
        kc = self.realm('/Dashboard/admin')
        kc._get_group_id('admin')
        kc._get_group_id('admin')
        self.assertEqual(len(self.kc.searches), 2)

    def test_the_lookup_agrees_with_the_sign_in_role_mapping(self):
        """For every role group, in any case: the group the lookup finds is the one the sign-in maps to that role."""
        from utils.role_mapping import role_from_groups
        for role, group in (('admin', 'admin'), ('sec_admin', 'sec-admin'), ('po', 'product-owner'),
                            ('manager', 'manager')):
            for leaf in (group, group.upper()):
                with self.subTest(role=role, leaf=leaf):
                    kc = self.realm(f'/Dashboard/{leaf}')
                    self.assertEqual(kc._get_group_id(group), self.kc.id_of(f'/Dashboard/{leaf}'))
                    self.assertEqual(role_from_groups([f'/Dashboard/{leaf}'], 'manager'), role)


class _NestedApp(ProvisioningTestBase):
    """The app and its database (for audit rows and the routes), with a `NestedKeycloak` realm."""

    def use_realm(self, *paths):
        from services.keycloak_service import KeycloakService
        # The base class's patches stay started underneath; these newer ones answer while the test runs.
        self.kc = NestedKeycloak(paths)
        for uid in ('kc01-admin', 'kc01-secadmin', 'kc01-user'):
            self.kc.add_user(f'{uid}@example.com')
            self.kc.members[self.kc_id(f'{uid}@example.com')] = set()
        for p in self.kc.patches():
            p.start()
            self.addCleanup(p.stop)
        self.service = KeycloakService(FakeSettings())
        self.app.config['KEYCLOAK_SERVICE'] = self.service
        return self.service

    def kc_id(self, email):
        return next(i for i, u in self.kc.users.items() if u['email'] == email)

    def person(self, *paths):
        kc_id = self.kc.add_user(f'person-{uuid.uuid4().hex[:6]}@example.com')
        self.kc.members[kc_id] = set()
        self.kc.join(kc_id, *paths)
        return kc_id

    def set_role(self, kc_id, role):
        with self.app.test_request_context():
            return self.service.set_user_role(kc_id, role, actor=None)

    def unverified_rows(self):
        return [row for row in self.audit_rows() if row[0] == 'role_change_unverified']


ROLE_REALM = ('/admin', '/sec-admin', '/security-admin', '/product-owner', '/manager', '/Staff',
              '/Dashboard/admin', '/Dashboard/product-owner', '/X/sec-admin', '/HR/Manager', '/GitLab/admin')


def writes(kc):
    """Every call that would change Keycloak (the token POST is outside the admin API)."""
    return [(m, p) for m, p, _t in kc.admin_calls() if m != 'GET']


class RoleChangeTest(_NestedApp):

    def setUp(self):
        super().setUp()
        self.use_realm(*ROLE_REALM)

    def test_a_foreign_nested_admin_refuses_the_demotion_before_any_write(self):
        """The case that made (b): a top-level admin exists and the person is only in /Dashboard/admin."""
        kc_id = self.person('/Dashboard/admin')
        with self.assertLogs('utils.errors', level='ERROR'):
            ok, message = self.set_role(kc_id, 'po')
        self.assertFalse(ok)
        self.assertEqual(writes(self.kc), [], 'nothing is written to Keycloak')
        self.assertIn('/Dashboard/admin', message)
        self.assertIn('does not manage', message)
        self.assertIn('Nothing was changed in Keycloak', message)
        self.assertRegex(message, r'reference [0-9a-f]{12}')
        self.assertEqual(self.kc.member_paths(kc_id), ['/Dashboard/admin'])
        rows = self.unverified_rows()
        self.assertEqual(len(rows), 1)
        self.assertIn('refused before any Keycloak change', rows[0][2])
        self.assertIn('/Dashboard/admin', rows[0][2])

    def test_a_foreign_membership_beside_own_ones_refuses_everything(self):
        kc_id = self.person('/admin', '/GitLab/admin', '/HR/Manager', '/Staff')
        with self.assertLogs('utils.errors', level='ERROR'):
            ok, message = self.set_role(kc_id, 'po')
        self.assertFalse(ok)
        self.assertEqual(writes(self.kc), [])
        self.assertIn('/GitLab/admin, /HR/Manager', message)
        self.assertNotIn('/Staff', message)
        self.assertEqual(self.kc.member_paths(kc_id), ['/GitLab/admin', '/HR/Manager', '/Staff', '/admin'])

    def test_a_promotion_is_refused_too_when_a_foreign_membership_would_stay(self):
        kc_id = self.person('/product-owner', '/X/sec-admin')
        with self.assertLogs('utils.errors', level='ERROR'):
            ok, message = self.set_role(kc_id, 'admin')
        self.assertFalse(ok)
        self.assertEqual(writes(self.kc), [])
        self.assertIn('/X/sec-admin', message)

    def test_the_list_names_five_paths_and_how_many_more_the_audit_all(self):
        parents = [f'/P{i}/admin' for i in range(7)]
        self.use_realm('/admin', '/product-owner', *parents)
        kc_id = self.person(*parents)
        with self.assertLogs('utils.errors', level='ERROR'):
            ok, message = self.set_role(kc_id, 'po')
        self.assertIn('/P0/admin, /P1/admin, /P2/admin, /P3/admin, /P4/admin and 2 more', message)
        self.assertNotIn('/P5/admin', message)
        detail = self.unverified_rows()[0][2]
        self.assertTrue(all(p in detail for p in parents))

    def test_demotion_from_the_dashboards_own_group(self):
        kc_id = self.person('/admin', '/Staff')
        ok, message = self.set_role(kc_id, 'po')
        self.assertTrue(ok, message)
        self.assertEqual(self.kc.member_paths(kc_id), ['/Staff', '/product-owner'])
        self.assertEqual(self.kc.deleted_paths(kc_id), ['/admin'])

    def test_promotion_ends_in_the_target_group_only(self):
        kc_id = self.person('/product-owner')
        ok, message = self.set_role(kc_id, 'admin')
        self.assertTrue(ok, message)
        self.assertEqual(self.kc.member_paths(kc_id), ['/admin'])

    def test_several_own_role_groups_go_highest_role_first_and_other_groups_stay(self):
        kc_id = self.person('/product-owner', '/manager', '/sec-admin', '/admin', '/security-admin', '/Staff')
        ok, message = self.set_role(kc_id, 'po')
        self.assertTrue(ok, message)
        self.assertEqual(self.kc.member_paths(kc_id), ['/Staff', '/product-owner'])
        deleted = self.kc.deleted_paths(kc_id)
        self.assertEqual(deleted[0], '/admin')
        self.assertEqual(set(deleted[1:3]), {'/sec-admin', '/security-admin'})
        self.assertEqual(deleted[3:], ['/manager'])

    def test_the_target_membership_is_kept_not_removed_and_added_again(self):
        kc_id = self.person('/product-owner', '/admin')
        ok, message = self.set_role(kc_id, 'po')
        self.assertTrue(ok, message)
        self.assertEqual(self.kc.deleted_paths(kc_id), ['/admin'])
        self.assertEqual([c for c in writes(self.kc) if c[0] == 'PUT'], [])

    def test_to_user_leaves_no_role_group(self):
        kc_id = self.person('/admin', '/sec-admin', '/Staff')
        ok, message = self.set_role(kc_id, 'user')
        self.assertTrue(ok, message)
        self.assertEqual(self.kc.member_paths(kc_id), ['/Staff'])

    def test_a_removal_keycloak_refuses_is_reported_and_the_add_is_skipped(self):
        kc_id = self.person('/admin', '/sec-admin')
        self.kc.forbidden.add(('DELETE', rf'{ADMIN_PREFIX}/users/{kc_id}/groups/{self.kc.id_of("/admin")}'))
        with self.assertLogs('utils.errors', level='ERROR'):
            ok, message = self.set_role(kc_id, 'po')
        self.assertFalse(ok)
        self.assertIn('"Admin"', message)
        self.assertIn('"PO"', message)
        self.assertIn('The role here was not changed', message)
        self.assertEqual(self.kc.member_paths(kc_id), ['/admin'], 'sec-admin removed, po never added')
        self.assertEqual([c for c in writes(self.kc) if c[0] == 'PUT'], [])
        rows = self.unverified_rows()
        self.assertEqual(len(rows), 1)
        self.assertIn("give 'admin'", rows[0][2])

    def test_a_failed_add_on_demotion_leaves_less_privilege_not_more(self):
        kc_id = self.person('/admin')
        self.kc.forbidden.add(('PUT', rf'{ADMIN_PREFIX}/users/{kc_id}/groups/[^/]+'))
        with self.assertLogs('utils.errors', level='ERROR'):
            ok, message = self.set_role(kc_id, 'po')
        self.assertFalse(ok)
        self.assertEqual(self.kc.member_paths(kc_id), [], 'admin was removed before the add failed')
        self.assertIn("give 'user'", self.unverified_rows()[0][2])

    def test_groups_that_cannot_be_read_back_are_not_a_success(self):
        kc_id = self.person('/admin')
        real = self.service.get_user_groups
        with patch.object(self.service, 'get_user_groups',
                          side_effect=[real(kc_id), RuntimeError('read-back failed')]), \
                self.assertLogs('utils.errors', level='ERROR'):
            ok, message = self.set_role(kc_id, 'po')
        self.assertFalse(ok)
        self.assertIn('the group change was not applied', message)
        self.assertIn('could not be read back', self.unverified_rows()[0][2])

    def test_a_missing_target_changes_nothing(self):
        self.use_realm('/sec-admin')
        kc_id = self.person('/sec-admin')
        with self.assertLogs('utils.errors', level='ERROR'):
            ok, message = self.set_role(kc_id, 'admin')
        self.assertFalse(ok)
        self.assertIn('the Keycloak group "admin" does not exist. An admin must create it as a top-level group', message)
        self.assertEqual(writes(self.kc), [])

    def test_an_ambiguous_target_changes_nothing(self):
        self.use_realm('/A/admin', '/B/admin', '/product-owner')
        kc_id = self.person('/product-owner')
        with self.assertLogs('utils.errors', level='ERROR'):
            ok, message = self.set_role(kc_id, 'admin')
        self.assertFalse(ok)
        self.assertIn('/A/admin, /B/admin', message)
        self.assertEqual(writes(self.kc), [])


class OwnNestedGroupsTest(_NestedApp):
    """A nested group the dashboard resolves itself (no top-level one of the name) is its own, not foreign."""

    def test_a_nested_only_realm_demotes_and_promotes(self):
        self.use_realm('/Dashboard/admin', '/Dashboard/product-owner', '/Dashboard/sec-admin')
        kc_id = self.person('/Dashboard/admin')
        ok, message = self.set_role(kc_id, 'po')
        self.assertTrue(ok, message)
        self.assertEqual(self.kc.member_paths(kc_id), ['/Dashboard/product-owner'])
        ok, message = self.set_role(kc_id, 'sec_admin')
        self.assertTrue(ok, message)
        self.assertEqual(self.kc.member_paths(kc_id), ['/Dashboard/sec-admin'])

    def test_case_insensitive_own_group(self):
        self.use_realm('/Dashboard/Admin', '/product-owner')
        kc_id = self.person('/Dashboard/Admin')
        ok, message = self.set_role(kc_id, 'po')
        self.assertTrue(ok, message)
        self.assertEqual(self.kc.member_paths(kc_id), ['/product-owner'])

    def test_a_role_name_the_dashboard_cannot_resolve_makes_its_memberships_foreign(self):
        self.use_realm('/A/sec-admin', '/B/sec-admin', '/admin', '/product-owner')
        kc_id = self.person('/A/sec-admin')
        with self.assertLogs('utils.errors', level='ERROR'):
            ok, message = self.set_role(kc_id, 'po')
        self.assertFalse(ok)
        self.assertIn('/A/sec-admin', message)
        self.assertEqual(writes(self.kc), [])


class RoleChangeRouteTest(_NestedApp):
    """The Users page: a refused or unconfirmed change keeps the local role, flashes the reason and the sync note,
    and writes its audit row with the admin as actor."""

    SYNC_NOTE = 'The Keycloak sync every 15 minutes sets the roles here from the Keycloak groups.'

    def setUp(self):
        super().setUp()
        self.use_realm(*ROLE_REALM)
        from models import User
        with self.app.app_context():
            User.query.get('kc01-user').role = 'admin'
            self.db.session.commit()
            self.db.session.remove()

    def test_a_foreign_membership_keeps_the_local_role_writes_nothing_and_is_audited(self):
        kc_id = self.kc_id('kc01-user@example.com')
        self.kc.join(kc_id, '/admin', '/GitLab/admin')
        with self.assertLogs('utils.errors', level='ERROR'):
            self.client.post('/config/users/kc01-user/role', data={'role': 'po'})
        flashes = self.flashes()
        self.assertIn('Keycloak sync failed', flashes)
        self.assertIn('/GitLab/admin', flashes)
        self.assertIn(self.SYNC_NOTE, flashes)
        self.assertEqual(writes(self.kc), [])
        self.assertEqual(self.local_user(id='kc01-user')['role'], 'admin')
        rows = self.audit_rows()
        self.assertEqual([r[0] for r in rows], ['role_change_unverified'])
        self.assertEqual(rows[0][1], 'kc01-user@example.com')
        self.assertIn('/GitLab/admin', rows[0][2])
        from models.dashboard import AuditLog
        with self.app.app_context():
            self.assertEqual(AuditLog.query.filter_by(action='role_change_unverified').one().user_id, 'kc01-admin')
            self.db.session.remove()

    def test_an_unconfirmed_change_keeps_the_local_role_and_is_audited(self):
        kc_id = self.kc_id('kc01-user@example.com')
        self.kc.join(kc_id, '/admin')
        self.kc.forbidden.add(('DELETE', rf'{ADMIN_PREFIX}/users/{kc_id}/groups/[^/]+'))
        with self.assertLogs('utils.errors', level='ERROR'):
            self.client.post('/config/users/kc01-user/role', data={'role': 'po'})
        flashes = self.flashes()
        self.assertIn('The role here was not changed', flashes)
        self.assertIn(self.SYNC_NOTE, flashes)
        self.assertEqual(self.local_user(id='kc01-user')['role'], 'admin')
        self.assertEqual([r[0] for r in self.audit_rows()], ['role_change_unverified'])

    def test_a_confirmed_change_is_the_ordinary_role_change_with_the_note(self):
        kc_id = self.kc_id('kc01-user@example.com')
        self.kc.join(kc_id, '/admin')
        self.client.post('/config/users/kc01-user/role', data={'role': 'po'})
        flashes = self.flashes()
        self.assertIn('Updated role for', flashes)
        self.assertIn(self.SYNC_NOTE, flashes)
        self.assertEqual(self.local_user(id='kc01-user')['role'], 'po')
        self.assertEqual([r[0] for r in self.audit_rows()], ['role_change'])
        self.assertEqual(self.kc.member_paths(kc_id), ['/product-owner'])

    def test_deactivating_does_not_go_to_keycloak_and_has_no_note(self):
        self.client.post('/config/users/kc01-user/role', data={'role': 'deactivated'})
        self.assertNotIn(self.SYNC_NOTE, self.flashes())
        self.assertEqual(writes(self.kc), [])


class MissingRoleGroupsNestedTest(_Resolver):

    def test_nested_groups_are_not_missing_and_an_ambiguous_one_is_not_either(self):
        kc = self.realm('/Dashboard/admin', '/A/sec-admin', '/B/sec-admin')
        with patch('services.keycloak_service.configured_manager_group', return_value='manager'), \
                self.assertLogs('services.keycloak_service', level='WARNING') as logs:
            self.assertEqual(kc.missing_role_groups(), ['manager', 'product-owner'])
        self.assertTrue(any("'sec-admin' is ambiguous" in line for line in logs.output))


class CreateUserOnNestedRealmTest(_NestedApp):
    """Add user end to end on a nested realm: the group is assigned and the first sign-in keeps the role."""

    def first_login(self, email, groups):
        oauth = MagicMock()
        kc_id = self.local_user(email=email)['id']
        oauth.keycloak.authorize_access_token.return_value = {
            'id_token': 'fake-id-token',
            'userinfo': {'sub': kc_id, 'preferred_username': email, 'email': email, 'groups': groups},
        }
        with patch('routes.auth.oauth', oauth):
            resp = self.app.test_client().get('/auth/callback')
        self.assertEqual(resp.status_code, 302)
        return self.local_user(email=email)

    def test_add_user_puts_the_person_in_the_nested_group_and_the_role_survives_sign_in(self):
        self.use_realm('/Dashboard/admin', '/Dashboard/sec-admin', '/Dashboard/product-owner')
        resp = self.create(email='nested.admin@example.com', role='admin')
        self.assertEqual(resp.status_code, 200)
        kc_id = self.local_user(email='nested.admin@example.com')['id']
        self.assertEqual(self.kc.token_groups(kc_id), ['/Dashboard/admin'])
        self.assertEqual(self.first_login('nested.admin@example.com', self.kc.token_groups(kc_id))['role'], 'admin')

    def test_onboarding_an_account_in_a_foreign_admin_group_creates_and_changes_nothing(self):
        self.use_realm('/admin', '/product-owner', '/Other/admin')
        kc_id = self.person('/Other/admin')
        email = self.kc.users[kc_id]['email']
        self.create(email=email, role='po')
        flashes = self.flashes()
        self.assertIn('/Other/admin', flashes)
        self.assertIn('Nothing was created or changed', flashes)
        self.assertIsNone(self.local_user(email=email))
        self.assertEqual(self.kc.member_paths(kc_id), ['/Other/admin'])
        self.assertEqual([w for w in writes(self.kc) if w[0] != 'POST'], [], 'no group write; the POST got 409')
        rows = self.audit_rows()
        self.assertEqual([r[0] for r in rows], ['role_change_unverified'])
        self.assertIn('/Other/admin', rows[0][2])

    def test_onboarding_an_account_in_the_dashboards_own_group_moves_it(self):
        self.use_realm('/admin', '/product-owner')
        kc_id = self.person('/admin')
        email = self.kc.users[kc_id]['email']
        self.create(email=email, role='po')
        self.assertEqual(self.local_user(email=email)['role'], 'po')
        self.assertEqual(self.kc.member_paths(kc_id), ['/product-owner'])

    def test_the_route_passes_the_admin_as_actor(self):
        self.use_realm('/admin', '/product-owner')
        with patch.object(self.service, 'create_user', wraps=self.service.create_user) as create:
            self.create(email='actor.check@example.com', role='po')
        self.assertEqual(create.call_args.kwargs['actor'].user_id, 'kc01-admin')
        self.assertEqual(self.local_user(email='actor.check@example.com')['role'], 'po')

    def test_a_new_account_whose_groups_give_another_role_is_deleted_again(self):
        self.use_realm('/admin', '/product-owner')
        from services.keycloak_service import KeycloakRoleNotApplied
        with patch.object(self.service, '_verify_role',
                          side_effect=KeycloakRoleNotApplied('po', 'admin', ['/admin'])):
            self.create(email='default.group@example.com', role='po')
        flashes = self.flashes()
        self.assertIn('Keycloak did not give the account the role "PO"', flashes)
        self.assertIn('Nothing was created here', flashes)
        self.assertIsNone(self.local_user(email='default.group@example.com'))
        self.assertEqual([u for u in self.kc.users.values() if u['email'] == 'default.group@example.com'], [])
        self.assertEqual([r[0] for r in self.audit_rows()], ['role_change_unverified'])

    def test_an_ambiguous_group_creates_nothing(self):
        self.use_realm('/A/product-owner', '/B/product-owner')
        self.create(role='po')
        flashes = self.flashes()
        self.assertIn('product-owner', flashes)
        self.assertIn('/A/product-owner, /B/product-owner', flashes)
        self.assertIn('Nothing was created', flashes)
        self.assertEqual(self.kc.admin_calls('POST'), [])
        self.assertIsNone(self.local_user(email='new.person@example.com'))


if __name__ == '__main__':
    unittest.main()
