"""SEC-14: who may point an Environment at a repository (`NativeEnvironment.source_code_management_uri`).

The address decides which repository a connection's credential is used on: the issue-target bridge, the manual-scan
clone and AI review's file reads all trust it. User decision (2026-10-04, option a):

- An address on a host with a connection (a saved connection, the legacy virtual GitLab host, GitHub's hosts) is set,
  changed or cleared only by the Project's owner, an admin or a sec_admin. A maintainer still edits everything else,
  and may set an address on a host without a connection.
- A CI upload (v2 and v3) fills an empty address. It never changes an existing, different one: it records the address
  it sent as the Environment's proposal, which an owner, admin or sec_admin accepts or dismisses on the project page.
  The latest proposal replaces an earlier one; the upload itself succeeds as before.
- No reader of the address reads a proposal.
- Migration 207 adds the three proposal columns; it runs twice, and a run that finds them takes no lock.
"""
import io
import json
import os
import re
import sys
import threading
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests import pg_support  # noqa: E402
from tests.intg02c_support import GITLAB_URL, PROJECT  # noqa: E402
from tests.intg05_support import BindingCase  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parent.parent
CONNECTED = GITLAB_URL                                # BindingCase's saved connection (and legacy GITLAB_URL) host
OTHER_TEAM = f'{CONNECTED}/other-team/private-repo'   # another team's repository on the same GitLab
UNCONNECTED = 'https://scm.unconnected.example'       # a host no connection has
TOKEN = 'sec14-api-key'
SHOWN = {'proposed_scm_uri': OTHER_TEAM}               # what the page's Accept and Dismiss forms post


def _environment(db, environment_id):
    from models.native import NativeEnvironment
    db.session.expire_all()
    return db.session.get(NativeEnvironment, environment_id)


class _PageCase(BindingCase):
    """BindingCase: a Project whose environment points at `grp/app` on gitlab.example.com (a saved connection), and
    people with each access level."""

    def post_env(self, user, **fields):
        from models.native import NativeEnvironment
        env = _environment(self.db, self.environment_id)
        data = {'action': 'edit', 'id': env.id, 'name': env.name, 'type': env.type or 'ci_cd',
                'status': env.status or 'active', 'description': env.description or '',
                'source_code_management_uri': env.source_code_management_uri or '', 'ai_review_enabled': ''}
        data.update(fields)
        client = self.client_for(user)
        response = client.post(f'/config/products/{self.project_id}/environments', data=data)
        return response, self.flashes(client)

    def set_address(self, uri):
        env = _environment(self.db, self.environment_id)
        env.source_code_management_uri = uri
        self.db.session.commit()

    def address(self):
        return _environment(self.db, self.environment_id).source_code_management_uri

    def audit_actions(self, prefix='environment_scm'):
        from models import AuditLog
        self.db.session.expire_all()
        return [row.action for row in self.db.session.query(AuditLog)
                .filter(AuditLog.action.like(f'{prefix}%')).order_by(AuditLog.id).all()]


class EnvironmentsPageMatrixTest(_PageCase):

    def test_a_maintainer_cannot_move_a_connection_address(self):
        response, flashes = self.post_env(self.people['maintainer'], source_code_management_uri=OTHER_TEAM,
                                          description='changed too')
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.address(), f'{CONNECTED}/{PROJECT}')
        self.assertIsNone(_environment(self.db, self.environment_id).description or None)   # nothing was saved
        self.assertTrue(any(category == 'danger' and 'owner' in text for category, text in flashes), flashes)
        self.assertEqual(self.audit_actions(), ['environment_scm_change_refused'])

    def test_a_maintainer_cannot_clear_a_connection_address(self):
        self.post_env(self.people['maintainer'], source_code_management_uri='')
        self.assertEqual(self.address(), f'{CONNECTED}/{PROJECT}')

    def test_a_maintainer_cannot_move_an_address_onto_a_connection_host(self):
        self.set_address(f'{UNCONNECTED}/team/app')
        self.post_env(self.people['maintainer'], source_code_management_uri=OTHER_TEAM)
        self.assertEqual(self.address(), f'{UNCONNECTED}/team/app')

    def test_a_maintainer_still_edits_everything_else(self):
        # The same address, spelled with `.git` and an upper-case host, is the same address.
        response, flashes = self.post_env(self.people['maintainer'], description='notes',
                                          source_code_management_uri=f'https://GITLAB.example.com/{PROJECT}.git')
        self.assertEqual(response.status_code, 302)
        env = _environment(self.db, self.environment_id)
        self.assertEqual((env.description, env.source_code_management_uri), ('notes', f'{CONNECTED}/{PROJECT}'))
        self.assertTrue(any(category == 'success' for category, _text in flashes), flashes)

    def test_a_maintainer_may_set_an_address_on_a_host_without_a_connection(self):
        self.set_address(None)
        self.post_env(self.people['maintainer'], source_code_management_uri=f'{UNCONNECTED}/team/app')
        self.assertEqual(self.address(), f'{UNCONNECTED}/team/app')
        self.post_env(self.people['maintainer'], source_code_management_uri=f'{UNCONNECTED}/team/other')
        self.assertEqual(self.address(), f'{UNCONNECTED}/team/other')
        self.assertEqual(self.audit_actions(), [])

    def test_a_github_address_counts_as_a_connection_host(self):
        # github.com is the legacy virtual GitHub host: owner-level even before a GitHub connection is saved.
        self.set_address(None)
        self.post_env(self.people['maintainer'], source_code_management_uri='https://github.com/other/private')
        self.assertIsNone(self.address())

    def test_owner_admin_and_sec_admin_may_move_it(self):
        for who in ('owner', 'admin', 'sec_admin'):
            target = f'{CONNECTED}/{who}/repo'
            response, flashes = self.post_env(self.people[who], source_code_management_uri=target)
            self.assertEqual(response.status_code, 302)
            self.assertEqual(self.address(), target, (who, flashes))
        self.assertEqual(self.audit_actions(), [])

    def test_a_maintainer_cannot_create_an_environment_on_a_connection_host(self):
        from models.native import NativeEnvironment
        client = self.client_for(self.people['maintainer'])
        url = f'/config/products/{self.project_id}/environments'
        client.post(url, data={'action': 'create', 'name': 'stolen', 'source_code_management_uri': OTHER_TEAM})
        client.post(url, data={'action': 'create', 'name': 'own', 'source_code_management_uri':
                               f'{UNCONNECTED}/team/app'})
        self.db.session.expire_all()
        names = {e.name: e.source_code_management_uri for e in
                 self.db.session.query(NativeEnvironment).filter_by(product_id=self.project_id)}
        self.assertNotIn('stolen', names)
        self.assertEqual(names['own'], f'{UNCONNECTED}/team/app')
        self.assertEqual(self.audit_actions(), ['environment_scm_change_refused'])

    def test_an_owner_change_to_the_proposed_address_clears_the_proposal(self):
        env = _environment(self.db, self.environment_id)
        env.proposed_scm_uri = OTHER_TEAM
        self.db.session.commit()
        self.post_env(self.people['owner'], source_code_management_uri=OTHER_TEAM)
        env = _environment(self.db, self.environment_id)
        self.assertEqual((env.source_code_management_uri, env.proposed_scm_uri), (OTHER_TEAM, None))

    def test_the_page_shows_a_maintainer_why_the_field_is_read_only(self):
        page = self.client_for(self.people['maintainer']).get(
            f'/config/products/{self.project_id}/environments').get_data(as_text=True)
        self.assertIn('data-scm-locked="1"', page)
        self.assertIn(f'{CONNECTED}/{PROJECT}', page)             # the value stays visible
        self.assertIn('id="edit_env_scm_locked_hint"', page)
        owner_page = self.client_for(self.people['owner']).get(
            f'/config/products/{self.project_id}/environments').get_data(as_text=True)
        self.assertNotIn('data-scm-locked="1"', owner_page)


class _ApiCase(unittest.TestCase):
    """A plain app with the shared API key; no connections (a CI upload's rule does not depend on them)."""

    def setUp(self):
        pg_support.reset_schema()
        os.environ['API_KEY'] = TOKEN
        self.addCleanup(os.environ.pop, 'API_KEY', None)
        from app import create_app
        self.app = create_app()
        self.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import db
        from models.native import NativeProduct
        self.db = db
        db.session.add(NativeProduct(name='contoso'))
        db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    @staticmethod
    def trivy():
        return json.dumps({'SchemaVersion': 2, 'ArtifactName': 'app:1.0', 'ArtifactType': 'container_image',
                           'Results': []}).encode()

    def environment_named(self, name):
        from models.native import NativeEnvironment
        self.db.session.expire_all()
        return self.db.session.query(NativeEnvironment).filter_by(name=name).one()

    def proposal_audits(self):
        from models import AuditLog
        self.db.session.expire_all()
        return [row.action for row in self.db.session.query(AuditLog)
                .filter(AuditLog.action == 'environment_scm_proposed').all()]


class CiV2Test(_ApiCase):

    def upload(self, uri, url='/api/v2/reimport-scan/'):
        data = {'product_name': 'contoso-engine', 'engagement_name': 'Tag Release', 'environment': 'dev',
                'scan_type': 'Trivy Scan', 'test_title': 'Trivy', 'service': 'engine', 'close_old_findings': 'false',
                'file': (io.BytesIO(self.trivy()), 'scan.json')}
        if uri is not None:
            data['source_code_management_uri'] = uri
        response = self.client.post(url, data=data, content_type='multipart/form-data',
                                    headers={'Authorization': f'Token {TOKEN}'})
        self.assertIn(response.status_code, (200, 201), response.get_json())
        return response.get_json()

    def test_fill_same_and_different(self):
        self.upload('https://gitlab.example.com/contoso/engine', url='/api/v2/import-scan/')
        env = self.environment_named('Tag Release')
        self.assertEqual((env.source_code_management_uri, env.proposed_scm_uri),
                         ('https://gitlab.example.com/contoso/engine', None))

        # The same address after the readers' normalisation: nothing.
        body = self.upload('https://GitLab.Example.com/contoso/engine.git')
        env = self.environment_named('Tag Release')
        self.assertEqual((env.source_code_management_uri, env.proposed_scm_uri),
                         ('https://gitlab.example.com/contoso/engine', None))
        self.assertFalse(any('proposal' in w for w in body.get('warnings', [])))

        # A different address: the stored one stays; the sent one is the proposal, with when and from where.
        body = self.upload('https://gitlab.example.com/other-team/private-repo')
        env = self.environment_named('Tag Release')
        self.assertEqual(env.source_code_management_uri, 'https://gitlab.example.com/contoso/engine')
        self.assertEqual(env.proposed_scm_uri, 'https://gitlab.example.com/other-team/private-repo')
        self.assertIsNotNone(env.proposed_scm_uri_at)
        self.assertIn('API key', env.proposed_scm_uri_source)
        self.assertTrue(any('proposal' in w for w in body['warnings']), body['warnings'])

        # Only the latest proposal is kept.
        first_at = env.proposed_scm_uri_at
        self.upload('https://gitlab.example.com/third/repo')
        env = self.environment_named('Tag Release')
        self.assertEqual((env.source_code_management_uri, env.proposed_scm_uri),
                         ('https://gitlab.example.com/contoso/engine', 'https://gitlab.example.com/third/repo'))
        self.assertGreaterEqual(env.proposed_scm_uri_at, first_at)
        self.assertEqual(self.proposal_audits(), ['environment_scm_proposed', 'environment_scm_proposed'])

    def test_an_upload_without_an_address_changes_nothing(self):
        self.upload('https://gitlab.example.com/contoso/engine')
        self.upload(None)
        env = self.environment_named('Tag Release')
        self.assertEqual((env.source_code_management_uri, env.proposed_scm_uri),
                         ('https://gitlab.example.com/contoso/engine', None))

    def test_an_empty_address_is_filled_on_an_existing_environment(self):
        self.upload(None)
        self.upload('https://gitlab.example.com/contoso/engine')
        env = self.environment_named('Tag Release')
        self.assertEqual((env.source_code_management_uri, env.proposed_scm_uri),
                         ('https://gitlab.example.com/contoso/engine', None))


class CiV3Test(_ApiCase):

    def upload(self, uri):
        data = {'product_name': 'contoso', 'project_name': 'contoso-engine', 'environment': 'Tag Release',
                'scan_type': 'Trivy Scan', 'test_title': 'Trivy', 'service': 'engine', 'close_old_findings': 'false',
                'file': (io.BytesIO(self.trivy()), 'scan.json')}
        if uri is not None:
            data['repository_url'] = uri
        response = self.client.post('/api/v3/import-scan/', data=data, content_type='multipart/form-data',
                                    headers={'Authorization': f'Token {TOKEN}'})
        self.assertIn(response.status_code, (200, 201), response.get_json())
        return response.get_json()

    def test_fill_same_and_different(self):
        self.upload(None)
        self.upload('https://gitlab.example.com/contoso/engine')                 # an empty address is filled
        env = self.environment_named('Tag Release')
        self.assertEqual((env.source_code_management_uri, env.proposed_scm_uri),
                         ('https://gitlab.example.com/contoso/engine', None))
        self.upload('https://gitlab.example.com/contoso/engine/')                # the same: nothing
        self.assertIsNone(self.environment_named('Tag Release').proposed_scm_uri)
        body = self.upload('https://gitlab.example.com/other-team/private-repo')
        env = self.environment_named('Tag Release')
        self.assertEqual(env.source_code_management_uri, 'https://gitlab.example.com/contoso/engine')
        self.assertEqual(env.proposed_scm_uri, 'https://gitlab.example.com/other-team/private-repo')
        self.assertIsNotNone(env.proposed_scm_uri_at)
        self.assertTrue(env.proposed_scm_uri_source)
        self.assertTrue(any('proposal' in w for w in body['warnings']), body['warnings'])
        self.assertEqual(self.proposal_audits(), ['environment_scm_proposed'])


class ProposalDecisionTest(_PageCase):

    def setUp(self):
        super().setUp()
        env = _environment(self.db, self.environment_id)
        env.proposed_scm_uri = OTHER_TEAM
        from datetime import datetime, timezone
        env.proposed_scm_uri_at = datetime.now(timezone.utc)
        env.proposed_scm_uri_source = 'token #7 (ci, sec_live_ab...)'
        self.db.session.commit()

    def url(self, verb, environment_id=None):
        return (f'/project/{self.project_id}/environments/{environment_id or self.environment_id}'
                f'/repository-proposal/{verb}')

    def page(self, who):
        return self.client_for(self.people[who]).get(f'/project/{self.project_id}').get_data(as_text=True)

    def test_owners_see_the_buttons_others_see_it_is_pending(self):
        for who in ('owner', 'admin', 'sec_admin'):
            page = self.page(who)
            self.assertIn('data-scm-proposal=', page, who)
            self.assertIn(self.url('accept'), page, who)
            self.assertIn(self.url('dismiss'), page, who)
            self.assertIn('other-team/private-repo', page, who)
        for who in ('maintainer', 'developer'):
            page = self.page(who)
            self.assertIn('data-scm-proposal=', page, who)
            self.assertNotIn(self.url('accept'), page, who)
            self.assertNotIn(self.url('dismiss'), page, who)
        # The token's name is for admin and sec_admin, as on the rest of the page.
        self.assertIn('sec_live_ab', self.page('admin'))
        self.assertNotIn('sec_live_ab', self.page('owner'))

    def test_no_notice_without_a_proposal(self):
        env = _environment(self.db, self.environment_id)
        env.proposed_scm_uri = None
        self.db.session.commit()
        self.assertNotIn('data-scm-proposal=', self.page('owner'))

    def test_maintainer_and_developer_may_not_decide(self):
        for who in ('maintainer', 'developer'):
            for verb in ('accept', 'dismiss'):
                response = self.client_for(self.people[who]).post(self.url(verb), data=SHOWN)
                self.assertEqual(response.status_code, 403, (who, verb))
        env = _environment(self.db, self.environment_id)
        self.assertEqual((env.source_code_management_uri, env.proposed_scm_uri), (f'{CONNECTED}/{PROJECT}', OTHER_TEAM))
        self.assertEqual(self.audit_actions(), [])

    def test_accept_sets_the_address_and_clears_the_proposal(self):
        response = self.client_for(self.people['owner']).post(self.url('accept'), data=SHOWN)
        self.assertEqual(response.status_code, 302)
        env = _environment(self.db, self.environment_id)
        self.assertEqual((env.source_code_management_uri, env.proposed_scm_uri, env.proposed_scm_uri_at,
                          env.proposed_scm_uri_source), (OTHER_TEAM, None, None, None))
        self.assertEqual(self.audit_actions(), ['environment_scm_proposal_accepted'])

    def test_dismiss_clears_the_proposal_only(self):
        for who in ('admin',):
            self.client_for(self.people[who]).post(self.url('dismiss'), data=SHOWN)
        env = _environment(self.db, self.environment_id)
        self.assertEqual((env.source_code_management_uri, env.proposed_scm_uri), (f'{CONNECTED}/{PROJECT}', None))
        self.assertEqual(self.audit_actions(), ['environment_scm_proposal_dismissed'])

    def test_sec_admin_may_accept(self):
        self.client_for(self.people['sec_admin']).post(self.url('accept'), data=SHOWN)
        self.assertEqual(self.address(), OTHER_TEAM)

    def test_nothing_to_decide_and_another_projects_environment(self):
        client = self.client_for(self.people['owner'])
        client.post(self.url('dismiss'), data=SHOWN)
        response = client.post(self.url('accept'), data=SHOWN)                # no proposal any more
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.address(), f'{CONNECTED}/{PROJECT}')
        self.assertEqual(self.audit_actions(), ['environment_scm_proposal_dismissed'])
        from models.native import NativeEnvironment, NativeProject
        other = NativeProject(name='sec14-other')
        self.db.session.add(other)
        self.db.session.flush()
        stranger = NativeEnvironment(name='env', product_id=other.id, proposed_scm_uri=OTHER_TEAM)
        self.db.session.add(stranger)
        self.db.session.commit()
        response = self.client_for(self.admin).post(self.url('accept', stranger.id), data=SHOWN)
        self.assertEqual(response.status_code, 404)
        self.assertIsNone(_environment(self.db, stranger.id).source_code_management_uri)

    def test_the_forms_carry_the_displayed_proposal(self):
        page = self.page('owner')
        self.assertEqual(page.count(f'name="proposed_scm_uri" value="{OTHER_TEAM}"'), 2)

    def _replace_proposal(self, uri):
        env = _environment(self.db, self.environment_id)
        env.proposed_scm_uri = uri
        self.db.session.commit()

    def _assert_untouched(self, client, proposal):
        env = _environment(self.db, self.environment_id)
        self.assertEqual((env.source_code_management_uri, env.proposed_scm_uri),
                         (f'{CONNECTED}/{PROJECT}', proposal))
        self.assertEqual(self.audit_actions(), [])
        self.assertIn(('warning', 'The proposal changed; review the new one.'), self.flashes(client))

    def test_a_stale_accept_changes_nothing(self):
        """The owner read OTHER_TEAM; a CI upload then sent another address; the click must not apply it."""
        newer = f'{CONNECTED}/third-team/repo'
        self._replace_proposal(newer)
        client = self.client_for(self.people['owner'])
        response = client.post(self.url('accept'), data=SHOWN)
        self.assertEqual(response.status_code, 302)
        self._assert_untouched(client, newer)

    def test_a_stale_dismiss_changes_nothing(self):
        newer = f'{CONNECTED}/third-team/repo'
        self._replace_proposal(newer)
        client = self.client_for(self.people['admin'])
        response = client.post(self.url('dismiss'), data=SHOWN)
        self.assertEqual(response.status_code, 302)
        self._assert_untouched(client, newer)

    def test_a_missing_field_is_refused(self):
        for verb in ('accept', 'dismiss'):
            for data in ({}, {'proposed_scm_uri': ''}, {'proposed_scm_uri': '   '}):
                client = self.client_for(self.people['owner'])
                response = client.post(self.url(verb), data=data)
                self.assertEqual(response.status_code, 302, (verb, data))
                self._assert_untouched(client, OTHER_TEAM)

    def test_the_same_repository_written_differently_still_matches(self):
        """The comparison is `same_address`: `.git`, a trailing slash and host case do not make a proposal another."""
        shown = OTHER_TEAM.replace(CONNECTED, CONNECTED.upper().replace('HTTPS', 'https')) + '.git/'
        self.client_for(self.people['owner']).post(self.url('accept'), data={'proposed_scm_uri': shown})
        self.assertEqual(self.address(), OTHER_TEAM)
        self.assertEqual(self.audit_actions(), ['environment_scm_proposal_accepted'])

    def test_a_matching_dismiss_works(self):
        self.client_for(self.people['owner']).post(self.url('dismiss'), data=SHOWN)
        self.assertIsNone(_environment(self.db, self.environment_id).proposed_scm_uri)
        self.assertEqual(self.audit_actions(), ['environment_scm_proposal_dismissed'])

    def test_get_is_not_allowed(self):
        self.assertEqual(self.client_for(self.people['owner']).get(self.url('accept')).status_code, 405)


class ReadersIgnoreTheProposalTest(_PageCase):

    def propose(self, stored):
        env = _environment(self.db, self.environment_id)
        env.source_code_management_uri = stored
        env.proposed_scm_uri = OTHER_TEAM
        self.db.session.commit()
        return env

    def test_the_issue_bridge(self):
        from services.issue_target_service import bound_targets, connection_for_target
        self.propose(f'{CONNECTED}/{PROJECT}')
        self.assertEqual(bound_targets(self.project_id, 'gitlab'), [PROJECT])
        self.assertIsNone(connection_for_target(self.project_id, 'gitlab', 'other-team/private-repo'))
        self.propose(None)
        self.assertEqual(bound_targets(self.project_id, 'gitlab'), [])

    def test_the_clone_target(self):
        from services.manual_scan_service import ScmTargetError, resolve_scm_target
        env = self.propose(f'{CONNECTED}/{PROJECT}')
        self.assertEqual(resolve_scm_target(env)['project_path'], PROJECT)
        env = self.propose(None)
        with self.assertRaises(ScmTargetError):
            resolve_scm_target(env)

    def test_ai_review_reads(self):
        from services.findings_service import FindingsService
        service = FindingsService(self.db.session)
        self.propose(f'{CONNECTED}/{PROJECT}')
        found = service.resolve_repository('intg02c-project')
        self.assertEqual(found.path, PROJECT)
        self.propose(None)
        found = service.resolve_repository('intg02c-project')
        self.assertNotEqual(getattr(found, 'path', None), 'other-team/private-repo')

    def test_only_the_proposal_code_reads_the_proposal_columns(self):
        """A reader that trusted the proposal would undo the owner's decision; only these files may name it."""
        allowed = {'models/native.py', 'services/repository_address_service.py', 'services/migration_service.py',
                   'routes/projects.py', 'routes/config.py', 'templates/project.html'}
        found = set()
        for folder in ('services', 'routes', 'models', 'utils', 'templates', 'static/js'):
            for path in (REPO_ROOT / folder).rglob('*'):
                if path.is_file() and path.suffix in ('.py', '.html', '.js') and \
                        'proposed_scm_uri' in path.read_text(encoding='utf-8', errors='ignore'):
                    found.add(str(path.relative_to(REPO_ROOT)))
        self.assertTrue(found <= allowed, found - allowed)


M207_COLUMNS = {('proposed_scm_uri', 'character varying', 500),
                ('proposed_scm_uri_at', 'timestamp without time zone', None),
                ('proposed_scm_uri_source', 'character varying', 255)}


class Migration207Test(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import db
        self.db = db

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def columns(self, connection):
        from sqlalchemy import text
        return {(row[0], row[1], row[2]) for row in connection.execute(text(
            "SELECT column_name, data_type, character_maximum_length FROM information_schema.columns "
            "WHERE table_schema = current_schema() AND table_name = 'n_environment' AND is_nullable = 'YES' "
            "AND column_name LIKE 'proposed_scm_uri%'")).all()}

    def test_twice_partly_and_without_locks(self):
        from sqlalchemy import text
        from sqlalchemy.exc import OperationalError
        from services.migration_service import _migrate_207_environment_scm_proposal as migrate
        db = self.db
        db.session.rollback()
        with db.engine.begin() as connection:
            self.assertEqual(self.columns(connection), M207_COLUMNS)       # create_all() and the boot's migrations
            for name, _kind, _length in M207_COLUMNS:
                connection.execute(text(f'ALTER TABLE n_environment DROP COLUMN {name}'))
            self.assertEqual(self.columns(connection), set())
        for _ in range(2):
            migrate(self.app)
            with db.engine.connect() as connection:
                self.assertEqual(self.columns(connection), M207_COLUMNS)

        # Partly done: the missing column is added, the others are left alone.
        with db.engine.begin() as connection:
            connection.execute(text('ALTER TABLE n_environment DROP COLUMN proposed_scm_uri_source'))
        migrate(self.app)
        with db.engine.connect() as connection:
            self.assertEqual(self.columns(connection), M207_COLUMNS)

        # Done: a reader of the table does not hold a re-run up (it reads the catalog only).
        reader = db.engine.connect()
        transaction = reader.begin()
        try:
            reader.execute(text('SELECT count(*) FROM n_environment'))
            done = threading.Event()

            def again():
                with self.app.app_context():
                    migrate(self.app)
                done.set()
            worker = threading.Thread(target=again)
            worker.start()
            worker.join(4)
            self.assertTrue(done.is_set(), 'a re-run waited for a lock')
        finally:
            transaction.rollback()
            reader.close()

        # Missing work behind that reader gives up after the lock timeout instead of queueing.
        with db.engine.begin() as connection:
            connection.execute(text('ALTER TABLE n_environment DROP COLUMN proposed_scm_uri_at'))
        reader = db.engine.connect()
        transaction = reader.begin()
        try:
            reader.execute(text('SELECT count(*) FROM n_environment'))
            with self.assertRaisesRegex(OperationalError, 'lock timeout'):
                migrate(self.app)
        finally:
            transaction.rollback()
            reader.close()
        migrate(self.app)
        with db.engine.connect() as connection:
            self.assertEqual(self.columns(connection), M207_COLUMNS)

    def test_it_is_registered_as_207(self):
        from services import migration_service
        names = re.findall(r"\('(\d{3}_[a-z0-9_]+)',", Path(migration_service.__file__).read_text())
        self.assertIn('207_environment_scm_proposal', names)
        self.assertEqual([n for n in names if n.startswith('207_')], ['207_environment_scm_proposal'])


if __name__ == '__main__':
    unittest.main()
