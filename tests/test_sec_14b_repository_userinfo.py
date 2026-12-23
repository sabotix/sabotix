"""SEC-14b: the server never stores credentials inside a repository address.

`utils/safe_links.http_repository_url` is the one rule every writer of a repository address goes through. An http(s)
address with userinfo (`https://user:secret@host/x.git`) is stored without it, with a notice that says so and never
repeats the removed part; the query and the fragment go with it. Every writer is covered, and the secret is looked for
in the database row, the proposal, the audit detail, the response, the flashed notice and the logs:

- v3 import and preflight (`ImportService._materialize_target`), v2 `import-scan` / `reimport-scan`
  (`ImportService._resolve_by_name`), SEC-14's proposal (`apply_ci_address`);
- the Environment create and edit forms (`routes/config.py::config_environments`), including a refused change;
- the model backstop (`NativeEnvironment` / `NativeEngagement` address columns), which the SCM discovery, a proposal's
  acceptance and any future writer reach;
- manual-scan scope (`resolve_scm_target`), which refuses a credential and never repeats it;
- the OpenAPI text of `repository_url`.
"""
import io
import json
import logging
import os
import sys
import unittest
from types import SimpleNamespace

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests import pg_support  # noqa: E402,F401
from tests import test_sec_14_repo_address_authority as sec14  # noqa: E402
from utils.safe_links import http_repository_url  # noqa: E402

SECRET = 'userinfo-password'
CLEAN = 'https://gitlab.example.com/contoso/engine.git'
OTHER = 'https://gitlab.example.com/other-team/private-repo'


class _Logs:
    """Every log record of the process while it is open (the root logger, so every module's logger and the app's)."""

    def __enter__(self):
        self.records = []
        outer = self

        class Handler(logging.Handler):
            def emit(self, record):
                try:
                    outer.records.append(record.getMessage())
                except Exception:               # a message that cannot be formatted is not the test's business
                    outer.records.append(str(record.msg))
        self.handler = Handler(level=logging.DEBUG)
        self.root = logging.getLogger()
        self.previous = self.root.level
        self.root.setLevel(logging.DEBUG)
        self.root.addHandler(self.handler)
        return self

    def __exit__(self, *exc):
        self.root.removeHandler(self.handler)
        self.root.setLevel(self.previous)

    def text(self):
        return '\n'.join(self.records)


class RuleTest(unittest.TestCase):
    """The shared validator, without a database."""

    def check(self, value, expected_url, *, removed=None):
        url, warning = http_repository_url(value, field='repository_url')
        self.assertEqual(url, expected_url, value)
        self.assertNotIn(SECRET, warning or '')
        if removed:
            self.assertIn(removed, warning or '', (value, warning))
        return warning

    def test_userinfo_is_removed_and_the_notice_says_so(self):
        for value, expected in (
                (f'https://user:{SECRET}@gitlab.example.com/contoso/engine.git', CLEAN),
                (f'https://{SECRET}@gitlab.example.com/contoso/engine.git', CLEAN),
                (f'https://oauth2:{SECRET}@gitlab.example.com/contoso/engine.git', CLEAN),
                (f'http://ci:{SECRET}@gitlab.example.com/contoso/engine.git', 'http://gitlab.example.com/contoso/engine.git'),
                (f'  https://user:{SECRET}@gitlab.example.com/contoso/engine.git  ', CLEAN),
                (f'HTTPS://user:{SECRET}@gitlab.example.com/contoso/engine.git', CLEAN),
                (f'https://user:{SECRET}@gitlab.example.com:8443/contoso/engine.git',
                 'https://gitlab.example.com:8443/contoso/engine.git'),
                (f'https://user:p@{SECRET}@gitlab.example.com/contoso/engine.git', CLEAN),      # the last @ ends it
                (f'https://us%40er:{SECRET}%2F@gitlab.example.com/contoso/engine.git', CLEAN),
                (f'https://user:@gitlab.example.com/contoso/engine.git', CLEAN),                 # an empty password too
                (f'https://:{SECRET}@gitlab.example.com/contoso/engine.git', CLEAN),
                (f'https://user:{SECRET}@[2001:db8::1]:8443/contoso/engine',
                 'https://[2001:db8::1]:8443/contoso/engine')):
            with self.subTest(value=value.replace(SECRET, '***')):
                warning = self.check(value, expected, removed='credentials')
                self.assertIn('repository_url', warning)

    def test_query_and_fragment_are_removed_with_a_notice(self):
        for value, part in ((f'{CLEAN}?private_token={SECRET}', 'query string'), (f'{CLEAN}#{SECRET}', 'fragment'),
                            (f'{CLEAN}?a=b#c', 'query string and fragment')):
            with self.subTest(value=value.replace(SECRET, '***')):
                self.check(value, CLEAN, removed=part)
        warning = self.check(f'https://user:{SECRET}@gitlab.example.com/contoso/engine.git?x=1#y', CLEAN)
        self.assertIn('credentials', warning)
        self.assertIn('query', warning)

    def test_an_address_without_credentials_is_unchanged_and_silent(self):
        for value in (CLEAN, 'https://gitlab.example.com/contoso/engine', 'http://localhost:8080/a/b',
                      'https://gitlab.example.com/contoso/engine/', 'https://dev.azure.com/org/',
                      'https://gitlab.example.com', 'https://host.example/a@b/c.git',   # an @ in the path is a path
                      'https://github.com/contoso/engine/tree/main'):
            with self.subTest(value=value):
                self.assertEqual(http_repository_url(value), (value, None))

    def test_what_is_ignored_stays_ignored_and_never_repeats_the_value(self):
        for value in (f'git@gitlab.example.com:{SECRET}/engine.git', f'ssh://git:{SECRET}@gitlab.example.com/x.git',
                      f'ftp://user:{SECRET}@host.example/x', f'javascript:alert("{SECRET}")',
                      f'https://user:{SECRET}@/contoso/engine.git',              # nothing left once the userinfo is gone
                      f'https://user:{SECRET}@', f'https://user:{SECRET}@[::1/x', f'//user:{SECRET}@host.example/x',
                      f'user:{SECRET}@host.example/x'):
            with self.subTest(value=value.replace(SECRET, '***')):
                url, warning = http_repository_url(value)
                self.assertIsNone(url)
                self.assertIn('ignored', warning)
                self.assertNotIn(SECRET, warning)

    def test_empty_values_are_nothing(self):
        for value in (None, '', '   '):
            self.assertEqual(http_repository_url(value), (None, None))


class _UploadCase(sec14._ApiCase):
    environment_named = sec14.CiV2Test.environment_named
    proposal_audits = sec14.CiV2Test.proposal_audits

    def everything(self, body, logs):
        from models import AuditLog
        from models.native import NativeEnvironment
        self.db.session.expire_all()
        rows = [f'{e.source_code_management_uri} {e.proposed_scm_uri} {e.proposed_scm_uri_source}'
                for e in self.db.session.query(NativeEnvironment).all()]
        rows += [f'{a.action} {a.target_id} {a.detail}' for a in self.db.session.query(AuditLog).all()]
        return '\n'.join(rows + [json.dumps(body), logs.text()])


class V3ImportTest(_UploadCase):

    def upload(self, uri, url='/api/v3/import-scan/'):
        data = {'product_name': 'contoso', 'project_name': 'contoso-engine', 'environment': 'Tag Release',
                'scan_type': 'Trivy Scan', 'test_title': 'Trivy', 'service': 'engine', 'close_old_findings': 'false',
                'repository_url': uri}
        if url.endswith('import-scan/'):
            data['file'] = (io.BytesIO(self.trivy()), 'scan.json')
        response = self.client.post(url, data=data, content_type='multipart/form-data',
                                    headers={'Authorization': f'Token {sec14.TOKEN}'})
        self.assertIn(response.status_code, (200, 201), response.get_json())
        return response.get_json()

    def test_a_new_environment_stores_the_address_without_credentials(self):
        with _Logs() as logs:
            body = self.upload(f'https://user:{SECRET}@gitlab.example.com/contoso/engine.git')
        env = self.environment_named('Tag Release')
        self.assertEqual((env.source_code_management_uri, env.proposed_scm_uri), (CLEAN, None))
        self.assertTrue([w for w in body['warnings'] if 'credentials' in w and 'removed from the address' in w], body['warnings'])
        self.assertNotIn(SECRET, self.everything(body, logs))

    def test_an_empty_address_is_filled_without_credentials(self):
        with _Logs() as logs:
            first = self.upload('')
            body = self.upload(f'https://user:{SECRET}@gitlab.example.com/contoso/engine.git')
        self.assertEqual(self.environment_named('Tag Release').source_code_management_uri, CLEAN)
        self.assertNotIn(SECRET, self.everything({'first': first, 'body': body}, logs))

    def test_a_different_repository_becomes_a_proposal_without_credentials(self):
        self.upload('https://gitlab.example.com/contoso/engine')
        with _Logs() as logs:
            body = self.upload(f'https://ci:{SECRET}@gitlab.example.com/other-team/private-repo.git?token={SECRET}#{SECRET}')
        env = self.environment_named('Tag Release')
        self.assertEqual(env.source_code_management_uri, 'https://gitlab.example.com/contoso/engine')
        self.assertEqual(env.proposed_scm_uri, f'{OTHER}.git')
        self.assertEqual(self.proposal_audits(), ['environment_scm_proposed'])
        self.assertTrue([w for w in body['warnings'] if 'proposal' in w], body['warnings'])
        self.assertTrue([w for w in body['warnings'] if 'credentials' in w and 'removed from the address' in w], body['warnings'])
        self.assertNotIn(SECRET, self.everything(body, logs))

    def test_the_same_repository_with_credentials_changes_nothing(self):
        self.upload('https://gitlab.example.com/contoso/engine')
        with _Logs() as logs:
            body = self.upload(f'https://user:{SECRET}@GitLab.Example.com/contoso/engine.git')
        env = self.environment_named('Tag Release')
        self.assertEqual((env.source_code_management_uri, env.proposed_scm_uri),
                         ('https://gitlab.example.com/contoso/engine', None))
        self.assertFalse([w for w in body['warnings'] if 'proposal' in w])
        self.assertNotIn(SECRET, self.everything(body, logs))

    def test_the_preflight_answers_without_the_credential(self):
        self.upload('https://gitlab.example.com/contoso/engine')
        with _Logs() as logs:
            body = self.upload(f'https://user:{SECRET}@gitlab.example.com/other-team/private-repo',
                               url='/api/v3/import-scan/preflight/')
        self.assertTrue([w for w in body['warnings'] if 'credentials' in w and 'removed from the address' in w], body['warnings'])
        self.assertTrue([w for w in body['warnings'] if 'proposal' in w], body['warnings'])
        self.assertNotIn(SECRET, self.everything(body, logs))

    def test_an_ssh_remote_with_a_password_is_ignored_and_not_echoed(self):
        with _Logs() as logs:
            body = self.upload(f'ssh://git:{SECRET}@gitlab.example.com/contoso/engine.git')
        self.assertIsNone(self.environment_named('Tag Release').source_code_management_uri)
        self.assertTrue([w for w in body['warnings'] if 'ignored' in w], body['warnings'])
        self.assertNotIn(SECRET, self.everything(body, logs))


class V2ImportTest(_UploadCase):

    def upload(self, uri, url='/api/v2/reimport-scan/'):
        data = {'product_name': 'contoso-engine', 'engagement_name': 'Tag Release', 'environment': 'dev',
                'scan_type': 'Trivy Scan', 'test_title': 'Trivy', 'service': 'engine', 'close_old_findings': 'false',
                'source_code_management_uri': uri, 'file': (io.BytesIO(self.trivy()), 'scan.json')}
        response = self.client.post(url, data=data, content_type='multipart/form-data',
                                    headers={'Authorization': f'Token {sec14.TOKEN}'})
        self.assertIn(response.status_code, (200, 201), response.get_json())
        return response.get_json()

    def test_import_scan_stores_the_address_without_credentials(self):
        with _Logs() as logs:
            body = self.upload(f'https://user:{SECRET}@gitlab.example.com/contoso/engine.git', url='/api/v2/import-scan/')
        env = self.environment_named('Tag Release')
        self.assertEqual((env.source_code_management_uri, env.proposed_scm_uri), (CLEAN, None))
        self.assertTrue([w for w in body['warnings'] if 'credentials' in w and 'removed from the address' in w], body['warnings'])
        self.assertNotIn(SECRET, self.everything(body, logs))

    def test_reimport_scan_proposes_another_repository_without_credentials(self):
        self.upload('https://gitlab.example.com/contoso/engine', url='/api/v2/import-scan/')
        with _Logs() as logs:
            body = self.upload(f'https://ci:{SECRET}@gitlab.example.com/other-team/private-repo.git')
        env = self.environment_named('Tag Release')
        self.assertEqual(env.source_code_management_uri, 'https://gitlab.example.com/contoso/engine')
        self.assertEqual(env.proposed_scm_uri, f'{OTHER}.git')
        self.assertEqual(self.proposal_audits(), ['environment_scm_proposed'])
        self.assertTrue([w for w in body['warnings'] if 'credentials' in w and 'removed from the address' in w], body['warnings'])
        self.assertNotIn(SECRET, self.everything(body, logs))

    def test_reimport_scan_fills_an_empty_address_without_credentials(self):
        self.upload('', url='/api/v2/import-scan/')
        with _Logs() as logs:
            body = self.upload(f'https://user:{SECRET}@gitlab.example.com/contoso/engine.git')
        self.assertEqual(self.environment_named('Tag Release').source_code_management_uri, CLEAN)
        self.assertNotIn(SECRET, self.everything(body, logs))


class EnvironmentFormTest(sec14._PageCase):
    CREATED = 'https://scm.unconnected.example/team/app'

    def everything(self, flashes, logs):
        from models import AuditLog
        from models.native import NativeEnvironment
        self.db.session.expire_all()
        rows = [f'{e.source_code_management_uri} {e.proposed_scm_uri}' for e in self.db.session.query(NativeEnvironment)]
        rows += [f'{a.action} {a.detail}' for a in self.db.session.query(AuditLog)]
        return '\n'.join(rows + [text for _category, text in flashes] + [logs.text()])

    def create(self, user, name, uri):
        client = self.client_for(user)
        with _Logs() as logs:
            response = client.post(f'/config/products/{self.project_id}/environments',
                                   data={'action': 'create', 'name': name, 'source_code_management_uri': uri})
        return response, self.flashes(client), logs

    def test_create_saves_the_stripped_address_and_says_so(self):
        from models.native import NativeEnvironment
        response, flashes, logs = self.create(self.people['maintainer'], 'typed',
                                              f'https://user:{SECRET}@scm.unconnected.example/team/app')
        self.assertEqual(response.status_code, 302)
        self.db.session.expire_all()
        env = self.db.session.query(NativeEnvironment).filter_by(name='typed').one()
        self.assertEqual(env.source_code_management_uri, self.CREATED)
        self.assertTrue([text for category, text in flashes
                         if category == 'warning' and 'Credentials were removed' in text], flashes)
        self.assertTrue([text for category, text in flashes if category == 'success'], flashes)
        self.assertFalse([text for _c, text in flashes if 'not saved' in text], flashes)
        self.assertNotIn(SECRET, self.everything(flashes, logs))

    def test_edit_saves_the_stripped_address_and_says_so(self):
        self.set_address(None)
        with _Logs() as logs:
            _response, flashes = self.post_env(
                self.people['maintainer'], source_code_management_uri=f'https://user:{SECRET}@scm.unconnected.example/team/app')
        self.assertEqual(self.address(), self.CREATED)
        self.assertTrue([text for category, text in flashes
                         if category == 'warning' and 'Credentials were removed' in text], flashes)
        self.assertNotIn(SECRET, self.everything(flashes, logs))

    def test_edit_that_drops_only_a_query_says_so_too(self):
        self.set_address(None)
        _response, flashes = self.post_env(
            self.people['maintainer'], source_code_management_uri=f'{self.CREATED}?private_token={SECRET}#x')
        self.assertEqual(self.address(), self.CREATED)
        self.assertTrue([text for category, text in flashes if category == 'warning' and 'query' in text], flashes)
        self.assertNotIn(SECRET, '\n'.join(text for _c, text in flashes))

    def test_an_owner_on_a_connection_host_saves_it_stripped(self):
        with _Logs() as logs:
            _response, flashes = self.post_env(
                self.people['owner'], source_code_management_uri=f'https://user:{SECRET}@gitlab.example.com/grp/other')
        self.assertEqual(self.address(), 'https://gitlab.example.com/grp/other')
        self.assertNotIn(SECRET, self.everything(flashes, logs))

    def test_a_refused_change_audits_the_stripped_address_only(self):
        before = self.address()
        with _Logs() as logs:
            _response, flashes = self.post_env(
                self.people['maintainer'], source_code_management_uri=f'https://user:{SECRET}@gitlab.example.com/other-team/private-repo')
        self.assertEqual(self.address(), before)
        self.assertEqual(self.audit_actions(), ['environment_scm_change_refused'])
        self.assertNotIn(SECRET, self.everything(flashes, logs))
        refused = self.create(self.people['maintainer'], 'stolen',
                              f'https://user:{SECRET}@gitlab.example.com/other-team/private-repo')
        self.assertNotIn(SECRET, self.everything(refused[1], refused[2]))

    def test_an_address_that_is_not_http_is_not_saved_and_not_echoed(self):
        self.set_address(None)
        with _Logs() as logs:
            _response, flashes = self.post_env(
                self.people['maintainer'], source_code_management_uri=f'ssh://git:{SECRET}@scm.unconnected.example/team/app')
        self.assertIsNone(self.address())
        self.assertTrue([text for category, text in flashes if 'not saved' in text], flashes)
        self.assertNotIn(SECRET, self.everything(flashes, logs))


class BackstopTest(sec14._PageCase):
    """The columns themselves: whatever writer reaches them (SCM discovery, a proposal's acceptance, a future one)."""

    def test_the_columns_never_hold_userinfo(self):
        from models.native import NativeEngagement, NativeEnvironment
        env = sec14._environment(self.db, self.environment_id)
        env.source_code_management_uri = f'https://user:{SECRET}@scm.unconnected.example/team/app'
        env.proposed_scm_uri = f'https://user:{SECRET}@scm.unconnected.example/team/other'
        self.db.session.commit()
        env = sec14._environment(self.db, self.environment_id)
        self.assertEqual((env.source_code_management_uri, env.proposed_scm_uri),
                         ('https://scm.unconnected.example/team/app', 'https://scm.unconnected.example/team/other'))
        legacy = NativeEngagement(product_id=self.project_id, name='legacy',
                                  source_code_management_uri=f'https://user:{SECRET}@scm.unconnected.example/x/y')
        self.assertEqual(legacy.source_code_management_uri, 'https://scm.unconnected.example/x/y')
        for value in (None, '', 'main', 'git@host:a/b.git'):          # what is not an http(s) address is left alone
            self.assertEqual(NativeEnvironment(name='e', source_code_management_uri=value).source_code_management_uri,
                             value)

    def test_accepting_a_proposal_audits_only_the_clean_address(self):
        from models import AuditLog
        from services import repository_address_service as addresses
        env = sec14._environment(self.db, self.environment_id)
        env.proposed_scm_uri = f'https://user:{SECRET}@gitlab.example.com/other-team/private-repo'
        self.db.session.commit()
        uri = addresses.accept_proposal(self.db.session, env, self.people['owner'])
        self.db.session.commit()
        self.assertEqual(uri, OTHER)
        self.assertNotIn(SECRET, '\n'.join(a.detail or '' for a in self.db.session.query(AuditLog)))

    def test_scm_discovery_reads_the_address_through_the_rule(self):
        from services.scm_discovery_service import http_repository_url as used
        self.assertIs(used, http_repository_url)


class ManualScanScopeTest(unittest.TestCase):

    def test_a_credential_in_an_address_is_refused_and_not_repeated(self):
        from services.manual_scan_service import ScmTargetError, resolve_scm_target
        env = SimpleNamespace(source_code_management_uri=f'https://user:{SECRET}@gitlab.example.com/grp/app')
        with self.assertRaises(ScmTargetError) as ctx:
            resolve_scm_target(env, gitlab_host='gitlab.example.com')
        self.assertNotIn(SECRET, str(ctx.exception))
        self.assertNotIn(SECRET, repr(getattr(ctx.exception, '__dict__', {})))


class OpenApiTextTest(unittest.TestCase):

    def test_repository_url_text_matches_what_the_server_does(self):
        from services import api_v3_contract as contract
        text = contract.FIELDS['repository_url'][1]
        for phrase in ('no address', 'same repository', 'proposal', 'not http(s)', 'ignored', 'credentials'):
            self.assertIn(phrase, text.lower(), phrase)
        self.assertNotIn('only http(s) addresses are kept', text)
        document = contract.openapi(server_url='https://secops.example.com/', version='0.8.4')
        self.assertIn(text, json.dumps(document))

    def test_the_handwritten_document_says_the_same(self):
        from pathlib import Path
        doc = (Path(__file__).resolve().parent.parent / 'docs' / 'import-api-v3.md').read_text(encoding='utf-8')
        row = [line for line in doc.splitlines() if line.startswith('| `repository_url`')][0]
        for phrase in ('credentials', 'proposal', 'ignored'):
            self.assertIn(phrase, row)


if __name__ == '__main__':
    unittest.main()
