"""INTG-03 part D: a manual scan's target host comes from the connections (plan §3.8, Parça D).

`resolve_scm_target` used to compare the repository host with `GITLAB_URL` and skip the check when it was empty. From
part D the host must belong to a connection (`connections.by_host`) that is enabled, reads repositories
(`scm_enabled`) and whose provider has an `ScmProvider`:

- an enabled saved GitLab connection's host is accepted, and the target names the connection;
- a disabled saved connection is refused, and so is one with `scm_enabled=False`; neither falls back to the legacy
  setting of the same host;
- a host no connection has is refused, with a sentence that sends the reader to Settings > Integrations;
- the legacy GitLab virtual connection (`GITLAB_URL`) is accepted (production today);
- the virtual GitHub connection (`GITHUB_API_TOKEN`, issues only: `scm_enabled=False`) is refused;
- a saved GitHub connection passes the host check, and the GitLab bridge never reads its refs: since INTG-04 part C
  it gets GitHub's own client (`ProviderScmClient`; changed on purpose, it used to be refused as "not yet"), and
  choosing that client sends nothing;
- scan readiness says the same (the repository row), and its clone credential row reads the connection's credential;
- Connected features' `source_clone` row lists the SCM connections' addresses, *Not configured* without one.
"""
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests.integrations.recorder import Recorder
from tests.manual_scan_test_utils import FakeK8sTransport, ManualScanTestBase, db

LEGACY_HOST = 'gitlab.example.com'
OTHER_HOST = 'code.other.org'
SAVED_TOKEN = 'glpat-saved-conn'

#: The legacy settings a developer's shell might carry, emptied: every test names its own.
_NO_LEGACY_ENV = {'GITLAB_URL': '', 'GITLAB_API_TOKEN': '', 'GITHUB_API_TOKEN': '', 'JIRA_URL': '',
                  'JIRA_API_TOKEN': '', 'AZURE_DEVOPS_TOKEN': ''}


class _Case(ManualScanTestBase):

    def setUp(self):
        patcher = patch.dict(os.environ, _NO_LEGACY_ENV)
        patcher.start()
        self.addCleanup(patcher.stop)
        super().setUp()
        self.rec = Recorder().install(self)

    def set(self, **values):
        from models import SystemSetting
        for key, value in values.items():
            row = db.session.get(SystemSetting, key)
            if row is None:
                db.session.add(SystemSetting(key=key, value=value, is_secret=False))
            else:
                row.value = value
        db.session.commit()

    def saved(self, host, *, provider='gitlab', token=SAVED_TOKEN, enabled=True, scm=True, auth_kind=None,
              ca_bundle_pem=None, **extra):
        from models import SystemSetting
        from models.native import NativeIntegrationConnection
        row = NativeIntegrationConnection(
            provider=provider, edition='self_hosted', name=f'{provider} {host}', web_url=f'https://{host}', host=host,
            auth_kind=auth_kind or ('private_token' if provider == 'gitlab' else 'pat'), enabled=enabled,
            scm_enabled=scm, issues_enabled=provider == 'gitlab', ca_bundle_pem=ca_bundle_pem, **extra)
        db.session.add(row)
        db.session.flush()
        row.secret_setting_key = f'INTEGRATION_CONNECTION_{row.id}_SECRET'
        db.session.add(SystemSetting(key=row.secret_setting_key, value=token, is_secret=True))
        db.session.commit()
        return row

    def resolve(self, uri):
        from services import manual_scan_service as ms
        self.environment.source_code_management_uri = uri
        db.session.commit()
        return ms.resolve_scm_target(self.environment, settings=ms.get_settings())

    def refused(self, uri):
        from services import manual_scan_service as ms
        with self.assertRaises(ms.ScmTargetError) as caught:
            self.resolve(uri)
        return str(caught.exception)


class ConnectionTableTest(_Case):

    def test_an_enabled_saved_gitlab_connection_is_accepted(self):
        row = self.saved(OTHER_HOST)
        target = self.resolve(f'https://{OTHER_HOST}/team/app.git')
        self.assertEqual((target['host'], target['project_path'], target['connection_id']),
                         (OTHER_HOST, 'team/app', row.id))

    def test_a_disabled_connection_is_refused(self):
        self.saved(OTHER_HOST, enabled=False)
        self.assertIn('is disabled', self.refused(f'https://{OTHER_HOST}/team/app'))

    def test_a_connection_without_scm_is_refused(self):
        self.saved(OTHER_HOST, scm=False)
        self.assertIn('does not read repositories', self.refused(f'https://{OTHER_HOST}/team/app'))

    def test_a_host_without_a_connection_is_refused(self):
        self.set(GITLAB_URL=f'https://{LEGACY_HOST}', GITLAB_API_TOKEN='glpat-legacy')
        message = self.refused('https://scm.example.org/team/app')
        self.assertIn('There is no connection for scm.example.org', message)
        self.assertIn('Integrations › Connections', message)
        # Nothing configured at all: refused the same way.
        self.set(GITLAB_URL='')
        self.assertIn('There is no connection', self.refused(f'https://{LEGACY_HOST}/team/app'))

    def test_the_legacy_gitlab_virtual_connection_is_accepted(self):
        self.set(GITLAB_URL=f'https://{LEGACY_HOST}', GITLAB_API_TOKEN='glpat-legacy')
        target = self.resolve(f'https://{LEGACY_HOST}/secops/demo-service')
        self.assertEqual((target['host'], target['project_path'], target['connection_id']),
                         (LEGACY_HOST, 'secops/demo-service', None))

    def test_the_virtual_github_connection_is_refused(self):
        self.set(GITHUB_API_TOKEN='github-issues-token')
        for uri in ('https://github.com/acme/app', 'https://www.github.com/acme/app'):
            with self.subTest(uri=uri):
                self.assertIn('need a connection that reads repositories', self.refused(uri))

    def test_a_saved_row_on_the_legacy_host_wins_and_does_not_fall_back(self):
        self.set(GITLAB_URL=f'https://{LEGACY_HOST}', GITLAB_API_TOKEN='glpat-legacy')
        row = self.saved(LEGACY_HOST, enabled=False)
        self.assertIn('is disabled', self.refused(f'https://{LEGACY_HOST}/secops/demo-service'))
        row.enabled = True
        db.session.commit()
        self.assertEqual(self.resolve(f'https://{LEGACY_HOST}/secops/demo-service')['connection_id'], row.id)

    def test_a_saved_github_connection_passes_but_the_gitlab_bridge_never_reads_it(self):
        # INTG-04 part C changed this on purpose: the GitHub connection's host gets GitHub's own client, where it
        # used to be refused with "Scans cannot read refs from GitHub repositories yet". Still never the bridge.
        from services import manual_scan_scm_service as scm
        row = self.saved('github.com', provider='github', token='github_pat_' + 'x' * 40)
        self.assertEqual(self.resolve('https://github.com/acme/app')['connection_id'], row.id)
        client = scm._gitlab_client(None, host='github.com')
        self.assertIsInstance(client, scm.ProviderScmClient)
        self.assertIsNot(client, self.gitlab)
        self.assertEqual(client.connection.id, row.id)
        self.assertEqual(self.rec.calls, [])

    def test_enqueue_is_refused_before_any_request(self):
        from services import manual_scan_scm_service as scm
        from services import manual_scan_service as ms
        self.enable_manual_scans(GITLAB_URL='')
        self.environment.source_code_management_uri = f'https://{OTHER_HOST}/team/app'
        db.session.commit()
        with self.assertRaises(ms.ScmTargetError):
            scm.prepare_and_enqueue(db.session, self.environment, ref='main', scanners=['Trivy'])
        self.assertEqual((self.rec.calls, self.gitlab.resolved), ([], []))


class ReadinessTest(_Case):

    def rows(self):
        from services import manual_scan_service as ms
        from services.scan_readiness_service import check_readiness
        result = check_readiness(db.session, environment=self.environment, settings=ms.get_settings(),
                                 client=self.k8s_client(FakeK8sTransport()))
        return {row['key']: row for row in result['checks']}

    def test_no_connection_blocks_the_repository_with_its_reason(self):
        self.enable_manual_scans(GITLAB_URL='', MANUAL_SCAN_CLONE_TOKEN='')
        rows = self.rows()
        self.assertEqual(rows['repository']['status'], 'blocked')
        self.assertIn('There is no connection for gitlab.example.com', rows['repository']['detail'])
        self.assertIn('Integrations › Connections', rows['repository']['remediation'])
        self.assertEqual(rows['clone_credential']['status'], 'blocked')

    def test_the_connections_credential_counts(self):
        self.enable_manual_scans(GITLAB_URL='', MANUAL_SCAN_CLONE_TOKEN='')
        self.environment.source_code_management_uri = f'https://{OTHER_HOST}/team/app'
        db.session.commit()
        row = self.saved(OTHER_HOST)
        rows = self.rows()
        self.assertEqual((rows['repository']['status'], rows['clone_credential']['status']), ('ready', 'ready'))
        self.set(**{row.secret_setting_key: ''})
        self.assertEqual(self.rows()['clone_credential']['status'], 'blocked')
        # Another provider's legacy token is not this host's credential (it used to count for any host).
        self.set(GITHUB_API_TOKEN='github-issues-token')
        self.assertEqual(self.rows()['clone_credential']['status'], 'blocked')

    def test_the_legacy_connection_reads_as_before(self):
        self.enable_manual_scans(MANUAL_SCAN_CLONE_TOKEN='',
                                 GITLAB_API_TOKEN='glpat-legacy')
        rows = self.rows()
        self.assertEqual((rows['repository']['status'], rows['clone_credential']['status']), ('ready', 'ready'))


class ConnectedFeaturesTest(_Case):

    def source_clone(self):
        from services.outbound_registry import evaluate
        (row,) = [row for row in evaluate(keys=['source_clone'])]
        return row

    def test_the_row_lists_the_scm_connections(self):
        self.enable_manual_scans(GITLAB_URL='')
        row = self.source_clone()
        self.assertEqual((row['state'], row['destination']), ('not_configured', ''))
        self.saved(OTHER_HOST)
        self.saved('git.third.example', scm=False)
        self.saved('git.fourth.example', enabled=False)
        self.set(GITLAB_URL=f'https://{LEGACY_HOST}', GITHUB_API_TOKEN='github-issues-token')
        row = self.source_clone()
        self.assertEqual((row['state'], row['destination']),
                         ('on', f'https://{OTHER_HOST}, https://{LEGACY_HOST}'))
        self.set(MANUAL_SCAN_ENABLED='false')
        self.assertEqual(self.source_clone()['state'], 'off')


if __name__ == '__main__':
    unittest.main()
