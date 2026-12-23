"""MS-07C part 1 (owner decision t58): the image registry profile and how a scan finds it.

Plan: internal plan MANUAL-SCAN-07C, sections 3.1 and 3.2.

- The host of an image reference follows Docker's rule; a profile matches by host (lower case, port included); Docker Hub
  is one host under three names.
- An `oci` profile is `https://<host>[:port]` only, verifies TLS and uses basic or bearer authentication. Since
  MS-07C-SEL a host may have several enabled profiles, each with its own name (tests/test_ms_07c_sel_registry_choice.py
  covers the choice among them). It is not a package source: no routes, no connection test.
- The credential is the page's write-only field; it is never in the page, the audit row or the flash.
- A queued image scan freezes the matching profile by name, id and host, never the credential, the user name or the
  setting's name; with no profile it has no new key.
"""
import json
from unittest.mock import patch

import pytest

import services.manual_scan_service as ms
from tests.manual_scan_test_utils import ManualScanTestBase

DIGEST = 'sha256:' + 'b' * 64
CREDENTIAL = 'oci-cred-5d1f0e-never-shown'


# -- host of an image reference ---------------------------------------------------------------------------------------

@pytest.mark.parametrize('image, host', [
    (f'nginx@{DIGEST}', 'docker.io'),
    (f'library/nginx@{DIGEST}', 'docker.io'),
    (f'team/app@{DIGEST}', 'docker.io'),
    (f'docker.io/x/y@{DIGEST}', 'docker.io'),
    (f'index.docker.io/x/y@{DIGEST}', 'docker.io'),
    (f'registry-1.docker.io/x/y@{DIGEST}', 'docker.io'),
    (f'ghcr.io/a/b@{DIGEST}', 'ghcr.io'),
    (f'GHCR.IO/a/b@{DIGEST}', 'ghcr.io'),
    (f'reg.local:5000/x@{DIGEST}', 'reg.local:5000'),
    (f'reg.local:5000/x/y/z@{DIGEST}', 'reg.local:5000'),
    (f'localhost/x@{DIGEST}', 'localhost'),
    (f'localhost:5000/x@{DIGEST}', 'localhost:5000'),
    (f'harbor.corp.example/team/app:1.2@{DIGEST}', 'harbor.corp.example'),
    (f'nginx:1.25@{DIGEST}', 'docker.io'),
    (f'10.0.0.7:8443/a@{DIGEST}', '10.0.0.7:8443'),
])
def test_the_host_of_an_image_follows_dockers_reference_rule(image, host):
    assert ms.image_registry_host(image) == host


@pytest.mark.parametrize('image', [
    f'[::1]:5000/x@{DIGEST}',                  # not a plain host[:port]
    f'bad_host.example/x@{DIGEST}',
    f'host.example:x/x@{DIGEST}',
    f'https://reg.example/x@{DIGEST}',          # a scheme is not part of a reference
])
def test_a_host_that_is_not_plain_has_no_registry(image):
    assert ms.image_registry_host(image) == ''


def test_the_config_key_of_docker_hub_is_its_legacy_address_and_any_other_host_is_itself():
    assert ms.image_registry_config_key('docker.io') == 'https://index.docker.io/v1/'
    assert ms.image_registry_config_key('index.docker.io') == 'https://index.docker.io/v1/'
    assert ms.image_registry_config_key('Reg.Local:5000') == 'reg.local:5000'
    assert ms.image_registry_config_key('') == ''


@pytest.mark.parametrize('url, host', [
    ('https://harbor.corp.example', 'harbor.corp.example'),
    ('https://harbor.corp.example/', 'harbor.corp.example'),
    ('HTTPS://Harbor.Corp.Example:8443', 'harbor.corp.example:8443'),
    ('https://index.docker.io', 'docker.io'),
    ('https://registry-1.docker.io/', 'docker.io'),
    # an address that is more than https://host[:port] has no host: nothing could be matched or sent to it
    ('http://harbor.corp.example', ''),
    ('https://harbor.corp.example/v2/', ''),
    ('https://harbor.corp.example/?x=1', ''),
    ('https://user:pw@harbor.corp.example', ''),
    ('https://harbor.corp.example:abc', ''),
    ('harbor.corp.example', ''),
    ('', ''),
])
def test_a_profile_address_names_a_host_only_when_it_is_exactly_https_host_port(url, host):
    assert ms.profile_registry_host(url) == host


def _profile(**overrides):
    values = {'id': 4, 'name': 'Harbor', 'base_url': 'https://harbor.corp.example', 'auth_type': 'basic',
              'username': 'robot$ci', 'secret_setting_key': 'PACKAGE_REGISTRY_4_SECRET', 'verify_tls': True,
              'enabled': True}
    values.update(overrides)
    return values


@pytest.mark.parametrize('changes', [
    {'verify_tls': False}, {'base_url': 'http://harbor.corp.example'}, {'base_url': 'https://h.example/path'},
    {'auth_type': 'none'}, {'auth_type': 'header'}, {'secret_setting_key': ''}, {'secret_setting_key': None},
    {'auth_type': 'basic', 'username': ''},
])
def test_a_profile_the_scan_may_not_use_is_refused_with_a_sentence(changes):
    refusal = ms.image_registry_refusal(_profile(**changes))
    assert isinstance(refusal, ms.ManualScanConflict)
    assert 'Harbor cannot be used for image scans' in str(refusal)


def test_a_usable_profile_is_not_refused_and_bearer_needs_no_user_name():
    assert ms.image_registry_refusal(_profile()) is None
    assert ms.image_registry_refusal(_profile(auth_type='bearer', username=None)) is None
    assert ms.image_registry_refusal(None) is not None


def test_the_profile_fields_a_scan_reads_never_include_a_credential():
    assert 'secret' not in ' '.join(ms.IMAGE_REGISTRY_FIELDS).replace('secret_setting_key', '')
    assert 'password' not in ms.IMAGE_REGISTRY_FIELDS


# -- the database: matching, the snapshot, the profile page --------------------------------------------------------------

class ImageRegistryProfileTestCase(ManualScanTestBase):

    def setUp(self):
        super().setUp()
        self.enable_manual_scans(MANUAL_SCAN_SCANNERS='Trivy,Trivy Image', MANUAL_SCAN_IMAGE_SCAN_ENABLED='true')
        self.admin = self.make_user('admin-oci', role='admin')

    def add_profile(self, name='Harbor', base_url='https://harbor.corp.example', secret=CREDENTIAL, **overrides):
        from models import SystemSetting, db
        from models.native import NativePackageRegistry
        values = dict(name=name, ecosystem='oci', protocol='oci_registry', base_url=base_url, auth_type='basic',
                      username='robot$ci', verify_tls=True, enabled=True)
        values.update(overrides)
        profile = NativePackageRegistry(**values)
        db.session.add(profile)
        db.session.flush()
        profile.secret_setting_key = f'PACKAGE_REGISTRY_{profile.id}_SECRET'
        db.session.add(SystemSetting(key=profile.secret_setting_key, value=secret, is_secret=True))
        db.session.commit()
        return profile

    def image(self, host='harbor.corp.example'):
        return f'{host}/team/app@{DIGEST}'

    def queue_image(self, image=None):
        return self.enqueue(scanners=['Trivy Image'], image_ref=image or self.image())

    # matching
    def test_a_profile_is_found_by_the_host_of_the_image(self):
        profile = self.add_profile()
        found = ms.image_registry_profile_for('harbor.corp.example')
        self.assertEqual((found['id'], found['name']), (profile.id, 'Harbor'))
        self.assertIsNone(ms.image_registry_profile_for('other.example'))
        self.assertIsNone(ms.image_registry_profile_for(''))

    def test_the_port_is_part_of_the_host(self):
        self.add_profile(base_url='https://harbor.corp.example:8443')
        self.assertIsNotNone(ms.image_registry_profile_for('harbor.corp.example:8443'))
        self.assertIsNone(ms.image_registry_profile_for('harbor.corp.example'))

    def test_docker_hub_matches_under_every_name_an_image_uses(self):
        self.add_profile(name='Hub', base_url='https://index.docker.io')
        for image in (f'team/app@{DIGEST}', f'docker.io/team/app@{DIGEST}', f'registry-1.docker.io/t/a@{DIGEST}'):
            self.assertEqual(ms.image_registry_profile_for(ms.image_registry_host(image))['name'], 'Hub', image)

    def test_a_disabled_or_package_profile_is_never_matched(self):
        from models import db
        profile = self.add_profile()
        profile.enabled = False
        db.session.commit()
        self.assertIsNone(ms.image_registry_profile_for('harbor.corp.example'))
        self.add_profile(name='A maven one', base_url='https://maven.corp.example', ecosystem='maven',
                         protocol='maven_layout')
        self.assertIsNone(ms.image_registry_profile_for('maven.corp.example'))
        self.assertIsNone(ms.live_image_registry('A maven one'))

    def test_the_hosts_the_form_lists_are_usable_profiles_only_and_never_names(self):
        self.add_profile()
        self.add_profile(name='Bad TLS', base_url='https://bad.corp.example', verify_tls=False)
        self.assertEqual(ms.image_registry_hosts(), ['harbor.corp.example'])

    # the snapshot
    def test_a_queued_scan_freezes_the_profile_by_name_id_and_host_and_never_the_credential(self):
        profile = self.add_profile()
        job = self.queue_image()
        snapshot = job.config_snapshot
        self.assertEqual((snapshot['image_registry_profile'], snapshot['image_registry_id'],
                          snapshot['image_registry_host']), ('Harbor', profile.id, 'harbor.corp.example'))
        text = json.dumps(snapshot)
        for secret in (CREDENTIAL, 'robot$ci', profile.secret_setting_key):
            self.assertNotIn(secret, text)

    def test_a_scan_of_an_image_on_a_registry_with_no_profile_gets_no_new_key(self):
        self.add_profile()
        job = self.queue_image(self.image('other.example'))
        for key in ('image_registry_profile', 'image_registry_id', 'image_registry_host', 'image_registry_secret'):
            self.assertNotIn(key, job.config_snapshot)

    def test_a_scan_that_is_not_an_image_scan_never_looks_for_a_profile(self):
        self.add_profile()
        with patch.object(ms, 'image_registry_options', side_effect=AssertionError('looked')):
            job = self.enqueue(scanners=['Trivy'])
        self.assertNotIn('image_registry_profile', job.config_snapshot)

    def test_a_matching_profile_the_scan_may_not_use_refuses_the_scan_when_it_is_queued(self):
        from models import db
        profile = self.add_profile()
        profile.verify_tls = False
        db.session.commit()
        with self.assertRaises(ms.ManualScanConflict) as raised:
            self.queue_image()
        self.assertIn('cannot be used for image scans', str(raised.exception))

    # the profile page
    def save(self, **extra):
        data = {'name': 'Harbor', 'ecosystem': 'oci', 'protocol': 'oci_registry',
                'base_url': 'https://harbor.corp.example', 'auth_type': 'basic', 'username': 'robot$ci',
                'secret': CREDENTIAL, 'verify_tls': '1', 'timeout_seconds': '10', 'enabled': '1'}
        data.update(extra)
        data = {key: value for key, value in data.items() if value is not None}
        self.login(self.admin.id)
        with patch('services.package_registry_service._resolved_addresses_are_safe', return_value=True):
            response = self.client.post('/config/package-registries/save', data=data)
        self.assertEqual(response.status_code, 302)
        with self.client.session_transaction() as session:
            return [tuple(flashed) for flashed in session.pop('_flashes', [])]

    def profiles(self):
        from models import db
        from models.native import NativePackageRegistry
        db.session.expire_all()
        return db.session.query(NativePackageRegistry).filter_by(ecosystem='oci').all()

    def test_an_admin_saves_the_profile_and_its_credential_is_write_only(self):
        from models import SystemSetting, db
        from models.dashboard import AuditLog
        flashes = self.save()
        self.assertEqual(flashes, [('success', "Registry profile 'Harbor' saved.")])
        (profile,) = self.profiles()
        self.assertEqual((profile.protocol, profile.auth_type, profile.auth_header), ('oci_registry', 'basic', None))
        stored = db.session.get(SystemSetting, profile.secret_setting_key)
        self.assertEqual((stored.value, stored.is_secret), (CREDENTIAL, True))

        page = self.client.get('/config/package-registries')
        self.assertEqual(page.status_code, 200)
        body = page.get_data(as_text=True)
        self.assertIn('Harbor', body)
        self.assertIn('Used by Trivy Image manual scans for images on this host.', body)
        for text in (CREDENTIAL, 'oci-cred'):
            self.assertNotIn(text, body)
        self.assertIn('Leave blank to keep current credential', body)
        # no connection test for an image registry profile, no routing rule to point at it
        self.assertNotIn(f'/config/package-registries/{profile.id}/test', body)
        for row in db.session.query(AuditLog).all():
            self.assertNotIn(CREDENTIAL, json.dumps([row.detail, row.target_id, row.action], default=str))
        self.assertNotIn(CREDENTIAL, ' '.join(message for _category, message in flashes))

    def test_the_settings_pages_never_show_the_stored_credential(self):
        self.save()
        self.login(self.admin.id)
        for path in ('/config/settings/scans', '/config/package-registries'):
            response = self.client.get(path)
            self.assertNotIn(CREDENTIAL, response.get_data(as_text=True), path)

    def test_leaving_the_credential_blank_keeps_it_and_a_new_one_replaces_it(self):
        from models import SystemSetting, db
        self.save()
        (profile,) = self.profiles()
        self.save(profile_id=str(profile.id), secret='', username='robot$ci2')
        self.assertEqual(db.session.get(SystemSetting, profile.secret_setting_key).value, CREDENTIAL)
        self.save(profile_id=str(profile.id), secret='fresh-credential')
        db.session.expire_all()
        self.assertEqual(db.session.get(SystemSetting, profile.secret_setting_key).value, 'fresh-credential')

    def test_a_profile_with_no_credential_is_refused(self):
        flashes = self.save(secret='')
        self.assertEqual(flashes[0][0], 'danger')
        self.assertIn('A credential is required', flashes[0][1])
        self.assertEqual(self.profiles(), [])

    def test_the_address_must_be_https_host_only(self):
        for url in ('http://harbor.corp.example', 'https://harbor.corp.example/v2/', 'https://u:p@harbor.corp.example',
                    'https://harbor.corp.example/?a=b'):
            flashes = self.save(base_url=url)
            self.assertEqual(flashes[0][0], 'danger', url)
            self.assertEqual(self.profiles(), [], url)

    def test_tls_verification_has_no_switch_and_none_or_header_authentication_is_refused(self):
        self.assertEqual(self.save(auth_type='none')[0][0], 'danger')
        self.assertEqual(self.save(auth_type='header', auth_header='X-Token')[0][0], 'danger')
        self.assertEqual(self.profiles(), [])
        # REG-CA-01 (K3 b): the form has no switch; a save without one verifies, it is not a refusal.
        self.assertEqual(self.save(verify_tls=None)[0][0], 'success')
        (profile,) = self.profiles()
        self.assertTrue(profile.verify_tls)

    def test_a_bearer_profile_needs_no_user_name(self):
        self.assertEqual(self.save(auth_type='bearer', username='')[0][0], 'success')
        (profile,) = self.profiles()
        self.assertEqual(profile.auth_type, 'bearer')

    def test_several_enabled_profiles_per_host_each_with_its_own_name(self):
        # MS-07C-SEL K2 a: the "one host, one profile" rule is gone for image registry profiles; a name stays unique.
        self.save()
        self.assertEqual(self.save(name='Harbor again', secret='another')[0][0], 'success')
        self.assertEqual(self.save(name='Harbor spare', secret='another', enabled=None)[0][0], 'success')
        self.assertEqual(len(self.profiles()), 3)
        flashes = self.save(name='Harbor again', secret='another')
        self.assertEqual(flashes[0][0], 'danger')
        self.assertIn('already exists', flashes[0][1])
        # two enabled profiles on the host: a scan without a choice is refused, and names the field to send
        with self.assertRaises(ms.ManualScanConflict) as raised:
            self.queue_image()
        self.assertEqual(raised.exception.msgid, ms.IMAGE_REGISTRY_CHOICE_NEEDED)

    def test_changing_the_address_needs_the_credential_again(self):
        self.save()
        (profile,) = self.profiles()
        flashes = self.save(profile_id=str(profile.id), secret='', base_url='https://other.corp.example')
        self.assertEqual(flashes[0][0], 'danger')
        self.assertIn('Enter the credential again', flashes[0][1])
        self.assertEqual(self.profiles()[0].base_url, 'https://harbor.corp.example')
        self.assertEqual(self.save(profile_id=str(profile.id), secret='new', base_url='https://other.corp.example')[0][0],
                         'success')

    def test_a_stored_credential_never_follows_a_change_of_host_or_ecosystem_to_a_new_one(self):
        """MS-07C review: oci -> pypi -> oci must not carry the old credential to a new host, so the credential is asked
        for again whenever the host or the ecosystem changes, in every ecosystem."""
        from models import SystemSetting, db
        self.save()
        (profile,) = self.profiles()
        key = profile.secret_setting_key
        profile_id = profile.id
        # same host, other ecosystem
        flashes = self.save(profile_id=str(profile_id), secret='', ecosystem='pypi', protocol='pypi_simple',
                            base_url='https://harbor.corp.example/simple/', auth_type='bearer')
        self.assertEqual(flashes[0][0], 'danger')
        self.assertIn('Enter the credential again when you change the registry address or ecosystem', flashes[0][1])
        self.assertEqual(self.by_name()['Harbor'].ecosystem, 'oci')
        # other host, same ecosystem
        flashes = self.save(profile_id=str(profile_id), secret='', base_url='https://other.corp.example')
        self.assertEqual(flashes[0][0], 'danger')
        self.assertEqual(self.by_name()['Harbor'].base_url, 'https://harbor.corp.example')
        # a package profile too
        npm_form = dict(name='Nexus npm', ecosystem='npm', protocol='npm_registry', auth_type='bearer',
                        base_url='https://nexus.example/npm/')
        self.assertEqual(self.save(secret='npm-token', **npm_form)[0][0], 'success')
        npm_id = self.by_name()['Nexus npm'].id
        flashes = self.save(profile_id=str(npm_id), secret='',
                            **dict(npm_form, base_url='https://elsewhere.example/npm/'))
        self.assertEqual(flashes[0][0], 'danger')
        self.assertEqual(self.by_name()['Nexus npm'].base_url, 'https://nexus.example/npm/')
        # the same host and ecosystem keep the credential without asking; a new credential allows the move
        self.assertEqual(self.save(profile_id=str(npm_id), secret='',
                                   **dict(npm_form, base_url='https://nexus.example/other-path/'))[0][0], 'success')
        self.assertEqual(self.save(profile_id=str(profile_id), secret='fresh', ecosystem='pypi',
                                   protocol='pypi_simple', base_url='https://harbor.corp.example/simple/',
                                   auth_type='bearer')[0][0], 'success')
        db.session.expire_all()
        self.assertEqual(db.session.get(SystemSetting, key).value, 'fresh')

    def by_name(self):
        from models import db
        from models.native import NativePackageRegistry
        db.session.expire_all()
        return {p.name: p for p in db.session.query(NativePackageRegistry).all()}

    def test_a_profile_is_frozen_only_when_trivy_image_is_among_the_scanners(self):
        self.add_profile()
        job = self.enqueue(scanners=['Trivy'], image_ref=self.image())
        self.assertNotIn('image_registry_profile', job.config_snapshot)
        self.assertNotIn('image_registry_id', job.config_snapshot)

    def test_a_scan_with_the_build_sandbox_and_an_image_on_a_credentialed_registry_is_refused_when_queued(self):
        self.add_profile()
        self.gitlab.paths = ['pom.xml']
        self.enable_manual_scans(MANUAL_SCAN_SCANNERS='Trivy,Trivy Image,Dependency-Check',
                                 MANUAL_SCAN_IMAGE_SCAN_ENABLED='true', MANUAL_SCAN_BUILD_SCA_ENABLED='true',
                                 MANUAL_SCAN_BUILD_IMAGE='registry.example/scan-build-sandbox@sha256:' + 'c' * 64)
        with self.assertRaises(ms.ManualScanConflict) as raised:
            self.enqueue(scanners=['Dependency-Check', 'Trivy Image'], image_ref=self.image())
        self.assertIn('Run the image scan on its own', str(raised.exception))
        self.assertIn('harbor.corp.example', str(raised.exception))
        self.assertEqual(raised.exception.msgid, ms.IMAGE_REGISTRY_WITH_BUILD_SANDBOX)
        # the same combination on a registry with no profile is not refused for this reason, and the image scan alone is fine
        self.assertEqual(ms.image_registry_snapshot(self.image('public.example'), ['Dependency-Check']), {})
        self.assertEqual(ms.image_registry_snapshot(self.image(), ['Trivy Image'])['image_registry_host'],
                         'harbor.corp.example')

    def test_an_image_registry_profile_takes_no_routing_rule(self):
        from models import db
        from models.native import NativePackageRegistryRoute
        profile = self.add_profile()
        self.login(self.admin.id)
        response = self.client.post('/config/package-registry-routes/save', data={
            'name': 'x', 'registry_id': profile.id, 'match_type': 'default', 'priority': '100',
            'fallback_policy': 'authoritative', 'enabled': '1'})
        self.assertEqual(response.status_code, 302)
        self.assertEqual(db.session.query(NativePackageRegistryRoute).count(), 0)

    def test_the_connection_test_does_not_apply_to_an_image_registry_profile(self):
        profile = self.add_profile()
        self.login(self.admin.id)
        with patch('services.package_registry_service.check_registry_target', side_effect=AssertionError('called')):
            response = self.client.post(f'/config/package-registries/{profile.id}/test',
                                        data={'package_name': 'x', 'installed_version': '1'})
        self.assertEqual(response.status_code, 302)
        with self.client.session_transaction() as session:
            flashed = [message for _category, message in session.pop('_flashes', [])]
        self.assertTrue(any('does not apply to an image registry profile' in message for message in flashed), flashed)

    def test_a_package_catalog_never_resolves_an_image_registry_profile(self):
        """No-Fix and the content check resolve by route and ecosystem: an `oci` profile has neither."""
        from models import db
        from services.package_registry_service import RegistryCatalog
        profile = self.add_profile()
        catalog = RegistryCatalog(db.session)
        for ecosystem in ('pypi', 'npm', 'maven', 'nuget', 'oci'):
            self.assertEqual(catalog.resolve(ecosystem, 'com.example:lib'), [], ecosystem)
        pinned = catalog.resolve('maven', 'com.example:lib', pinned_profile_id=profile.id)
        self.assertEqual([target.config_error for target in pinned],
                         ['Pinned registry ecosystem no longer matches the finding.'])

    def test_the_run_form_lists_the_hosts_with_a_credential_and_never_the_profile_or_user(self):
        self.add_profile()
        self.login(self.maintainer.id)
        body = self.client.get('/manual-scans/run').get_data(as_text=True)
        self.assertIn('Private registries with a credential: harbor.corp.example', body)
        for text in (CREDENTIAL, 'robot$ci', 'PACKAGE_REGISTRY_'):
            self.assertNotIn(text, body)
