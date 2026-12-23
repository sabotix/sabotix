"""MS-07C-SEL (owner decision 2026-10-24, K1 a K2 a K3 a): choosing the registry login of a Trivy Image scan.

Plan: internal plan MS-07C. Not run by the implementer on a laptop: the VM runs it.

- A host may have several enabled OCI profiles; each is open to every Project (`bound_only` false) or only to the
  Products and Projects of its `n_package_registry_binding` rows. A bound profile whose rows are gone is usable by none.
- At queue the run's choice (`image_registry_id`: a profile id or "none") must be an enabled OCI profile on the image's
  host that the job's Project may use; with no choice the only usable profile is used and several refuse the scan with
  a sentence naming the field (the API path too). The snapshot and the audit row name the profile, never the credential.
- At dispatch the frozen profile must still be open to the job's Project; two profiles on one host never mix credentials.
- A Trivy Image definition keeps its login (`registry_login`) and its run fails when the login no longer fits.
- Migration 257 is safe to run again.
"""
import base64
import json
from unittest.mock import patch

import pytest

import services.manual_scan_service as ms
from tests.manual_scan_test_utils import FakeK8sTransport, ManualScanTestBase

HOST = 'harbor.corp.example'
DIGEST = 'sha256:' + 'e' * 64
IMAGE = f'{HOST}/team/api@{DIGEST}'
CREDENTIAL_A = 'oci-cred-a-7f31-never-shown'
CREDENTIAL_B = 'oci-cred-b-2c88-never-shown'
USER_A = 'robot$ci-a'
USER_B = 'robot$ci-b'


# -- the choice as posted, and the binding rule ---------------------------------------------------------------------------

@pytest.mark.parametrize('raw, parsed', [
    (None, None), ('none', 'none'), ('NONE', 'none'), (' none ', 'none'), (5, 5), ('7', 7), (' 12 ', 12),
])
def test_a_choice_is_no_choice_none_or_a_profile_id(raw, parsed):
    assert ms.parse_image_registry_choice(raw) == parsed


@pytest.mark.parametrize('raw', ['', ' ', '0', 0, -1, True, False, 'abc', '1.5', '12345678901', 'none,1', [1]])
def test_anything_else_is_not_a_choice(raw):
    with pytest.raises(ValueError):
        ms.parse_image_registry_choice(raw)


def test_an_open_profile_is_usable_by_every_project_and_a_bound_one_only_by_its_rows():
    open_profile = {'id': 1, 'bound_only': False}
    bound = {'id': 2, 'bound_only': True}
    bindings = {2: ({10}, {20})}
    assert ms.image_registry_usable_by(open_profile, {}, project_id=99, product_id=98)
    assert ms.image_registry_usable_by(open_profile, {}, project_id=None, product_id=None)
    assert ms.image_registry_usable_by(bound, bindings, project_id=20, product_id=None)      # the Project's row
    assert ms.image_registry_usable_by(bound, bindings, project_id=21, product_id=10)        # its Product's row
    assert not ms.image_registry_usable_by(bound, bindings, project_id=21, product_id=11)    # another Project
    assert not ms.image_registry_usable_by(bound, {}, project_id=20, product_id=10)          # rows gone: nobody
    assert not ms.image_registry_usable_by(bound, bindings, project_id=None, product_id=None)
    assert not ms.image_registry_usable_by(None, bindings, project_id=20, product_id=10)


# -- the database -----------------------------------------------------------------------------------------------------------

class RegistryChoiceTestCase(ManualScanTestBase):

    def setUp(self):
        super().setUp()
        from models import db
        from models.native import NativeEnvironment, NativeProduct, NativeProject
        self.enable_manual_scans(MANUAL_SCAN_SCANNERS='Trivy,Trivy Image', MANUAL_SCAN_IMAGE_SCAN_ENABLED='true')
        self.admin = self.make_user('admin-sel', role='admin')
        self.other_portfolio = NativeProduct(name='OtherPortfolio')
        db.session.add(self.other_portfolio)
        db.session.flush()
        self.other_project = NativeProject(name='other-service', prod_type_id=self.other_portfolio.id)
        db.session.add(self.other_project)
        db.session.flush()
        self.other_environment = NativeEnvironment(name='Tag Release', product_id=self.other_project.id,
                                                   source_code_management_uri='https://gitlab.example.com/o/s')
        db.session.add(self.other_environment)
        db.session.commit()

    def add_profile(self, name, host=HOST, credential=CREDENTIAL_A, username=USER_A, bound_only=False, products=(),
                    projects=(), **overrides):
        from models import SystemSetting, db
        from models.native import NativePackageRegistry, NativePackageRegistryBinding
        values = dict(name=name, ecosystem='oci', protocol='oci_registry', base_url=f'https://{host}',
                      auth_type='basic', username=username, verify_tls=True, enabled=True, bound_only=bound_only)
        values.update(overrides)
        profile = NativePackageRegistry(**values)
        db.session.add(profile)
        db.session.flush()
        profile.secret_setting_key = f'PACKAGE_REGISTRY_{profile.id}_SECRET'
        db.session.add(SystemSetting(key=profile.secret_setting_key, value=credential, is_secret=True))
        for product in products:
            db.session.add(NativePackageRegistryBinding(registry_id=profile.id, product_id=product.id))
        for project in projects:
            db.session.add(NativePackageRegistryBinding(registry_id=profile.id, project_id=project.id))
        db.session.commit()
        return profile

    def enqueue(self, environment=None, **kwargs):
        # One active scan per Environment: these tests queue several in a row, so the slot is freed first.
        from models import db
        from models.manual_scan import ManualScanActiveSlot
        db.session.query(ManualScanActiveSlot).delete()
        db.session.commit()
        return super().enqueue(environment=environment, **kwargs)

    def queue(self, environment=None, image=IMAGE, **kwargs):
        return self.enqueue(environment=environment, scanners=['Trivy Image'], image_ref=image, **kwargs)

    def frozen(self, job):
        snapshot = job.config_snapshot
        return snapshot.get('image_registry_profile'), snapshot.get('image_registry_id'), snapshot.get('image_registry_host')

    def refused(self, msgid, **kwargs):
        with self.assertRaises(ms.ManualScanConflict) as raised:
            self.queue(**kwargs)
        self.assertEqual(raised.exception.msgid, msgid)
        return str(raised.exception)

    def unbind(self, profile):
        from models import db
        from models.native import NativePackageRegistryBinding
        db.session.query(NativePackageRegistryBinding).filter_by(registry_id=profile.id).delete()
        db.session.commit()


class BindingRulesTest(RegistryChoiceTestCase):

    def test_an_unbound_profile_is_open_to_every_project(self):
        profile = self.add_profile('Harbor CI')
        self.assertEqual(self.frozen(self.queue()), ('Harbor CI', profile.id, HOST))
        self.assertEqual(self.frozen(self.queue(self.other_environment)), ('Harbor CI', profile.id, HOST))

    def test_a_project_bound_profile_is_used_only_by_that_project(self):
        profile = self.add_profile('Harbor team', bound_only=True, projects=[self.project])
        self.assertEqual(self.frozen(self.queue()), ('Harbor team', profile.id, HOST))
        self.assertEqual(self.frozen(self.queue(self.other_environment)), (None, None, None))

    def test_a_product_bound_profile_covers_the_projects_of_that_product_only(self):
        profile = self.add_profile('Harbor portfolio', bound_only=True, products=[self.portfolio])
        self.assertEqual(self.frozen(self.queue()), ('Harbor portfolio', profile.id, HOST))
        self.assertEqual(self.frozen(self.queue(self.other_environment)), (None, None, None))

    def test_a_bound_profile_whose_rows_are_gone_is_used_by_no_project(self):
        profile = self.add_profile('Harbor orphan', bound_only=True, projects=[self.project])
        self.unbind(profile)
        self.assertEqual(self.frozen(self.queue()), (None, None, None))
        self.refused(ms.IMAGE_REGISTRY_CHOICE_REFUSED, image_registry_id=profile.id)

    def test_deleting_the_last_bound_project_never_opens_the_login_to_every_project(self):
        from sqlalchemy import text

        from models import db
        from models.native import NativePackageRegistry, NativePackageRegistryBinding, NativeProject
        lone = NativeProject(name='lone-service', prod_type_id=self.portfolio.id)
        db.session.add(lone)
        db.session.commit()
        profile = self.add_profile('Harbor lone', bound_only=True, projects=[lone])
        db.session.execute(text('DELETE FROM n_product WHERE id = :id'), {'id': lone.id})
        db.session.commit()
        db.session.expire_all()
        self.assertEqual(db.session.query(NativePackageRegistryBinding).count(), 0)     # ON DELETE CASCADE
        self.assertTrue(db.session.get(NativePackageRegistry, profile.id).bound_only)
        self.assertEqual(self.frozen(self.queue()), (None, None, None))

    def test_the_run_form_lists_only_the_logins_this_project_may_use_by_name_and_host(self):
        mine = self.add_profile('Harbor mine', bound_only=True, projects=[self.project])
        self.add_profile('Harbor theirs', bound_only=True, projects=[self.other_project], credential=CREDENTIAL_B,
                         username=USER_B)
        self.add_profile('Quay theirs', host='quay.corp.example', bound_only=True, projects=[self.other_project])
        choices = ms.image_registry_run_choices(self.project.id)
        self.assertEqual(choices['profiles'], [{'id': mine.id, 'name': 'Harbor mine', 'host': HOST}])
        self.assertEqual(choices['blocked_hosts'], ['quay.corp.example'])
        self.login(self.maintainer.id)
        body = self.client.get('/scans/run', query_string={'environment_id': self.environment.id}).get_data(as_text=True)
        self.assertIn('name="image_registry_id"', body)
        self.assertIn(f'value="{mine.id}" data-host="{HOST}"', body)
        self.assertIn('Harbor mine (harbor.corp.example)', body)
        self.assertNotIn('Harbor theirs', body)
        self.assertIn('data-blocked-hosts="quay.corp.example"', body)
        self.assertIn('This registry has a login, but not for this Project.', body)
        for secret in (CREDENTIAL_A, CREDENTIAL_B, USER_A, USER_B, 'PACKAGE_REGISTRY_'):
            self.assertNotIn(secret, body)


class QueueValidationTest(RegistryChoiceTestCase):

    def test_several_usable_profiles_on_one_host_need_a_choice(self):
        first = self.add_profile('Harbor CI')
        second = self.add_profile('Harbor release', credential=CREDENTIAL_B, username=USER_B)
        sentence = self.refused(ms.IMAGE_REGISTRY_CHOICE_NEEDED)
        self.assertIn('image_registry_id', sentence)
        self.assertIn(HOST, sentence)
        self.assertEqual(self.frozen(self.queue(image_registry_id=second.id)), ('Harbor release', second.id, HOST))
        self.assertEqual(self.frozen(self.queue(image_registry_id=str(first.id))), ('Harbor CI', first.id, HOST))
        no_login = self.queue(image_registry_id='none')
        for key in ('image_registry_profile', 'image_registry_id', 'image_registry_host'):
            self.assertNotIn(key, no_login.config_snapshot)

    def test_the_one_usable_profile_among_several_on_the_host_is_used_without_a_choice(self):
        mine = self.add_profile('Harbor open')
        self.add_profile('Harbor theirs', bound_only=True, projects=[self.other_project])
        self.assertEqual(self.frozen(self.queue()), ('Harbor open', mine.id, HOST))

    def test_a_choice_the_project_may_not_use_is_refused(self):
        from models import db
        theirs = self.add_profile('Harbor theirs', bound_only=True, projects=[self.other_project])
        elsewhere = self.add_profile('Quay', host='quay.corp.example')
        disabled = self.add_profile('Harbor off', enabled=False)
        maven = self.add_profile('Maven one', host='maven.corp.example', ecosystem='maven', protocol='maven_layout')
        for profile in (theirs, elsewhere, disabled, maven):
            sentence = self.refused(ms.IMAGE_REGISTRY_CHOICE_REFUSED, image_registry_id=profile.id)
            self.assertIn(HOST, sentence)
        self.refused(ms.IMAGE_REGISTRY_CHOICE_REFUSED, image_registry_id=987654)
        self.assertEqual(db.session.query(ms.ManualScanJob).count(), 0)

    def test_a_choice_that_is_not_an_id_or_none_is_refused(self):
        self.add_profile('Harbor CI')
        self.refused(ms.IMAGE_REGISTRY_CHOICE_INVALID, image_registry_id='')
        self.refused(ms.IMAGE_REGISTRY_CHOICE_INVALID, image_registry_id='harbor')

    def test_a_chosen_profile_that_image_scans_may_not_use_is_still_refused(self):
        profile = self.add_profile('Harbor weak', auth_type='header')
        with self.assertRaises(ms.ManualScanConflict) as raised:
            self.queue(image_registry_id=profile.id)
        self.assertIn('cannot be used for image scans', str(raised.exception))

    def test_the_snapshot_and_the_audit_row_name_the_profile_and_never_the_credential(self):
        from models import db
        from models.dashboard import AuditLog
        profile = self.add_profile('Harbor CI')
        job = self.queue(audit_action='manual_scan_enqueued', audit_actor=self.maintainer, audit_detail='queued')
        row = db.session.query(AuditLog).filter_by(action='manual_scan_enqueued').one()
        self.assertIn(f'image_registry=Harbor CI id={profile.id} host={HOST}', row.detail)
        for text in (json.dumps(job.config_snapshot), row.detail):
            for secret in (CREDENTIAL_A, USER_A, profile.secret_setting_key):
                self.assertNotIn(secret, text)

    def test_the_api_takes_image_registry_id_and_refuses_an_empty_one(self):
        from services import rate_limiter
        from services.api_token_service import generate_api_token
        first = self.add_profile('Harbor CI')
        self.add_profile('Harbor release', credential=CREDENTIAL_B, username=USER_B)
        rate_limiter.limiter.reset()
        self.addCleanup(rate_limiter.limiter.reset)
        _, raw = generate_api_token('ci-sel', scopes='scan', project_ids=[self.project.id])
        from models import db
        db.session.commit()

        def post(**body):
            from flask import g
            for key in ('api_token', 'api_client', '_login_user', 'upload_rejection_token'):
                g.pop(key, None)
            payload = {'ref': 'main', 'environment_id': self.environment.id, 'scanner': 'Trivy Image',
                       'image_ref': IMAGE}
            payload.update(body)
            with patch('services.scan_runner_service.dispatch_job', return_value={'dispatched': False}):
                return self.client.post('/api/v3/scans/', data=json.dumps(payload), content_type='application/json',
                                        headers={'Authorization': f'Token {raw}'})

        several = post()
        self.assertEqual(several.status_code, 409, several.get_json())
        self.assertIn('image_registry_id', several.get_json()['detail'])
        for empty in ('', None, True, 0):
            response = post(image_registry_id=empty)
            self.assertEqual(response.status_code, 400, (empty, response.get_json()))
        chosen = post(image_registry_id=first.id)
        self.assertEqual(chosen.status_code, 201, chosen.get_json())
        job = db.session.get(ms.ManualScanJob, chosen.get_json()['id'])
        self.assertEqual(job.config_snapshot['image_registry_id'], first.id)
        self.assertEqual(post(image_registry_id='none').status_code, 409)   # one active scan per Environment
        self.assertNotIn(CREDENTIAL_A, json.dumps(chosen.get_json()))

    def test_the_run_form_posts_the_choice(self):
        second = self.add_profile('Harbor CI')
        self.add_profile('Harbor release', credential=CREDENTIAL_B, username=USER_B)
        self.login(self.maintainer.id)
        with patch('services.scan_runner_service.dispatch_job', return_value={'dispatched': False}):
            response = self.client.post('/scans/run', data={
                'environment_id': self.environment.id, 'ref': 'main', 'scanner': 'Trivy Image', 'image_ref': IMAGE,
                'image_registry_id': str(second.id)})
        self.assertEqual(response.status_code, 302)
        job = self._only_job()
        self.assertEqual(job.config_snapshot['image_registry_id'], second.id)

    def test_the_run_form_without_a_choice_among_several_is_refused_with_the_sentence(self):
        self.add_profile('Harbor CI')
        self.add_profile('Harbor release', credential=CREDENTIAL_B, username=USER_B)
        self.login(self.maintainer.id)
        with patch('services.scan_runner_service.dispatch_job', return_value={'dispatched': False}):
            response = self.client.post('/scans/run', data={
                'environment_id': self.environment.id, 'ref': 'main', 'scanner': 'Trivy Image', 'image_ref': IMAGE,
                'image_registry_id': ''})
        self.assertEqual(response.status_code, 302)
        with self.client.session_transaction() as session:
            flashed = [message for _category, message in session.pop('_flashes', [])]
        self.assertTrue(any('several registry logins' in message for message in flashed), flashed)

    def _only_job(self):
        from models import db
        return db.session.query(ms.ManualScanJob).one()


class DispatchTest(RegistryChoiceTestCase):

    def setUp(self):
        super().setUp()
        self.transport = FakeK8sTransport()
        self.k8s = self.k8s_client(self.transport)

    def dispatch(self, job):
        from models import db
        from services import scan_runner_service as runner
        return runner.dispatch_job(db.session, job, k8s_client=self.k8s)

    def test_two_profiles_on_one_host_never_mix_credentials(self):
        self.add_profile('Harbor CI', credential=CREDENTIAL_A, username=USER_A)
        second = self.add_profile('Harbor release', credential=CREDENTIAL_B, username=USER_B)
        job = self.queue(image_registry_id=second.id)
        result = self.dispatch(job)
        self.assertTrue(result['dispatched'], result)
        data = self.transport.secret_data(f'secops-image-registry-{job.id}-1')
        config = json.loads(data['.dockerconfigjson'])
        self.assertEqual(list(config['auths']), [HOST])
        pair = base64.b64decode(config['auths'][HOST]['auth']).decode()
        self.assertTrue(pair == f'{USER_B}:{CREDENTIAL_B}', 'the Secret is not the chosen profile\'s login')
        everything = json.dumps({name: self.transport.secret_data(name) for name in self.transport.secrets})
        self.assertFalse(CREDENTIAL_A in everything or USER_A in everything, 'the other profile\'s login was written')
        pod = self.transport.jobs[f'mscan-{job.id}-1']['spec']['template']['metadata']['labels']
        self.assertEqual(pod.get('secops.io/image-registry'), f'image-registry-{second.id}')

    def test_a_profile_no_longer_open_to_the_project_fails_the_job_with_a_sentence(self):
        profile = self.add_profile('Harbor team', bound_only=True, projects=[self.project])
        job = self.queue()
        self.unbind(profile)
        result = self.dispatch(job)
        self.assertFalse(result['dispatched'])
        self.assertIn('may no longer be used by this Project', result['reason'])
        self.assertIn(job.status, (ms.FAILED, ms.DEAD_LETTER))
        self.assertEqual(self.transport.secrets, {})
        self.assertNotIn(CREDENTIAL_A, result['reason'])

    def test_a_profile_rebound_to_another_project_fails_the_job(self):
        from models import db
        from models.native import NativePackageRegistryBinding
        profile = self.add_profile('Harbor team', bound_only=True, projects=[self.project])
        job = self.queue()
        self.unbind(profile)
        db.session.add(NativePackageRegistryBinding(registry_id=profile.id, project_id=self.other_project.id))
        db.session.commit()
        result = self.dispatch(job)
        self.assertFalse(result['dispatched'])
        self.assertIn('may no longer be used by this Project', result['reason'])

    def test_an_open_profile_made_bound_without_the_project_fails_the_job(self):
        from models import db
        profile = self.add_profile('Harbor open')
        job = self.queue()
        profile.bound_only = True
        db.session.commit()
        result = self.dispatch(job)
        self.assertFalse(result['dispatched'])
        self.assertIn('may no longer be used by this Project', result['reason'])

    def test_a_profile_moved_to_another_host_or_disabled_still_fails_as_before(self):
        from models import db
        profile = self.add_profile('Harbor CI')
        job = self.queue()
        profile.base_url = 'https://other.corp.example'
        db.session.commit()
        result = self.dispatch(job)
        self.assertFalse(result['dispatched'])
        self.assertIn('gone, disabled or changed', result['reason'])


class SavedDefinitionTest(RegistryChoiceTestCase):

    def definition(self, options):
        from models import db
        from models.manual_scan import ScanDefinition
        row = ScanDefinition(project_id=self.project.id, name='image-scan', scanner='Trivy Image', options=options,
                             extra_args=[], scope_paths=[], enabled=True, version=1)
        db.session.add(row)
        db.session.commit()
        return row

    def test_a_definition_keeps_its_login_and_its_run_uses_it(self):
        self.add_profile('Harbor CI')
        second = self.add_profile('Harbor release', credential=CREDENTIAL_B, username=USER_B)
        row = self.definition({'registry_login': second.id})
        job = self.enqueue(definition=row, image_ref=IMAGE)
        self.assertEqual(self.frozen(job), ('Harbor release', second.id, HOST))
        self.assertNotIn('image_registry_choice', job.config_snapshot)     # not an argv snapshot key
        self.assertEqual(job.config_snapshot['definition_options'], {'registry_login': second.id})

    def test_a_definition_that_keeps_no_login_runs_without_one(self):
        self.add_profile('Harbor CI')
        job = self.enqueue(definition=self.definition({'registry_login': 'none'}), image_ref=IMAGE)
        self.assertNotIn('image_registry_profile', job.config_snapshot)

    def test_a_kept_login_that_no_longer_fits_fails_the_run_with_a_sentence(self):
        from models import db
        profile = self.add_profile('Harbor team', bound_only=True, projects=[self.project])
        row = self.definition({'registry_login': profile.id})
        self.unbind(profile)
        with self.assertRaises(ms.ManualScanConflict) as raised:
            self.enqueue(definition=row, image_ref=IMAGE)
        self.assertEqual(raised.exception.msgid, ms.IMAGE_REGISTRY_DEFINITION_REFUSED)
        self.assertIn('image-scan', str(raised.exception))
        profile.bound_only = False
        profile.enabled = False
        db.session.commit()
        with self.assertRaises(ms.ManualScanConflict) as raised:
            self.enqueue(definition=row, image_ref=IMAGE)
        self.assertEqual(raised.exception.msgid, ms.IMAGE_REGISTRY_DEFINITION_REFUSED)

    def test_a_run_of_a_definition_may_not_swap_its_login(self):
        first = self.add_profile('Harbor CI')
        second = self.add_profile('Harbor release', credential=CREDENTIAL_B, username=USER_B)
        row = self.definition({'registry_login': first.id})
        with self.assertRaises(ms.ManualScanConflict) as raised:
            self.enqueue(definition=row, image_ref=IMAGE, image_registry_id=second.id)
        self.assertEqual(raised.exception.msgid, ms.IMAGE_REGISTRY_DEFINITION_KEEPS_LOGIN)
        self.assertEqual(self.frozen(self.enqueue(definition=row, image_ref=IMAGE, image_registry_id=first.id)),
                         ('Harbor CI', first.id, HOST))

    def test_the_option_is_validated_and_checked_against_the_owner_when_saved(self):
        from services import scan_definition_service as sds
        mine = self.add_profile('Harbor mine', bound_only=True, projects=[self.project])
        theirs = self.add_profile('Harbor theirs', bound_only=True, projects=[self.other_project])
        self.assertEqual(sds.validate_options('Trivy Image', {'registry_login': str(mine.id)}),
                         {'registry_login': mine.id})
        self.assertEqual(sds.validate_options('Trivy Image', {'registry_login': ''}), {})
        with self.assertRaises(sds.ScanDefinitionError):
            sds.validate_options('Trivy Image', {'registry_login': 'harbor'})
        with self.assertRaises(sds.ScanDefinitionError):
            sds.validate_options('Trivy', {'registry_login': 'none'})
        with self.assertRaises(sds.ScanDefinitionError):
            sds.create_definition(ms.db.session, self.maintainer, project_id=self.project.id, name='theirs',
                                  scanner='Trivy Image', options={'registry_login': theirs.id})
        row = sds.create_definition(ms.db.session, self.maintainer, project_id=self.project.id, name='mine',
                                    scanner='Trivy Image', options={'registry_login': mine.id})
        self.assertEqual(row.options, {'registry_login': mine.id})

    def test_the_definition_form_offers_the_logins_by_name_and_host_and_never_the_credential(self):
        mine = self.add_profile('Harbor mine', bound_only=True, projects=[self.project])
        self.add_profile('Harbor theirs', bound_only=True, projects=[self.other_project], credential=CREDENTIAL_B)
        self.login(self.maintainer.id)
        body = self.client.get(f'/project/{self.project.id}/scan-definitions/new',
                               query_string={'scanner': 'Trivy Image'}).get_data(as_text=True)
        self.assertIn('data-definition-option="registry_login"', body)
        self.assertIn(f'<option value="{mine.id}"', body)
        self.assertIn('Harbor mine (harbor.corp.example)</option>', body)
        self.assertNotIn('Harbor theirs', body)
        for secret in (CREDENTIAL_A, CREDENTIAL_B, USER_A, 'PACKAGE_REGISTRY_'):
            self.assertNotIn(secret, body)


class ProfilePageTest(RegistryChoiceTestCase):

    def save(self, **extra):
        data = {'name': 'Harbor CI', 'ecosystem': 'oci', 'protocol': 'oci_registry', 'base_url': f'https://{HOST}',
                'auth_type': 'basic', 'username': USER_A, 'secret': CREDENTIAL_A, 'timeout_seconds': '10',
                'enabled': '1'}
        data.update(extra)
        data = {key: value for key, value in data.items() if value is not None}
        self.login(self.admin.id)
        with patch('services.package_registry_service._resolved_addresses_are_safe', return_value=True):
            response = self.client.post('/config/package-registries/save', data=data)
        self.assertEqual(response.status_code, 302)
        with self.client.session_transaction() as session:
            return [tuple(flashed) for flashed in session.pop('_flashes', [])]

    def profile(self, name):
        from models import db
        from models.native import NativePackageRegistry
        db.session.expire_all()
        return db.session.query(NativePackageRegistry).filter_by(name=name).one()

    def bindings(self, profile):
        from models import db
        from models.native import NativePackageRegistryBinding as Binding
        return sorted(((row.product_id, row.project_id)
                       for row in db.session.query(Binding).filter_by(registry_id=profile.id)),
                      key=lambda pair: (pair[0] or 0, pair[1] or 0))

    def test_two_enabled_profiles_on_one_host_are_allowed_with_different_names(self):
        self.assertEqual(self.save()[0][0], 'success')
        self.assertEqual(self.save(name='Harbor release', secret=CREDENTIAL_B)[0][0], 'success')
        flashes = self.save(name='Harbor release', secret=CREDENTIAL_B)
        self.assertEqual(flashes[0][0], 'danger')
        self.assertIn('already exists', flashes[0][1])

    def test_the_bindings_are_saved_audited_and_shown_by_name(self):
        from models import db
        from models.dashboard import AuditLog
        flashes = self.save(bound_only='1', binding_project=[str(self.project.id)],
                            binding_product=[str(self.other_portfolio.id)])
        self.assertEqual(flashes[0][0], 'success', flashes)
        profile = self.profile('Harbor CI')
        self.assertTrue(profile.bound_only)
        self.assertEqual(self.bindings(profile), [(None, self.project.id), (self.other_portfolio.id, None)])
        row = db.session.query(AuditLog).filter_by(action='create_package_registry').one()
        self.assertIn(f'Harbor CI (oci_registry, {HOST})', row.detail)
        self.assertIn('scope: bound', row.detail)
        self.assertIn(f'+project {self.project.id} (demo-service)', row.detail)
        self.assertIn(f'+product {self.other_portfolio.id} (OtherPortfolio)', row.detail)
        for secret in (CREDENTIAL_A, USER_A, profile.secret_setting_key):
            self.assertNotIn(secret, row.detail)
        page = self.client.get('/config/package-registries').get_data(as_text=True)
        self.assertIn('Only: OtherPortfolio, demo-service', page)
        self.assertIn('name="binding_project"', page)
        self.assertNotIn(CREDENTIAL_A, page)

    def test_every_project_keeps_no_rows_and_unbinding_is_audited(self):
        from models import db
        from models.dashboard import AuditLog
        self.save(bound_only='1', binding_project=[str(self.project.id)])
        profile = self.profile('Harbor CI')
        flashes = self.save(profile_id=str(profile.id), secret='', bound_only='0',
                            binding_project=[str(self.project.id)])
        self.assertEqual(flashes[0][0], 'success', flashes)
        profile = self.profile('Harbor CI')
        self.assertFalse(profile.bound_only)
        self.assertEqual(self.bindings(profile), [])
        row = db.session.query(AuditLog).filter_by(action='update_package_registry').one()
        self.assertIn('scope: every project', row.detail)
        self.assertIn(f'-project {self.project.id}', row.detail)

    def test_bound_with_nothing_ticked_is_kept_and_a_missing_project_is_refused(self):
        self.assertEqual(self.save(bound_only='1')[0][0], 'success')
        profile = self.profile('Harbor CI')
        self.assertTrue(profile.bound_only)
        self.assertEqual(self.bindings(profile), [])
        page = self.client.get('/config/package-registries').get_data(as_text=True)
        self.assertIn('No Project may use it', page)
        flashes = self.save(profile_id=str(profile.id), secret='', bound_only='1', binding_project=['987654'])
        self.assertEqual(flashes[0][0], 'danger')
        self.assertIn('no longer exists', flashes[0][1])

    def test_a_package_profile_keeps_no_bindings(self):
        flashes = self.save(name='PyPI internal', ecosystem='pypi', protocol='pypi_simple',
                            base_url='https://pypi.corp.example/simple/', auth_type='none', username='', secret='',
                            bound_only='1', binding_project=[str(self.project.id)])
        self.assertEqual(flashes[0][0], 'success', flashes)
        profile = self.profile('PyPI internal')
        self.assertFalse(profile.bound_only)
        self.assertEqual(self.bindings(profile), [])

    def test_deleting_a_profile_deletes_its_bindings(self):
        from models import db
        from models.native import NativePackageRegistryBinding
        profile = self.add_profile('Harbor team', bound_only=True, projects=[self.project])
        self.login(self.admin.id)
        response = self.client.post(f'/config/package-registries/{profile.id}/delete')
        self.assertEqual(response.status_code, 302)
        db.session.expire_all()
        self.assertEqual(db.session.query(NativePackageRegistryBinding).count(), 0)


class Migration257Test(RegistryChoiceTestCase):

    def test_migration_257_is_safe_to_run_again(self):
        from sqlalchemy import text

        from models import db
        from services import migration_service
        from tests import pg_support
        self.assertFalse(migration_service._migrate_257_package_registry_bindings(self.app))  # built by the schema
        profile_id = self.add_profile('Harbor team', bound_only=True, projects=[self.project]).id
        db.session.remove()
        with db.engine.begin() as conn:
            conn.execute(text('DROP TABLE n_package_registry_binding'))
            conn.execute(text('ALTER TABLE n_package_registry DROP COLUMN bound_only'))
        self.assertTrue(migration_service._migrate_257_package_registry_bindings(self.app))
        self.assertFalse(migration_service._migrate_257_package_registry_bindings(self.app))
        with db.engine.connect() as conn:
            bound = conn.execute(text('SELECT bound_only FROM n_package_registry WHERE id = :id'),
                                 {'id': profile_id}).scalar()
            indexes = set(pg_support.index_details(conn, 'n_package_registry_binding'))
            checks = {row[0] for row in conn.execute(text(
                "SELECT conname FROM pg_constraint WHERE conrelid = to_regclass('n_package_registry_binding') "
                "AND contype = 'c'"))}
        self.assertIs(bound, False)                 # the default: open to every Project, as before
        self.assertIn('uq_package_registry_binding_product', indexes)
        self.assertIn('uq_package_registry_binding_project', indexes)
        self.assertIn('ck_package_registry_binding_one', checks)
        self.assertIn('257_package_registry_bindings', [name for name, _fn in migration_service._migration_list()])
