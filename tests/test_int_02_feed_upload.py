"""INT-02 part 4: the intel feed upload form and its card (POST /config/vuln-intel/feed, GET /config/vuln-intel).

Checked here:
- a developer is sent away and nothing is applied; an admin uploads a bundle, is told it started, and the apply runs in
  a thread under Job Health (`scheduled_job_run`, job `intel_feed_apply`), audited as that admin;
- a file that is not a zip, a bad signature, a package out of order (older, a delta without its snapshot) and a busy
  lock are each answered at once with a message; a bad package is recorded as the card's last failed attempt and
  changes no data; "allow older" lets a rollback through;
- over 1 GiB is a 413 (the declared length is simulated: nothing that size is built), and the byte limit holds for an
  upload that declares none; a temporary file never outlives the request or the thread;
- the thread reports a partly applied package to Job Health as `partial`, and an exception nobody expected as `failed`
  without its text; the job has its runtime limit and is not flagged as a double fire;
- the card shows the sequence, kind, key, dates, each section's state and the last failed attempt, in Turkish too;
- INT-03 part 6 (K8 = 1): with no licence installed and SECOPS_LICENCE_REQUIRED unset, as here, the upload is what it
  was; a licence in force that is not active refuses it (tests/test_int_03_licence_effects.py), and so does an active
  one that leaves the `intel_feed` right out (the follow-up to part 6, checked here for the route's own contract and
  there for every state).

The route has no hook for a test key. The tests set `intel_feed_keys.TRUSTED_KEYS`, which is what a release does when it
adds the production key; the keys themselves are made by the test (tests/intel_feed_support.py).
"""
import io
import os
import re
import sys
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services import intel_feed_keys, intel_feed_service as feed
from tests import test_int_02_feed_apply as base
from tests.intel_feed_support import FeedBuilder, FeedSigner, kev_catalog
from utils.errors import N_

URL = '/config/vuln-intel/feed'
PAGE = '/config/vuln-intel'
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _join_upload_threads(timeout=120):
    """The upload thread has no handle the test could hold, but it has a name."""
    for thread in threading.enumerate():
        if thread.name == feed.UPLOAD_THREAD_NAME:
            thread.join(timeout)
    return [thread for thread in threading.enumerate() if thread.name == feed.UPLOAD_THREAD_NAME]


class _UploadCase(base._FeedCase):

    def setUp(self):
        super().setUp()
        from models import ScheduledJobRun
        keys = mock.patch.object(intel_feed_keys, 'TRUSTED_KEYS', (self.signer.key,))
        keys.start()
        self.addCleanup(keys.stop)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        temp = mock.patch.object(tempfile, 'tempdir', self.tmp.name)
        temp.start()
        self.addCleanup(temp.stop)
        self.db.session.query(ScheduledJobRun).filter_by(job_name=feed.JOB_NAME).delete()
        self.db.session.commit()
        self.addCleanup(_join_upload_threads)
        # No licence flag from the shell running the tests: with it, the upload refuses every package (INT-03 K8).
        environment = mock.patch.dict(os.environ)
        environment.start()
        self.addCleanup(environment.stop)
        os.environ.pop('SECOPS_LICENCE_REQUIRED', None)

    # -- people and requests --------------------------------------------------

    def client_for(self, role, *, locale=None):
        from flask_babel import refresh
        from models import User
        uid = f'int02-up-{role}' + (f'-{locale}' if locale else '')
        if self.db.session.get(User, uid) is None:
            user = User(id=uid, name=uid, email=f'{uid}@example.com')
            user.role = role
            user.locale = locale
            self.db.session.add(user)
            self.db.session.commit()
        refresh()
        self.app.config['WTF_CSRF_ENABLED'] = False
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = uid
            sess['_fresh'] = True
        return client, uid

    def upload(self, client, bundle, *, filename='feed.zip', **form):
        data = {'feed_bundle': (bundle, filename)}
        data.update(form)
        return client.post(URL, data=data, content_type='multipart/form-data')

    @staticmethod
    def flashes(client):
        """The messages flashed since the last call (no page was rendered to show and clear them)."""
        with client.session_transaction() as sess:
            return [tuple(item) for item in sess.pop('_flashes', [])]

    # -- what a request leaves behind ----------------------------------------

    def runs(self, **filters):
        from models.native import NativeIntelFeedApply
        return self.query(NativeIntelFeedApply).filter_by(**filters).order_by(NativeIntelFeedApply.id).all()

    def job_runs(self):
        from models import ScheduledJobRun
        self.db.session.expire_all()
        return self.query(ScheduledJobRun).filter_by(job_name=feed.JOB_NAME).order_by(ScheduledJobRun.id).all()

    def assert_nothing_applied(self):
        """No data table changed, no package is applied, no thread ran, no temporary file is left."""
        self.assertEqual(self.counts(), {table: 0 for table in self.counts()})
        self.assertEqual(self.listed(), set())
        self.assertIsNone(feed.feed_status(self.db.session)['applied'])
        self.assertEqual(self.job_runs(), [])
        self.assertEqual(os.listdir(self.tmp.name), [])


class AccessAndApplyTestCase(_UploadCase):

    def test_a_developer_is_sent_away_and_nothing_is_applied(self):
        client, _ = self.client_for('user')
        response = self.upload(client, base._snapshot().bundle(self.signer))
        self.assertEqual(response.status_code, 302)
        self.assertNotIn('/config/vuln-intel', response.headers['Location'])
        self.assertEqual([category for category, _ in self.flashes(client)], ['danger'])
        self.assertEqual(self.runs(), [])
        self.assert_nothing_applied()

    def test_an_admin_and_a_security_admin_reach_the_form(self):
        for role in ('admin', 'sec_admin'):
            with self.subTest(role=role):
                client, _ = self.client_for(role)
                response = client.post(URL, data={}, content_type='multipart/form-data')
                self.assertEqual(response.status_code, 302)
                self.assertTrue(response.headers['Location'].endswith('/config/vuln-intel#intel-feed'))
                self.assertEqual(self.flashes(client), [('danger', 'No intel feed package selected.')])

    def test_an_admin_uploads_a_package_and_it_is_applied_in_the_background(self):
        from models.native import NativeAppUser
        client, uid = self.client_for('admin')
        response = self.upload(client, base._snapshot().bundle(self.signer))
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.headers['Location'].endswith('/config/vuln-intel#intel-feed'))
        self.assertEqual(self.flashes(client), [(
            'info', 'Intel feed package 1 was accepted and is being applied in the background. '
                    'Refresh this page to follow it on the Intel feed card.')])

        self.assertEqual(_join_upload_threads(), [])
        [run] = self.runs()
        self.assertEqual((run.status, run.sequence, run.kind, run.source, run.forced, run.key_id),
                         ('success', 1, 'snapshot', 'upload', False, self.signer.key_id))
        admin = self.query(NativeAppUser).filter_by(email=f'{uid}@example.com').one()
        self.assertEqual(run.uploaded_by_id, admin.id)
        self.assertEqual(self.listed(), set(base.KEV_CVES[:3]))
        self.assertEqual(self.counts()['n_advisory_intel'], 3)

        [job] = self.job_runs()
        self.assertEqual((job.status, job.error), ('success', None))
        self.assertIsNotNone(job.finished_at)
        [audit] = self.audits('intel_feed_applied')
        self.assertEqual((audit.actor_type, audit.user_id, audit.target_id), ('human', uid, '1'))
        self.assertEqual(os.listdir(self.tmp.name), [])

    def test_without_a_licence_in_force_the_upload_is_what_it_was(self):
        """INT-03 part 6 (K8 = 1): no licence installed and SECOPS_LICENCE_REQUIRED unset, as on every installation
        today. The licence is not in force, and a package is accepted and applied as it always was."""
        from services import licence_service
        state = licence_service.licence_status()
        self.assertEqual((state['status'], state['in_force']), ('not_installed', False))
        client, _ = self.client_for('admin')
        self.upload(client, base._snapshot().bundle(self.signer))
        self.assertEqual([category for category, _ in self.flashes(client)], ['info'])
        self.assertEqual(_join_upload_threads(), [])
        self.assertEqual([row.status for row in self.runs()], ['success'])

    def test_an_active_licence_without_the_intel_feed_right_refuses_the_package_unread(self):
        """INT-03 part 6 follow-up (K8 also covers the `intel_feed` right): a licence in force that is active but does
        not grant the intel feed refuses an upload before its file is copied, with a message that names the missing
        right, and records nothing. A newer licence that grants the right lets the same package through."""
        from models import SystemSetting
        from services import licence_keys, licence_service
        from tests.intel_feed_support import LicenceBuilder
        from utils.audit import system_actor
        signer = FeedSigner()
        keys = mock.patch.object(licence_keys, 'LICENCE_KEYS', (signer.key,))
        keys.start()
        self.addCleanup(keys.stop)
        now = datetime.now(timezone.utc).replace(microsecond=0)
        client, _ = self.client_for('admin')
        try:
            licence_service.install_licence(LicenceBuilder(rights=['ai_review'], issued_at=now - timedelta(hours=1))
                                            .file(signer), source='upload', actor=system_actor('int02-k8-right'))
            state = licence_service.licence_status()
            self.assertEqual((state['status'], state['in_force']), ('active', True))
            response = self.upload(client, base._snapshot().bundle(self.signer))
            self.assertEqual(response.status_code, 302)
            self.assertTrue(response.headers['Location'].endswith('/config/vuln-intel#intel-feed'))
            self.assertEqual(self.flashes(client), [(
                'warning', 'Intel feed packages are not applied. The licence does not include the intel feed.')])
            self.assertEqual(self.runs(), [])
            self.assert_nothing_applied()

            licence_service.install_licence(LicenceBuilder(rights=['intel_feed'], issued_at=now - timedelta(minutes=5))
                                            .file(signer), source='upload', actor=system_actor('int02-k8-right'))
            self.upload(client, base._snapshot().bundle(self.signer))
            self.assertEqual([category for category, _ in self.flashes(client)], ['info'])
            self.assertEqual(_join_upload_threads(), [])
            self.assertEqual([row.status for row in self.runs()], ['success'])
        finally:
            self.db.session.rollback()
            self.db.session.query(SystemSetting).filter_by(key=licence_service.SETTING_KEY).delete()
            self.db.session.commit()
            licence_service.invalidate_cache()

    def test_a_partly_applied_package_is_partial_in_job_health(self):
        builder = base._snapshot()
        maven = builder.sections['osv']['ecosystems']['Maven']['files'][0]
        bundle = builder.bundle(self.signer, replace={maven: b'X' * len(base._blob(builder, maven))})
        client, _ = self.client_for('admin')
        self.upload(client, bundle)
        self.assertEqual(_join_upload_threads(), [])

        [run] = self.runs()
        self.assertEqual(run.status, 'partial')
        [job] = self.job_runs()
        self.assertEqual((job.status, job.error), ('partial', '7 succeeded, 1 failed, 0 skipped'))
        self.assertEqual(os.listdir(self.tmp.name), [])

    def test_an_exception_nobody_expected_is_failed_in_job_health_without_its_text(self):
        client, _ = self.client_for('admin')
        boom = RuntimeError('boom https://user:HUNTER2-SECRET@feed.internal/')
        with mock.patch.object(feed, 'apply_feed', side_effect=boom):
            self.upload(client, base._snapshot().bundle(self.signer))
            self.assertEqual(_join_upload_threads(), [])
        [job] = self.job_runs()
        self.assertEqual(job.status, 'failed')
        self.assertRegex(job.error, r'^RuntimeError \(reference [0-9a-f]{12}\)$')
        self.assertNotIn('HUNTER2-SECRET', job.error)
        self.assertEqual(os.listdir(self.tmp.name), [])

    def test_a_lock_taken_between_the_check_and_the_thread_is_failed_in_job_health(self):
        """The busy check only asks; two uploads that both pass it end with the second one's thread refused."""
        busy = feed.FeedBusy(N_('Another intel feed package is being applied. Try again when it has finished.'))
        client, _ = self.client_for('admin')
        with mock.patch.object(feed, 'apply_feed', side_effect=busy):
            self.upload(client, base._snapshot().bundle(self.signer))
            self.assertEqual(_join_upload_threads(), [])
        [job] = self.job_runs()
        self.assertEqual((job.status, job.error),
                         ('failed', 'Another intel feed package is being applied. Try again when it has finished.'))
        self.assertEqual(self.runs(), [])
        self.assertEqual(os.listdir(self.tmp.name), [])

    def test_a_thread_that_cannot_start_leaves_no_file(self):
        manifest = mock.Mock(sequence=1)
        path = feed.store_upload(io.BytesIO(b'PK'))
        self.assertEqual(len(os.listdir(self.tmp.name)), 1)
        with mock.patch.object(feed, 'threading') as fake:
            fake.Thread.return_value.start.side_effect = RuntimeError("can't start new thread")
            with self.assertRaises(RuntimeError):
                feed.start_upload_apply(self.app, path, manifest, actor=None)
        self.assertEqual(os.listdir(self.tmp.name), [])


class RefusalTestCase(_UploadCase):

    def test_a_file_that_is_not_a_zip_is_refused_with_a_message(self):
        client, uid = self.client_for('admin')
        response = self.upload(client, io.BytesIO(b'this is not a zip'), filename='notes.txt')
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.flashes(client), [(
            'danger', 'The file is not an intel feed package (a zip with manifest.json and its signature).')])
        [row] = self.runs()
        self.assertEqual((row.status, row.source, row.sequence, row.key_id), ('failed', 'upload', None, None))
        self.assertEqual(row.error_i18n['msgid'], 'The file is not an intel feed package (a zip with manifest.json and '
                                                  'its signature).')
        self.assertIsNotNone(row.uploaded_by_id)
        [audit] = self.audits('intel_feed_rejected')
        self.assertEqual((audit.user_id, audit.target_type), (uid, 'intel_feed'))
        self.assertIn('not_a_bundle', audit.detail)
        self.assertEqual(self.counts(), {table: 0 for table in self.counts()})
        self.assertEqual(self.job_runs(), [])
        self.assertEqual(os.listdir(self.tmp.name), [])

    def test_a_package_that_does_not_verify_is_refused_at_once_and_changes_nothing(self):
        builder = base._snapshot()
        forger = FeedSigner(key_id_bytes=self.signer.key_id_bytes)       # the trusted key's id, another private key
        manifest, signature = builder.signed(self.signer)
        cases = {
            'a forged signature': (builder.bundle(forger),
                                   f'The feed manifest signature did not verify (key {self.signer.key_id}).'),
            'a changed manifest': (builder.bundle(self.signer, manifest=manifest.replace(b'secops-intel', b'secops-intem', 1),
                                                  signature=signature),
                                   f'The feed manifest signature did not verify (key {self.signer.key_id}).'),
            'no signature file': (builder.bundle(self.signer, include_signature=False),
                                  'The feed package has no signature (manifest.json.minisig).'),
        }
        client, uid = self.client_for('admin')
        for label, (bundle, message) in cases.items():
            with self.subTest(label):
                before = len(self.runs())
                response = self.upload(client, bundle)
                self.assertEqual(response.status_code, 302)
                self.assertEqual(self.flashes(client), [('danger', message)])
                self.assertEqual(len(self.runs()), before + 1)
                self.assertEqual(self.runs()[-1].status, 'failed')
                self.assertEqual(self.runs()[-1].error, message)
                self.assertEqual(self.counts(), {table: 0 for table in self.counts()})
                self.assertIsNone(feed.feed_status(self.db.session)['applied'])
                self.assertEqual(self.job_runs(), [])
                self.assertEqual(os.listdir(self.tmp.name), [])
        self.assertEqual(len(self.audits('intel_feed_rejected')), 3)
        self.assertEqual([row.key_id for row in self.runs()], [self.signer.key_id, self.signer.key_id, None])
        self.assertEqual(feed.feed_status(self.db.session)['last_failure']['error'],
                         'The feed package has no signature (manifest.json.minisig).')

    def test_the_order_rules_are_answered_at_once_and_allow_older_lets_a_rollback_through(self):
        self.apply(base._snapshot(5))
        data = self.counts()
        client, uid = self.client_for('admin')

        self.upload(client, base._snapshot(3).bundle(self.signer))
        self.assertEqual(self.flashes(client), [('danger', 'Package 3 is not newer than the applied package 5.')])
        self.assertEqual([(row.sequence, row.status) for row in self.runs(status='failed')], [(3, 'failed')])

        delta = FeedBuilder(sequence=9, kind='delta', base_sequence=8)
        delta.kev(kev_catalog(base.KEV_CVES[:4], version='2026.09.30'))
        self.upload(client, delta.bundle(self.signer))
        self.assertEqual(self.flashes(client), [(
            'danger', 'This delta builds on snapshot 8, which is not the applied snapshot. Apply snapshot 8 first.')])
        self.assertEqual(self.counts(), data)
        self.assertEqual(self.job_runs(), [])

        self.upload(client, base._snapshot(3).bundle(self.signer), allow_older='1')
        self.assertEqual([category for category, _ in self.flashes(client)], ['info'])
        self.assertEqual(_join_upload_threads(), [])
        [rolled_back] = self.runs(sequence=3, status='success')
        self.assertTrue(rolled_back.forced)
        [audit] = self.audits('intel_feed_rollback')
        self.assertIn('rolled back from 5 to 3', audit.detail)
        self.assertEqual(audit.user_id, uid)
        self.assertEqual(feed.feed_status(self.db.session)['applied']['sequence'], 3)
        self.assertEqual(os.listdir(self.tmp.name), [])

    def test_a_busy_lock_is_answered_at_once_and_nothing_is_recorded(self):
        from sqlalchemy import text
        busy = [('warning', 'Another intel feed package is being applied. Try again when it has finished.')]
        client, _ = self.client_for('admin')
        with self.db.engine.connect() as other:
            other.execute(text('SELECT pg_advisory_lock(hashtext(current_schema() || :key))'),
                          {'key': ':' + feed.LOCK_NAME})
            try:
                self.upload(client, base._snapshot().bundle(self.signer))
                self.assertEqual(self.flashes(client), busy)
                self.assertEqual(self.runs(), [])
                self.assert_nothing_applied()

                # While an apply runs the applied package is about to change, so the order rules are not asked:
                # a delta uploaded a minute after its snapshot is told to wait, not recorded as refused.
                delta = FeedBuilder(sequence=2, kind='delta', base_sequence=1)
                delta.kev(kev_catalog(base.KEV_CVES[:4], version='2026.09.30'))
                self.upload(client, delta.bundle(self.signer))
                self.assertEqual(self.flashes(client), busy)
                self.assertEqual(self.runs(), [])
            finally:
                other.execute(text('SELECT pg_advisory_unlock_all()'))
                other.commit()

        self.upload(client, base._snapshot().bundle(self.signer))
        self.assertEqual(_join_upload_threads(), [])
        self.assertEqual([row.status for row in self.runs()], ['success'])

    def test_a_file_that_is_not_a_package_is_refused_as_such_even_while_another_apply_runs(self):
        """What is wrong with the file itself is answered first: only a package that verifies is told to wait."""
        from sqlalchemy import text
        client, _ = self.client_for('admin')
        with self.db.engine.connect() as other:
            other.execute(text('SELECT pg_advisory_lock(hashtext(current_schema() || :key))'),
                          {'key': ':' + feed.LOCK_NAME})
            try:
                self.upload(client, io.BytesIO(b'this is not a zip'), filename='notes.txt')
            finally:
                other.execute(text('SELECT pg_advisory_unlock_all()'))
                other.commit()
        self.assertEqual([category for category, _ in self.flashes(client)], ['danger'])
        [row] = self.runs()
        self.assertEqual((row.status, row.sequence), ('failed', None))


class FormTestCase(_UploadCase):

    def test_the_form_on_the_page_posts_with_its_csrf_token_and_not_without_it(self):
        client, _ = self.client_for('admin')
        self.app.config['WTF_CSRF_ENABLED'] = True
        try:
            html = client.get(PAGE).get_data(as_text=True)
            form = re.search(r'<form action="([^"]+)" method="POST" enctype="multipart/form-data"[^>]*data-intel-feed-upload>'
                             r'(.*?)</form>', html, re.S)
            self.assertEqual(form.group(1), URL)
            token = re.search(r'name="csrf_token" value="([^"]+)"', form.group(2)).group(1)
            fields = set(re.findall(r'<input[^>]*name="([^"]+)"', form.group(2)))
            self.assertEqual(fields, {'csrf_token', 'feed_bundle', 'allow_older'})

            refused = client.post(URL, data={'feed_bundle': (base._snapshot().bundle(self.signer), 'feed.zip')},
                                  content_type='multipart/form-data')
            self.assertEqual(refused.status_code, 400)
            self.assertEqual(self.runs(), [])
            self.assertEqual(_join_upload_threads(), [])

            accepted = client.post(URL, data={'csrf_token': token, 'feed_bundle': (base._snapshot().bundle(self.signer),
                                                                                 'feed.zip')},
                                   content_type='multipart/form-data')
            self.assertEqual(accepted.status_code, 302)
            self.assertEqual(_join_upload_threads(), [])
            self.assertEqual([row.status for row in self.runs()], ['success'])
        finally:
            self.app.config['WTF_CSRF_ENABLED'] = False


    def test_a_bundle_too_big_for_the_multipart_parsers_memory_still_uploads_and_applies(self):
        """Above about 500 KB Werkzeug spools an uploaded file to disk itself; the copy and the apply read that."""
        builder = base._snapshot()
        builder.add_file('padding/filler.bin', os.urandom(1_500_000))            # listed, never read: a section ignores it
        bundle = builder.bundle(self.signer)
        self.assertGreater(len(bundle.getvalue()), 1_400_000)
        client, _ = self.client_for('admin')
        response = self.upload(client, bundle)
        self.assertEqual(response.status_code, 302)
        self.assertEqual([category for category, _ in self.flashes(client)], ['info'])
        self.assertEqual(_join_upload_threads(), [])
        self.assertEqual([row.status for row in self.runs()], ['success'])
        self.assertEqual(os.listdir(self.tmp.name), [])


class SizeLimitTestCase(_UploadCase):

    def test_a_declared_length_over_the_limit_is_a_413_with_the_page_and_a_message(self):
        client, _ = self.client_for('admin')
        self.assertEqual(feed.FEED_BUNDLE_MAX_BYTES, 1024 ** 3)
        response = client.post(URL, data={'feed_bundle': (io.BytesIO(b'PK'), 'big.zip')},
                               content_type='multipart/form-data',
                               environ_overrides={'CONTENT_LENGTH': str(feed.FEED_BUNDLE_MAX_BYTES + 1)})
        self.assertEqual(response.status_code, 413)
        html = response.get_data(as_text=True)
        self.assertIn('The intel feed package is larger than the 1 GiB limit.', html)
        self.assertIn('data-intel-feed-upload', html)
        self.assertEqual(self.runs(), [])
        self.assert_nothing_applied()

        at_the_limit = client.post(URL, data={'feed_bundle': (io.BytesIO(b'not a package'), 'x.zip')},
                                   content_type='multipart/form-data',
                                   environ_overrides={'CONTENT_LENGTH': str(feed.FEED_BUNDLE_MAX_BYTES)})
        self.assertEqual(at_the_limit.status_code, 302)       # the declared length is fine; the file is not a package

    def test_an_upload_that_declares_no_length_is_cut_at_the_limit_too(self):
        client, _ = self.client_for('admin')
        with mock.patch.object(feed, 'FEED_BUNDLE_MAX_BYTES', 500), mock.patch.object(feed, 'check_upload_size'):
            response = self.upload(client, base._snapshot().bundle(self.signer))
        self.assertEqual(response.status_code, 413)
        self.assertEqual(self.runs(), [])
        self.assertEqual(os.listdir(self.tmp.name), [])

    def test_store_upload_keeps_what_fits_and_removes_what_does_not(self):
        with mock.patch.object(feed, 'FEED_BUNDLE_MAX_BYTES', 1000):
            path = feed.store_upload(io.BytesIO(b'x' * 1000))
            with open(path, 'rb') as stored:
                self.assertEqual(len(stored.read()), 1000)
            feed.discard_upload(path)
            feed.discard_upload(path)                              # a file already gone is fine
            with self.assertRaises(feed.FeedTooLarge) as caught:
                feed.store_upload(io.BytesIO(b'x' * 1001))
        self.assertEqual(os.listdir(self.tmp.name), [])
        self.assertEqual(caught.exception.msgid, 'The intel feed package is larger than the %(limit)s limit.')


class JobHealthTestCase(_UploadCase):

    def _run(self, name, minutes_ago, *, status='success', minutes_long=1):
        from models import ScheduledJobRun
        started = datetime.now(timezone.utc) - timedelta(minutes=minutes_ago)
        self.db.session.add(ScheduledJobRun(job_name=name, started_at=started, status=status,
                                            finished_at=None if status == 'running' else started + timedelta(minutes=minutes_long)))
        self.db.session.commit()

    def _summary(self, name):
        from services.job_health_service import get_scheduled_jobs_health
        return next(item for item in get_scheduled_jobs_health() if item['job_name'] == name)

    def test_the_job_has_its_runtime_limit_and_is_conditional_not_on_a_cadence(self):
        from services.job_health_service import (CONDITIONAL_JOBS, JOB_EXPECTED_INTERVAL_SECONDS,
                                                 JOB_MAX_RUNTIME_SECONDS, KNOWN_DAILY_JOBS)
        self.assertEqual(JOB_MAX_RUNTIME_SECONDS[feed.JOB_NAME], 2 * 3600)
        self.assertIn(feed.JOB_NAME, KNOWN_DAILY_JOBS)
        self.assertIn(feed.JOB_NAME, CONDITIONAL_JOBS)
        self.assertNotIn(feed.JOB_NAME, JOB_EXPECTED_INTERVAL_SECONDS)

    def test_a_feed_nobody_uploaded_is_listed_but_never_overdue(self):
        self.assertFalse(self._summary(feed.JOB_NAME)['is_overdue'])

    def test_an_apply_that_outlives_the_limit_is_closed_as_failed(self):
        self._run(feed.JOB_NAME, 3 * 60, status='running')
        last_run = self._summary(feed.JOB_NAME)['last_run']
        self.assertEqual(last_run.status, 'failed')
        self.assertIn('2h runtime limit', last_run.error)

    def test_a_snapshot_and_its_delta_minutes_apart_are_not_a_double_fire(self):
        self._run(feed.JOB_NAME, 20)
        self._run(feed.JOB_NAME, 12)
        self._run('some_other_job', 20)
        self._run('some_other_job', 12)
        self.assertFalse(self._summary(feed.JOB_NAME)['possible_double_fire'])
        self.assertTrue(self._summary('some_other_job')['possible_double_fire'])     # what the fallback would do


class CardTestCase(_UploadCase):

    def page(self, client):
        response = client.get(PAGE)
        self.assertEqual(response.status_code, 200)
        html = response.get_data(as_text=True)
        self.assertIn('id="intel-feed"', html)
        return html, html.split('id="intel-feed"', 1)[1]

    @staticmethod
    def row(card, name):
        match = re.search(r'<tr data-intel-feed-section="%s" data-status="(\w*)">(.*?)</tr>' % re.escape(name), card, re.S)
        assert match, f'no row for {name}'
        return match.group(1), re.sub(r'\s+', ' ', re.sub(r'<[^>]+>', ' ', match.group(2))).strip()

    def test_an_empty_card_offers_the_form_and_says_what_is_not_there_yet(self):
        client, _ = self.client_for('admin')
        _, card = self.page(client)
        self.assertIn('Nothing applied yet', card)
        self.assertNotIn('data-intel-feed-applied', card)
        self.assertNotIn('data-intel-feed-sections', card)
        self.assertNotIn('data-intel-feed-failure', card)
        self.assertNotIn('data-intel-feed-no-key', card)
        self.assertIn('name="feed_bundle"', card)
        self.assertIn('name="allow_older"', card)
        self.assertIn('name="csrf_token"', card)
        self.assertIn('enctype="multipart/form-data"', card)
        self.assertIn('Allow an older package (roll back)', card)
        self.assertIn('A package is at most 1 GiB.', card)
        # INT-03 part 5: the download exists; the note says when it runs (the chain's time) and keeps the upload.
        from services.schedule import clock
        self.assertIn(f'the package is fetched every day at {clock("intel_chain_job")}, as the first step', card)
        self.assertIn('upload it here when the installation has no internet access', card)
        self.assertIn('a package applied after that run is checked the next day', card)

    def test_without_a_trusted_key_the_card_says_every_package_is_refused(self):
        """OSS-01: while the feed is set up (here: `feed_configured` answers yes; the licence-in-force side is in
        tests/test_oss_01_open_edition_ui.py) the notice is drawn as before. An installation with no feed and no
        licence in force reads nothing about a signing key (the same test file)."""
        from services import intel_feed_client
        client, _ = self.client_for('admin')
        with mock.patch.object(intel_feed_keys, 'TRUSTED_KEYS', ()), \
                mock.patch.object(intel_feed_client, 'feed_configured', return_value=True):
            _, card = self.page(client)
        self.assertIn('data-intel-feed-no-key', card)
        self.assertIn('refuses every package until a release that includes one', card)

    def test_the_card_shows_the_package_its_sections_and_the_last_failed_attempt(self):
        stray = FeedBuilder(sequence=3, kind='delta', base_sequence=2)
        stray.kev(kev_catalog(base.KEV_CVES[:4], version='2026.09.30'))
        with self.assertRaises(feed.FeedRejected):                      # refused before anything was applied
            self.apply(stray)
        builder = base._snapshot(7)
        maven = builder.sections['osv']['ecosystems']['Maven']['files'][0]
        self.apply(builder, bundle=builder.bundle(self.signer, replace={maven: b'X' * len(base._blob(builder, maven))}),
                   ecosystems=['Maven'])                            # npm is not one this installation syncs
        client, _ = self.client_for('admin')
        html, card = self.page(client)

        self.assertIn('Partly applied', card)
        applied = re.split(r'data-intel-feed-(?:running|failure|sections)', card.split('data-intel-feed-applied', 1)[1],
                           maxsplit=1)[0]
        text = re.sub(r'\s+', ' ', re.sub(r'<[^>]+>', ' ', applied))
        self.assertIn('#7', text)
        self.assertIn('Snapshot', text)
        self.assertIn(self.signer.key_id, text)
        self.assertIn('Uploaded', text)
        self.assertEqual(len(re.findall(r'\d{2}:\d{2} UTC', text)), 2)        # created and applied

        states = {name: self.row(card, name)[0] for name in
                  ('kev', 'osv/Maven', 'osv/npm', 'ghsa', 'content-index', 'epss', 'osv-scanner', 'trivy-db')}
        self.assertEqual(states, {'kev': 'applied', 'osv/Maven': 'failed', 'osv/npm': 'skipped', 'ghsa': 'applied',
                                  'content-index': 'applied', 'epss': 'applied', 'osv-scanner': 'recorded',
                                  'trivy-db': 'recorded'})
        kev = self.row(card, 'kev')[1]
        self.assertIn('CISA KEV Catalog', kev)
        self.assertIn('#7', kev)
        self.assertIn('2026.09.29', kev)                                       # the source version
        self.assertIn('UTC', kev)                                              # data as of
        maven_text = self.row(card, 'osv/Maven')[1]
        self.assertIn('OSV advisories (Maven)', maven_text)
        self.assertIn('osv/Maven/all.zip does not match its digest in the manifest.', maven_text)
        self.assertIn('ecosystem not selected here', self.row(card, 'osv/npm')[1])
        self.assertLess(card.index('data-intel-feed-section="kev"'), card.index('data-intel-feed-section="osv/Maven"'))
        self.assertLess(card.index('data-intel-feed-section="osv/npm"'), card.index('data-intel-feed-section="ghsa"'))
        self.assertLess(card.index('data-intel-feed-section="epss"'),
                        card.index('data-intel-feed-section="osv-scanner"'))

        self.assertIn('data-intel-feed-failure data-newer="false"', card)         # older than the applied package
        self.assertIn('This delta builds on snapshot 2, which is not the applied snapshot.', card)
        self.assertNotIn('alert-danger', card)                                    # history, not the current problem
        self.assertNotIn('data-intel-feed-running', card)

    def test_a_failed_attempt_after_the_applied_package_is_the_current_problem(self):
        self.apply(base._snapshot(1))
        broken = FeedBuilder(sequence=2)
        broken.kev(b'{"vulnerabilities": [')
        self.assertEqual(self.apply(broken).status, 'failed')
        client, _ = self.client_for('admin')
        _, card = self.page(client)
        self.assertIn('data-intel-feed-failure data-newer="true"', card)
        self.assertIn('alert-danger', card)
        self.assertIn('Sections that failed: kev (1 of 1).', card)
        self.assertEqual(self.row(card, 'kev')[0], 'failed')
        self.assertIn('#1', self.row(card, 'kev')[1])          # the package that last applied the section

    def test_a_running_apply_is_shown_and_a_delta_names_its_snapshot(self):
        from models.native import NativeIntelFeedApply
        self.apply(base._snapshot(1))
        delta = FeedBuilder(sequence=3, kind='delta', base_sequence=1)
        delta.kev(kev_catalog(base.KEV_CVES[:4], version='2026.09.30'))
        self.apply(delta)
        self.db.session.add(NativeIntelFeedApply(sequence=4, kind='snapshot', source='upload', status='running',
                                                 started_at=datetime(2026, 9, 30, 9, 15), sections={}))
        self.db.session.commit()
        client, _ = self.client_for('admin')
        _, card = self.page(client)
        self.assertIn('Delta of snapshot 1', card)
        self.assertIn('#3', card)
        self.assertIn('data-intel-feed-running', card)
        self.assertIn('Package 4 has been applying since', card)
        self.assertIn('Applying', card)

    def test_a_state_that_cannot_be_read_does_not_take_the_page_down(self):
        client, _ = self.client_for('admin')
        with mock.patch.object(feed, 'feed_status', side_effect=RuntimeError('table is gone')):
            _, card = self.page(client)
        self.assertIn('data-intel-feed-unreadable', card)
        self.assertIn('The Intel feed state could not be read.', card)
        self.assertIn('name="feed_bundle"', card)

    def test_a_developer_cannot_open_the_page(self):
        client, _ = self.client_for('user')
        response = client.get(PAGE)
        self.assertEqual(response.status_code, 302)

    def test_the_card_carries_no_raw_colour_and_no_inline_script(self):
        with open(os.path.join(ROOT, 'templates', 'config', 'vuln_intel.html'), encoding='utf-8') as handle:
            source = handle.read()
        card = source.split('id="intel-feed"', 1)[1]
        self.assertEqual(re.findall(r'#[0-9a-fA-F]{3,8}\b(?![-\w])', re.sub(r'\{\{.*?\}\}|\{%.*?%\}', '', card)), [])
        self.assertNotIn('<script', card)
        self.assertNotIn('onclick=', card)


class TurkishTestCase(_UploadCase):
    """The refusals a person reads and the card follow the reader's language; what is stored and audited stays English."""

    def test_the_card_and_the_refusals_are_in_turkish_for_a_turkish_reader(self):
        client, _ = self.client_for('admin', locale='tr')
        self.upload(client, io.BytesIO(b'this is not a zip'), filename='notes.txt')
        html = client.get(PAGE).get_data(as_text=True)              # shows the flash and, below, the card
        self.assertIn('Dosya bir istihbarat besleme arşivi değil (manifest.json ve imzasını içeren bir zip).', html)
        self.assertNotIn('The file is not an intel feed package', html)       # the stored English is translated on show
        # INT-03 part 5: the note says when the download runs (the chain's time) and keeps the upload.
        from services.schedule import clock
        for turkish in ('İstihbarat beslemesi', 'Henüz bir şey uygulanmadı', 'Son başarısız deneme',
                        'Daha eski bir arşive izin ver (geri alma)', 'Yükle ve uygula',
                        f'Aşağıdaki indirme açıkken arşiv her gün {clock("intel_chain_job")}', 'Şimdi denetle'):
            self.assertIn(turkish, html)
        for english in ('Nothing applied yet', 'Last failed attempt', 'Upload and apply', 'Check now'):
            self.assertNotIn(english, html)
        [row] = self.runs()
        self.assertEqual(row.error, 'The file is not an intel feed package (a zip with manifest.json and its '
                                    'signature).')
        self.assertIn('not_a_bundle', self.audits('intel_feed_rejected')[0].detail)

        self.apply(base._snapshot(4))
        html = client.get(PAGE).get_data(as_text=True)
        for turkish in ('Uygulandı', 'Oluşturuldu', 'İmza anahtarı', 'Kaynak sürümü', 'Veri tarihi', 'Yüklendi',
                        'OSV güvenlik duyuruları (Maven)', 'Kaydedildi', 'Paket içerik dizini'):
            self.assertIn(turkish, html)
        self.assertRegex(html, r'\d{1,2} \w{3} 2026 \d{2}:\d{2} UTC')                 # day first, as Turkish writes it
        self.assertNotRegex(html, r'[A-Z][a-z]{2} \d{1,2}, 2026, \d{2}:\d{2} UTC')          # not English's

    def test_the_started_message_is_turkish(self):
        client, _ = self.client_for('admin', locale='tr')
        self.upload(client, base._snapshot().bundle(self.signer))
        self.assertEqual(self.flashes(client), [(
            'info', '1 numaralı besleme arşivi kabul edildi ve arka planda uygulanıyor. İstihbarat beslemesi '
                    'kartında izlemek için sayfayı yenileyin.')])
        self.assertEqual(_join_upload_threads(), [])
        [audit] = self.audits('intel_feed_applied')
        self.assertIn('Intel feed snapshot 1 applied from upload: success', audit.detail)     # stored text is English


class SectionRowsTestCase(unittest.TestCase):

    def test_sections_are_in_apply_order_with_their_ecosystems_under_osv(self):
        names = ['trivy-db', 'epss', 'future-thing', 'osv/npm', 'ghsa', 'osv-scanner', 'osv/Maven', 'content-index',
                 'kev']
        self.assertEqual(sorted(names, key=feed.section_sort_key),
                         ['kev', 'osv/Maven', 'osv/npm', 'ghsa', 'content-index', 'epss', 'osv-scanner', 'trivy-db',
                          'future-thing'])

    def test_as_of_is_read_as_a_datetime_when_it_is_one(self):
        status = {'sections': {
            'kev': {'applied': {'status': 'applied', 'as_of': '2026-09-29T13:51:33Z', 'sequence': 4}, 'last': None},
            'epss': {'applied': {'status': 'applied', 'as_of': 'last Tuesday'}, 'last': None},
            'ghsa': {'applied': None, 'last': {'status': 'failed'}}}}
        rows = {row['name']: row for row in feed.section_rows(status)}
        self.assertEqual(rows['kev']['as_of'], datetime(2026, 9, 29, 13, 51, 33, tzinfo=timezone.utc))
        self.assertEqual((rows['epss']['as_of'], rows['epss']['as_of_text']), (None, 'last Tuesday'))
        self.assertEqual((rows['ghsa']['as_of'], rows['ghsa']['as_of_text'], rows['ghsa']['applied']), (None, None, None))
        self.assertEqual(feed.section_rows({'sections': {}}), [])


if __name__ == '__main__':
    unittest.main()
