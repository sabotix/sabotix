"""INT-09 review fixes (branch review/feed-087a, findings F1, F2, F4, F5, F6, F9, F10; F3 is another thread's).

User decision 2026-10-09: an install with the intel feed on contacts no data source other than the feed. The tests
below were written by the review as failing tests and brought here asserting the fixed behaviour; the ones the fix
added (marked) cover what the review only described.

  F1  Fetch now (EPSS, KEV, OSV advisories) is refused while the feed is on; the uploads stay open.
  F2  The decision fails closed when the setting cannot be read: the request gate, the chain steps, the Fetch now
      functions and the public download switch (the GitHub lookup it also covered was removed by INT-09 part 8).
  F4  The No-Fix row reads ON while an acceptance it made is still rechecked.
  F5  A `pom_kind` line never overrides a POM kind the application read itself.
  F6  The gate's refusal is not stored as a failed read (content check, version lists, the CPE release store).
  F9  A live version list is remembered, so the check can run again from local data in feed mode.
  F10 A planned path closed in feed mode is counted and worded apart on Connected features.
"""
import gzip
import io
import json
import os
import sys
import time
import unittest
import zipfile
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests import pg_support

FEED_URL = 'https://feed.example.com/intel/'


class _AppCase(unittest.TestCase):
    """One app, one admin, the feed switched on or off by `_feed`."""

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        from services.migration_service import run_migrations
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        run_migrations(self.app)
        from models import User, db
        from models.native import NativeAppUser
        self.db = db
        self.settings = self.app.config['SETTINGS_SERVICE']
        self.admin = User(id='admin1', name='Admin', email='admin@test.com')
        self.admin.role = 'admin'
        db.session.add(self.admin)
        db.session.flush()
        db.session.add(NativeAppUser(email='admin@test.com', first_name='Admin', last_name='', username='admin'))
        db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _login(self):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(self.admin.id)
            sess['_fresh'] = True

    def _feed(self, on=True):
        self.settings.set('INTEL_FEED_URL', FEED_URL)
        self.settings.set('INTEL_FEED_LICENCE_KEY', 'sfk_review-test-key', is_secret=True)
        self.settings.set('INTEL_FEED_ENABLED', 'true' if on else 'false')

    def _broken_backend(self):
        """The settings table cannot be read: `SettingsService` logs, rolls back and answers from the environment."""
        from sqlalchemy.exc import OperationalError
        broken = MagicMock()
        broken.query.get.side_effect = OperationalError('SELECT', {}, Exception('connection slots exhausted'))
        return patch('services.settings_service.SystemSetting', broken)


# -- F1 ---------------------------------------------------------------------------------------------------------------

class FetchNowInFeedModeTestCase(_AppCase):
    """Connected features says "Off while the intel feed is on" for these rows (epss: "and the Fetch now button"), and
    `evaluate()` reports OFF. The buttons now refuse."""

    def _row(self, key):
        from services.outbound_registry import OFF, evaluate
        row = {r['key']: r for r in evaluate(self.settings)}[key]
        self.assertEqual(row['state'], OFF, 'the page claims the path is off while the feed is on')
        return row

    def test_fetch_now_epss_sends_nothing_while_the_feed_is_on(self):
        self._feed(True)
        self._row('epss')
        self._login()
        response = MagicMock(status_code=200, content=b'cve,epss,percentile\nCVE-2025-0001,0.6,0.9\n')
        response.raise_for_status.return_value = None
        with patch('requests.get', return_value=response) as get:
            page = self.client.post('/config/vuln-intel', data={'action': 'fetch_now_epss'}, follow_redirects=True)
        self.assertEqual(get.call_count, 0, 'EPSS was fetched from %s while the feed is on'
                         % [c.args[0] for c in get.call_args_list])
        # The refusal is a sentence that points at Check now and the upload (added by the fix).
        self.assertIn('The intel feed is on, so this installation downloads no threat intelligence',
                      page.get_data(as_text=True))
        self.assertIn('Check now', page.get_data(as_text=True))

    def test_fetch_now_kev_sends_nothing_while_the_feed_is_on(self):
        self._feed(True)
        self._row('kev')
        self._login()
        payload = json.dumps({'vulnerabilities': [{'cveID': 'CVE-2025-0002', 'dateAdded': '2026-08-11'}]}).encode()
        response = MagicMock(status_code=200, content=payload)
        response.raise_for_status.return_value = None
        with patch('requests.get', return_value=response) as get:
            page = self.client.post('/config/vuln-intel', data={'action': 'fetch_now_kev'}, follow_redirects=True)
        self.assertEqual(get.call_count, 0, 'KEV was fetched from %s while the feed is on'
                         % [c.args[0] for c in get.call_args_list])
        self.assertIn('The intel feed is on, so this installation downloads no threat intelligence',
                      page.get_data(as_text=True))

    def test_fetch_now_advisory_sends_nothing_while_the_feed_is_on(self):
        from services import vuln_intel_service
        self._feed(True)
        self._row('osv_advisories')
        self._login()
        response = MagicMock(status_code=404)
        with patch('requests.get', return_value=response) as get:
            self.client.post('/config/advisory/data', data={'action': 'fetch_now_advisory'}, follow_redirects=True)
            deadline = time.monotonic() + 20
            while vuln_intel_service.is_advisory_fetch_in_progress() and time.monotonic() < deadline:
                time.sleep(0.05)
        self.assertEqual(get.call_count, 0, 'OSV archives were requested from %s while the feed is on'
                         % sorted({c.args[0].rsplit('/', 2)[0] for c in get.call_args_list}))

    def test_the_background_fetch_does_not_start_a_thread_in_feed_mode(self):
        """Added by the fix: the refusal comes before the thread, so nothing is left running or half-recorded."""
        from services import vuln_intel_service
        self._feed(True)
        with patch('services.vuln_intel_service.threading.Thread') as thread:
            started, message = vuln_intel_service.trigger_async_advisory_fetch(self.app, self.settings)
        self.assertFalse(started)
        self.assertIn('Check now', message)
        thread.assert_not_called()
        self.assertFalse(vuln_intel_service.is_advisory_fetch_in_progress())

    def test_control_with_the_feed_off_fetch_now_still_works(self):
        """Added by the fix: the refusal is feed mode's only; the three functions download as before otherwise."""
        self._feed(False)
        self._login()
        response = MagicMock(status_code=200, content=b'cve,epss,percentile\nCVE-2025-0001,0.6,0.9\n')
        response.raise_for_status.return_value = None
        with patch('requests.get', return_value=response) as get:
            self.client.post('/config/vuln-intel', data={'action': 'fetch_now_epss'}, follow_redirects=True)
        self.assertEqual(get.call_count, 1)

    def test_the_uploads_stay_open_in_feed_mode(self):
        """Added by the fix: an upload is not a download."""
        self._feed(True)
        self._login()
        data = {'action': 'upload_epss', 'epss_file': (io.BytesIO(b'cve,epss,percentile\nCVE-2025-0001,0.6,0.9\n'),
                                                       'epss.csv')}
        page = self.client.post('/config/vuln-intel', data=data, content_type='multipart/form-data',
                                follow_redirects=True)
        self.assertIn('EPSS data ingested', page.get_data(as_text=True))


# -- F2 ---------------------------------------------------------------------------------------------------------------

class UnreadableSettingsTestCase(_AppCase):
    """`SettingsService.get` never raises: it logs, rolls back and answers from the environment or the default, so
    `feed_enabled` answered False on a database error and the public request went out. The decisions that open a
    request read the switch strictly (`feed_enabled(strict=True)`) and refuse when it cannot be read."""

    def test_the_backstop_refuses_a_public_url_when_the_feed_setting_cannot_be_read(self):
        from services import advisory_content_service as acs
        self._feed(True)
        self.assertTrue(acs.feed_closes_public_download(), 'precondition: the feed is on and readable')
        with self._broken_backend(), \
                patch('services.advisory_content_service.requests.get') as get, \
                patch('services.advisory_content_service.requests.head') as head:
            get.return_value.__enter__.return_value = MagicMock(status_code=404)
            head.return_value = MagicMock(status_code=404)
            for call in (lambda: acs.http_get('https://repo1.maven.org/maven2/a/b/1/b-1.jar', max_bytes=1024),
                         lambda: acs.http_exists('https://repo1.maven.org/maven2/a/b/1/b-1.zip')):
                with self.assertRaises(acs.RouteClosed):
                    call()
        self.assertEqual((get.called, head.called), (False, False),
                         'a public request was sent although the feed setting could not be read')

    def _run_step_with_the_backend_breaking_after(self, step, module, reader, **kwargs):
        """Runs a chain step whose own switch reads fine (`reader`, the function that reads it), then breaks the
        settings backend for what follows: the feed question (the 2026-09-24 connection-slot case). Returns the
        HTTP mock and the patcher to stop."""
        from sqlalchemy.exc import OperationalError
        broken = MagicMock()
        broken.query.get.side_effect = OperationalError('SELECT', {}, Exception('connection reset'))
        patcher = patch('services.settings_service.SystemSetting', broken)
        real = getattr(module, reader)

        def read_then_break(*args, **kw):
            answer = real(*args, **kw)
            patcher.start()
            return answer

        response = MagicMock(status_code=200, content=b'cve,epss,percentile\n')
        response.raise_for_status.return_value = None
        try:
            with patch.object(module, reader, read_then_break), patch('requests.get', return_value=response) as get:
                step(self.app, **kwargs)
        finally:
            try:
                patcher.stop()
            except RuntimeError:
                pass
        return get

    def _claims(self):
        from models.dashboard import ScheduledJobClaim
        self.db.session.expire_all()
        return self.db.session.query(ScheduledJobClaim).count()

    def _last_run(self, name):
        from models.dashboard import ScheduledJobRun
        self.db.session.expire_all()
        return (self.db.session.query(ScheduledJobRun).filter_by(job_name=name)
                .order_by(ScheduledJobRun.id.desc()).first())

    def test_the_chain_does_not_fall_back_to_the_direct_downloads_when_the_second_read_fails(self):
        """`run_vuln_intel_fetch` read its switch, took its claim, then asked whether the feed is on: a failed second
        read used to be "no feed" and EPSS and KEV were downloaded from their own hosts. Now the step asks before the
        claim (organizer answer b), downloads nothing, spends no claim, so the 06:15 pass can try again."""
        from services import intel_chain_service as chain
        self._feed(True)
        self.settings.set('VULN_INTEL_AUTO_FETCH_ENABLED', 'true')
        claims = self._claims()
        get = self._run_step_with_the_backend_breaking_after(chain.run_vuln_intel_fetch, chain,
                                                             'vuln_intel_fetch_enabled')
        self.assertEqual(get.call_count, 0, 'EPSS/KEV were downloaded directly while the feed is on')
        self.assertEqual(self._claims(), claims, 'the daily claim was spent on a day nothing ran')
        self.assertIsNone(self._last_run('vuln_intel_fetch'))
        # The backend is back and the feed is off: the retry runs the step.
        self._feed(False)
        response = MagicMock(status_code=200, content=b'cve,epss,percentile\n')
        response.raise_for_status.return_value = None
        with patch('requests.get', return_value=response) as get:
            chain.run_vuln_intel_fetch(self.app)
        self.assertGreaterEqual(get.call_count, 1)
        # The one canned answer is not a KEV catalogue, so the run may end partial; what matters is that it ran.
        self.assertIsNotNone(self._last_run('vuln_intel_fetch'))

    def test_the_advisory_step_skips_its_download_and_its_sweeps_and_keeps_its_claim(self):
        from services import intel_chain_service as chain
        self._feed(True)
        self.settings.set('VULN_INTEL_ADVISORY_AUTO_FETCH_ENABLED', 'true')
        claims = self._claims()
        with patch.object(chain, '_run_advisory_sweeps') as sweeps:
            get = self._run_step_with_the_backend_breaking_after(chain.run_advisory_intel_fetch, chain,
                                                                 'advisory_download_enabled')
        self.assertEqual(get.call_count, 0, 'OSV archives were downloaded while the feed is on')
        sweeps.assert_not_called()
        self.assertEqual(self._claims(), claims)
        self.assertIsNone(self._last_run('advisory_intel_fetch'))

    def test_the_nvd_sync_sends_nothing_when_the_feed_setting_cannot_be_read_and_keeps_its_claim(self):
        """Organizer answer a: the NVD step reads the feed question strictly, before its claim."""
        from services import nvd_cve_service
        self._feed(True)
        self.settings.set('CPE_NVD_FETCH_ENABLED', 'true')
        claims = self._claims()
        with patch.object(nvd_cve_service, 'sync') as sync:
            self._run_step_with_the_backend_breaking_after(nvd_cve_service.run_cpe_nvd_sync, nvd_cve_service,
                                                           'nvd_fetch_enabled', client=MagicMock())
        sync.assert_not_called()
        self.assertEqual(self._claims(), claims)
        self._feed(False)
        with patch.object(nvd_cve_service, 'sync', return_value={'ok_requests': 1, 'failed_requests': 0, 'written': 0,
                                                                 'checked': 0}) as sync:
            nvd_cve_service.run_cpe_nvd_sync(self.app, client=MagicMock())
        sync.assert_called_once()

    def test_an_unrecognised_feed_switch_value_is_unreadable_for_the_decision_only(self):
        """Organizer answer d: `parse_bool` still answers the default, the strict feed question refuses."""
        from services import advisory_content_service as acs
        from services.intel_feed_client import feed_enabled
        from services.settings_service import SettingUnreadable
        self._feed(True)
        self.settings.set('INTEL_FEED_ENABLED', 'enabled')
        self.assertFalse(feed_enabled(self.settings), 'the lenient read keeps parse_bool: unrecognised is the default')
        with self.assertRaises(SettingUnreadable):
            feed_enabled(self.settings, strict=True)
        with self.assertRaises(acs.RouteClosed):
            acs.http_get('https://repo1.maven.org/maven2/a/b/1/b-1.jar', max_bytes=1024)
        for word in ('true', 'TRUE', ' 1 ', 'false', 'off', ''):
            self.settings.set('INTEL_FEED_ENABLED', word)
            feed_enabled(self.settings, strict=True)    # recognised words (and empty: the default) do not raise

    def test_the_no_fix_feed_question_fails_closed_on_an_unreadable_switch(self):
        """The part 3 reader is strict too: an unrecognised switch value reads as feed mode (no public registry)."""
        from services import feed_version_source
        self._feed(True)
        self.settings.set('INTEL_FEED_ENABLED', 'enabled')
        self.assertTrue(feed_version_source.feed_mode(self.settings))
        self.settings.set('INTEL_FEED_ENABLED', 'false')
        self.assertFalse(feed_version_source.feed_mode(self.settings))
        self.settings.set('INTEL_FEED_ENABLED', 'true')
        self.assertTrue(feed_version_source.feed_mode(self.settings))

    def test_a_fetch_function_refuses_when_the_feed_setting_cannot_be_read(self):
        from services import vuln_intel_service
        from utils.errors import AdminInputError
        self._feed(True)
        with self._broken_backend(), patch('requests.get') as get:
            for fetch in (vuln_intel_service.fetch_and_ingest_epss, vuln_intel_service.fetch_and_ingest_kev,
                          vuln_intel_service.fetch_and_ingest_advisories):
                with self.subTest(fetch=fetch.__name__), self.assertRaises(AdminInputError) as raised:
                    fetch(self.db.session, self.settings)
                self.assertIn('could not be read', str(raised.exception))
        get.assert_not_called()

    def test_the_public_download_is_not_enabled_when_the_feed_setting_cannot_be_read(self):
        """The primary switch can come from the environment and say yes while the database is down."""
        from services import advisory_content_service as acs
        self._feed(True)
        with patch.dict(os.environ, {'ADV_CONTENT_PUBLIC_DOWNLOAD_ENABLED': 'true'}), self._broken_backend():
            self.assertFalse(acs.public_download_enabled(self.settings))

    def test_get_strict_tells_an_unreadable_backend_from_an_unset_key(self):
        from services.settings_service import SettingUnreadable
        self.assertIsNone(self.settings.get_strict('NO_SUCH_KEY_FOR_TEST'))
        self.assertEqual(self.settings.get_strict('NO_SUCH_KEY_FOR_TEST', 'fallback'), 'fallback')
        with patch.dict(os.environ, {'NO_SUCH_KEY_FOR_TEST': 'from-env'}):
            self.assertEqual(self.settings.get_strict('NO_SUCH_KEY_FOR_TEST'), 'from-env')
        self.settings.set('INTEL_FEED_ENABLED', 'true')
        self.assertEqual(self.settings.get_strict('INTEL_FEED_ENABLED'), 'true')
        with self._broken_backend():
            self.assertIsNone(self.settings.get('INTEL_FEED_ENABLED'), 'precondition: the lenient read says unset')
            with self.assertRaises(SettingUnreadable) as raised:
                self.settings.get_strict('INTEL_FEED_ENABLED')
        self.assertNotIn('connection slots', str(raised.exception), 'the database error is not carried along')
        self.assertEqual(self.settings.get_strict('INTEL_FEED_ENABLED'), 'true', 'the session works again')


# -- F4, F10: page texts ----------------------------------------------------------------------------------------------

class PageTextsTestCase(_AppCase):

    def _states(self):
        from services.outbound_registry import evaluate
        return {row['key']: row for row in evaluate(self.settings)}

    def test_the_no_fix_row_reads_on_while_an_acceptance_it_made_is_still_rechecked(self):
        """F4: `run_no_fix_auto_ra` also runs with the switch off while a tracked acceptance exists, so the row asks
        the same two questions. (The table is read through `has_active_no_fix_acceptance`, the sweep's own function.)"""
        self.settings.set('NO_FIX_AUTO_RA_ENABLED', 'false')
        self.assertEqual(self._states()['no_fix_registries']['state'], 'off', 'nothing tracked, switch off')
        with patch('services.intel_chain_service.has_active_no_fix_acceptance', return_value=True) as tracked:
            self.assertEqual(self._states()['no_fix_registries']['state'], 'on', 'the sweep asks the registries')
        tracked.assert_called_once()
        self.settings.set('NO_FIX_AUTO_RA_ENABLED', 'true')
        with patch('services.intel_chain_service.has_active_no_fix_acceptance') as tracked:
            self.assertEqual(self._states()['no_fix_registries']['state'], 'on')
        tracked.assert_not_called()

    def test_the_no_fix_row_is_unknown_not_off_when_the_tracked_acceptances_cannot_be_read(self):
        self.settings.set('NO_FIX_AUTO_RA_ENABLED', 'false')
        with patch('services.intel_chain_service.has_active_no_fix_acceptance', side_effect=RuntimeError('db')):
            self.assertEqual(self._states()['no_fix_registries']['state'], 'unknown')

    def test_the_package_content_path_is_worded_as_closed_not_as_still_running(self):
        """F10: `package_content` is closed in feed mode but was counted in "N more still run"."""
        from services.outbound_registry import feed_summary
        self._feed(True)
        counts = feed_summary(list(self._states().values()))
        # package_content, and (CVP-11) nvd_cve_content: planned("nvd-cve", closed=True, reason=...).
        self.assertEqual(counts['closed'], 2)
        self.assertEqual(counts['planned'], 0, 'No-Fix is covered since INT-09 part 3: no planned path still runs')
        self._login()
        html = self.client.get('/config/connected-features').get_data(as_text=True)
        row = html[html.index('data-outbound="package_content"'):]
        row = row[:row.index('</tr>')]
        self.assertIn('Closed while the intel feed is on', row)
        self.assertNotIn('The feed does not carry this yet.', row)
        self.assertIn('2 paths are closed while the feed is on and read local data only.', html)
        self.assertNotIn('more still run', html, 'no planned path is left that still runs')
        no_fix = html[html.index('data-outbound="no_fix_registries"'):]
        self.assertNotIn('The feed does not carry this yet.', no_fix[:no_fix.index('</tr>')])


# -- F5, F6 -----------------------------------------------------------------------------------------------------------

class ContentIndexTestCase(_AppCase):

    def _package(self, *lines):
        body = ('\n'.join(json.dumps(line) for line in lines) + '\n').encode()
        out = io.BytesIO()
        with zipfile.ZipFile(out, 'w') as archive:
            archive.writestr('content-index/manifest.json', json.dumps({'snapshot': 'review'}))
            archive.writestr('content-index/paths/maven.jsonl.gz', gzip.compress(body))
        out.seek(0)
        return out

    def _row(self, artifact):
        from models.native import NativeArtifactContentIndex
        self.db.session.expire_all()
        return self.db.session.query(NativeArtifactContentIndex).filter_by(artifact=artifact).one()

    def _stored(self, artifact, kind, source='public'):
        from models.native import NativeArtifactContentIndex
        from services import advisory_content_service as acs
        self.db.session.add(NativeArtifactContentIndex(
            ecosystem='maven', artifact=artifact, version='1.0', source=source, status='not_found',
            error=f'jar 404{acs.POM_NOTE}packaging=pom{acs.POM_KIND_NOTE}{kind}'))
        self.db.session.commit()

    def test_a_line_that_contradicts_a_pom_kind_the_application_read_is_a_conflict(self):
        """The row is the application's own reading of the POM: `packaging=pom`, a BOM. It is `not_found`, not a
        failed read, and a feed line saying `distribution` used to replace it with a permanent `aggregate` (neutral
        in `combine`), which no later feed line could correct."""
        from services.content_index_package_service import ingest_content_index
        self._stored('org.example:bom', 'bom')
        stats = ingest_content_index(self.db.session, self._package(
            {'package': 'org.example:bom', 'version': '1.0', 'paths': [], 'pom_kind': 'distribution'}),
            filename='x.zip')
        row = self._row('org.example:bom')
        self.assertEqual((stats['paths_conflict'], row.status), (1, 'not_found'),
                         'the feed line overrode what the application read from the POM itself')
        self.assertEqual((row.source, 'bom' in row.error), ('public', True))

    def test_a_line_that_agrees_with_the_applications_reading_changes_nothing(self):
        """Added by the fix: the same kind is `unchanged`, and the application's row keeps its source."""
        from services.content_index_package_service import ingest_content_index
        self._stored('org.example:bom', 'bom')
        stats = ingest_content_index(self.db.session, self._package(
            {'package': 'org.example:bom', 'version': '1.0', 'paths': [], 'pom_kind': 'bom'}), filename='x.zip')
        self.assertEqual((stats['paths_conflict'], stats['paths_unchanged'], stats['paths_replaced']), (0, 1, 0))
        self.assertEqual(self._row('org.example:bom').source, 'public')

    def test_a_failed_read_and_a_feed_row_are_still_replaced_by_a_pom_kind_line(self):
        """Added by the fix, controls: only the application's own POM reading is protected."""
        from models.native import NativeArtifactContentIndex
        from services.content_index_package_service import ingest_content_index
        self.db.session.add(NativeArtifactContentIndex(ecosystem='maven', artifact='org.example:failed', version='1.0',
                                                       source='public', status='error', error='HTTP 500'))
        self.db.session.commit()
        self._stored('org.example:older-feed', 'bom', source='feed:older')
        stats = ingest_content_index(self.db.session, self._package(
            {'package': 'org.example:failed', 'version': '1.0', 'paths': [], 'pom_kind': 'distribution'},
            {'package': 'org.example:older-feed', 'version': '1.0', 'paths': [], 'pom_kind': 'parent'}),
            filename='x.zip')
        self.assertEqual((stats['paths_conflict'], stats['paths_replaced']), (0, 2))
        self.assertEqual(self._row('org.example:failed').status, 'aggregate')
        self.assertEqual(self._row('org.example:older-feed').source, 'feed:review')

    def test_the_gate_refusing_a_public_request_leaves_no_failed_read_behind(self):
        """ADV-15: with no allowed route nothing is recorded, because a failure row keeps a later index away for
        RETRY_AFTER. A context built before the feed was switched on still has `allow_public`; the backstop refuses
        and `artifact_paths` used to store `error`/`feed_mode` as if the registry had failed."""
        from models.native import NativeArtifactContentIndex
        from services import advisory_content_service as acs
        self._feed(True)
        ctx = acs.ContentContext(session=self.db.session, allow_public=True)
        with patch('services.advisory_content_service.requests.get') as get:
            self.assertIsNone(acs.artifact_paths(ctx, 'maven', 'org.example:lib', '1.0'))
        self.assertFalse(get.called)
        rows = self.db.session.query(NativeArtifactContentIndex).filter_by(artifact='org.example:lib').all()
        self.assertEqual([(r.status, r.error) for r in rows], [], 'a refused request was recorded as a failed read')
        self.assertIn(('maven', 'org.example:lib', '1.0'), ctx.unindexed, 'the pair reads as having no route')

    def test_a_pom_check_refused_midway_leaves_no_row_either(self):
        """Added by the fix: the jar was a 404, then the gate refuses the POM request (the admin switched the feed on
        during a long sweep). The old code stored `not_found; pom error: feed_mode`."""
        from models.native import NativeArtifactContentIndex
        from services import advisory_content_service as acs
        self._feed(False)
        self.settings.set('ADV_CONTENT_PUBLIC_DOWNLOAD_ENABLED', 'true')
        ctx = acs.ContentContext.build(self.db.session, self.settings)
        ctx.catalog = None
        self.assertTrue(ctx.allow_public)
        not_found = MagicMock(status_code=404)
        not_found.__enter__.return_value = not_found

        def jar_then_feed_on(*args, **kwargs):
            self._feed(True)
            return not_found

        with patch('services.advisory_content_service.requests.get', side_effect=jar_then_feed_on):
            self.assertIsNone(acs.artifact_paths(ctx, 'maven', 'org.example:lib', '1.0'))
        self.assertEqual(self.db.session.query(NativeArtifactContentIndex).count(), 0)

    def test_the_cpe_release_store_stores_no_failed_read_when_the_gate_refuses(self):
        """Added by the fix: the CPE check's release store goes through the same gate."""
        from models.native import NativeArtifactReleaseDigest
        from services import advisory_content_service as acs
        from services.cpe_artifact_service import ReleaseStore
        self._feed(True)
        ctx = acs.ContentContext(session=self.db.session, allow_public=True)
        store = ReleaseStore(self.db.session, ctx, fetch=True)
        with patch('services.advisory_content_service.requests.get') as get:
            self.assertIsNone(store.versions('npm', 'left-pad'))
            store.digest('maven', 'org.example:lib', '1.0')
        self.assertFalse(get.called)
        self.assertEqual(self.db.session.query(NativeArtifactReleaseDigest).count(), 0)
        self.assertEqual((store.stats['fetched'], store.stats['fetch_failed']), (0, 0))


# -- F9 ---------------------------------------------------------------------------------------------------------------

class VersionListsTestCase(_AppCase):
    """Version lists read live were never stored, so a settled content result could not be re-checked once the feed
    was switched on (`no_versions`, then a reopen). A live list is now remembered and answers where no route exists."""

    METADATA = (b'<metadata><groupId>org.example</groupId><artifactId>lib</artifactId><versioning><versions>'
                b'<version>1.0</version><version>1.1</version></versions></versioning></metadata>')

    def _live_ctx(self):
        from services import advisory_content_service as acs
        self._feed(False)
        self.settings.set('ADV_CONTENT_PUBLIC_DOWNLOAD_ENABLED', 'true')
        ctx = acs.ContentContext.build(self.db.session, self.settings)
        ctx.catalog = None
        self.assertTrue(ctx.allow_public)
        return ctx

    def _response(self):
        response = MagicMock(status_code=200, headers={})
        response.__enter__.return_value = response
        response.iter_content.return_value = iter([self.METADATA])
        return response

    def _stored(self):
        from models.native import NativePackageVersions
        self.db.session.expire_all()
        return self.db.session.query(NativePackageVersions).filter_by(ecosystem='maven', package='org.example:lib').first()

    def test_a_live_list_is_remembered_and_answers_when_the_feed_is_on(self):
        from services import advisory_content_service as acs
        ctx = self._live_ctx()
        with patch('services.advisory_content_service.requests.get', return_value=self._response()):
            self.assertEqual(acs.available_versions(ctx, 'maven', 'org.example:lib'), ['1.0', '1.1'])
        row = self._stored()
        self.assertEqual((row.versions, row.source), (['1.0', '1.1'], 'public'))
        # The feed is switched on: no route, no request, and the check still has the list.
        self._feed(True)
        ctx = acs.ContentContext.build(self.db.session, self.settings)
        ctx.catalog = None
        self.assertFalse(ctx.allow_public)
        with patch('services.advisory_content_service.requests.get', side_effect=AssertionError('request')):
            self.assertEqual(acs.available_versions(ctx, 'maven', 'org.example:lib'), ['1.0', '1.1'])
        self.assertEqual(ctx.sources[('maven', 'org.example:lib')], 'public')
        self.assertNotIn(('maven', 'org.example:lib'), ctx.unindexed)

    def test_with_a_route_the_list_is_still_read_live_so_it_never_goes_stale(self):
        from services import advisory_content_service as acs
        ctx = self._live_ctx()
        with patch('services.advisory_content_service.requests.get', return_value=self._response()):
            acs.available_versions(ctx, 'maven', 'org.example:lib')
        newer = self.METADATA.replace(b'</versions>', b'<version>1.2</version></versions>')
        response = self._response()
        response.iter_content.return_value = iter([newer])
        ctx = acs.ContentContext.build(self.db.session, self.settings)
        ctx.catalog = None
        with patch('services.advisory_content_service.requests.get', return_value=response) as get:
            self.assertEqual(acs.available_versions(ctx, 'maven', 'org.example:lib'), ['1.0', '1.1', '1.2'])
        self.assertEqual(get.call_count, 1)
        self.assertEqual(self._stored().versions, ['1.0', '1.1', '1.2'])

    def test_a_content_index_list_is_never_replaced_by_a_live_read(self):
        from models.native import NativePackageVersions
        from services import advisory_content_service as acs
        self.db.session.add(NativePackageVersions(ecosystem='maven', package='org.example:lib',
                                                  versions=['0.9'], source='feed:snap'))
        self.db.session.commit()
        ctx = self._live_ctx()
        acs._remember_versions(ctx, 'maven', 'org.example:lib', ['5.0'], 'public')
        self.assertEqual((self._stored().versions, self._stored().source), (['0.9'], 'feed:snap'))
        with patch('services.advisory_content_service.requests.get', side_effect=AssertionError('request')):
            self.assertEqual(acs.available_versions(ctx, 'maven', 'org.example:lib'), ['0.9'])

    def test_the_cpe_release_store_does_not_take_a_remembered_list_for_the_feeds(self):
        """The store keeps its own live lists (`n_artifact_release_digest`); only a feed list is read as the feed's."""
        from services import advisory_content_service as acs
        from services.cpe_artifact_service import ReleaseStore
        ctx = self._live_ctx()
        acs._remember_versions(ctx, 'maven', 'org.example:lib', ['1.0'], 'public')
        self.db.session.commit()
        self._feed(True)
        store = ReleaseStore(self.db.session, None, fetch=False)
        self.assertIsNone(store.versions('maven', 'org.example:lib'))


# -- controls (pass before and after) ---------------------------------------------------------------------------------

class ClosedPathsControlTestCase(_AppCase):

    def test_control_the_scheduled_epss_kev_and_osv_steps_send_nothing_while_the_feed_is_on(self):
        from services import intel_chain_service as chain
        self._feed(True)
        self.settings.set('VULN_INTEL_AUTO_FETCH_ENABLED', 'true')
        self.settings.set('VULN_INTEL_ADVISORY_AUTO_FETCH_ENABLED', 'true')
        with patch('requests.get', side_effect=AssertionError('a direct download went out')) as get:
            chain.run_vuln_intel_fetch(self.app)
            chain.run_advisory_intel_fetch(self.app)
        self.assertEqual(get.call_count, 0)

    def test_control_the_public_download_is_off_in_feed_mode_whatever_its_switch_says(self):
        from services import advisory_content_service as acs
        self.settings.set('ADV_CONTENT_PUBLIC_DOWNLOAD_ENABLED', 'true')
        self._feed(False)
        self.assertTrue(acs.public_download_enabled(self.settings))
        self._feed(True)
        self.assertFalse(acs.public_download_enabled(self.settings))

    def test_control_the_no_fix_row_is_off_and_covered_in_feed_mode(self):
        """INT-09 part 3 covers the No-Fix check (the feed's `package-versions` section), so with the feed on the row
        reads Off and COVERED; the review's control (registries ON, PLANNED) described the code before that part. The NVD
        API row of the review's control is gone too: feed-base covers it since CPE-02-F3."""
        from services.outbound_registry import COVERED, OFF, evaluate
        self._feed(True)
        self.settings.set('NO_FIX_AUTO_RA_ENABLED', 'true')
        rows = {r['key']: r for r in evaluate(self.settings)}
        self.assertEqual((rows['no_fix_registries']['state'], rows['no_fix_registries']['feed']['kind']),
                         (OFF, COVERED))


if __name__ == '__main__':
    unittest.main()
