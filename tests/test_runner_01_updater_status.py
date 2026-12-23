"""RUNNER-01 part 4.3: in `runner` dispatch mode the scanner data's age comes from what the runners announce.

Run with `vm_pytest.sh --guard-lite <wt> runner01-p43 tests/test_runner_01_updater_status.py -q -n 2`.

What this file pins:

* the wire field `features.scanner_data_updated` (`{component: 'YYYY-MM-DDTHH:MM:SSZ'}`): the dashboard keeps the known
  components with exactly that form and drops everything else, never refusing the runner over it; an old runner (no
  field) and an old dashboard (the field unknown, so dropped) both keep working, and the contract number is unchanged;
* `scanner_updater_status.read_runner_status`: no runner, one runner, several (the oldest time wins and its runner is
  named), an offline, paused or `none` runner, a time from the future, an old runner that announces nothing;
* readiness, `runner` mode: the `scanner_updater` row from the runners (`ready` / `warning`, never `blocked`, never a
  change to `ready`/`status`, no row without an announcement, no runner name, one statement on `scan_runner`, no
  cluster client); `direct` mode still reads the CronJob and never the runners;
* the Job Health card: the same source in `runner` mode, the runner's name for an administrator only (escaped), one
  statement on `scan_runner` for the page, `direct` mode unchanged;
* the runner side: a `cache` runner announces its live generations' times, a `volume` runner the scanner data updater's
  record, a `none` runner nothing; the Kubernetes runner only with the updater's `.state` mounted
  (`scanner_data_status_dir`), and what either side writes the other reads.
"""
import html as html_module
import importlib
import json
import os
import sys
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import patch

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from models import db  # noqa: E402
from services import manual_scan_service as ms  # noqa: E402
from services import runner_protocol as dashboard_protocol  # noqa: E402
from services import scan_runner_registry as registry  # noqa: E402
from services import scanner_updater_status as updater  # noqa: E402
from services.scan_readiness_service import check_readiness  # noqa: E402
from tests import sql_counter  # noqa: E402
from tests.manual_scan_test_utils import ManualScanTestBase  # noqa: E402
from tests.runner_01_agent_support import AGENT, fill_cache  # noqa: E402
from tests.runner_01_k8s_support import FakeCluster, default_options, make_executor  # noqa: E402
from tests.runner_01_k8s_support import cluster_module  # noqa: E402
from utils.audit import system_actor  # noqa: E402

protocol = AGENT['protocol']
datacache = AGENT['datacache']
config = AGENT['config']
in_process = importlib.import_module('runner_agent.executors.in_process')
SDU = datacache._updater()

URL = dashboard_protocol.API_PREFIX
FIELD = 'scanner_data_updated'
RUNNER_MODE = {'MANUAL_SCAN_DISPATCH_MODE': 'runner', 'MANUAL_SCAN_NAMESPACE': '',
               'MANUAL_SCAN_CALLBACK_BASE_URL': ''}
SECRET_NAME = 'zz-private-runner-name'
PAGE = '/config/job-health'


def stamp(hours_ago, *, now=None):
    return ((now or datetime.now(timezone.utc)) - timedelta(hours=hours_ago)).strftime('%Y-%m-%dT%H:%M:%SZ')


def runner_info(scanner_data='cache', dates=None, scanners=('Trivy',)):
    features = {'scanners': {name: '1.0' for name in scanners}, 'scanner_data': scanner_data}
    if dates is not None:
        features[FIELD] = dates
    return {'name': 'test-runner', 'version': '0.1.0', 'executor': 'in-process', 'contract': 2, 'features': features}


# ======================================================================================================================
# The dashboard
# ======================================================================================================================

class _Base(ManualScanTestBase):

    def setUp(self):
        super().setUp()
        self.enable_manual_scans()
        self.actor = system_actor('test')

    def make_runner(self, name='runner-a', *, contact='online', paused=False, scanner_data='cache', dates=None):
        """`contact`: 'online' (now), 'offline' (an hour ago) or None (never contacted)."""
        runner, token = registry.create_runner(name=name, actor=self.actor)
        if contact is not None:
            moment = ms._now() - (timedelta(hours=1) if contact == 'offline' else timedelta())
            registry.touch_contact(runner, remote_addr='10.0.0.1', now=moment,
                                   info=runner_info(scanner_data, dates))
        if paused:
            registry.update_runner(runner, actor=self.actor, paused=True)
        runner.token = token
        return runner

    def set_dates(self, runner, dates, scanner_data='cache'):
        """What the runner announced, written directly (the read is under test, not the contact interval)."""
        stored = db.session.get(type(runner), runner.id)
        stored.info = runner_info(scanner_data, dates)
        db.session.commit()

    def runner_mode(self, **overrides):
        self.enable_manual_scans(**dict(RUNNER_MODE, **overrides))


class FieldValidationTest(_Base):
    """The field on the wire and as it is stored."""

    def test_the_known_components_are_kept_and_the_rest_dropped_without_refusing_the_runner(self):
        sent = {'osv': '2026-12-20T08:00:00Z', 'trivy-db': '2026-12-20T09:30:15Z',
                'trivy-java-db': '2026-12-20T08:00:00+00:00',      # an offset: not the form
                'grype': '2026-12-20 08:00:00Z',                    # a space: not the form
                'depcheck': '2026-13-01T00:00:00Z',                 # no such month
                'maven': '2026-12-20T08:00:00.5Z',                  # a fraction: not the form
                'future-db': '2026-12-20T08:00:00Z',                # unknown component
                '<b>x</b>': '2026-12-20T08:00:00Z'}
        clean = registry.sanitize_info(runner_info(dates=sent))
        self.assertEqual(clean['features'][FIELD], {'osv': '2026-12-20T08:00:00Z', 'trivy-db': '2026-12-20T09:30:15Z'})

    def test_values_that_are_not_text_or_not_padded_are_dropped(self):
        for value in (5, None, True, ['2026-12-20T08:00:00Z'], {'t': 1}, '2026-1-2T8:0:0Z', ' 2026-12-20T08:00:00Z',
                      '2026-12-20T08:00:00z', ''):
            with self.subTest(value=value):
                clean = registry.sanitize_info(runner_info(dates={'osv': value}))
                self.assertNotIn(FIELD, clean['features'])

    def test_a_field_that_is_not_an_object_is_dropped_and_the_rest_of_info_stays(self):
        for value in ('2026-12-20T08:00:00Z', ['osv'], 7, None):
            with self.subTest(value=value):
                clean = registry.sanitize_info(runner_info(dates=value))
                self.assertNotIn(FIELD, clean['features'])
                self.assertEqual(clean['features']['scanner_data'], 'cache')
                self.assertEqual(clean['features']['scanners'], {'Trivy': '1.0'})

    def test_parse_never_raises_and_gives_aware_utc_times(self):
        self.assertEqual(registry.parse_data_dates('not a dict'), {})
        dates = registry.parse_data_dates({'grype': '2026-12-20T08:00:00Z'})
        self.assertEqual(dates, {'grype': datetime(2026, 12, 20, 8, 0, tzinfo=timezone.utc)})

    def test_an_old_runner_that_announces_nothing_is_stored_as_before(self):
        clean = registry.sanitize_info(runner_info())
        self.assertNotIn(FIELD, clean['features'])

    def test_an_old_dashboard_that_does_not_know_the_field_drops_it_and_takes_the_runner(self):
        old_keys = registry.FEATURE_KEYS - {dashboard_protocol.FEATURE_SCANNER_DATA_UPDATED}
        with patch.object(registry, 'FEATURE_KEYS', old_keys):
            clean = registry.sanitize_info(runner_info(dates={'osv': stamp(1)}))
        self.assertNotIn(FIELD, clean['features'])
        self.assertEqual(clean['features']['scanner_data'], 'cache')

    def test_the_contract_number_is_unchanged_and_both_modules_name_the_field(self):
        self.assertEqual(protocol.CONTRACT, 2)
        self.assertEqual(dashboard_protocol.CONTRACT, int(ms.RUNNER_CONTRACT_VERSION))
        self.assertEqual(protocol.FEATURE_SCANNER_DATA_UPDATED, dashboard_protocol.FEATURE_SCANNER_DATA_UPDATED)
        self.assertEqual(protocol.DATA_COMPONENTS, dashboard_protocol.DATA_COMPONENTS)
        self.assertEqual(protocol.DATA_TIME_FORMAT, dashboard_protocol.DATA_TIME_FORMAT)

    def test_verify_stores_the_clean_field_and_a_malformed_one_is_no_400(self):
        runner, raw = registry.create_runner(name='api-runner', actor=self.actor)
        response = self.client.post(f'{URL}{dashboard_protocol.PATH_VERIFY}', json={
            'token': raw, 'system_id': 'host-1',
            'info': runner_info(dates={'osv': '2026-12-20T08:00:00Z', 'trivy-db': 'yesterday'})})
        self.assertEqual(response.status_code, 200)
        db.session.expire_all()
        stored = db.session.get(type(runner), runner.id)
        self.assertEqual(stored.info['features'][FIELD], {'osv': '2026-12-20T08:00:00Z'})


class ReadRunnerStatusTest(_Base):

    def status(self, **kwargs):
        db.session.expire_all()
        return updater.read_runner_status(db.session, **kwargs)

    def test_no_runner_is_not_reported(self):
        status = self.status()
        self.assertEqual(status['state'], updater.NOT_REPORTED)
        self.assertEqual(status['source'], updater.SOURCE_RUNNERS)
        self.assertIsNone(status['runner'])

    def test_an_old_runner_that_announces_nothing_is_not_reported(self):
        self.make_runner(dates=None)
        self.assertEqual(self.status()['state'], updater.NOT_REPORTED)

    def test_one_cache_runner_with_fresh_data(self):
        self.make_runner('cache-one', dates={'osv': stamp(3), 'trivy-db': stamp(5), 'grype': stamp(2)})
        status = self.status()
        self.assertEqual(status['state'], updater.FRESH)
        self.assertEqual((status['runner'], status['component'], status['announcing']), ('cache-one', 'trivy-db', 1))
        self.assertGreaterEqual(status['age'], timedelta(hours=5))
        self.assertLess(status['age'], timedelta(hours=6))
        self.assertIsNotNone(status['last_success'].tzinfo)

    def test_one_volume_runner_older_than_36_hours_is_stale(self):
        self.make_runner('volume-one', scanner_data='volume', dates={'osv': stamp(40), 'depcheck': stamp(2)})
        status = self.status()
        self.assertEqual((status['state'], status['component']), (updater.STALE, 'osv'))

    def test_the_36_hour_boundary(self):
        now = datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc)
        runner = SimpleNamespace(name='r', paused=False, last_contact_at=now.replace(tzinfo=None), created_at=None,
                                 info=runner_info(dates={'osv': stamp(36, now=now)}))
        self.assertEqual(updater.read_runner_status(runners=[runner], now=now)['state'], updater.FRESH)
        runner.info = runner_info(dates={'osv': stamp(36.01, now=now)})
        self.assertEqual(updater.read_runner_status(runners=[runner], now=now)['state'], updater.STALE)

    def test_several_runners_the_oldest_wins_and_is_named(self):
        self.make_runner('fresh-box', dates={'osv': stamp(1)})
        self.make_runner('old-box', scanner_data='volume', dates={'trivy-java-db': stamp(50), 'osv': stamp(2)})
        self.make_runner('middle-box', dates={'grype': stamp(20)})
        status = self.status()
        self.assertEqual((status['state'], status['runner'], status['component'], status['announcing']),
                         (updater.STALE, 'old-box', 'trivy-java-db', 3))

    def test_an_offline_runner_is_not_counted(self):
        self.make_runner('gone-box', contact='offline', dates={'osv': stamp(90)})
        self.assertEqual(self.status()['state'], updater.NOT_REPORTED)
        self.make_runner('here-box', dates={'osv': stamp(2)})
        status = self.status()
        self.assertEqual((status['state'], status['runner']), (updater.FRESH, 'here-box'))

    def test_a_paused_runner_is_not_counted(self):
        self.make_runner('paused-box', paused=True, dates={'osv': stamp(90)})
        self.assertEqual(self.status()['state'], updater.NOT_REPORTED)

    def test_a_none_runner_that_sends_times_anyway_is_not_believed(self):
        self.make_runner('none-box', scanner_data='none', dates={'osv': stamp(90)})
        self.assertEqual(self.status()['state'], updater.NOT_REPORTED)

    def test_a_time_far_in_the_future_is_not_used_and_a_near_one_is_age_zero(self):
        future = (datetime.now(timezone.utc) + timedelta(days=30)).strftime('%Y-%m-%dT%H:%M:%SZ')
        self.make_runner('clock-box', dates={'osv': future})
        self.assertEqual(self.status()['state'], updater.NOT_REPORTED)
        near = (datetime.now(timezone.utc) + timedelta(minutes=10)).strftime('%Y-%m-%dT%H:%M:%SZ')
        self.make_runner('near-box', dates={'osv': near})
        status = self.status()
        self.assertEqual((status['state'], status['runner'], status['age']), (updater.FRESH, 'near-box', timedelta(0)))

    def test_a_row_stored_with_a_bad_shape_is_read_with_the_same_rule(self):
        runner = self.make_runner('hand-box', dates={'osv': stamp(2)})
        self.set_dates(runner, {'osv': 'not a time', 'grype': ['x']})
        self.assertEqual(self.status()['state'], updater.NOT_REPORTED)

    def test_the_sentence_names_the_runner_only_when_asked(self):
        self.make_runner(SECRET_NAME, dates={'osv': stamp(3)})
        status = self.status()
        _, tone, plain = updater.describe(status)
        _, _, named = updater.describe(status, include_runner=True)
        self.assertEqual(tone, 'ok')
        self.assertNotIn(SECRET_NAME, plain)
        self.assertIn(SECRET_NAME, named)
        self.assertIn('OSV-Scanner', plain)
        self.assertNotIn('osv ', plain)
        label, tone, sentence = updater.describe(updater.read_runner_status(runners=[]))
        self.assertEqual(tone, 'muted')
        self.assertTrue(sentence)

    def test_a_runner_read_that_fails_is_not_reported_and_leaves_a_usable_session(self):
        with patch('services.dast_runner_gate.runners', side_effect=RuntimeError('boom')):
            status = updater.read_runner_status(db.session)
        self.assertEqual(status['state'], updater.NOT_REPORTED)
        self.assertEqual(db.session.execute(db.text('SELECT 1')).scalar(), 1)


class _Reachable:
    @staticmethod
    def available():
        return True

    @staticmethod
    def list_jobs(namespace=None, label_selector=None):
        return []


class ReadinessTest(_Base):

    def setUp(self):
        super().setUp()
        self.runner_mode()
        no_client = patch('services.k8s_scan_job_service.default_client',
                          side_effect=AssertionError('no cluster client in runner mode'))
        self.no_client = no_client.start()
        self.addCleanup(no_client.stop)

    def readiness(self, **kwargs):
        db.session.expire_all()
        return check_readiness(db.session, settings=ms.get_settings(), **kwargs)

    @staticmethod
    def row(readiness):
        return next((row for row in readiness['checks'] if row['key'] == 'scanner_updater'), None)

    def test_no_announcement_no_row(self):
        self.make_runner(dates=None)
        self.assertIsNone(self.row(self.readiness()))
        self.no_client.assert_not_called()

    def test_fresh_data_is_a_ready_row(self):
        self.make_runner(dates={'osv': stamp(3)})
        row = self.row(self.readiness())
        self.assertEqual(row['status'], 'ready')
        self.assertNotIn('remediation', row)
        self.no_client.assert_not_called()

    def test_stale_data_warns_and_changes_neither_ready_nor_status(self):
        runner = self.make_runner(dates=None)
        baseline = self.readiness()
        self.set_dates(runner, {'osv': stamp(60)})
        stale = self.readiness()
        row = self.row(stale)
        self.assertEqual(row['status'], 'warning')
        self.assertTrue(row['remediation'])
        self.assertIn('scanner_updater', stale['warnings'])
        self.assertEqual((stale['status'], stale['ready']), (baseline['status'], baseline['ready']))
        self.assertNotIn(row['status'], ('blocked', 'unknown'))

    def test_the_row_names_no_runner(self):
        self.make_runner(SECRET_NAME, dates={'osv': stamp(60)})
        self.assertNotIn(SECRET_NAME, repr(self.readiness()))

    def test_the_runners_are_read_once_for_both_rows(self):
        self.make_runner('first', dates={'osv': stamp(2)})
        for number in range(6):
            self.make_runner(f'more-{number}', contact='offline' if number % 2 else 'online',
                             dates={'grype': stamp(number)})
        with sql_counter.statements(db.engine, kinds=('select', 'with'),
                                    where=lambda st, _p: 'scan_runner' in st) as seen:
            readiness = self.readiness()
        self.assertEqual(len(seen), 1)
        self.assertIsNotNone(self.row(readiness))

    def test_direct_mode_reads_the_cronjob_and_never_the_runners(self):
        self.enable_manual_scans(MANUAL_SCAN_DISPATCH_MODE='direct', MANUAL_SCAN_SCANNER_DB_VOLUME='pvc/scanner-db')
        self.make_runner(SECRET_NAME, dates={'osv': stamp(90)})
        settings = ms.get_settings()
        self.assertEqual(settings.dispatch_mode, ms.DISPATCH_MODE_DIRECT)
        fresh = updater._result(updater.FRESH, settings, last_success=datetime.now(timezone.utc) - timedelta(hours=2),
                                age=timedelta(hours=2))
        with patch.object(updater, 'read_status', return_value=fresh) as cronjob, \
                patch.object(updater, 'read_runner_status', side_effect=AssertionError('runners in direct mode')):
            readiness = check_readiness(db.session, settings=settings, client=_Reachable())
        cronjob.assert_called_once()
        row = self.row(readiness)
        self.assertEqual(row['status'], 'ready')
        self.assertIn(updater.CRONJOB_NAME, row['detail'])
        self.assertNotIn(SECRET_NAME, repr(readiness))


class JobHealthCardTest(_Base):

    def setUp(self):
        super().setUp()
        self.make_user('p43-admin', role='admin')
        self.make_user('p43-secadmin', role='sec_admin')

    def runner_mode(self, **overrides):
        super().runner_mode(**overrides)
        no_client = patch('services.k8s_scan_job_service.default_client',
                          side_effect=AssertionError('no cluster client in runner mode'))
        self.no_client = no_client.start()
        self.addCleanup(no_client.stop)

    def page(self, uid='p43-admin'):
        from flask_babel import refresh
        refresh()
        self.login(uid)
        response = self.client.get(PAGE)
        self.assertEqual(response.status_code, 200)
        return response.get_data(as_text=True)

    def test_runner_mode_shows_the_runners_data_and_the_name_to_an_administrator_only(self):
        self.runner_mode()
        self.make_runner(SECRET_NAME, dates={'osv': stamp(4)})
        admin = self.page('p43-admin')
        self.assertIn('data-scanner-updater="fresh"', admin)
        self.assertIn(SECRET_NAME, admin)
        sec_admin = self.page('p43-secadmin')
        self.assertIn('data-scanner-updater="fresh"', sec_admin)
        self.assertNotIn(SECRET_NAME, sec_admin)
        self.no_client.assert_not_called()

    def test_runner_mode_stale_and_not_reported(self):
        self.runner_mode()
        runner = self.make_runner(dates=None)
        self.assertIn('data-scanner-updater="not_reported"', self.page())
        self.set_dates(runner, {'trivy-db': stamp(80)})
        self.assertIn('data-scanner-updater="stale"', self.page())

    def test_a_runner_name_with_markup_is_escaped(self):
        self.runner_mode()
        self.make_runner('<b>box</b>', dates={'osv': stamp(4)})
        page = self.page()
        self.assertNotIn('<b>box</b>', page)
        self.assertIn('box', html_module.unescape(page))

    def test_the_page_reads_the_runners_once_for_both_cards(self):
        self.runner_mode()
        self.make_runner('first', dates={'osv': stamp(4)})
        self.page()
        with sql_counter.statements(db.engine, kinds=('select', 'with')) as seen:
            self.page()
        self.assertEqual(len([s for s in seen if 'FROM scan_runner' in s]), 1, seen)

    def test_direct_mode_reads_the_cronjob_as_before(self):
        self.make_runner(SECRET_NAME, dates={'osv': stamp(4)})
        settings = ms.get_settings()
        self.assertEqual(settings.dispatch_mode, ms.DISPATCH_MODE_DIRECT)
        fresh = updater._result(updater.FRESH, settings, last_success=datetime.now(timezone.utc) - timedelta(hours=2),
                                age=timedelta(hours=2))
        fresh['checked_at'] = datetime.now(timezone.utc)
        with patch.object(updater, 'read_status_cached', return_value=fresh) as cronjob, \
                patch.object(updater, 'read_runner_status', side_effect=AssertionError('runners in direct mode')):
            page = self.page()
        cronjob.assert_called_once()
        self.assertIn('data-scanner-updater="fresh"', page)
        self.assertIn(updater.CRONJOB_NAME, page)
        self.assertNotIn(SECRET_NAME, page)


# ======================================================================================================================
# The runner
# ======================================================================================================================

FIXED = datetime(2026, 12, 20, 8, 0, 0, tzinfo=timezone.utc)
NO_OP = '#!/bin/sh\nexit 0\n'


def _write_status(directory, components):
    os.makedirs(directory, exist_ok=True)
    with open(os.path.join(directory, 'status.json'), 'w', encoding='utf-8') as out:
        json.dump({'schema': 1, 'components': components}, out)


def test_the_updaters_record_gives_the_last_good_check_else_the_live_generation(tmp_path):
    _write_status(tmp_path / '.state', {
        'osv': {'result': 'updated', 'checked_at': '2026-12-20T06:00:00Z', 'generation': '20261219T060000Z-a'},
        'trivy-db': {'result': 'unchanged', 'checked_at': '2026-12-20T06:00:00Z', 'generation': '20261210T060000Z-b'},
        'trivy-java-db': {'result': 'failed', 'checked_at': '2026-12-20T06:00:00Z',
                          'generation': '20261215T060000Z-c'},
        'maven': {'result': 'updated', 'checked_at': '2026-12-20T06:00:00Z', 'drift': ['x'],
                  'generation': '20261201T060000Z-d'},
        'depcheck': {'result': 'disabled', 'checked_at': '2026-12-20T06:00:00Z', 'generation': '20261101T060000Z-e'},
        'grype': {'result': 'failed', 'checked_at': 'garbage', 'generation': 'not-a-generation'},
        'unknown-db': {'result': 'updated', 'checked_at': '2026-12-20T06:00:00Z'},
    })
    dates = datacache.updater_dates(str(tmp_path))
    assert datacache.announced(dates) == {'osv': '2026-12-20T06:00:00Z', 'trivy-db': '2026-12-20T06:00:00Z',
                                          'trivy-java-db': '2026-12-15T06:00:00Z',
                                          'maven': '2026-12-01T06:00:00Z'}


def test_nothing_to_do_is_not_announced_either(tmp_path):
    _write_status(tmp_path / '.state', {'depcheck': {'result': 'nothing_to_do', 'generation': '20261101T060000Z-e'}})
    assert datacache.updater_dates(str(tmp_path)) == {}


@pytest.mark.parametrize('content', ['not json', '[]', '{"components": []}', '{"components": {"osv": "x"}}'])
def test_an_unreadable_record_announces_nothing(tmp_path, content):
    (tmp_path / '.state').mkdir()
    (tmp_path / '.state' / 'status.json').write_text(content)
    assert datacache.updater_dates(str(tmp_path)) == {}


def test_no_record_a_linked_record_and_an_oversized_one_announce_nothing(tmp_path):
    assert datacache.updater_dates(str(tmp_path)) == {}
    elsewhere = tmp_path / 'elsewhere'
    _write_status(elsewhere, {'osv': {'result': 'updated', 'checked_at': '2026-12-20T06:00:00Z'}})
    (tmp_path / '.state').mkdir()
    os.symlink(elsewhere / 'status.json', tmp_path / '.state' / 'status.json')
    assert datacache.updater_dates(str(tmp_path)) == {}
    big = tmp_path / 'big'
    big.mkdir()
    (big / 'status.json').write_text(' ' * (datacache.UPDATER_STATUS_MAX_BYTES + 1))
    assert datacache.updater_status_dates(str(big / 'status.json')) == {}


def test_announced_is_utc_to_the_second_and_only_known_components():
    local = timezone(timedelta(hours=3))
    out = datacache.announced({'osv': datetime(2026, 12, 20, 11, 0, 0, 999, tzinfo=local),
                               'grype': datetime(2026, 12, 20, 8, 0, 0), 'other': FIXED, 'maven': 'text'})
    assert out == {'osv': '2026-12-20T08:00:00Z', 'grype': '2026-12-20T08:00:00Z'}


def test_what_the_runner_writes_the_dashboard_reads_back():
    sent = datacache.announced({component: FIXED - timedelta(hours=index)
                                for index, component in enumerate(protocol.DATA_COMPONENTS)})
    assert set(sent) == set(protocol.DATA_COMPONENTS)
    parsed = registry.parse_data_dates(sent)
    assert parsed == {component: FIXED - timedelta(hours=index)
                      for index, component in enumerate(protocol.DATA_COMPONENTS)}


def test_every_component_either_writer_keeps_is_a_protocol_component():
    assert set(datacache.COMPONENTS) <= set(protocol.DATA_COMPONENTS)
    assert set(SDU.COMPONENTS) <= set(protocol.DATA_COMPONENTS)


class _Layout:
    def __init__(self, root):
        self.root = root
        self.data = root / 'data'
        self.bin = root / 'bin'
        for folder in (self.data, self.bin, root / 'workspace', root / 'tmp', root / 'commands', root / 'secrets'):
            folder.mkdir()
        os.chmod(self.data, 0o755)
        for command in in_process.SUPPORTED_COMMANDS:
            path = root / 'commands' / command
            path.write_text(NO_OP)
            path.chmod(0o755)

    def executor(self, mode):
        runner = SimpleNamespace(url='https://runner-view.example/', tls_ca_file=None,
                                 output_limit_bytes=protocol.TRACE_STAGE_MAX_BYTES)
        options = {'workspace_dir': str(self.root / 'workspace'), 'tmp_dir': str(self.root / 'tmp'),
                   'commands_dir': str(self.root / 'commands'), 'data_dir': str(self.data), 'scanner_data': mode,
                   'credential_roots': [str(self.root / 'secrets')], 'wipe_unmounted_work_dirs': True,
                   'harden_process': False}
        return in_process.InProcessExecutor(options, runner, identity=in_process.OwnUser(),
                                            base_environ={'PATH': str(self.bin), 'LANG': 'C.UTF-8'})


@pytest.fixture
def layout(tmp_path, monkeypatch):
    monkeypatch.setattr(SDU, '_now', lambda: FIXED)          # the generation ids carry this time
    return _Layout(tmp_path.resolve())


def test_a_cache_runner_announces_the_time_of_each_complete_generation(layout):
    assert protocol.FEATURE_SCANNER_DATA_UPDATED not in layout.executor('cache').features()
    fill_cache(layout.data, ['osv', 'grype'])
    features = layout.executor('cache').features()
    assert features[protocol.FEATURE_SCANNER_DATA_UPDATED] == {'osv': '2026-12-20T08:00:00Z',
                                                               'grype': '2026-12-20T08:00:00Z'}
    assert layout.executor('cache').cache.generation_dates() == {'osv': FIXED, 'grype': FIXED}


def test_a_damaged_generation_is_not_announced(layout):
    fill_cache(layout.data, ['osv', 'grype'])
    cache = layout.executor('cache').cache
    (layout.data / 'gen' / 'osv' / os.readlink(layout.data / 'osv').rsplit('/', 1)[1] / '.complete').unlink()
    assert set(cache.generation_dates()) == {'grype'}


def test_a_volume_runner_announces_the_updaters_record_and_a_none_runner_nothing(layout):
    _write_status(layout.data / '.state', {'osv': {'result': 'updated', 'checked_at': '2026-12-20T06:00:00Z'}})
    volume = layout.executor('volume').features()
    assert volume['scanner_data'] == 'volume'
    assert volume[protocol.FEATURE_SCANNER_DATA_UPDATED] == {'osv': '2026-12-20T06:00:00Z'}
    assert protocol.FEATURE_SCANNER_DATA_UPDATED not in layout.executor('none').features()


def test_a_cache_runner_that_finds_the_updater_announces_the_updaters_record(layout):
    fill_cache(layout.data, ['grype'])
    _write_status(layout.data / '.state', {'trivy-db': {'result': 'unchanged', 'checked_at': '2026-12-20T07:00:00Z'}})
    features = layout.executor('cache').features()
    assert features['scanner_data'] == 'volume'
    assert features[protocol.FEATURE_SCANNER_DATA_UPDATED] == {'trivy-db': '2026-12-20T07:00:00Z'}


def test_a_failing_read_takes_nothing_else_from_the_features(layout, monkeypatch):
    fill_cache(layout.data, ['grype'])
    executor = layout.executor('cache')
    monkeypatch.setattr(executor.cache, 'generation_dates', lambda: 1 / 0)
    features = executor.features()
    assert protocol.FEATURE_SCANNER_DATA_UPDATED not in features and features['scanner_data'] == 'cache'


def test_a_kubernetes_runner_announces_only_with_the_updaters_state_mounted(tmp_path):
    state = tmp_path / 'state'
    _write_status(state, {'osv': {'result': 'updated', 'checked_at': '2026-12-20T06:00:00Z'},
                          'depcheck': {'result': 'failed', 'generation': '20261218T000000Z-x'}})
    without = make_executor(FakeCluster(), default_options(scanner_db_volume='pvc/scanner-db')).features()
    assert without['scanner_data'] == 'volume' and protocol.FEATURE_SCANNER_DATA_UPDATED not in without
    mounted = make_executor(FakeCluster(), default_options(scanner_db_volume='pvc/scanner-db',
                                                           scanner_data_status_dir=str(state))).features()
    assert mounted[protocol.FEATURE_SCANNER_DATA_UPDATED] == {'osv': '2026-12-20T06:00:00Z',
                                                              'depcheck': '2026-12-18T00:00:00Z'}
    empty = make_executor(FakeCluster(), default_options(scanner_db_volume='pvc/scanner-db',
                                                         scanner_data_status_dir=str(tmp_path / 'missing')))
    assert protocol.FEATURE_SCANNER_DATA_UPDATED not in empty.features()


def test_the_kubernetes_status_directory_needs_the_claim_and_an_absolute_path(tmp_path):
    with pytest.raises(config.ConfigError):
        cluster_module.ClusterSettings(default_options(scanner_data_status_dir=str(tmp_path)), environ={})
    with pytest.raises(config.ConfigError):
        cluster_module.ClusterSettings(default_options(scanner_db_volume='pvc/scanner-db',
                                                       scanner_data_status_dir='relative/state'), environ={})
    settings = cluster_module.ClusterSettings(default_options(scanner_db_volume='pvc/scanner-db',
                                                              scanner_data_status_dir=str(tmp_path)), environ={})
    assert settings.scanner_data_status_dir == str(tmp_path)
    assert cluster_module.ClusterSettings(default_options(), environ={}).scanner_data_status_dir is None


def test_the_kubernetes_status_directory_comes_from_the_environment(tmp_path):
    token = tmp_path / 'token'
    token.write_text('srt_' + 'a' * 40 + '\n')
    environ = {'SCAN_RUNNER_URL': 'https://dash.example', 'SCAN_RUNNER_TOKEN_FILE': str(token),
               'SCAN_RUNNER_EXECUTOR': 'kubernetes', 'SCAN_RUNNER_NAMESPACE': 'scan-runner',
               'SCAN_RUNNER_IMAGE': default_options()['image'], 'SCAN_RUNNER_SCANNER_DB_VOLUME': 'pvc/scanner-db',
               'SCAN_RUNNER_SCANNER_DATA_STATUS_DIR': '/var/lib/scan-runner/scanner-data-state'}
    cfg = config.load_environment(environ, config_path=str(tmp_path / 'config.toml'))
    assert cfg.executor_options['scanner_data_status_dir'] == '/var/lib/scan-runner/scanner-data-state'
