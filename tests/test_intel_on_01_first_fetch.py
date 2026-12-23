"""INTEL-ON-01 part B: the first download (services/intel_chain_service.run_first_fetch).

Run with `vm_pytest.sh --guard-lite <wt> intel-on-01 tests/test_intel_on_01_decision.py
tests/test_intel_on_01_first_fetch.py tests/test_intel_on_01_card.py -q -n 2`.

What this file pins (plan section 5, part B): only the chain's two direct download steps, in order, each in an app
context of its own, the second run though the first failed; a day already claimed downloads nothing again; the steps'
own rules hold (intel feed on, or a setting that cannot be read: no download). That "on" starts it and "off" does not
is in tests/test_intel_on_01_decision.py. No test here downloads anything, and the only thread started runs a mock.
"""
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests.test_intel_on_01_decision import ADVISORY, FETCH, JOBS, IntelCase

CHAIN = 'services.intel_chain_service'
INTEL = 'services.vuln_intel_service'


class ChainTest(IntelCase):

    def test_it_runs_the_two_download_steps_only_and_in_order(self):
        from flask import g
        from services import intel_chain_service as chain
        ran = []

        def step(name):
            def run(app):
                # A context of its own: what one step leaves on `g` is not there for the next.
                ran.append((name, g.get('intel_on_01', None)))
                g.intel_on_01 = name
                if name == 'vuln':
                    raise RuntimeError('first step fails')
            return run

        others = [fn.__name__ for _name, fn in chain._steps() if _name not in chain.FIRST_FETCH_STEPS]
        with mock.patch.multiple(chain, run_vuln_intel_fetch=step('vuln'), run_advisory_intel_fetch=step('advisory'),
                                 **{name: mock.DEFAULT for name in others}) as untouched:
            chain.run_first_fetch(self.app)
        self.assertEqual(ran, [('vuln', None), ('advisory', None)])
        for name, patched in untouched.items():
            patched.assert_not_called()

    def test_the_steps_are_the_chains_own(self):
        from services import intel_chain_service as chain
        self.assertEqual(chain.FIRST_FETCH_STEPS, JOBS)
        self.assertEqual(chain.INTEL_CHAIN_STEPS[1:3], JOBS)
        self.assertEqual(len(chain.INTEL_CHAIN_STEPS), 13)

    def test_it_starts_on_a_daemon_thread(self):
        from services import intel_chain_service as chain
        with mock.patch.object(chain, 'run_first_fetch') as run:
            thread = chain.start_first_fetch(self.app)
            thread.join(timeout=10)
        self.assertFalse(thread.is_alive())
        self.assertTrue(thread.daemon)
        run.assert_called_once_with(self.app)


class DownloadTest(IntelCase):

    def setUp(self):
        super().setUp()
        self.setting(FETCH, 'true')
        self.setting(ADVISORY, 'true')
        patches = (mock.patch(f'{INTEL}.fetch_and_ingest_epss', return_value={'processed': 1, 'updated': 1}),
                   mock.patch(f'{INTEL}.fetch_and_ingest_kev', return_value={'processed': 1, 'updated': 1}),
                   mock.patch(f'{INTEL}.fetch_and_ingest_advisories',
                              return_value={'processed': 1, 'ecosystems': {'npm': 1}, 'failed': {}}),
                   mock.patch(f'{CHAIN}._run_advisory_sweeps'))
        self.epss, self.kev, self.advisories, self.sweeps = [patch.start() for patch in patches]
        for patch in patches:
            self.addCleanup(patch.stop)

    def run_first_fetch(self):
        from services.intel_chain_service import run_first_fetch
        run_first_fetch(self.app)

    def runs(self):
        from models.dashboard import ScheduledJobRun
        self.db.session.expire_all()
        return sorted((row.job_name, row.status) for row in self.db.session.query(ScheduledJobRun)
                      .filter(ScheduledJobRun.job_name.in_(JOBS)).all())

    def fetched(self):
        return (self.epss.call_count, self.kev.call_count, self.advisories.call_count)

    def test_it_downloads_once_a_day(self):
        self.run_first_fetch()
        self.run_first_fetch()
        self.assertEqual(self.fetched(), (1, 1, 1))
        self.assertEqual(self.runs(), [('advisory_intel_fetch', 'success'), ('vuln_intel_fetch', 'success')])
        self.sweeps.assert_called_once()

    def test_a_failed_first_step_does_not_stop_the_second(self):
        self.epss.side_effect = RuntimeError('unreachable')
        self.kev.side_effect = RuntimeError('unreachable')
        self.run_first_fetch()
        self.assertEqual(self.advisories.call_count, 1)
        self.assertEqual(self.runs(), [('advisory_intel_fetch', 'success'), ('vuln_intel_fetch', 'failed')])

    def test_nothing_is_downloaded_while_the_intel_feed_is_on(self):
        self.feed_on()
        self.run_first_fetch()
        self.assertEqual(self.fetched(), (0, 0, 0))

    def test_nothing_is_downloaded_while_the_feed_setting_cannot_be_read(self):
        from services.settings_service import SettingUnreadable
        with mock.patch('services.intel_feed_client.feed_enabled', side_effect=SettingUnreadable('down')):
            self.run_first_fetch()
        self.assertEqual(self.fetched(), (0, 0, 0))
        self.assertEqual(self.runs(), [])

    def test_nothing_is_downloaded_with_the_switches_off(self):
        self.setting(FETCH, 'false')
        self.setting(ADVISORY, 'false')
        self.run_first_fetch()
        self.assertEqual(self.fetched(), (0, 0, 0))


if __name__ == '__main__':
    unittest.main()
