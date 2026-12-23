"""
tests/test_stream_10b_followups.py

Stream-10b -- two follow-ups to stream-10.

1. Adoption at import time counts rounds the way the daily close does: a successor run whose latest import is
   `format_invalid` or `incomplete` is not a round (`NOT_A_ROUND_STATUSES`); `ok`, `unknown` and legacy runs are.
   One knob (`SCAN_STREAM_AUTO_ADOPT_MIN_ROUNDS`), one meaning of "a stream presumed stopped".
2. The operator digest's subject and heading say "waiting for their successor's runs" when every listed stream only
   waits, and keep "need a decision" when at least one needs one. The fingerprint is not touched by the wording.
"""
import os
import sys
from datetime import date, timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests.test_stream_10_auto_close_min_rounds import _MinRoundsFixture


class AdoptionRoundsTestCase(_MinRoundsFixture):
    """`adopt_after_import` with the successor's runs carrying import statuses."""

    SUCCESSOR = 'Trivy Container Scan'

    def setUp(self):
        super().setUp()
        self.orphan = self._stream(title=None, days_ago=40, components=('openssl', 'zlib'), branch_tag='dev')
        # The successor's first run carries the components the adoption rule matches on; it is always a valid run.
        self._stream(title=self.SUCCESSOR, days_ago=30, components=('openssl', 'zlib'), status='ok')
        self.db.session.commit()

    def _adopt(self, **kw):
        from services.scan_stream_service import adopt_after_import
        return adopt_after_import(self.db.session, self.env.id, self.tool.id, **kw)

    def _title(self):
        from models.native import NativeTest
        return self.db.session.get(NativeTest, self.orphan.id).title

    def _runs_with(self, statuses, start_days_ago=20):
        for i, status in enumerate(statuses):
            self._stream(title=self.SUCCESSOR, days_ago=start_days_ago - i * 5, status=status)
        self.db.session.commit()

    def test_a_format_invalid_run_does_not_move_adoption_forward(self):
        # Three runs after the orphan stopped, but only two are rounds (min_rounds = 3).
        self._runs_with(['ok', 'format_invalid'])
        self.assertEqual(self._adopt(), [])
        self.assertIsNone(self._title())

    def test_an_incomplete_run_does_not_move_adoption_forward(self):
        self._runs_with(['incomplete', 'ok'])
        self.assertEqual(self._adopt(), [])
        self.assertIsNone(self._title())

    def test_a_latest_import_that_is_invalid_decides_even_after_an_ok_one(self):
        from models.native import NativeTestImport
        test = self._stream(title=self.SUCCESSOR, days_ago=5, status='ok')
        self.db.session.add(NativeTestImport(test_id=test.id, status='incomplete',
                                             created=self.now - timedelta(days=4)))
        self._runs_with(['ok'])
        self.assertEqual(self._adopt(), [])

    def test_ok_unknown_and_legacy_runs_all_count(self):
        self._runs_with(['ok', 'unknown', None])
        [(orphan_label, successor_label, moved)] = self._adopt()
        self.assertEqual(self._title(), self.SUCCESSOR)
        self.assertEqual(moved, 2)

    def test_invalid_runs_between_valid_ones_do_not_block_the_valid_rounds(self):
        # The third valid round arrives after two broken uploads.
        self._runs_with(['ok', 'format_invalid', 'incomplete', 'unknown'])
        self.assertEqual(len(self._adopt()), 1)
        self.assertEqual(self._title(), self.SUCCESSOR)

    def test_the_one_knob_still_sets_the_number_of_rounds(self):
        self._runs_with(['ok'])
        self.assertEqual(self._adopt(min_rounds=3), [])
        self.assertEqual(len(self._adopt(min_rounds=2)), 1)

    def test_adoption_and_the_close_agree_on_the_same_data(self):
        """The same two valid + one invalid runs: neither adopts nor closes."""
        from services.scan_stream_service import successor_rounds, find_orphan_streams
        self._runs_with(['ok', 'format_invalid'])
        self.assertEqual(self._adopt(), [])
        orphans = find_orphan_streams(self.db.session, stale_days=20, now=self.now)
        [rounds] = successor_rounds(self.db.session, orphans, min_rounds=3).values()
        self.assertEqual((rounds.rounds, rounds.ready), (2, False))

    def test_the_setting_help_says_invalid_runs_do_not_count_for_either(self):
        from flask_babel import force_locale
        from services.setting_registry import spec_for
        with self.app.test_request_context(), force_locale('en'):
            help_text = str(spec_for('SCAN_STREAM_AUTO_ADOPT_MIN_ROUNDS').help)
        self.assertIn('invalid or incomplete report do not count for either', help_text)


class QueueDigestWordingTestCase(_MinRoundsFixture):
    """Subject and heading by case: every stream waiting, a mix, and decision-only."""

    WAITING = {'rounds': 1, 'min_rounds': 3, 'successor': 'Trivy Container Scan / backend',
               'estimated_close': None}

    def setUp(self):
        super().setUp()
        self.db.session.commit()

    def _row(self, label, waiting=None):
        return {'product_name': 'driftwood-dataquality', 'environment_name': 'Development',
                'stream_label': label, 'active_findings': 10, 'suggested_target': None, 'waiting': waiting}

    def _subject(self, streams, locale):
        from flask_babel import force_locale, refresh
        from services.email_service import _scan_stream_queue_subject
        with self.app.test_request_context():
            refresh()
            with force_locale(locale):
                return _scan_stream_queue_subject(streams, sum(s['active_findings'] for s in streams))

    def _heading(self, streams, locale):
        import re
        from html import unescape
        from flask import render_template
        from flask_babel import force_locale, refresh
        with self.app.test_request_context():
            refresh()
            with force_locale(locale):
                html = render_template('email/scan_stream_queue_digest.html', streams=streams,
                                       total_findings=sum(s['active_findings'] for s in streams),
                                       dashboard_url='https://dash.example', site_name='Acme Sec')
        return unescape(re.search(r'<h2>(.*?)</h2>', html, re.S).group(1).strip())

    def test_every_stream_waiting_english(self):
        streams = [self._row('A', self.WAITING), self._row('B', self.WAITING)]
        self.assertEqual(self._subject(streams, 'en'),
                         "2 scan stream(s) waiting for their successor's runs (20 open findings)")
        self.assertEqual(self._heading(streams, 'en'),
                         "2 orphaned scan streams are waiting for their successor's runs")

    def test_a_single_waiting_stream_uses_the_singular_heading(self):
        self.assertEqual(self._heading([self._row('A', self.WAITING)], 'en'),
                         "1 orphaned scan stream is waiting for its successor's runs")

    def test_a_mixed_queue_keeps_the_decision_wording_english(self):
        streams = [self._row('A', self.WAITING), self._row('B')]
        self.assertEqual(self._subject(streams, 'en'),
                         '2 orphaned scan stream(s) need a decision (20 open findings)')
        self.assertEqual(self._heading(streams, 'en'), '2 orphaned scan streams need a decision')

    def test_a_decision_only_queue_keeps_the_decision_wording_english(self):
        streams = [self._row('A')]
        self.assertEqual(self._subject(streams, 'en'),
                         '1 orphaned scan stream(s) need a decision (10 open findings)')
        self.assertEqual(self._heading(streams, 'en'), '1 orphaned scan stream needs a decision')

    def test_every_stream_waiting_turkish(self):
        streams = [self._row('A', self.WAITING), self._row('B', self.WAITING)]
        subject = self._subject(streams, 'tr')
        heading = self._heading(streams, 'tr')
        self.assertNotIn('waiting for', subject)
        self.assertIn('20', subject)
        self.assertIn('2', heading)
        self.assertNotIn('waiting for', heading)
        self.assertNotIn('need a decision', heading)
        self.assertNotEqual(subject, self._subject([self._row('A'), self._row('B')], 'tr'))
        self.assertNotEqual(heading, self._heading([self._row('A'), self._row('B')], 'tr'))

    def test_mixed_and_decision_only_are_translated_the_same_way_turkish(self):
        mixed = [self._row('A', self.WAITING), self._row('B')]
        decision = [self._row('A'), self._row('B')]
        self.assertEqual(self._subject(mixed, 'tr'), self._subject(decision, 'tr'))
        self.assertEqual(self._heading(mixed, 'tr'), self._heading(decision, 'tr'))
        self.assertNotIn('need a decision', self._subject(mixed, 'tr'))
        self.assertNotIn('need a decision', self._heading(mixed, 'tr'))

    def test_the_wording_does_not_enter_the_fingerprint(self):
        """Same queue, same fingerprint as stream-10 wrote it: the subject is not hashed."""
        import hashlib
        import json
        from models import User
        from services.scan_stream_service import QUEUE_DIGEST_FINGERPRINT_KEY, notify_operator_queue
        admin = User(id='s10badmin', name='Sec Admin', email='sec@example.com'); admin.role = 'sec_admin'
        self.db.session.add(admin)
        orphan = self._orphan()
        self._runs('Trivy Container Scan', [6])
        self.db.session.commit()
        sent = []
        result = notify_operator_queue(self.db.session, now=self.now, min_rounds=3,
                                       send=lambda r, streams, total: sent.append(streams) or True)
        self.assertTrue(result['sent'])
        self.assertTrue(sent[0][0]['waiting'], 'the stream waits, so the digest takes the waiting wording')
        token = self._key(title=None, service='backend', branch_tag='cutover').to_token()
        expected = hashlib.sha256(json.dumps(sorted([[token, 2, 1, 3]])).encode()).hexdigest()
        self.assertEqual(self.app.config['SETTINGS_SERVICE'].get(QUEUE_DIGEST_FINGERPRINT_KEY), expected)
        self.assertEqual(notify_operator_queue(self.db.session, now=self.now, min_rounds=3,
                                               send=lambda *a: True)['reason'], 'unchanged')
