"""
tests/test_stream_11_cutover_streams.py

STREAM-11 -- a stream imported at the 2026-08-09 cutover (empty service, findings without a unique id, legacy imports
only) is retired after ONE valid run of a sibling that has a service, instead of three. Every other stream keeps the
three-run rule, and a cutover stream is never adopted.
"""
import json
import os
import sys
from datetime import date, timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests.test_stream_10_auto_close_min_rounds import _MinRoundsFixture


class _CutoverFixture(_MinRoundsFixture):

    def _stream(self, *, parsed=1, **kw):
        """A run of a stream. Its import row (when `status` gives one) is a scan that parsed `parsed` findings, as a
        real CI upload does: since review 087c S1 a sibling run retires a cutover stream only when it had close
        authority and parsed at least one finding, so a bare `ok` row no longer counts. `parsed=None` leaves the
        column empty."""
        from models.native import NativeTestImport
        test = super()._stream(**kw)
        if kw.get('status') is not None and parsed is not None:
            self.db.session.query(NativeTestImport).filter_by(test_id=test.id).update({'findings_parsed': parsed})
        return test

    def _cutover(self, *, title='Trivy Scan', days_ago=45, components=('spring-core', 'jackson'), hash_code=None,
                 unique_id=None, channel=None, service=''):
        """A stream as the cutover left it: legacy import, empty service, findings without identity."""
        from models.native import NativeFinding, NativeTestImport
        test = self._stream(title=title, service=service, days_ago=days_ago, branch_tag=None, status='ok')
        if channel is not None:
            self.db.session.add(NativeTestImport(test_id=test.id, status='ok', import_channel=channel,
                                                 created=self.now - timedelta(days=days_ago)))
        for name in components:
            self.db.session.add(NativeFinding(
                test_id=test.id, title=f'{title} {name} extra', severity='High', date=date.today(), active=True,
                component_name=name, risk_level='high', hash_code=hash_code, unique_id_from_tool=unique_id))
        self.db.session.flush()
        return test

    def _sweep(self, *, today=date(2026, 9, 10)):
        from services.scan_stream_service import run_daily_stream_sweep
        settings = self.app.config['SETTINGS_SERVICE']
        settings.set('SCAN_STREAM_AUTO_ADOPT_ENABLED', 'true')
        settings.set('SCAN_STREAM_AUTO_CLOSE_ENABLED', 'true')
        return run_daily_stream_sweep(self.db.session, settings, today=today, now=self.now,
                                      send=lambda recipients, streams, total: True)

    def _is_cutover(self, test):
        from services.scan_stream_service import cutover_streams, find_orphan_streams, stream_key_of
        orphans = find_orphan_streams(self.db.session, now=self.now)
        return stream_key_of(test) in cutover_streams(self.db.session, orphans)

    def _audits(self):
        from models.dashboard import AuditLog
        return self.db.session.query(AuditLog).filter(AuditLog.action == 'close_scan_stream').all()


class CutoverCloseTestCase(_CutoverFixture):

    def test_one_sibling_run_closes_a_cutover_stream_with_the_retired_reason_and_an_audit_row(self):
        from models.native import NativeFindingLifecycleEvent
        orphan = self._cutover()
        self._runs('Trivy Container Scan', [1])
        self.db.session.commit()

        summary = self._close()

        self.assertEqual(summary['closed_findings'], 2, summary)
        self.assertEqual(self._active(orphan), [False, False])
        [entry] = self._audits()
        self.assertEqual(entry.user_role, 'system')
        detail = json.loads(entry.detail)
        self.assertTrue(detail['cutover_stream'])
        self.assertEqual((detail['successor_valid_rounds'], detail['min_rounds']), (1, 1))
        self.assertEqual(detail['successor']['service'], 'backend')
        reasons = {e.reason for e in self.db.session.query(NativeFindingLifecycleEvent).filter(
            NativeFindingLifecycleEvent.event_type == 'mitigated')}
        [reason] = reasons
        self.assertTrue(reason.startswith('Scan stream retired: '), reason)
        self.assertIn('cutover stream', reason)

    def test_a_cutover_stream_with_no_sibling_run_stays(self):
        orphan = self._cutover()
        # The family must be alive for the stream to be an orphan at all; the only live run is its own branch of a
        # different stream with a service that is itself invalid.
        self._runs('Trivy Container Scan', [1], status='format_invalid')
        self.db.session.commit()

        summary = self._close()

        self.assertEqual(summary['closed_findings'], 0, summary)
        self.assertEqual(self._active(orphan), [True, True])
        self.assertEqual(self._audits(), [])

    def test_a_sibling_without_a_service_does_not_make_a_cutover_stream_ready(self):
        orphan = self._cutover()
        self._runs('Trivy Container Scan', [1], service='')
        self.db.session.commit()

        self.assertEqual(self._close()['closed_findings'], 0)
        self.assertEqual(self._active(orphan), [True, True])

    def test_a_normal_stream_keeps_the_three_run_rule(self):
        orphan = self._stream(title=None, days_ago=45, components=('spring-core', 'jackson'), branch_tag='cutover')
        self._runs('Trivy Container Scan', [1])
        self.db.session.commit()

        summary = self._close()

        self.assertEqual(summary['closed_findings'], 0, summary)
        self.assertIn('1/3', summary['waiting'][0][1])
        self.assertEqual(self._active(orphan), [True, True])

    def test_an_empty_service_stream_with_a_channel_import_keeps_the_three_run_rule(self):
        orphan = self._cutover(channel='api_v3')
        self._runs('Trivy Container Scan', [1])
        self.db.session.commit()

        self.assertEqual(self._close()['closed_findings'], 0)
        self.assertEqual(self._active(orphan), [True, True])

    def test_a_second_sweep_closes_nothing_and_writes_no_second_row(self):
        self._cutover()
        self._runs('Trivy Container Scan', [1])
        self.db.session.commit()

        self.assertEqual(self._close()['closed_findings'], 2)
        again = self._close()

        self.assertEqual(again['closed_findings'], 0, again)
        self.assertEqual(again['closed_streams'], [])
        self.assertEqual(len(self._audits()), 1)

    def test_the_daily_claim_still_guards_a_double_fire(self):
        orphan = self._cutover()
        self._runs('Trivy Container Scan', [1])
        self.db.session.commit()

        first = self._sweep()
        second = self._sweep()

        self.assertTrue(first['claimed'])
        self.assertEqual(first['close']['closed_findings'], 2, first)
        self.assertFalse(second['claimed'])
        self.assertIsNone(second['close'])
        self.assertEqual(self._active(orphan), [False, False])
        self.assertEqual(len(self._audits()), 1)

    def test_the_setting_still_sets_rounds_for_a_normal_stream_in_the_same_sweep(self):
        cutover = self._cutover()
        normal = self._stream(title='Other Scan', service='backend', days_ago=45,
                              components=('openssl',), branch_tag='dev')
        self._runs('Trivy Container Scan', [1])
        self.db.session.commit()

        summary = self._close(min_rounds=3)

        self.assertEqual(summary['closed_findings'], 2, summary)
        self.assertEqual(self._active(cutover), [False, False])
        self.assertEqual(self._active(normal), [True])


class CutoverDefinitionTestCase(_CutoverFixture):

    def _with_sibling(self):
        self._runs('Trivy Container Scan', [1])
        self.db.session.commit()

    def test_a_stream_matching_the_rule_is_a_cutover_stream(self):
        test = self._cutover()
        self._with_sibling()
        self.assertTrue(self._is_cutover(test))

    def test_one_finding_with_a_unique_id_makes_it_a_normal_stream(self):
        test = self._cutover()
        from models.native import NativeFinding
        self.db.session.add(NativeFinding(test_id=test.id, title='has uid', severity='High', date=date.today(),
                                          active=False, unique_id_from_tool='CVE-1|pkg'))
        self._with_sibling()
        self.assertFalse(self._is_cutover(test))

    def test_a_hash_alone_does_not_matter(self):
        """3 of the 101 production cutover findings carry a hash; the legacy-import condition keeps the rule narrow."""
        test = self._cutover(hash_code='a' * 64)
        self._with_sibling()
        self.assertTrue(self._is_cutover(test))

    def test_a_service_makes_it_a_normal_stream(self):
        test = self._cutover(service='backend')
        self._with_sibling()
        self.assertFalse(self._is_cutover(test))

    def test_any_channel_import_makes_it_a_normal_stream(self):
        test = self._cutover(channel='api_v2')
        self._with_sibling()
        self.assertFalse(self._is_cutover(test))


class CutoverNoAdoptionTestCase(_CutoverFixture):
    """Same evidence for both streams (one successor that started after the stream stopped, shared components);
    only the cutover shape is kept from adoption."""

    def _setup(self, **cutover_kw):
        orphan = self._cutover(components=('openssl', 'zlib'), **cutover_kw)
        for i, days in enumerate((30, 20, 10)):
            self._stream(title='Trivy Container Scan', days_ago=days, components=('openssl', 'zlib') if i == 0 else (),
                         status='ok')
        self.db.session.commit()
        return orphan

    def test_control_a_non_cutover_look_alike_is_adopted_at_import(self):
        from services.scan_stream_service import adopt_after_import
        self._setup(channel='api_v3')
        self.assertEqual(len(adopt_after_import(self.db.session, self.env.id, self.tool.id)), 1)

    def test_a_cutover_stream_is_not_adopted_at_import_or_by_the_daily_sweep(self):
        from models.native import NativeTest
        from services.scan_stream_service import adopt_after_import, auto_adopt_orphan_streams
        orphan = self._setup()

        self.assertEqual(adopt_after_import(self.db.session, self.env.id, self.tool.id), [])
        summary = auto_adopt_orphan_streams(self.db.session, now=self.now)

        self.assertEqual(summary['adopted'], [])
        self.assertEqual(self.db.session.get(NativeTest, orphan.id).title, 'Trivy Scan')

    def test_the_daily_sweep_closes_it_instead(self):
        orphan = self._setup()
        result = self._sweep()
        self.assertEqual(result['adopt']['adopted'], [])
        self.assertEqual(result['close']['closed_findings'], 2, result)
        self.assertEqual(self._active(orphan), [False, False])
