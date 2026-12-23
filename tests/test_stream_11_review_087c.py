"""
tests/test_stream_11_review_087c.py

Review 087c of STREAM-11 (cutover streams close after ONE sibling run): findings S1 to S6 and the organizer decisions
that narrowed the rule. The first four tests come from the review (`cloud/review-087c/tests`), adapted to the decisions.

* S1 -- the one retiring run must have had close authority: not a manual scan, no `close_skip_reason`, an `ok` parse,
  and at least one parsed finding.
* S2 -- a legacy finding with exactly one active twin in the successor is retired without closing its tracker issue,
  and its open issue link moves to the twin; several twins, or a twin with a link of its own, are left to the
  ordinary three-run rule.
* S3 -- adoption is switched off only for the streams the close rule really covers.
* S4 -- the stream is re-read under the importer's lock right before closing; only what is still active there closes.
* S5 -- the urgent guard reads the live threat intel, not only the stored `risk_level`.
* S6 -- the closes of one stream and its `close_scan_stream` audit row commit together.
"""
import json
import os
import sys
from datetime import date, timedelta
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests.test_stream_11_cutover_streams import _CutoverFixture


class _ReviewFixture(_CutoverFixture):

    def _findings(self, test):
        from models.native import NativeFinding
        return (self.db.session.query(NativeFinding).filter(NativeFinding.test_id == test.id)
                .order_by(NativeFinding.id).all())

    def _set_cves(self, test, cves):
        """`cves`: {component name: CVE} for the findings of `test`."""
        for finding in self._findings(test):
            finding.cve = cves.get(finding.component_name)
        self.db.session.flush()

    def _successor(self, cves, *, service='backend', days_ago=1):
        """A sibling stream with a service whose run could retire a cutover stream, reporting `cves` ({component: CVE})."""
        sibling = self._stream(title='Trivy Container Scan', service=service, days_ago=days_ago, status='ok',
                               components=tuple(cves))
        self._set_cves(sibling, cves)
        return sibling

    def _link(self, finding, *, status='opened', link_state='linked'):
        from models.dashboard import IssueLink
        link = IssueLink(finding_id=finding.id, tracker_type='gitlab', issue_number='7', status=status,
                         tracker_project_ref='group/project', issue_url='https://tracker.example/group/project/-/7',
                         link_state=link_state)
        self.db.session.add(link)
        self.db.session.flush()
        return link

    def _outbox(self, finding_id):
        from models.native import NativeLifecycleOutbox
        return [(row.event_type, row.destination) for row in self.db.session.query(NativeLifecycleOutbox).filter_by(
            aggregate_type='finding', aggregate_id=finding_id).all()]

    def _link_of(self, finding_id):
        from models.dashboard import IssueLink
        return self.db.session.query(IssueLink).filter_by(finding_id=finding_id).first()


class SiblingRunQualityTestCase(_ReviewFixture):
    """S1: what the one retiring run is allowed to be."""

    def test_s1a_a_manual_scan_run_is_not_a_round_that_retires_a_cutover_stream(self):
        """A run scan closes in its own stream since RUNSCAN-01, but it is not the authority over another stream's
        findings: a scoped run (close_old_findings=false) does not retire a cutover stream. The stream waits, as before."""
        from models.native import NativeTestImport
        orphan = self._cutover()
        manual = self._stream(title='Manual Scan (Trivy)', service='manual-scan', days_ago=1, branch_tag='main',
                              status=None)
        self.db.session.add(NativeTestImport(
            test_id=manual.id, status='ok', import_channel='manual_scan_callback', findings_parsed=5,
            close_skip_reason='not_requested: close_old_findings=false', created=self.now))
        self.db.session.commit()

        summary = self._close()

        self.assertEqual(summary['closed_findings'], 0, summary)
        self.assertEqual(self._active(orphan), [True, True])
        [(_, reason)] = summary['waiting']
        self.assertIn('1/3', reason)       # still a round of the ordinary three-run rule

    def test_s1a_the_channel_alone_disqualifies_a_manual_scan(self):
        from models.native import NativeTestImport
        orphan = self._cutover()
        manual = self._stream(title='Manual Scan (Trivy)', service='manual-scan', days_ago=1, status=None)
        self.db.session.add(NativeTestImport(test_id=manual.id, status='ok', import_channel='manual_scan_callback',
                                             findings_parsed=5, created=self.now))
        self.db.session.commit()

        self.assertEqual(self._close()['closed_findings'], 0)
        self.assertEqual(self._active(orphan), [True, True])

    def test_s1b_a_valid_but_empty_sibling_report_does_not_retire_a_cutover_stream(self):
        """A pipeline for another service (or a scan of a path with no lockfile) uploads a valid report with no
        finding at all: status 'ok', findings_parsed 0. It says nothing about the components the stream holds."""
        orphan = self._cutover(components=('spring-core', 'jackson', 'log4j-core'))
        self._stream(title='Trivy Container Scan', service='frontend', days_ago=1, status='ok', parsed=0)
        self.db.session.commit()

        summary = self._close()

        self.assertEqual(summary['closed_findings'], 0, summary)
        self.assertEqual(self._active(orphan), [True, True, True])

    def test_s1_a_run_without_a_recorded_finding_count_does_not_count(self):
        """`findings_parsed` is NULL on imports older than BUG-06; nothing shows what such a run looked at."""
        orphan = self._cutover()
        self._stream(title='Trivy Container Scan', service='backend', days_ago=1, status='ok', parsed=None)
        self.db.session.commit()

        self.assertEqual(self._close()['closed_findings'], 0)
        self.assertEqual(self._active(orphan), [True, True])

    def test_s1_a_run_that_skipped_its_close_step_does_not_count(self):
        from models.native import NativeTestImport
        orphan = self._cutover()
        sibling = self._stream(title='Trivy Container Scan', service='backend', days_ago=1, status='ok')
        self.db.session.query(NativeTestImport).filter_by(test_id=sibling.id).update(
            {'close_skip_reason': 'not_reimport: the import endpoint never closes findings'})
        self.db.session.commit()

        self.assertEqual(self._close()['closed_findings'], 0)
        self.assertEqual(self._active(orphan), [True, True])

    def test_s1_an_unknown_status_run_does_not_count(self):
        """'unknown' is a parser that cannot tell: `may_close_old` is False for it."""
        orphan = self._cutover()
        self._stream(title='Trivy Container Scan', service='backend', days_ago=1, status='unknown')
        self.db.session.commit()

        self.assertEqual(self._close()['closed_findings'], 0)
        self.assertEqual(self._active(orphan), [True, True])

    def test_s1_a_run_without_any_import_row_does_not_count(self):
        orphan = self._cutover()
        self._stream(title='Trivy Container Scan', service='backend', days_ago=1, status=None)
        self.db.session.commit()

        self.assertEqual(self._close()['closed_findings'], 0)
        self.assertEqual(self._active(orphan), [True, True])

    def test_s1_the_newest_import_of_the_run_decides(self):
        """A run whose last import is a good one counts, even if its first attempt was a manual-scan style one."""
        from models.native import NativeTestImport
        orphan = self._cutover()
        sibling = self._stream(title='Trivy Container Scan', service='backend', days_ago=1, status=None)
        self.db.session.add(NativeTestImport(test_id=sibling.id, status='ok', import_channel='manual_scan_callback',
                                             findings_parsed=3, created=self.now - timedelta(hours=2)))
        self.db.session.add(NativeTestImport(test_id=sibling.id, status='ok', import_channel='api_v3',
                                             findings_parsed=3, created=self.now))
        self.db.session.commit()

        self.assertEqual(self._close()['closed_findings'], 2)
        self.assertEqual(self._active(orphan), [False, False])

    def test_s1_a_qualifying_run_still_retires_the_stream_after_a_manual_scan(self):
        from models.native import NativeTestImport
        orphan = self._cutover()
        manual = self._stream(title='Manual Scan (Trivy)', service='manual-scan', days_ago=2, status=None)
        self.db.session.add(NativeTestImport(test_id=manual.id, status='ok', import_channel='manual_scan_callback',
                                             findings_parsed=5, created=self.now - timedelta(days=2)))
        self._stream(title='Trivy Container Scan', service='backend', days_ago=1, status='ok')
        self.db.session.commit()

        summary = self._close()

        self.assertEqual(summary['closed_findings'], 2, summary)
        self.assertEqual(self._active(orphan), [False, False])


class TrackerIssueTestCase(_ReviewFixture):
    """S2: a retired finding whose CVE and component the sibling still reports."""

    def test_s2_closing_a_legacy_finding_does_not_close_its_issue_while_the_sibling_still_reports_the_cve(self):
        """Retiring the legacy finding records a `mitigated` lifecycle event, and that event owes the `issue`
        destination a delivery: the outbox row closes the tracker issue of a vulnerability the sibling reports now."""
        orphan = self._cutover(components=('spring-core',))
        self._set_cves(orphan, {'spring-core': 'CVE-2026-1111'})
        legacy = self._findings(orphan)[0]
        sibling = self._successor({'spring-core': 'CVE-2026-1111'})
        self.db.session.commit()
        legacy_id, twin_id = legacy.id, self._findings(sibling)[0].id

        summary = self._close()

        self.assertEqual(summary['closed_findings'], 1, summary)      # the premise: the legacy finding is retired
        self.assertEqual([row for row in self._outbox(legacy_id) if row[1] == 'issue'], [],
                         'retiring a finding the sibling still reports queued an issue delivery for it')
        self.assertEqual(self._active(orphan), [False])
        self.assertTrue(self.db.session.get(type(legacy), twin_id).active)

    def test_s2_the_open_issue_link_moves_to_the_twin_with_an_audit_row_naming_both(self):
        from models.dashboard import AuditLog
        orphan = self._cutover(components=('spring-core',))
        self._set_cves(orphan, {'spring-core': 'CVE-2026-1111'})
        legacy = self._findings(orphan)[0]
        sibling = self._successor({'spring-core': 'cve-2026-1111'})     # case differs: same CVE
        twin = self._findings(sibling)[0]
        link = self._link(legacy)
        link_id = link.id
        self.db.session.commit()

        summary = self._close()

        self.assertEqual(summary['closed_findings'], 1, summary)
        self.assertEqual(summary['moved_issue_links'], 1)
        moved = self._link_of(twin.id)
        self.assertEqual(moved.id, link_id)
        self.assertEqual(moved.status, 'opened')
        self.assertIsNone(self._link_of(legacy.id))
        [row] = self.db.session.query(AuditLog).filter(AuditLog.action == 'issue_link_moved').all()
        detail = json.loads(row.detail)
        self.assertEqual((detail['from_finding_id'], detail['to_finding_id'], detail['issue_link_id']),
                         (legacy.id, twin.id, link_id))
        self.assertEqual(row.user_role, 'system')
        [stream_row] = self._audits()
        stream_detail = json.loads(stream_row.detail)
        self.assertEqual(stream_detail['twin_retired'], [{'finding_id': legacy.id, 'twin_finding_id': twin.id}])
        self.assertEqual(stream_detail['moved_issue_links'],
                         [{'issue_link_id': link_id, 'from_finding_id': legacy.id, 'to_finding_id': twin.id}])

    def test_s2_a_closed_issue_stays_with_the_legacy_finding(self):
        orphan = self._cutover(components=('spring-core',))
        self._set_cves(orphan, {'spring-core': 'CVE-2026-1111'})
        legacy = self._findings(orphan)[0]
        sibling = self._successor({'spring-core': 'CVE-2026-1111'})
        self._link(legacy, status='closed')
        self.db.session.commit()

        summary = self._close()

        self.assertEqual(summary['closed_findings'], 1, summary)
        self.assertEqual(summary['moved_issue_links'], 0)
        self.assertEqual(self._link_of(legacy.id).status, 'closed')
        self.assertIsNone(self._link_of(self._findings(sibling)[0].id))

    def test_s2_a_finding_without_a_twin_closes_as_before_and_its_issue_is_closed(self):
        orphan = self._cutover(components=('spring-core', 'jackson'))
        self._set_cves(orphan, {'spring-core': 'CVE-2026-1111', 'jackson': 'CVE-2026-2222'})
        spring, jackson = self._findings(orphan)
        self._successor({'spring-core': 'CVE-2026-1111'})
        link = self._link(jackson)
        link_id = link.id
        self.db.session.commit()

        summary = self._close()

        self.assertEqual(summary['closed_findings'], 2, summary)
        self.assertIn(('mitigated', 'issue'), self._outbox(jackson.id))   # no twin: the issue is closed as before
        self.assertNotIn(('mitigated', 'issue'), self._outbox(spring.id))
        self.assertEqual(self._link_of(jackson.id).id, link_id)           # and stays where it is

    def test_s2_a_finding_with_no_cve_has_no_twin(self):
        orphan = self._cutover(components=('spring-core',))
        legacy = self._findings(orphan)[0]
        self._successor({'spring-core': 'CVE-2026-1111'})
        self.db.session.commit()

        self.assertEqual(self._close()['closed_findings'], 1)
        self.assertIn(('mitigated', 'issue'), self._outbox(legacy.id))

    def test_s2_two_twins_leave_the_finding_to_the_three_run_rule(self):
        from models.native import NativeFinding
        orphan = self._cutover(components=('spring-core',))
        self._set_cves(orphan, {'spring-core': 'CVE-2026-1111'})
        sibling = self._successor({'spring-core': 'CVE-2026-1111'})
        self.db.session.add(NativeFinding(
            test_id=sibling.id, title='spring-core again', severity='High', date=date.today(), active=True,
            component_name='spring-core', cve='CVE-2026-1111', risk_level='high'))
        self.db.session.commit()

        summary = self._close()

        self.assertEqual(summary['closed_findings'], 0, summary)
        self.assertEqual(summary['held_back'], 1)
        self.assertEqual(self._active(orphan), [True])
        self.assertEqual(self._audits(), [])

    def test_s2_a_twin_with_its_own_link_leaves_the_finding_to_the_three_run_rule(self):
        orphan = self._cutover(components=('spring-core',))
        self._set_cves(orphan, {'spring-core': 'CVE-2026-1111'})
        legacy = self._findings(orphan)[0]
        sibling = self._successor({'spring-core': 'CVE-2026-1111'})
        self._link(self._findings(sibling)[0])
        self._link(legacy)
        self.db.session.commit()

        summary = self._close()

        self.assertEqual(summary['closed_findings'], 0, summary)
        self.assertEqual(summary['held_back'], 1)
        self.assertEqual(self._active(orphan), [True])
        self.assertIsNotNone(self._link_of(legacy.id))

    def test_s2_a_twin_with_its_own_link_does_not_hold_a_finding_that_has_no_open_link(self):
        """Nothing to move: the legacy finding retires normally and the twin's link is left alone."""
        orphan = self._cutover(components=('spring-core',))
        self._set_cves(orphan, {'spring-core': 'CVE-2026-1111'})
        legacy = self._findings(orphan)[0]
        sibling = self._successor({'spring-core': 'CVE-2026-1111'})
        twin = self._findings(sibling)[0]
        twin_link_id = self._link(twin).id
        self.db.session.commit()

        summary = self._close()

        self.assertEqual(summary['closed_findings'], 1, summary)
        self.assertEqual(summary['held_back'], 0)
        self.assertEqual(summary['moved_issue_links'], 0)
        self.assertEqual(self._active(orphan), [False])
        self.assertEqual(self._link_of(twin.id).id, twin_link_id)
        self.assertEqual(self._link_of(twin.id).status, 'opened')
        self.assertIsNone(self._link_of(legacy.id))

    def test_s2_a_twin_with_its_own_link_does_not_hold_a_finding_whose_only_link_is_closed(self):
        orphan = self._cutover(components=('spring-core',))
        self._set_cves(orphan, {'spring-core': 'CVE-2026-1111'})
        legacy = self._findings(orphan)[0]
        sibling = self._successor({'spring-core': 'CVE-2026-1111'})
        twin = self._findings(sibling)[0]
        twin_link_id = self._link(twin).id
        legacy_link_id = self._link(legacy, status='closed').id
        self.db.session.commit()

        summary = self._close()

        self.assertEqual(summary['closed_findings'], 1, summary)
        self.assertEqual(summary['held_back'], 0)
        self.assertEqual(summary['moved_issue_links'], 0)
        self.assertEqual(self._link_of(twin.id).id, twin_link_id)
        self.assertEqual(self._link_of(legacy.id).id, legacy_link_id)
        self.assertEqual(self._link_of(legacy.id).status, 'closed')

    def test_s2_a_held_finding_closes_once_the_three_run_rule_is_ready_too(self):
        """Three valid runs of the successor: the ordinary rule closes the ambiguous finding, issue and all."""
        from models.native import NativeFinding
        orphan = self._cutover(components=('spring-core',))
        self._set_cves(orphan, {'spring-core': 'CVE-2026-1111'})
        legacy = self._findings(orphan)[0]
        sibling = self._successor({'spring-core': 'CVE-2026-1111'}, days_ago=3)
        self.db.session.add(NativeFinding(
            test_id=sibling.id, title='spring-core again', severity='High', date=date.today(), active=True,
            component_name='spring-core', cve='CVE-2026-1111', risk_level='high'))
        self._runs('Trivy Container Scan', [2, 1])
        self.db.session.commit()

        summary = self._close()

        self.assertEqual(summary['closed_findings'], 1, summary)
        self.assertEqual(summary['held_back'], 0)
        self.assertIn(('mitigated', 'issue'), self._outbox(legacy.id))

    def test_s2_a_normal_stream_is_not_given_the_twin_treatment(self):
        """The three-run rule is untouched: its closes queue the issue delivery as before."""
        orphan = self._stream(title=None, days_ago=45, components=('spring-core',), branch_tag='cutover')
        self._set_cves(orphan, {'spring-core': 'CVE-2026-1111'})
        legacy = self._findings(orphan)[0]
        self._successor({'spring-core': 'CVE-2026-1111'}, days_ago=3)
        self._runs('Trivy Container Scan', [2, 1])
        self.db.session.commit()

        self.assertEqual(self._close()['closed_findings'], 1)
        self.assertIn(('mitigated', 'issue'), self._outbox(legacy.id))


class AdoptionWithoutACutoverCloseTestCase(_ReviewFixture):
    """S3: the adoption exemption is as wide as the close rule and no wider."""

    def test_s3_a_stream_that_has_no_service_bearing_sibling_is_not_exempt_from_adoption(self):
        """For a stream whose only successor has an empty service the close rule does not apply (it falls back to three
        runs), so the exemption must not apply either: before STREAM-11 this stream, a single later-started successor
        with full component overlap, was adopted."""
        from models.native import NativeFinding
        from services.scan_stream_service import auto_adopt_orphan_streams
        orphan = self._cutover(components=('spring-core', 'jackson'), service='')
        successor = self._stream(title='Trivy Container Scan', service='', days_ago=1, status='ok')
        for name in ('spring-core', 'jackson'):
            self.db.session.add(NativeFinding(
                test_id=successor.id, title=f'{name} next', severity='High', date=date.today(), active=True,
                component_name=name, risk_level='high', unique_id_from_tool=f'trivy|{name}'))
        self.db.session.commit()

        self.assertFalse(self._retiring(orphan))
        summary = auto_adopt_orphan_streams(self.db.session, now=self.now)

        self.assertEqual([moved for _, _, moved in summary['adopted']], [2], summary)

    def test_s3_a_manual_scan_sibling_does_not_switch_adoption_off(self):
        """Same evidence rule as the close: a sibling run without close authority leaves the stream adoptable."""
        from models.native import NativeFinding, NativeTestImport
        from services.scan_stream_service import auto_adopt_orphan_streams
        orphan = self._cutover(components=('spring-core', 'jackson'))
        successor = self._stream(title='Manual Scan (Trivy)', service='manual-scan', days_ago=1, status=None)
        self.db.session.add(NativeTestImport(test_id=successor.id, status='ok', import_channel='manual_scan_callback',
                                             findings_parsed=2, created=self.now - timedelta(days=1)))
        for name in ('spring-core', 'jackson'):
            self.db.session.add(NativeFinding(
                test_id=successor.id, title=f'{name} next', severity='High', date=date.today(), active=True,
                component_name=name, risk_level='high', unique_id_from_tool=f'trivy|{name}'))
        self.db.session.commit()

        self.assertFalse(self._retiring(orphan))
        summary = auto_adopt_orphan_streams(self.db.session, now=self.now)

        self.assertEqual([moved for _, _, moved in summary['adopted']], [2], summary)

    def test_s3_control_a_stream_the_close_rule_covers_is_still_not_adopted(self):
        from models.native import NativeFinding
        from services.scan_stream_service import auto_adopt_orphan_streams
        orphan = self._cutover(components=('spring-core', 'jackson'))
        successor = self._stream(title='Trivy Container Scan', service='backend', days_ago=1, status='ok')
        for name in ('spring-core', 'jackson'):
            self.db.session.add(NativeFinding(
                test_id=successor.id, title=f'{name} next', severity='High', date=date.today(), active=True,
                component_name=name, risk_level='high', unique_id_from_tool=f'trivy|{name}'))
        self.db.session.commit()

        self.assertTrue(self._retiring(orphan))
        self.assertEqual(auto_adopt_orphan_streams(self.db.session, now=self.now)['adopted'], [])

    def _retiring(self, test):
        """True when the close rule of STREAM-11 covers the stream: its best successor is a cutover successor."""
        from services.scan_stream_service import find_orphan_streams, stream_key_of, successor_rounds
        orphans = find_orphan_streams(self.db.session, now=self.now)
        return successor_rounds(self.db.session, orphans)[stream_key_of(test)].cutover


class CloseUnderTheStreamLockTestCase(_ReviewFixture):
    """S4: the stream is re-read under the importer's lock right before it is closed."""

    def _detected(self, orphan_test):
        """The orphan, its evidence and the sweep's actor, as `auto_close_orphan_streams` has them before it closes."""
        from services.scan_stream_service import find_orphan_streams, stream_key_of, successor_rounds
        from utils.audit import system_actor
        [orphan] = [o for o in find_orphan_streams(self.db.session, now=self.now)
                    if o.stream.key == stream_key_of(orphan_test)]
        evidence = successor_rounds(self.db.session, [orphan])[orphan.stream.key]
        self.assertTrue(evidence.ready, evidence)
        return orphan, evidence, system_actor('Scan stream auto-close')

    def _close_detected(self, orphan, evidence, actor):
        from services.scan_stream_service import close_orphan_stream_findings
        return close_orphan_stream_findings(self.db.session, orphan, actor=actor, rule='test', evidence=evidence,
                                            now=self.now)

    def test_s4_a_stream_revived_after_detection_is_not_closed(self):
        test = self._cutover()
        self._runs('Trivy Container Scan', [1])
        self.db.session.commit()
        orphan, evidence, actor = self._detected(test)

        # An import into the stream between detection and close: it is a live stream again.
        self._test_row(title='Trivy Scan', service='', branch_tag=None, created=self.now - timedelta(days=1))
        self.db.session.commit()
        result = self._close_detected(orphan, evidence, actor)

        self.assertEqual(result['closed'], [])
        self.assertTrue(result['no_longer_orphan'])
        self.assertEqual(self._active(test), [True, True])
        self.assertEqual(self._audits(), [])

    def test_s4_a_finding_closed_after_detection_is_not_closed_again(self):
        from models.native import NativeFindingLifecycleEvent
        test = self._cutover()
        self._runs('Trivy Container Scan', [1])
        self.db.session.commit()
        orphan, evidence, actor = self._detected(test)
        first, second = self._findings(test)

        # A person closed one finding after detection and before the close.
        first.active = False
        self.db.session.commit()
        result = self._close_detected(orphan, evidence, actor)

        self.assertEqual(result['closed'], [second.id])
        events = self.db.session.query(NativeFindingLifecycleEvent).filter_by(event_type='mitigated').all()
        self.assertEqual([e.finding_id for e in events], [second.id])
        [entry] = self._audits()
        self.assertEqual(json.loads(entry.detail)['closed_finding_ids'], [second.id])

    def test_s4_the_re_read_happens_under_the_importers_stream_lock(self):
        """The advisory lock the importer takes for the stream (`stream_lock_name`) is held when the stream is re-read."""
        from sqlalchemy import text
        import services.scan_stream_service as service
        test = self._cutover()
        self._runs('Trivy Container Scan', [1])
        self.db.session.commit()
        orphan, evidence, actor = self._detected(test)
        seen = {}
        real = service.find_orphan_streams

        def spy(session, **kw):
            seen['locks'] = session.execute(text(
                "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND pid = pg_backend_pid()")).scalar()
            return real(session, **kw)

        with patch.object(service, 'find_orphan_streams', spy):
            result = self._close_detected(orphan, evidence, actor)

        self.assertGreaterEqual(seen['locks'], 1)
        self.assertEqual(len(result['closed']), 2)
        # The lock is a transaction lock: nothing is left once the close committed.
        self.assertEqual(self.db.session.execute(text(
            "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND pid = pg_backend_pid()")).scalar(), 0)

    def test_s4_one_finding_that_cannot_be_closed_does_not_hold_back_the_rest(self):
        import services.finding_state_service as state
        test = self._cutover(components=('spring-core', 'jackson', 'log4j-core'))
        self._runs('Trivy Container Scan', [1])
        self.db.session.commit()
        orphan, evidence, actor = self._detected(test)
        bad = self._findings(test)[1]
        real = state.transition_finding_status

        def flaky(session, finding_id, *args, **kw):
            if finding_id == bad.id:
                session.rollback()
                return False, 'Concurrent state modification detected for finding; nothing was changed.'
            return real(session, finding_id, *args, **kw)

        with patch.object(state, 'transition_finding_status', flaky):
            result = self._close_detected(orphan, evidence, actor)

        self.assertEqual(sorted(result['closed']), sorted(f.id for f in self._findings(test) if f.id != bad.id))
        self.assertEqual([fid for fid, _ in result['failed']], [bad.id])
        self.assertEqual(self._active(test), [False, False, True])
        [entry] = self._audits()
        self.assertEqual(json.loads(entry.detail)['closed_finding_ids'], sorted(result['closed']))


class CurrentIntelGuardTestCase(_ReviewFixture):
    """S5: the urgent guard decides from the live threat intel at close time."""

    def _intel(self, cve, *, kev=False, epss=None):
        from models.native import NativeVulnIntel
        self.db.session.add(NativeVulnIntel(cve=cve, kev_listed=kev, epss_score=epss))
        self.db.session.flush()

    def _engine(self, **thresholds):
        from models.native import NativePrioritizationEngine
        engine = self.db.session.query(NativePrioritizationEngine).filter_by(is_default=True).first()
        if engine is None:
            engine = NativePrioritizationEngine(name='Test default', is_default=True)
            self.db.session.add(engine)
        engine.risk_thresholds = {'urgent': 100000, 'needs_action': 100000, 'medium': 100000, **thresholds}
        self.db.session.flush()
        return engine

    def test_s5_a_kev_listing_that_arrived_after_the_last_scoring_protects_the_finding(self):
        orphan = self._cutover(components=('spring-core', 'jackson'))
        self._set_cves(orphan, {'spring-core': 'CVE-2026-9999', 'jackson': 'CVE-2026-8888'})
        listed, other = self._findings(orphan)
        self.assertEqual(listed.risk_level, 'high')        # stored level: not urgent
        self._intel('CVE-2026-9999', kev=True)             # the listing is newer than the scoring
        self._runs('Trivy Container Scan', [1])
        self.db.session.commit()

        summary = self._close()

        self.assertEqual(summary['closed_findings'], 1, summary)
        self.assertEqual(summary['left_urgent'], 1)
        self.assertEqual(self._active(orphan), [False, True])   # sorted: one closed, the listed one open
        [entry] = self._audits()
        detail = json.loads(entry.detail)
        self.assertEqual(detail['left_urgent_finding_ids'], [listed.id])
        self.assertEqual(detail['left_urgent_reasons'], {str(listed.id): 'kev_listed'})

    def test_s5_a_kev_listing_resolved_through_the_ghsa_cve_protects_the_finding(self):
        """The effective CVE (scanner `cve`, else `resolved_cve`) is what the intel is keyed on."""
        orphan = self._cutover(components=('spring-core',))
        [finding] = self._findings(orphan)
        finding.cve = None
        finding.resolved_cve = 'CVE-2026-7777'
        self._intel('CVE-2026-7777', kev=True)
        self._runs('Trivy Container Scan', [1])
        self.db.session.commit()

        summary = self._close()

        self.assertEqual(summary['closed_findings'], 0, summary)
        self.assertEqual(summary['left_urgent'], 1)
        self.assertEqual(self._active(orphan), [True])

    def test_s5_a_score_that_current_epss_lifts_to_urgent_protects_the_finding(self):
        from services.priority_service import PriorityService, bulk_lookup_vuln_intel, compute_priority
        orphan = self._cutover(components=('spring-core',))
        self._set_cves(orphan, {'spring-core': 'CVE-2026-6666'})
        [finding] = self._findings(orphan)
        engine = self._engine()
        base = compute_priority(finding, self.project, engine, vuln_intel_map={})
        self._intel('CVE-2026-6666', epss=0.99)
        lifted = compute_priority(finding, self.project, engine, vuln_intel_map=bulk_lookup_vuln_intel(['CVE-2026-6666']))
        self.assertGreater(lifted, base)
        self._engine(urgent=lifted)                         # urgent only with the current EPSS
        self.assertEqual(PriorityService(session=self.db.session).get_engine_for_product(self.project.id).id, engine.id)
        self._runs('Trivy Container Scan', [1])
        self.db.session.commit()

        summary = self._close()

        self.assertEqual(summary['closed_findings'], 0, summary)
        self.assertEqual(summary['left_urgent'], 1)
        self.assertEqual(self._active(orphan), [True])

    def test_s5_without_current_intel_the_finding_is_closed_as_before(self):
        orphan = self._cutover(components=('spring-core',))
        self._set_cves(orphan, {'spring-core': 'CVE-2026-5555'})
        self._engine()
        self._runs('Trivy Container Scan', [1])
        self.db.session.commit()

        self.assertEqual(self._close()['closed_findings'], 1)

    def test_s5_a_stored_urgent_level_still_protects_the_finding(self):
        orphan = self._cutover(components=('spring-core',))
        [finding] = self._findings(orphan)
        finding.risk_level = 'urgent'
        self._runs('Trivy Container Scan', [1])
        self.db.session.commit()

        summary = self._close()

        self.assertEqual(summary['closed_findings'], 0, summary)
        self.assertEqual(summary['left_urgent'], 1)

    def test_s5_when_the_intel_cannot_be_read_nothing_is_closed(self):
        import services.priority_service as priority
        orphan = self._cutover()
        self._runs('Trivy Container Scan', [1])
        self.db.session.commit()

        with patch.object(priority, 'bulk_lookup_vuln_intel', side_effect=RuntimeError('intel table unreachable')):
            summary = self._close()

        self.assertEqual(summary['closed_findings'], 0, summary)
        self.assertEqual(summary['left_urgent'], 2)
        self.assertEqual(self._active(orphan), [True, True])

    def test_s5_the_ordinary_three_run_rule_is_guarded_the_same_way(self):
        orphan = self._stream(title=None, days_ago=45, components=('spring-core',), branch_tag='cutover')
        self._set_cves(orphan, {'spring-core': 'CVE-2026-4444'})
        self._intel('CVE-2026-4444', kev=True)
        self._runs('Trivy Container Scan', [3, 2, 1])
        self.db.session.commit()

        summary = self._close()

        self.assertEqual(summary['closed_findings'], 0, summary)
        self.assertEqual(summary['left_urgent'], 1)


class AuditInTheSameTransactionTestCase(_ReviewFixture):
    """S6: the closes of one stream and its `close_scan_stream` row commit together."""

    def test_s6_when_the_audit_row_cannot_be_written_no_finding_of_the_stream_is_closed(self):
        from models.native import NativeFindingLifecycleEvent
        import utils.audit as audit
        orphan = self._cutover()
        self._runs('Trivy Container Scan', [1])
        self.db.session.commit()
        real = audit.log_action

        def failing(action, *args, **kw):
            if action == 'close_scan_stream':
                raise RuntimeError('audit table unavailable')
            return real(action, *args, **kw)

        with patch.object(audit, 'log_action', failing):
            summary = self._close()

        self.db.session.expire_all()
        self.assertEqual(summary['closed_findings'], 0, summary)
        self.assertEqual(summary['audit_failed'], 1)
        self.assertEqual(self._active(orphan), [True, True])
        self.assertEqual(self._audits(), [])
        self.assertEqual(self.db.session.query(NativeFindingLifecycleEvent).filter_by(event_type='mitigated').count(), 0)

    def test_s6_the_closes_and_the_audit_row_are_visible_together_to_another_connection(self):
        """No commit happens between the first close and the audit row: a second connection sees none of it until the
        one commit, and all of it after."""
        from sqlalchemy import text
        from models import db
        import services.finding_state_service as state
        orphan = self._cutover()
        self._runs('Trivy Container Scan', [1])
        self.db.session.commit()
        observer = db.engine.connect()
        seen = []
        real = state.transition_finding_status

        def watching(session, finding_id, *args, **kw):
            result = real(session, finding_id, *args, **kw)
            seen.append(observer.execute(text('SELECT count(*) FROM n_finding WHERE active = false AND test_id = :t'),
                                         {'t': orphan.id}).scalar())
            observer.rollback()
            return result

        try:
            with patch.object(state, 'transition_finding_status', watching):
                summary = self._close()
            after = observer.execute(text('SELECT count(*) FROM n_finding WHERE active = false AND test_id = :t'),
                                     {'t': orphan.id}).scalar()
            audit_rows = observer.execute(text("SELECT count(*) FROM audit_log WHERE action = 'close_scan_stream'")).scalar()
        finally:
            observer.close()

        self.assertEqual(summary['closed_findings'], 2, summary)
        self.assertEqual(seen, [0, 0], 'a finding of the stream was committed before the audit row')
        self.assertEqual((after, audit_rows), (2, 1))

    def test_s6_a_successful_close_still_writes_exactly_one_stream_row(self):
        self._cutover()
        self._runs('Trivy Container Scan', [1])
        self.db.session.commit()

        summary = self._close()

        self.assertEqual(summary['closed_findings'], 2, summary)
        self.assertEqual(summary['audit_failed'], 0)
        [entry] = self._audits()
        self.assertEqual(len(json.loads(entry.detail)['closed_finding_ids']), 2)
