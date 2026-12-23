"""PARSE-08 follow-up: what a report that suppresses a whole rule costs, and that the cost changed nothing else.

Importing a report in which a scanner suppresses thousands of results used to run `mark_false_positive` (about twenty
statements, a row lock and a flush) once per finding, inside one synchronous request. `apply_import_suppressions` now
sorts the findings first and writes each kind of change for all of them at once (`mark_false_positive_bulk`,
`reopen_false_positive_bulk`, `utils/bulk_sql`). These tests hold two things:

- the number of statements does not grow with the number of suppressed findings (the pin: 50 against 500, for closing,
  for reopening and for a repeated report, and end to end for an import), and
- every row the set-based path writes is the row the one-finding-at-a-time path wrote: `reference_apply` below is that
  path as it was (the function `apply_import_suppressions` replaced, unchanged), run against the same starting state,
  and the two results are compared row by row: flags, bundles, links, lifecycle events and their delivery
  obligations, notes, audit rows (and the SIEM obligations of those), trace rows and no-fix tracking rows.

PostgreSQL only (the row locks and the `UPDATE ... FROM` are part of what is tested).
"""
import io
import json
import os
import sys
import unittest
from contextlib import contextmanager, nullcontext
from datetime import date, datetime, timedelta
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support  # noqa: E402
from tests import sql_counter

SUPPRESSED = {'state': 'suppressed', 'kinds': ['inSource'], 'statuses': ['none'], 'justification': 'Constant input.',
              'guid': None}
UNDER_REVIEW = {'state': 'under_review', 'kinds': ['external'], 'statuses': ['underReview'], 'justification': '',
                'guid': None}
REJECTED = {'state': 'rejected', 'kinds': ['external'], 'statuses': ['rejected'], 'justification': '', 'guid': None}


def suppressed(text='Constant input.', kinds=('inSource',), guid=None):
    return {'state': 'suppressed', 'kinds': list(kinds), 'statuses': ['none'], 'justification': text, 'guid': guid}


# ---------------------------------------------------------------------------------------------------------------
# The oracle: the per-finding `apply_import_suppressions` the set-based one replaced (PARSE-08 parts 1 and 2), as it
# was. It only uses what is still there: `mark_false_positive`, `transition_finding_status`, `log_action` and the
# service's own pure helpers.
# ---------------------------------------------------------------------------------------------------------------

def reference_apply(session, reported, *, tool, test_import_id, allow_reopen=True):
    import logging
    from models.native import NativeScannerSuppression
    from services import scanner_suppression_service as svc
    from services.false_positive_service import mark_false_positive
    from services.finding_state_service import live_false_positive_bundles, transition_finding_status
    from utils.audit import log_action
    logger = logging.getLogger('reference')

    def set_state_tag(finding, suppression):
        wanted = svc.STATE_TAGS.get(suppression['state']) if suppression is not None else None
        tags = list(finding.tags or [])
        kept = [tag for tag in tags if not str(tag).startswith(svc.TAG_PREFIX)]
        if wanted:
            kept.append(wanted)
        if kept != tags:
            finding.tags = kept

    def only_our_bundle(finding, trace):
        live = {bundle.id for bundle in live_false_positive_bundles(session, finding.id)}
        return bool(trace.false_positive_id) and live == {trace.false_positive_id}

    stats = {'applied': [], 'reopened': []}
    if not reported:
        return stats
    session.flush()
    traces = {row.finding_id: row for row in session.query(NativeScannerSuppression).filter(
        NativeScannerSuppression.finding_id.in_(list(reported))).all()}

    for finding_id in sorted(reported):
        finding, suppression = reported[finding_id]
        trace = traces.get(finding_id)
        set_state_tag(finding, suppression)

        if trace is not None and trace.state == svc.APPLIED and not finding.false_p:
            trace.state, trace.human_reopened_at = svc.HUMAN_REOPENED, svc._now()

        is_suppressed = suppression is not None and suppression['state'] == svc.SUPPRESSED
        if is_suppressed:
            if trace is not None and trace.state == svc.HUMAN_REOPENED:
                continue
            if trace is not None and trace.state == svc.APPLIED:
                trace.kinds, trace.statuses = suppression['kinds'], suppression['statuses']
                trace.justification, trace.guid = suppression['justification'] or None, suppression['guid'] or None
                continue
            session.flush()
            session.refresh(finding, with_for_update=True)
            if not finding.active or finding.false_p or finding.risk_accepted:
                continue
            reason = svc.reason_text(tool, suppression)
            fp = mark_false_positive(
                finding.id, actor=svc._actor(), actor_email=svc.SYSTEM_ACTOR_EMAIL, actor_name=svc.SYSTEM_ACTOR_NAME,
                justification=reason, fp_name=f"Scanner suppression: {finding.title}"[:200],
                note_prefix='Imported as False Positive', commit=False)
            if fp is None:
                logger.warning('finding #%s could not be marked false positive', finding.id)
                continue
            if trace is None:
                trace = NativeScannerSuppression(finding_id=finding.id)
                session.add(trace)
                traces[finding.id] = trace
            trace.state = svc.APPLIED
            trace.kinds, trace.statuses = suppression['kinds'], suppression['statuses']
            trace.justification, trace.guid = suppression['justification'] or None, suppression['guid'] or None
            trace.false_positive_id, trace.test_import_id = fp.id, test_import_id
            trace.applied_at, trace.reopened_at = svc._now(), None
            log_action('scanner_suppression_applied', target_type='finding', target_id=str(finding.id),
                       detail=(f"Import #{test_import_id} marked finding #{finding.id} false positive: the scanner "
                               f"reported it suppressed. {reason}")[:2000],
                       actor=svc._actor(), session=session, commit=False)
            stats['applied'].append(finding.id)
            continue

        if trace is None or trace.state != svc.APPLIED or not allow_reopen:
            continue
        reason = 'Scanner suppression removed in source: the report no longer suppresses this result.'
        reopened = False
        if only_our_bundle(finding, trace):
            session.flush()
            session.refresh(finding, with_for_update=True)
            ok, error = transition_finding_status(
                session, finding.id, 'false_p', False, actor=svc._actor(), actor_email=svc.SYSTEM_ACTOR_EMAIL,
                actor_name=svc.SYSTEM_ACTOR_NAME, reason=reason, commit=False)
            if not ok:
                logger.warning('reopening finding #%s failed: %s', finding.id, error)
                continue
            reopened = finding.active
        trace.state, trace.reopened_at = svc.REMOVED, svc._now()
        log_action('scanner_suppression_removed', target_type='finding', target_id=str(finding.id),
                   detail=(f"Import #{test_import_id}: the scanner no longer reports finding #{finding.id} "
                           f"suppressed. " + ('Reopened.' if reopened else
                                              'It stays closed: another false positive decision covers it.')),
                   actor=svc._actor(), session=session, commit=False)
        if reopened:
            stats['reopened'].append(finding.id)
    return stats


# ---------------------------------------------------------------------------------------------------------------
# A database, a few findings, and a way to read back everything a finding's transitions wrote
# ---------------------------------------------------------------------------------------------------------------

class _Db(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(self.app)
        from models import db
        self.db = db
        self.sequence = 0
        self.test = self._make_test()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _make_test(self):
        import models.native as native
        session = self.db.session
        product = native.NativeProduct(name='prod')
        session.add(product)
        session.flush()
        project = native.NativeProject(name='prod-app', prod_type_id=product.id)
        session.add(project)
        session.flush()
        environment = native.NativeEnvironment(name='main', product_id=project.id)
        tool = native.NativeScanTool(name='Semgrep')
        session.add_all([environment, tool])
        session.flush()
        test = native.NativeTest(environment_id=environment.id, scan_tool_id=tool.id, title='scan')
        session.add(test)
        session.commit()
        return test

    def finding(self, title=None, **fields):
        from models.native import NativeFinding
        self.sequence += 1
        fields.setdefault('severity', 'High')
        fields.setdefault('tags', [])
        finding = NativeFinding(
            test_id=self.test.id, title=title or f'Finding {self.sequence}', unique_id_from_tool=f'u{self.sequence}',
            hash_code=f'h{self.sequence}', date=date.today(), **fields)
        self.db.session.add(finding)
        self.db.session.flush()
        return finding

    def findings(self, n, **fields):
        return [self.finding(**fields) for _ in range(n)]

    def trace(self, finding, state, bundle=None, **fields):
        from models.native import NativeScannerSuppression
        self.db.session.add(NativeScannerSuppression(
            finding_id=finding.id, state=state, kinds=['inSource'], statuses=['none'], justification='older text',
            guid=None, false_positive_id=bundle.id if bundle is not None else None, test_import_id=1,
            applied_at=datetime(2026, 1, 1), **fields))
        self.db.session.flush()

    def person_bundle(self, finding, name='A person', retired=False):
        """A false-positive bundle some person made for `finding` (and, for a closed one, the flags that go with it)."""
        from models.native import NativeFalsePositive, NativeFalsePositiveFinding
        bundle = NativeFalsePositive(name=name, justification='Test code only.', created_at=datetime(2026, 1, 1),
                                     retired_at=datetime(2026, 1, 2) if retired else None)
        self.db.session.add(bundle)
        self.db.session.flush()
        self.db.session.add(NativeFalsePositiveFinding(false_positive_id=bundle.id, finding_id=finding.id))
        self.db.session.flush()
        return bundle

    def applied(self, finding, suppression=None):
        """`finding` as a previous import left it: a false positive by this path, with its bundle and its trace."""
        from services import scanner_suppression_service as svc
        bundle = self.person_bundle(finding, name=f'Scanner suppression: {finding.title}')
        finding.false_p, finding.active = True, False
        suppression = suppression or SUPPRESSED
        self.trace(finding, svc.APPLIED, bundle, reopened_at=None)
        self.db.session.flush()
        return bundle

    def risk_acceptance(self, finding, *, status='approved', expires=None):
        import models.native as native
        acceptance = native.NativeRiskAcceptance(name='RA', status=status, expiration_date=expires)
        self.db.session.add(acceptance)
        self.db.session.flush()
        self.db.session.add(native.NativeRiskAcceptanceFinding(risk_acceptance_id=acceptance.id,
                                                               finding_id=finding.id))
        self.db.session.flush()

    def reported(self, pairs):
        """{id: (finding object, suppression)} for (finding, suppression) pairs, the objects read again."""
        from models.native import NativeFinding
        return {finding.id: (self.db.session.get(NativeFinding, finding.id), suppression)
                for finding, suppression in pairs}

    # -- reading it all back ------------------------------------------------------------------------------------

    def snapshot(self, ids):
        """Everything the two paths write for `ids`, as comparable data: ids that the database made up are replaced by
        what they stand for (which bundle of the finding, which event), timestamps by whether they are set."""
        from sqlalchemy import select
        from models.dashboard import AuditLog
        import models.native as native
        self.db.session.flush()
        run = self.db.session

        def clean(table, row, skip=()):
            out = {}
            for column in table.columns:
                if column.key in skip:
                    continue
                value = row._mapping[column]
                out[column.key] = (value is not None) if isinstance(value, (datetime, date)) else value
            return out

        snapshot = {}
        for finding_id in ids:
            entry = {}
            table = native.NativeFinding.__table__
            row = run.execute(select(table).where(table.c.id == finding_id)).one()
            entry['finding'] = clean(table, row, skip=('id', 'test_id'))

            bundles = run.execute(
                select(native.NativeFalsePositive.__table__)
                .join(native.NativeFalsePositiveFinding.__table__,
                      native.NativeFalsePositiveFinding.false_positive_id == native.NativeFalsePositive.id)
                .where(native.NativeFalsePositiveFinding.finding_id == finding_id)
                .order_by(native.NativeFalsePositive.id)).all()
            bundle_ids = [b.id for b in bundles]
            entry['bundles'] = [clean(native.NativeFalsePositive.__table__, b, skip=('id',)) for b in bundles]
            entry['links'] = len(bundle_ids)

            events = run.execute(select(native.NativeFindingLifecycleEvent.__table__).where(
                native.NativeFindingLifecycleEvent.finding_id == finding_id)
                .order_by(native.NativeFindingLifecycleEvent.id)).all()
            entry['events'] = []
            entry['obligations'] = []
            for event in events:
                cleaned = clean(native.NativeFindingLifecycleEvent.__table__, event, skip=('id', 'finding_id'))
                ref = cleaned['decision_ref']
                if ref and ref.startswith('fp:'):
                    cleaned['decision_ref'] = f"fp:#{bundle_ids.index(int(ref[3:]))}"
                entry['events'].append(cleaned)
                obligations = run.execute(select(native.NativeLifecycleOutbox.__table__).where(
                    native.NativeLifecycleOutbox.event_key == f"finding_lifecycle:{event.id}")
                    .order_by(native.NativeLifecycleOutbox.destination)).all()
                for obligation in obligations:
                    body = json.loads(obligation.payload_json)
                    assert body.pop('event_id') == event.id
                    body.pop('occurred_at')
                    if body['decision_ref'] and body['decision_ref'].startswith('fp:'):
                        body['decision_ref'] = cleaned['decision_ref']
                    cleaned_obligation = clean(native.NativeLifecycleOutbox.__table__, obligation,
                                               skip=('id', 'event_key', 'payload_json'))
                    cleaned_obligation['body'] = body
                    entry['obligations'].append(cleaned_obligation)

            entry['notes'] = [clean(native.NativeNote.__table__, n, skip=('id', 'finding_id')) for n in run.execute(
                select(native.NativeNote.__table__).where(native.NativeNote.finding_id == finding_id)
                .order_by(native.NativeNote.id)).all()]

            audits = run.execute(select(AuditLog.__table__).where(
                AuditLog.target_type == 'finding', AuditLog.target_id == str(finding_id))
                .order_by(AuditLog.id)).all()
            entry['audit'] = [clean(AuditLog.__table__, a, skip=('id',)) for a in audits]
            siem = []
            for audit in audits:
                for obligation in run.execute(select(native.NativeLifecycleOutbox.__table__).where(
                        native.NativeLifecycleOutbox.event_key == f"audit:{audit.id}")).all():
                    body = json.loads(obligation.payload_json)
                    assert body.pop('audit_id') == audit.id
                    body.pop('occurred_at')
                    cleaned_obligation = clean(native.NativeLifecycleOutbox.__table__, obligation,
                                               skip=('id', 'event_key', 'payload_json'))
                    cleaned_obligation['body'] = body
                    siem.append(cleaned_obligation)
            entry['siem'] = siem

            trace_table = native.NativeScannerSuppression.__table__
            traces = run.execute(select(trace_table).where(trace_table.c.finding_id == finding_id)).all()
            entry['trace'] = []
            for trace in traces:
                cleaned = clean(trace_table, trace, skip=('finding_id',))
                cleaned['false_positive_id'] = (bundle_ids.index(trace.false_positive_id)
                                                if trace.false_positive_id in bundle_ids else trace.false_positive_id)
                entry['trace'].append(cleaned)

            tracking = native.NativeNoFixAutoRA.__table__
            entry['tracking'] = [clean(tracking, t, skip=('id', 'finding_id')) for t in run.execute(
                select(tracking).where(tracking.c.finding_id == finding_id)).all()]
            snapshot[finding_id] = entry
        return snapshot

    def both(self, build, *, allow_reopen=True, tool='Semgrep', siem=False):
        """Run the oracle and the set-based function from the same committed state and compare everything.

        `build()` returns the `reported` dict (objects read in the current session). Returns the set-based stats and
        snapshot, left uncommitted (the caller may look at the session's own view before rolling back).
        """
        from services.scanner_suppression_service import apply_import_suppressions
        patcher = mock.patch('services.siem_service._siem', object()) if siem else nullcontext()
        with patcher:
            reported = build()
            ids = sorted(reported)
            expected_stats = reference_apply(self.db.session, reported, tool=tool, test_import_id=4242,
                                             allow_reopen=allow_reopen)
            expected = self.snapshot(ids)
            self.db.session.rollback()

            reported = build()
            stats = apply_import_suppressions(self.db.session, reported, tool=tool, test_import_id=4242,
                                              allow_reopen=allow_reopen)
            actual = self.snapshot(ids)
        self.assertEqual(stats, expected_stats)
        for finding_id in ids:
            with self.subTest(finding=finding_id):
                self.assertEqual(actual[finding_id], expected[finding_id])
        return stats, actual, reported

    @contextmanager
    def statements(self):
        """The statements this thread sends the server inside the block (a multi-row INSERT is one). Another thread's
        are not counted: an import starts the post-import advisory check on one, and it writes a row per finding
        whenever it happens to run."""
        with sql_counter.statements(self.db.engine, expand_executemany=True) as sent:
            yield sent


# ---------------------------------------------------------------------------------------------------------------
# Closing: the set-based path writes what the per-finding path wrote
# ---------------------------------------------------------------------------------------------------------------

class SameRowsWhenClosingTest(_Db):

    def test_open_findings_become_false_positives_with_everything_the_old_path_wrote(self):
        plain, verified, odd = self.finding(), self.finding(title='Quoted "title" with é'), self.finding()
        verified.verified, verified.verified_source, verified.verified_at = True, 'human', datetime(2026, 2, 3)
        verified.verified_evidence = 'abc123'
        odd.out_of_scope = True          # a flag that is not why it is open: the event keeps it in `old_flags`
        self.db.session.commit()
        stats, actual, _ = self.both(lambda: self.reported([
            (plain, suppressed()), (verified, suppressed('Reviewed.§', ('inSource', 'external'), 'g-1')),
            (odd, suppressed(''))]))
        self.assertEqual(stats['applied'], sorted(f.id for f in (plain, verified, odd)))
        entry = actual[verified.id]
        self.assertTrue(entry['finding']['false_p'])
        self.assertFalse(entry['finding']['verified'], 'a false positive is not a verified finding')
        self.assertIsNone(entry['finding']['verified_evidence'])
        self.assertEqual([e['event_type'] for e in entry['events']], ['false_positive'])
        self.assertEqual([a['action'] for a in entry['audit']], ['status_change', 'scanner_suppression_applied'])

    def test_findings_that_are_not_open_are_left_alone(self):
        from services import scanner_suppression_service as svc
        risk_accepted = self.finding(active=False, risk_accepted=True)
        person_fp = self.finding(active=False, false_p=True)
        self.person_bundle(person_fp)
        mitigated = self.finding(active=False, mitigated=datetime(2026, 3, 1))
        reopened_by_person = self.finding()
        self.trace(reopened_by_person, svc.HUMAN_REOPENED, human_reopened_at=datetime(2026, 4, 1))
        self.db.session.commit()
        stats, actual, _ = self.both(lambda: self.reported([
            (f, suppressed()) for f in (risk_accepted, person_fp, mitigated, reopened_by_person)]))
        self.assertEqual(stats, {'applied': [], 'reopened': []})
        self.assertFalse(actual[mitigated.id]['finding']['false_p'])
        self.assertTrue(actual[reopened_by_person.id]['finding']['active'])

    def test_a_finding_reported_again_keeps_its_bundle_and_only_its_reason_is_refreshed(self):
        from services import scanner_suppression_service as svc
        same, changed = self.finding(), self.finding()
        for finding in (same, changed):
            self.applied(finding)
        from sqlalchemy import text
        self.db.session.execute(text(
            "UPDATE n_scanner_suppression SET justification = 'Constant input.' WHERE finding_id = :id"),
            {'id': same.id})
        self.db.session.commit()
        stats, actual, _ = self.both(lambda: self.reported([(same, suppressed()), (changed, suppressed('New text.'))]))
        self.assertEqual(stats, {'applied': [], 'reopened': []})
        self.assertEqual(actual[changed.id]['trace'][0]['justification'], 'New text.')
        self.assertEqual(actual[changed.id]['trace'][0]['state'], svc.APPLIED)
        self.assertEqual(actual[changed.id]['links'], 1, 'no second bundle')

    def test_a_finding_whose_suppression_left_and_came_back_is_closed_again_on_its_old_trace(self):
        from services import scanner_suppression_service as svc
        back, person = self.finding(), self.finding()
        self.trace(back, svc.REMOVED, reopened_at=datetime(2026, 4, 1))
        self.trace(person, svc.HUMAN_REOPENED, human_reopened_at=datetime(2026, 4, 1))
        self.db.session.commit()
        stats, actual, _ = self.both(lambda: self.reported([(back, suppressed()), (person, suppressed())]))
        self.assertEqual(stats['applied'], [back.id])
        self.assertEqual(actual[back.id]['trace'][0]['state'], svc.APPLIED)
        self.assertEqual(actual[person.id]['trace'][0]['state'], svc.HUMAN_REOPENED)

    def test_a_person_who_took_a_finding_out_of_the_false_positive_is_noted_once(self):
        from services import scanner_suppression_service as svc
        taken_out = self.finding()
        bundle = self.person_bundle(taken_out, name='Scanner suppression: x', retired=True)
        self.trace(taken_out, svc.APPLIED, bundle)            # still 'applied', but the finding is open again
        self.db.session.commit()
        stats, actual, _ = self.both(lambda: self.reported([(taken_out, suppressed())]))
        self.assertEqual(stats['applied'], [])
        self.assertEqual(actual[taken_out.id]['trace'][0]['state'], svc.HUMAN_REOPENED)
        self.assertTrue(actual[taken_out.id]['trace'][0]['human_reopened_at'])

    def test_the_informational_tags_follow_the_report(self):
        stale = self.finding(tags=['keep', 'suppression:rejected'])
        rejected, review, cleared = self.finding(tags=['keep']), self.finding(), self.finding(tags=['suppression:under-review'])
        unchanged = self.finding(tags=['suppression:rejected'])
        self.db.session.commit()
        _, actual, reported = self.both(lambda: self.reported([
            (stale, suppressed()), (rejected, REJECTED), (review, UNDER_REVIEW), (cleared, None),
            (unchanged, REJECTED)]))
        self.assertEqual(actual[rejected.id]['finding']['tags'], ['keep', 'suppression:rejected'])
        self.assertEqual(actual[review.id]['finding']['tags'], ['suppression:under-review'])
        self.assertEqual(actual[cleared.id]['finding']['tags'], [])
        self.assertEqual(actual[stale.id]['finding']['tags'], ['keep'])
        self.assertEqual(reported[cleared.id][0].tags, [], 'the object in the session says what the database says')

    def test_a_finding_with_a_bundle_in_force_takes_the_one_at_a_time_path(self):
        """An open finding that already has a live bundle is a state the lifecycle avoids; it is handed to
        `mark_false_positive`, so what happens to it is what always happened."""
        odd, plain = self.finding(), self.finding()
        self.person_bundle(odd, name='Left behind')
        self.db.session.commit()
        stats, actual, _ = self.both(lambda: self.reported([(odd, suppressed()), (plain, suppressed())]))
        self.assertEqual(stats['applied'], sorted([odd.id, plain.id]))
        self.assertEqual(actual[odd.id]['links'], 1, 'the bundle in force was reused, not doubled')
        self.assertEqual(actual[odd.id]['bundles'][0]['name'], f'Scanner suppression: {odd.title}')

    def test_a_no_fix_tracking_row_is_revalidated_as_it_was(self):
        import models.native as native
        tracked, plain = self.finding(), self.finding()
        self.db.session.add(native.NativeNoFixAutoRA(finding_id=tracked.id, ecosystem='pypi', package_name='left-pad',
                                                     installed_version='1.0', status='active'))
        self.db.session.commit()
        calls = []
        from services import no_fix_auto_ra_service
        real = no_fix_auto_ra_service.revalidate_tracking_for_finding

        def recording(session, finding_id, reason=''):
            calls.append((finding_id, reason))
            return real(session, finding_id, reason=reason)

        with mock.patch.object(no_fix_auto_ra_service, 'revalidate_tracking_for_finding', recording):
            stats, actual, _ = self.both(lambda: self.reported([(tracked, suppressed()), (plain, suppressed())]))
        self.assertEqual(stats['applied'], sorted([tracked.id, plain.id]))
        reason = 'lifecycle event: false_positive'
        self.assertEqual(calls, [(tracked.id, reason), (plain.id, reason), (tracked.id, reason)],
                         'the oracle asks about both findings (and is told one has no row); the set-based path reads '
                         'which have a row and asks only about that one')
        self.assertEqual(len(actual[tracked.id]['tracking']), 1)

    def test_with_siem_running_every_audit_row_gets_its_obligation_as_before(self):
        a, b = self.findings(2)
        self.db.session.commit()
        _, actual, _ = self.both(lambda: self.reported([(a, suppressed()), (b, suppressed('x'))]), siem=True)
        for finding in (a, b):
            self.assertEqual(len(actual[finding.id]['siem']), 2, 'status_change and scanner_suppression_applied')
            self.assertEqual({o['destination'] for o in actual[finding.id]['siem']}, {'siem'})

    def test_the_set_based_path_gives_the_same_rows_across_chunk_boundaries(self):
        from utils import bulk_sql
        batch = self.findings(23)
        self.db.session.commit()
        with mock.patch.object(bulk_sql, 'CHUNK', 5):
            stats, actual, _ = self.both(lambda: self.reported(
                [(f, suppressed(f'text {f.id}')) for f in batch]))
        self.assertEqual(stats['applied'], sorted(f.id for f in batch))
        self.assertEqual(len({a['bundles'][0]['name'] for a in actual.values()}), 23)


# ---------------------------------------------------------------------------------------------------------------
# Reopening
# ---------------------------------------------------------------------------------------------------------------

class SameRowsWhenReopeningTest(_Db):

    def test_a_finding_the_report_no_longer_suppresses_reopens_with_everything_the_old_path_wrote(self):
        a, b = self.findings(2)
        for finding in (a, b):
            self.applied(finding)
        self.db.session.commit()
        stats, actual, reported = self.both(lambda: self.reported([(a, None), (b, REJECTED)]))
        self.assertEqual(stats['reopened'], sorted([a.id, b.id]))
        entry = actual[a.id]
        self.assertTrue(entry['finding']['active'])
        self.assertFalse(entry['finding']['false_p'])
        self.assertEqual(entry['bundles'][0]['retired_at'], True)
        self.assertEqual([e['event_type'] for e in entry['events']], ['reopened'])
        self.assertEqual({o['destination'] for o in entry['obligations']}, {'issue'})  # ARG-2: issue only
        self.assertEqual([a['action'] for a in entry['audit']], ['status_change', 'scanner_suppression_removed'])
        self.assertEqual(entry['trace'][0]['state'], 'removed')
        self.assertTrue(reported[a.id][0].active, 'the object in the session says what the database says')

    def test_what_else_holds_the_finding_decides_whether_it_reopens(self):
        mitigated = self.finding()
        risk_accepted, expired = self.finding(), self.finding()
        out_of_scope, duplicate = self.finding(), self.finding()
        for finding in (mitigated, risk_accepted, expired, out_of_scope, duplicate):
            self.applied(finding)
        mitigated.mitigated = datetime(2026, 3, 1)
        out_of_scope.out_of_scope = True
        duplicate.duplicate = True
        self.risk_acceptance(risk_accepted, expires=date.today() + timedelta(days=30))
        self.risk_acceptance(expired, expires=date.today() - timedelta(days=1))
        self.db.session.commit()
        stats, actual, _ = self.both(lambda: self.reported([
            (f, None) for f in (mitigated, risk_accepted, expired, out_of_scope, duplicate)]))
        self.assertEqual(stats['reopened'], [expired.id], 'the rest stay closed, for a reason that is not this one')
        self.assertEqual(actual[mitigated.id]['events'][0]['new_state'], 'mitigated')
        self.assertEqual(actual[risk_accepted.id]['events'][0]['new_state'], 'risk_accepted')
        self.assertTrue(actual[risk_accepted.id]['finding']['risk_accepted'])
        self.assertEqual(actual[expired.id]['events'][0]['new_state'], 'active')

    def test_a_second_decision_on_the_finding_keeps_it_closed(self):
        covered, plain = self.finding(), self.finding()
        self.applied(covered)
        self.applied(plain)
        self.person_bundle(covered, name='A person said so too')
        self.db.session.commit()
        stats, actual, _ = self.both(lambda: self.reported([(covered, None), (plain, None)]))
        self.assertEqual(stats['reopened'], [plain.id])
        self.assertTrue(actual[covered.id]['finding']['false_p'])
        self.assertEqual(actual[covered.id]['events'], [], 'no transition: the person\'s bundle still covers it')
        self.assertEqual(actual[covered.id]['trace'][0]['state'], 'removed')
        self.assertEqual([a['action'] for a in actual[covered.id]['audit']], ['scanner_suppression_removed'])

    def test_do_not_reactivate_changes_nothing(self):
        a = self.finding()
        self.applied(a)
        self.db.session.commit()
        stats, actual, _ = self.both(lambda: self.reported([(a, None)]), allow_reopen=False)
        self.assertEqual(stats, {'applied': [], 'reopened': []})
        self.assertTrue(actual[a.id]['finding']['false_p'])
        self.assertEqual(actual[a.id]['trace'][0]['state'], 'applied')

    def test_a_no_fix_tracking_row_is_revalidated_on_reopen_too(self):
        import models.native as native
        tracked = self.finding()
        self.applied(tracked)
        self.db.session.add(native.NativeNoFixAutoRA(finding_id=tracked.id, ecosystem='npm', package_name='x',
                                                     installed_version='1', status='ineligible'))
        self.db.session.commit()
        stats, actual, _ = self.both(lambda: self.reported([(tracked, None)]))
        self.assertEqual(stats['reopened'], [tracked.id])
        self.assertEqual(len(actual[tracked.id]['tracking']), 1)

    def test_with_siem_running_the_reopen_audit_rows_get_their_obligations(self):
        a = self.finding()
        self.applied(a)
        self.db.session.commit()
        _, actual, _ = self.both(lambda: self.reported([(a, None)]), siem=True)
        self.assertEqual(len(actual[a.id]['siem']), 2)

    def test_the_set_based_path_reopens_the_same_across_chunk_boundaries(self):
        from utils import bulk_sql
        batch = self.findings(17)
        for finding in batch:
            self.applied(finding)
        self.db.session.commit()
        with mock.patch.object(bulk_sql, 'CHUNK', 4):
            stats, _, _ = self.both(lambda: self.reported([(f, None) for f in batch]))
        self.assertEqual(stats['reopened'], sorted(f.id for f in batch))


# ---------------------------------------------------------------------------------------------------------------
# A finding that already had a false positive withdrawn
# ---------------------------------------------------------------------------------------------------------------

class WithdrawnBundleTest(_Db):
    """A finding a person closed and reopened, or one the suppression left once, links a retired bundle.
    `mark_false_positive` used to look its bundle up again with `first()` over every link and could get the retired
    one: it renamed that bundle "Scanner suppression: ..." and returned it, the trace named a bundle not in force, and
    the suppression leaving the report could never reopen the finding ("another decision covers it"). It now returns
    the bundle in force, so the per-finding path (the oracle, and what production ran before the set-based one) and
    the set-based path write the same rows here too, and the finding reopens when the suppression leaves."""

    def live(self, finding):
        from services.finding_state_service import live_false_positive_bundles
        return live_false_positive_bundles(self.db.session, finding.id)

    def closed_and_reopened_by_a_person(self, finding, name='A person said so'):
        """`finding` as a person leaves it who marked it false positive and then took that back, through the real
        transitions: open again, its bundle retired and still linked. Committed."""
        from models.dashboard import User
        from services.false_positive_service import mark_false_positive
        from services.finding_state_service import transition_finding_status
        from utils.audit import AuditActor
        if self.db.session.get(User, 'u-1') is None:
            self.db.session.add(User('u-1', 'Reviewer', 'reviewer@example.test'))
        person = AuditActor(actor_type='human', name='Reviewer', email='reviewer@example.test', role='analyst',
                            user_id='u-1')
        bundle = mark_false_positive(finding.id, actor=person, actor_email=person.email, actor_name=person.name,
                                     justification='Test code only.', fp_name=name, commit=False)
        self.assertIsNotNone(bundle)
        self.db.session.commit()
        ok, error = transition_finding_status(self.db.session, finding.id, 'false_p', False, actor=person,
                                              actor_email=person.email, actor_name=person.name,
                                              reason='It is not test code after all.', commit=False)
        self.assertTrue(ok, error)
        self.db.session.commit()
        return bundle

    def test_a_finding_a_person_closed_and_reopened_closes_on_a_new_bundle_and_reopens_when_the_suppression_leaves(self):
        finding = self.finding()
        withdrawn = self.closed_and_reopened_by_a_person(finding)

        stats, actual, _ = self.both(lambda: self.reported([(finding, suppressed())]))
        self.assertEqual(stats['applied'], [finding.id])
        entry = actual[finding.id]
        self.assertEqual([(b['name'], b['retired_at']) for b in entry['bundles']],
                         [('A person said so', True), (f'Scanner suppression: {finding.title}', None)],
                         'a new bundle for this path; the withdrawn one is left as it was')
        self.assertEqual(entry['trace'][0]['false_positive_id'], 1, 'the trace names the bundle in force')
        self.assertEqual(entry['events'][-1]['decision_ref'], 'fp:#1')
        self.db.session.commit()

        stats, actual, _ = self.both(lambda: self.reported([(finding, None)]))
        self.assertEqual(stats['reopened'], [finding.id])
        self.assertTrue(actual[finding.id]['finding']['active'])
        self.assertEqual(self.live(finding), [])
        self.db.session.refresh(withdrawn)
        self.assertEqual(withdrawn.name, 'A person said so')

    def test_a_suppression_that_left_and_came_back_closes_on_a_new_bundle_and_reopens_when_it_leaves_again(self):
        """The likeliest way to get here: the report drops the suppression once (the finding reopens, its bundle
        retired) and carries it again later."""
        finding = self.finding()
        self.applied(finding)
        self.db.session.commit()
        stats, _, _ = self.both(lambda: self.reported([(finding, None)]))
        self.assertEqual(stats['reopened'], [finding.id])
        self.db.session.commit()

        stats, actual, _ = self.both(lambda: self.reported([(finding, suppressed())]))
        self.assertEqual(stats['applied'], [finding.id])
        entry = actual[finding.id]
        self.assertEqual([(b['name'], b['retired_at']) for b in entry['bundles']],
                         [(f'Scanner suppression: {finding.title}', True),
                          (f'Scanner suppression: {finding.title}', None)])
        self.assertEqual(entry['trace'][0]['false_positive_id'], 1)
        self.assertEqual(entry['trace'][0]['state'], 'applied')
        self.db.session.commit()

        stats, actual, _ = self.both(lambda: self.reported([(finding, None)]))
        self.assertEqual(stats['reopened'], [finding.id], 'not "another decision covers it"')
        self.assertEqual([b['retired_at'] for b in actual[finding.id]['bundles']], [True, True])

    def test_an_open_finding_with_a_bundle_in_force_and_a_withdrawn_one_is_traced_to_the_one_in_force(self):
        """The per-finding path the set-based one still hands such a finding to (`mark_false_positive_bulk`)."""
        finding = self.finding()
        self.person_bundle(finding, name='Withdrawn', retired=True)
        self.person_bundle(finding, name='Left behind')
        self.db.session.commit()

        stats, actual, _ = self.both(lambda: self.reported([(finding, suppressed())]))
        self.assertEqual(stats['applied'], [finding.id])
        entry = actual[finding.id]
        self.assertEqual([b['name'] for b in entry['bundles']], ['Withdrawn', f'Scanner suppression: {finding.title}'],
                         'the bundle in force is reused and named; the withdrawn one is not renamed')
        self.assertEqual(entry['links'], 2, 'reused, not doubled')
        self.assertEqual(entry['trace'][0]['false_positive_id'], 1)
        self.db.session.commit()

        stats, _, _ = self.both(lambda: self.reported([(finding, None)]))
        self.assertEqual(stats['reopened'], [finding.id])
        self.assertEqual(self.live(finding), [])


# ---------------------------------------------------------------------------------------------------------------
# Edges the one-at-a-time path handled by accident or not at all
# ---------------------------------------------------------------------------------------------------------------

class EdgesTest(_Db):

    def live(self, finding):
        from services.finding_state_service import live_false_positive_bundles
        return live_false_positive_bundles(self.db.session, finding.id)

    def test_a_finding_deleted_since_the_import_loaded_it_is_skipped_and_the_rest_are_closed(self):
        from sqlalchemy import text
        from services.scanner_suppression_service import apply_import_suppressions
        kept, gone = self.findings(2)
        self.db.session.commit()
        reported = self.reported([(kept, suppressed()), (gone, suppressed())])
        self.db.session.execute(text('DELETE FROM n_finding WHERE id = :id'), {'id': gone.id})
        stats = apply_import_suppressions(self.db.session, reported, tool='Semgrep', test_import_id=1)
        self.assertEqual(stats['applied'], [kept.id])

    def test_the_bulk_function_skips_what_mark_false_positive_skips(self):
        from services.false_positive_service import mark_false_positive_bulk
        from services import scanner_suppression_service as svc
        open_one, already, blank = self.finding(), self.finding(active=False, false_p=True), self.finding()
        self.person_bundle(already)
        self.db.session.commit()
        closed = mark_false_positive_bulk(
            self.db.session,
            {open_one.id: ('Because.', 'A name'), already.id: ('Because.', 'A name'), blank.id: ('  ', 'A name'),
             987654: ('Because.', 'A name')},
            actor=svc._actor(), actor_email=svc.SYSTEM_ACTOR_EMAIL, actor_name=svc.SYSTEM_ACTOR_NAME)
        self.assertEqual(list(closed), [open_one.id])
        self.assertEqual(self.live(open_one)[0].name, 'A name')
        self.assertEqual(self.live(open_one)[0].justification, 'Marked as False Positive: Because.')

    def test_the_bulk_functions_need_an_audit_actor_like_the_transition_does(self):
        from services.false_positive_service import mark_false_positive_bulk, reopen_false_positive_bulk
        from services.finding_state_service import MissingAuditActor
        finding = self.finding()
        self.db.session.commit()
        with self.assertRaises(MissingAuditActor):
            mark_false_positive_bulk(self.db.session, {finding.id: ('Because.', None)}, actor=None,
                                     actor_email='x@example.test', actor_name='X')
        with self.assertRaises(MissingAuditActor):
            reopen_false_positive_bulk(self.db.session, [finding.id], actor='not an actor',
                                       actor_email='x@example.test', actor_name='X', reason='Because.')
        self.db.session.rollback()

    def test_a_person_reopening_is_the_advisory_checks_disagreement_signal_as_before(self):
        """`transition_finding_status` tells ADV-06 when a person undoes the advisory check's closure; the set-based
        reopen does the same for a human actor (and only for one)."""
        from models.dashboard import User
        from models.native import NativeFindingAdvisoryVerdict
        from services.false_positive_service import reopen_false_positive_bulk
        from services.advisory_content_service import AUTO_DISMISSED, HUMAN_REOPENED
        from utils.audit import AuditActor
        finding = self.finding()
        self.applied(finding)
        self.db.session.add(User('u-1', 'Reviewer', 'reviewer@example.test'))
        self.db.session.add(NativeFindingAdvisoryVerdict(finding_id=finding.id, verdict='mismatch',
                                                         auto_action=AUTO_DISMISSED))
        self.db.session.commit()
        person = AuditActor(actor_type='human', name='Reviewer', email='reviewer@example.test', role='analyst',
                            user_id='u-1')
        opened = reopen_false_positive_bulk(self.db.session, [finding.id], actor=person,
                                            actor_email='reviewer@example.test', actor_name='Reviewer',
                                            reason='Not a real suppression.')
        self.assertEqual(opened, {finding.id: True})
        verdict = self.db.session.get(NativeFindingAdvisoryVerdict, finding.id)
        self.assertEqual((verdict.auto_action, verdict.human_action), (HUMAN_REOPENED, 'disagree'))


class BulkSqlTest(_Db):
    """`utils/bulk_sql`: the two shapes every set-based write above is made of."""

    def test_chunked_reads_the_chunk_size_when_it_is_called(self):
        from utils import bulk_sql
        with mock.patch.object(bulk_sql, 'CHUNK', 3):
            self.assertEqual(list(bulk_sql.chunked(range(7))), [[0, 1, 2], [3, 4, 5], [6]])
        self.assertEqual(list(bulk_sql.chunked([])), [])
        self.assertEqual(list(bulk_sql.chunked(range(5), 2)), [[0, 1], [2, 3], [4]])

    def test_update_each_gives_every_row_its_own_values_in_one_statement_per_column_set(self):
        from models.native import NativeFinding
        from utils.bulk_sql import update_each
        a, b, c = self.findings(3, tags=['old'])
        with self.statements() as sent:
            matched = update_each(self.db.session, NativeFinding, [
                {'id': a.id, 'tags': ['x', 'y'], 'cwe': 'CWE-1'},
                {'id': b.id, 'tags': [], 'cwe': None},
                {'id': c.id, 'title': 'Renamed \u00e9'},
                {'id': 987654, 'title': 'Nobody'},
            ])
        self.assertEqual(matched, 3)
        self.assertEqual(len(sent), 2, 'two column sets: two statements')
        from sqlalchemy import select
        rows = {r.id: r for r in self.db.session.execute(
            select(NativeFinding.id, NativeFinding.tags, NativeFinding.cwe, NativeFinding.title))}
        self.assertEqual((rows[a.id].tags, rows[a.id].cwe), (['x', 'y'], 'CWE-1'))
        self.assertEqual((rows[b.id].tags, rows[b.id].cwe), ([], None))
        self.assertEqual((rows[c.id].tags, rows[c.id].title), (['old'], 'Renamed \u00e9'))

    def test_update_each_with_nothing_to_do_sends_nothing(self):
        from models.native import NativeFinding
        from utils.bulk_sql import insert_many, update_each
        with self.statements() as sent:
            self.assertEqual(update_each(self.db.session, NativeFinding, []), 0)
            self.assertEqual(update_each(self.db.session, NativeFinding, [{'id': 1}]), 0)
            self.assertEqual(insert_many(self.db.session, NativeFinding, [], returning=('id',)), [])
        self.assertEqual(sent, [])

    def test_insert_many_returns_the_ids_in_the_order_of_the_rows_across_chunks(self):
        from datetime import datetime
        from models.native import NativeFalsePositive
        from sqlalchemy import select
        from utils import bulk_sql
        names = [f'bundle {n}' for n in range(23)]
        with mock.patch.object(bulk_sql, 'CHUNK', 5):
            ids = [i for (i,) in bulk_sql.insert_many(
                self.db.session, NativeFalsePositive,
                [{'name': name, 'justification': 'j', 'created_at': datetime(2026, 1, 1)} for name in names],
                returning=('id',))]
        stored = dict(self.db.session.execute(select(NativeFalsePositive.id, NativeFalsePositive.name)).all())
        self.assertEqual([stored[i] for i in ids], names)


# ---------------------------------------------------------------------------------------------------------------
# The objects the import keeps using
# ---------------------------------------------------------------------------------------------------------------

class SessionObjectsAreInStepTest(_Db):

    def test_the_findings_the_import_holds_read_as_the_database_does_and_are_not_dirty(self):
        from services.scanner_suppression_service import apply_import_suppressions
        batch = self.findings(4)
        batch[0].verified, batch[0].verified_source = True, 'human'
        self.db.session.commit()
        reported = self.reported([(f, suppressed()) for f in batch])
        versions = {f.id: f.state_version for f, _ in reported.values()}
        apply_import_suppressions(self.db.session, reported, tool='Semgrep', test_import_id=1)
        for finding_id, (finding, _) in reported.items():
            self.assertTrue(finding.false_p)
            self.assertFalse(finding.active)
            self.assertFalse(finding.verified)
            self.assertEqual(finding.state_version, versions[finding_id] + 1)
        self.assertEqual(list(self.db.session.dirty), [], 'nothing left for a later flush to write a second time')
        from sqlalchemy import select
        from models.native import NativeFinding
        rows = self.db.session.execute(select(NativeFinding.id, NativeFinding.false_p, NativeFinding.active,
                                              NativeFinding.state_version)).all()
        self.assertEqual({r.id: (r.false_p, r.active, r.state_version) for r in rows},
                         {i: (True, False, versions[i] + 1) for i in versions})


# ---------------------------------------------------------------------------------------------------------------
# The cost
# ---------------------------------------------------------------------------------------------------------------

class StatementCountTest(_Db):
    """The statement count does not depend on how many findings there are. 50 against 500, each kind of batch."""

    SMALL, LARGE = 50, 500
    #: A generous ceiling for one batch: a dozen and a half kinds of change today. The old path was about twenty per finding.
    CEILING = 40

    def batch(self, n, **fields):
        batch = self.findings(n, **fields)
        self.db.session.commit()
        return batch

    def count(self, pairs, **kwargs):
        from services.scanner_suppression_service import apply_import_suppressions
        reported = self.reported(pairs)
        with self.statements() as sent:
            apply_import_suppressions(self.db.session, reported, tool='Semgrep', test_import_id=1, **kwargs)
            self.db.session.commit()          # what is still pending is written here: it is part of the cost
        return len(sent)

    def test_closing_costs_the_same_for_fifty_findings_as_for_five_hundred(self):
        small = self.count([(f, suppressed()) for f in self.batch(self.SMALL)])
        large = self.count([(f, suppressed()) for f in self.batch(self.LARGE)])
        self.assertEqual(large, small)
        self.assertLessEqual(large, self.CEILING)

    def test_reopening_costs_the_same_for_fifty_findings_as_for_five_hundred(self):
        counts = []
        for n in (self.SMALL, self.LARGE):
            batch = self.batch(n)
            self.count([(f, suppressed()) for f in batch])
            counts.append(self.count([(f, None) for f in batch]))
        self.assertEqual(counts[1], counts[0])
        self.assertLessEqual(counts[1], self.CEILING)

    def test_the_same_report_again_costs_the_same_and_writes_nothing(self):
        counts = []
        for n in (self.SMALL, self.LARGE):
            batch = self.batch(n)
            self.count([(f, suppressed()) for f in batch])
            counts.append(self.count([(f, suppressed()) for f in batch]))
        self.assertEqual(counts[1], counts[0])
        self.assertLessEqual(counts[1], 3)

    def test_a_changed_reason_for_every_finding_is_one_statement_too(self):
        counts = []
        for n in (self.SMALL, self.LARGE):
            batch = self.batch(n)
            self.count([(f, suppressed()) for f in batch])
            counts.append(self.count([(f, suppressed(f'now {f.id}')) for f in batch]))
        self.assertEqual(counts[1], counts[0])
        self.assertLessEqual(counts[1], 4)

    def test_informational_tags_for_every_finding_are_one_statement(self):
        counts = []
        for n in (self.SMALL, self.LARGE):
            counts.append(self.count([(f, REJECTED) for f in self.batch(n)]))
        self.assertEqual(counts[1], counts[0])
        self.assertLessEqual(counts[1], 4)

    def test_a_suppression_that_returns_for_every_finding_is_the_same_cost_as_a_first_one(self):
        counts = []
        for n in (self.SMALL, self.LARGE):
            batch = self.batch(n)
            self.count([(f, suppressed()) for f in batch])
            self.count([(f, None) for f in batch])
            counts.append(self.count([(f, suppressed()) for f in batch]))
        self.assertEqual(counts[1], counts[0])
        self.assertLessEqual(counts[1], self.CEILING)

    def test_a_batch_bigger_than_a_chunk_costs_one_more_of_each_statement_per_chunk_not_per_finding(self):
        """The number of statements follows the number of chunks: 40 findings in four chunks of ten cost what 80 in four
        chunks of twenty do, and more than the same findings in one chunk, but at most four times as much."""
        from utils import bulk_sql

        def cost(n, chunk):
            with mock.patch.object(bulk_sql, 'CHUNK', chunk):
                return self.count([(f, suppressed()) for f in self.batch(n)])

        four_small, four_large, one = cost(40, 10), cost(80, 20), cost(40, 1000)
        self.assertEqual(four_small, four_large)
        self.assertGreater(four_small, one)
        self.assertLessEqual(four_small, 4 * one)


class ImportStatementCountTest(_Db):
    """End to end: what suppression costs inside an import is the same statements whether it suppresses 50 results or
    500. (The import itself still does a few statements per finding, suppressed or not; that is not what is compared.)"""

    @staticmethod
    def report(n, suppress, folder):
        results = []
        for index in range(n):
            result = {
                'ruleId': 'rule.a', 'level': 'error', 'message': {'text': 'found'},
                'locations': [{'physicalLocation': {'artifactLocation': {'uri': f'src/{folder}/f{index}.py'},
                                                    'region': {'startLine': index + 1,
                                                               'snippet': {'text': f'call_{index}()'}}}}],
            }
            if suppress:
                result['suppressions'] = [{'kind': 'inSource', 'status': 'accepted', 'justification': 'Constant.'}]
            results.append(result)
        return json.dumps({'version': '2.1.0', 'runs': [{'tool': {'driver': {'name': 'Semgrep OSS', 'rules': []}},
                                                         'results': results}]}).encode()

    def imported(self, n, suppress, name):
        """One import into a product of its own (a stream of its own: the close-old of one never touches another)."""
        from services.import_service import ImportService
        with self.statements() as sent:
            test_import = ImportService(self.db.session).reimport_scan(
                product_name=name, project_name=name, environment_name='main', scan_type='SARIF',
                file_obj=io.BytesIO(self.report(n, suppress, name)), filename='semgrep.sarif',
                close_old_findings=True, build_id='1')
        return test_import, len(sent)

    def test_suppression_costs_an_import_of_fifty_what_it_costs_one_of_five_hundred(self):
        from services import scanner_suppression_service as svc
        real = svc.apply_import_suppressions
        inside = []

        def measured(*args, **kwargs):
            with self.statements() as sent:
                try:
                    return real(*args, **kwargs)
                finally:
                    inside.append(len(sent))

        self.imported(3, False, 'warm-up')
        extras = []
        with mock.patch.object(svc, 'apply_import_suppressions', measured):
            for n in (50, 500):
                plain, plain_count = self.imported(n, False, f'plain-{n}')
                closed, suppressed_count = self.imported(n, True, f'suppressed-{n}')
                self.assertEqual((plain.findings_new, closed.findings_new), (n, n))
                extras.append(suppressed_count - plain_count)
        self.assertEqual(len(inside), 2, 'the import calls it once, and only for a report that has suppressions')
        self.assertEqual(inside[1], inside[0], 'the step that applies the suppressions')
        self.assertLessEqual(inside[1], 25)
        # The whole import: the same plus what the two imports' own caches happen to save between them.
        self.assertLessEqual(abs(extras[1] - extras[0]), 4)
        self.assertLessEqual(extras[1], 40, 'twenty statements a finding before: ten thousand for five hundred')
        from models.native import NativeFinding
        self.assertEqual(self.db.session.query(NativeFinding).filter_by(false_p=True).count(), 550)


if __name__ == '__main__':
    unittest.main()
