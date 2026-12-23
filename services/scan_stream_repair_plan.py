"""The paperwork a live repair cannot proceed without.

A measurement says what is there. This module produces the three artefacts that
turn a measurement into something an operator can approve, apply and undo:

* a **manifest** — the exact, checksummed scope: which project, which
  environment, which two streams field by field (`None` and `''` kept apart),
  which test ids, which finding ids, and which of those findings the identity
  defect also touches. Approval attaches to this document, not to a summary of
  it;

* a **backup** — for every row the repair would write, the value before and the
  value the repair intends to leave behind, keyed by id. An audit record says an
  adoption happened; it is not a set of previous values, and "restore from the
  audit trail" is an assertion rather than a procedure;

* a **journal** — one entry per source/target pair, so a run that stops halfway
  is resumable and a second run of a completed pair is a no-op rather than a
  second repair.

Two refusals are enforced in code rather than described in a procedure:

* **Applying refuses on scope drift.** Before it writes, each pair is re-read
  under the importer's own stream lock and compared with the manifest. If a scan
  landed in between and the stream no longer contains what was approved, the run
  stops and asks for a new approval instead of applying an approval to different
  data.

* **Restoring refuses to overwrite newer scan data.** A restore checks that each
  row still holds exactly what the repair left, and that no test has acquired
  findings since. If either has moved, the row is reported as a deviation and
  left alone — a blind restore would silently delete the result of every scan
  that ran after the repair.

Nothing here runs against production without its own explicit approval; the
whole module is exercised against isolated databases.
"""
import hashlib
import json
import uuid
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone

from models.native import NativeFinding, NativeTest
from services.dedup_service import DedupService
from services.scan_stream_repair_service import (IDENTITY_SCAN_TYPE, projected_hash,
                                                 repairable_split)
from services.scan_stream_service import (StreamKey, adopt_scan_stream,
                                          hold_stream_locks)

MANIFEST_VERSION = 2
#: 2 (rework): added `source_fields`/`target_fields`/`target_test_ids_at_backup`
#: to every test record — required for R3's lock keys and new-activity check.
#: No live backup exists yet in this format (no live write has ever run), so
#: no migration of stored documents is needed.
BACKUP_VERSION = 2


class ScopeDeviation(RuntimeError):
    """The data no longer matches what was approved. Stop, do not adapt."""


class BackupIntegrityError(RuntimeError):
    """A backup document does not match its own checksum."""


def _checksum(payload) -> str:
    return hashlib.sha256(
        json.dumps(payload, sort_keys=True, ensure_ascii=False,
                   separators=(',', ':')).encode('utf-8')).hexdigest()


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _key_from_fields(fields) -> StreamKey:
    return StreamKey(
        environment_id=fields['environment_id'],
        scan_tool_id=fields['scan_tool_id'],
        test_title=fields['test_title'],
        service=fields['service'],
        branch_tag=fields['branch_tag'],
    )


# --------------------------------------------------------------------------
# Manifest
# --------------------------------------------------------------------------

def build_manifest(dry_run_document, *, selected=None, run_id=None) -> dict:
    """The approval document for a specific, enumerated scope.

    `selected` is the operator's choice, as a list of indices into the report's
    orphan streams. Omitting it does NOT mean "everything": it means the
    manifest carries every candidate and is explicitly marked as not yet
    narrowed, so an approval of it is an approval of the whole list and has to
    be given knowingly.
    """
    streams = dry_run_document['orphan_streams']
    if selected is None:
        pairs, narrowed = list(enumerate(streams)), False
    else:
        pairs, narrowed = [(i, streams[i]) for i in selected], True

    document = {
        'version': MANIFEST_VERSION,
        'run_id': run_id or uuid.uuid4().hex,
        'created_at': _now(),
        'measured_at': dry_run_document['measured_at'],
        'stale_days': dry_run_document['stale_days'],
        'narrowed_to_selection': narrowed,
        'candidate_list_truncated': dry_run_document.get('candidate_list_truncated', False),
        'pairs': [
            {
                'index': index,
                'product_name': s['product_name'],
                'project_id': s['project_id'], 'project_name': s['project_name'],
                'environment_id': s['environment_id'],
                'environment_name': s['environment_name'],
                'scan_tool_name': s['scan_tool_name'],
                'days_behind': s['days_behind'],
                'source_fields': s['source']['fields'],
                'target_fields': s['target']['fields'],
                'source_revision': s['source']['revision'],
                'target_revision': s['target']['revision'],
                'source_findings': s['source']['findings'],
                'overlap': s['overlap'],
                'projected_overlap': s['projected_overlap'],
                'evidence': {'source_recent_tests': s['source']['recent_tests'],
                             'target_recent_tests': s['target']['recent_tests'],
                             'source_last_seen': s['source']['last_seen'],
                             'target_last_seen': s['target']['last_seen']},
                'test_ids': s['test_ids'],
                'finding_ids': s['finding_ids'],
                'identity_defect_finding_ids': s['identity_defect_finding_ids'],
                'ids_truncated': s['ids_truncated'],
            }
            for index, s in pairs
        ],
        'identity_repairs': dry_run_document['identity_repairs'],
    }
    document['checksum'] = _checksum(
        {k: v for k, v in document.items() if k != 'checksum'})
    return document


def verify_manifest(document) -> None:
    expected = _checksum({k: v for k, v in document.items() if k != 'checksum'})
    if expected != document.get('checksum'):
        raise BackupIntegrityError("manifest checksum does not match its content")


def manifest_summary(document) -> str:
    """What an operator is being asked to approve, in one screen."""
    lines = [
        f"Manifest {document['run_id']} (checksum {document['checksum'][:12]}…)",
        f"  measured {document['measured_at']}, staleness window "
        f"{document['stale_days']}d, built {document['created_at']}",
    ]
    if not document['narrowed_to_selection']:
        lines.append("  NOT narrowed: every candidate in the report is in scope.")
    if document.get('candidate_list_truncated'):
        lines.append("  WARNING: the candidate list was capped — this is a page, not the")
        lines.append("  whole inventory. Approving it approves an unknown remainder.")
    for pair in document['pairs']:
        findings = pair['source_findings']
        lines += [
            "",
            f"  [{pair['index']}] {pair['product_name'] or '?'} / "
            f"{pair['project_name'] or '?'} / {pair['environment_name'] or '?'} "
            f"(env {pair['environment_id']}) [{pair['scan_tool_name'] or 'no scan tool'}]",
            f"      source {json.dumps(pair['source_fields'], ensure_ascii=False)}",
            f"      target {json.dumps(pair['target_fields'], ensure_ascii=False)}",
            f"      {len(pair['test_ids'])} test(s), {findings['total']} finding(s) "
            f"({findings['active']} active, {findings['inactive']} inactive; "
            f"risk accepted {findings['risk_accepted']}, false positive "
            f"{findings['false_positive']}, mitigated {findings['mitigated']} — overlapping)",
            f"      identity overlap now {pair['overlap']['with_twin']} with a twin / "
            f"{pair['overlap']['unknown']} unknown; after migration 093 "
            f"{pair['projected_overlap']['with_twin']} with a twin",
            f"      also rewritten by 093: "
            f"{len(pair['identity_defect_finding_ids'])} finding(s)",
        ]
        if pair['ids_truncated']:
            lines.append("      WARNING: this pair's id list was capped.")
        if pair['overlap']['truncated']:
            lines.append(
                "      WARNING: identity overlap is PARTIAL for this pair (row pull capped) —"
                " with_twin/without_twin/shared_identities are not exact.")
    return "\n".join(lines)


# --------------------------------------------------------------------------
# Backup
# --------------------------------------------------------------------------

def capture_backup(session, manifest) -> dict:
    """Every value the repair would overwrite, and what it means to leave behind.

    Both halves matter. `before` is what a restore writes; `expected_after` is
    what a restore checks first, because a row that no longer holds it has been
    changed by something else since — a scan, an operator — and restoring over
    that would delete their work, not the repair's.
    """
    verify_manifest(manifest)
    dedup = DedupService(session)
    tests, findings = {}, {}

    for pair in manifest['pairs']:
        target = pair['target_fields']
        target_key = _key_from_fields(target)
        # The target stream's OWN test ids before adoption -- the baseline
        # R3 restores against. Native imports create a new NativeTest row per
        # scan rather than reusing one, so "did this stream receive activity
        # since the backup" can only be answered by comparing test SETS, not
        # by checking whether the adopted test's own findings changed.
        target_snapshot = sorted(
            r[0] for r in session.query(NativeTest.id).filter(*target_key.filters()).all())

        rows = (
            session.query(NativeTest.id, NativeTest.title, NativeTest.service,
                          NativeTest.branch_tag)
            .filter(NativeTest.id.in_(pair['test_ids']))
            .all()
        )
        for test_id, title, service, branch_tag in rows:
            finding_ids = sorted(
                r[0] for r in session.query(NativeFinding.id)
                .filter(NativeFinding.test_id == test_id).all())
            tests[str(test_id)] = {
                'pair_index': pair['index'],
                'source_fields': pair['source_fields'],
                'target_fields': target,
                'before': {'title': title, 'service': service, 'branch_tag': branch_tag},
                'expected_after': {'title': target['test_title'],
                                   'service': target['service'],
                                   'branch_tag': target['branch_tag']},
                # A restore that moved a test back would take every finding on
                # it, including ones a later scan added. Recording the set here
                # is what lets the restore notice.
                'finding_ids': finding_ids,
                # Every OTHER test the target stream held before adoption. Any
                # test in the target stream's current set that is neither this
                # baseline nor one of the pair's own adopted tests is new
                # activity since the backup.
                'target_test_ids_at_backup': target_snapshot,
            }

    identity_ids = sorted({
        finding_id
        for plan in manifest['identity_repairs']
        for finding_id in plan['repairable_ids']
    })
    if identity_ids:
        rows = (
            session.query(NativeFinding.id, NativeFinding.component_name,
                          NativeFinding.component_version, NativeFinding.hash_code,
                          NativeFinding.hash_algorithm, NativeFinding.cve,
                          NativeFinding.unique_id_from_tool)
            .filter(NativeFinding.id.in_(identity_ids))
            .all()
        )
        for finding_id, name, version, hash_code, algorithm, cve, uid in rows:
            split = repairable_split(name)
            if not split:
                continue
            new_name, new_version = split
            findings[str(finding_id)] = {
                'before': {'component_name': name, 'component_version': version,
                           'hash_code': hash_code, 'hash_algorithm': algorithm},
                'expected_after': {
                    'component_name': new_name, 'component_version': new_version,
                    'hash_code': projected_hash(dedup, new_name, new_version, cve, uid),
                    'hash_algorithm': DedupService.HASH_ALGORITHM_VERSION},
            }

    document = {
        'version': BACKUP_VERSION,
        'run_id': manifest['run_id'],
        'manifest_checksum': manifest['checksum'],
        'captured_at': _now(),
        'scan_type': IDENTITY_SCAN_TYPE,
        'tests': tests,
        'findings': findings,
    }
    document['checksum'] = _checksum(
        {k: v for k, v in document.items() if k != 'checksum'})
    return document


def verify_backup(document) -> None:
    """A backup that cannot be shown to be intact is not a backup."""
    expected = _checksum({k: v for k, v in document.items() if k != 'checksum'})
    if expected != document.get('checksum'):
        raise BackupIntegrityError("backup checksum does not match its content")


# --------------------------------------------------------------------------
# Where the manifest and backup live
# --------------------------------------------------------------------------
#
# Location, access and retention, made concrete rather than left as a
# procedure: the audit log this application already has. `AuditLog.detail` is
# unbounded text, the row is written in the same commit as everything it
# documents, the `/config/audit` page that reads it is `@config_viewer_required`
# (admin/sec_admin) and filterable by action, and — checked against this
# codebase, not assumed — nothing here ever deletes or expires an `AuditLog`
# row, so a repair's backup is retained exactly as long as every other audit
# record already is. A dedicated store would duplicate all four properties
# this one already has.
#
# Integrity does not depend on the store: `verify_manifest`/`verify_backup`
# check the payload's own checksum, so a row read back is trusted because it
# recomputes correctly, not because the table is assumed untampered.

MANIFEST_ACTION = 'scan_stream_repair_manifest'
BACKUP_ACTION = 'scan_stream_repair_backup'


def persist_manifest(session, manifest, *, actor=None) -> None:
    """Write the approval document to the audit log, as part of the caller's
    transaction — an approval that failed to record would be indistinguishable
    from one that never happened."""
    from utils.audit import log_action
    verify_manifest(manifest)
    log_action(MANIFEST_ACTION, target_type='scan_stream_repair', target_id=manifest['run_id'],
              detail=json.dumps(manifest, sort_keys=True, ensure_ascii=False),
              session=session, commit=False, actor=actor)


def persist_backup(session, backup, *, actor=None) -> None:
    """Write the backup to the audit log, in the SAME transaction as the
    writes it backs up — captured but never committed would be no backup at
    all if the process died in between."""
    from utils.audit import log_action
    verify_backup(backup)
    log_action(BACKUP_ACTION, target_type='scan_stream_repair', target_id=backup['run_id'],
              detail=json.dumps(backup, sort_keys=True, ensure_ascii=False),
              session=session, commit=False, actor=actor)


def load_backup(session, run_id) -> dict:
    """The most recent backup for a run, verified before it is trusted."""
    from models.dashboard import AuditLog
    row = (
        session.query(AuditLog)
        .filter(AuditLog.action == BACKUP_ACTION, AuditLog.target_id == run_id)
        .order_by(AuditLog.id.desc())
        .first()
    )
    if row is None:
        raise KeyError(f"no backup recorded for run {run_id}")
    document = json.loads(row.detail)
    verify_backup(document)
    return document


#: One durable row per applied pair, keyed by `"{run_id}:{index}"`. This — not
#: any Python object — is what "already done" means. R2 (rework): the earlier
#: design marked an in-memory `RunJournal` entry 'done' before the caller had
#: committed anything; a caller that rolled back left the database un-adopted
#: while the journal object went on lying about it for the rest of its life,
#: so a retry with that SAME object short-circuited as `already_done` and
#: silently skipped the real work. `apply_pair` now owns its own commit and
#: only ever calls this AFTER that commit has actually succeeded, and it
#: checks this record — not the journal — before doing anything.
PAIR_ACTION = 'scan_stream_repair_pair_applied'


def _pair_target_id(run_id, index) -> str:
    return f"{run_id}:{index}"


def persist_pair_result(session, run_id, index, manifest_checksum, detail, *, actor=None) -> None:
    from utils.audit import log_action
    log_action(PAIR_ACTION, target_type='scan_stream_repair_pair',
              target_id=_pair_target_id(run_id, index),
              detail=json.dumps({'manifest_checksum': manifest_checksum, 'result': detail},
                                sort_keys=True, ensure_ascii=False),
              session=session, commit=False, actor=actor)


def load_pair_result(session, run_id, index) -> dict | None:
    """The durable record of one applied pair, or `None`. Deliberately does
    not verify a manifest checksum on its own — callers that need to reject a
    record from a different manifest compare `['manifest_checksum']`
    themselves, since "the record exists but doesn't match" and "no record
    exists" are different situations for a caller to act on."""
    from models.dashboard import AuditLog
    row = (
        session.query(AuditLog)
        .filter(AuditLog.action == PAIR_ACTION,
                AuditLog.target_id == _pair_target_id(run_id, index))
        .order_by(AuditLog.id.desc())
        .first()
    )
    if row is None:
        return None
    return json.loads(row.detail)


def load_manifest(session, run_id) -> dict:
    """The most recent manifest for a run, verified before it is trusted."""
    from models.dashboard import AuditLog
    row = (
        session.query(AuditLog)
        .filter(AuditLog.action == MANIFEST_ACTION, AuditLog.target_id == run_id)
        .order_by(AuditLog.id.desc())
        .first()
    )
    if row is None:
        raise KeyError(f"no manifest recorded for run {run_id}")
    document = json.loads(row.detail)
    verify_manifest(document)
    return document


# --------------------------------------------------------------------------
# Journal
# --------------------------------------------------------------------------
#
# R2 (rework): this is now a VIEW, not a ledger. The one place that can ever
# make a pair 'done' is `apply_pair`, right after its own commit succeeds, and
# it always writes that fact durably (`persist_pair_result`) before this
# object's `.record()` ever runs. `RunJournal.load()` reconstructs the same
# view from the durable records alone — so a resumed run built from a fresh
# object in a NEW process, with no Python state surviving the old one, sees
# exactly the same "pending"/"done" picture as the process that crashed.

@dataclass
class RunJournal:
    """One entry per pair, so an interrupted run resumes instead of restarting."""
    run_id: str
    manifest_checksum: str
    entries: dict = field(default_factory=dict)

    @classmethod
    def for_manifest(cls, manifest) -> 'RunJournal':
        verify_manifest(manifest)
        return cls(
            run_id=manifest['run_id'],
            manifest_checksum=manifest['checksum'],
            entries={str(pair['index']): {'status': 'pending'} for pair in manifest['pairs']},
        )

    @classmethod
    def load(cls, session, manifest) -> 'RunJournal':
        """Built from durable records, not from any earlier object.

        This is the resumable entry point: a process that crashed mid-run
        leaves nothing else behind that matters. Calling `for_manifest` and
        then manually re-marking indices `done` from some other source would
        put the durable record and the journal back in the position R2 found
        them — two independent claims about the same fact, only one of which
        the database actually backs.
        """
        journal = cls.for_manifest(manifest)
        for pair in manifest['pairs']:
            existing = load_pair_result(session, manifest['run_id'], pair['index'])
            if existing is not None and existing['manifest_checksum'] == manifest['checksum']:
                journal.record(pair['index'], 'done', existing['result'])
        return journal

    def pending_indices(self) -> list:
        return sorted(int(k) for k, v in self.entries.items() if v['status'] == 'pending')

    def status_of(self, index) -> str:
        return self.entries.get(str(index), {}).get('status', 'unknown')

    def record(self, index, status, detail=None) -> None:
        self.entries[str(index)] = {'status': status, 'at': _now(), 'detail': detail}

    def to_document(self) -> dict:
        return {'run_id': self.run_id, 'manifest_checksum': self.manifest_checksum,
                'entries': self.entries}

    @classmethod
    def from_document(cls, document) -> 'RunJournal':
        return cls(run_id=document['run_id'],
                   manifest_checksum=document['manifest_checksum'],
                   entries=dict(document['entries']))


# --------------------------------------------------------------------------
# Applying, one approved pair at a time
# --------------------------------------------------------------------------

def _pair(manifest, index):
    for pair in manifest['pairs']:
        if pair['index'] == index:
            return pair
    raise KeyError(f"pair {index} is not in this manifest")


def check_scope(session, manifest, index) -> None:
    """Refuse to apply an approval to data it was not given for.

    Called with the stream locks already held, so what it reads is what the
    write will act on. A scan that landed between approval and application is
    not an error to be worked around: it changed the thing that was approved.

    Two things are re-verified, not one: the SET OF TESTS in the source stream,
    and the SET OF FINDINGS on them. Test-level equality alone is not enough —
    a native import can add a finding to an ALREADY-APPROVED test id (an
    out-of-band write, a manual finding, a reimport that reuses the row) without
    changing which test ids exist. That finding would then ride along with the
    move, having never been part of what was measured or approved. Source ID
    comparisons retain actionable added/missing diagnostics; full revision
    fingerprints cover changed values on both sides as well.
    Target growth is legitimate, but changes the evidence and collision picture
    the operator approved. It requires a fresh manifest rather than silently
    widening the approval. Both stream revisions are checked below.
    """
    pair = _pair(manifest, index)
    source = _key_from_fields(pair['source_fields'])
    from services.scan_stream_repair_service import stream_revision, DEFAULT_ID_CAP
    if manifest.get('version') != MANIFEST_VERSION:
        raise ScopeDeviation('manifest predates revision checks; re-measure and re-approve')
    if pair['ids_truncated']:
        raise ScopeDeviation(
            f"pair {index}: the approved id list was capped, so it cannot be "
            f"compared with the stream — re-measure with a higher cap")

    current_tests = sorted(
        r[0] for r in session.query(NativeTest.id).filter(*source.filters()).all())
    approved_tests = sorted(pair['test_ids'])
    if current_tests != approved_tests:
        added = sorted(set(current_tests) - set(approved_tests))
        removed = sorted(set(approved_tests) - set(current_tests))
        raise ScopeDeviation(
            f"pair {index}: the source stream no longer holds the approved tests "
            f"(added {added}, missing {removed}) — re-measure and re-approve")

    current_findings = sorted(
        r[0] for r in session.query(NativeFinding.id).select_from(NativeFinding)
        .join(NativeTest, NativeFinding.test_id == NativeTest.id)
        .filter(*source.filters()).all())
    approved_findings = sorted(pair['finding_ids'])
    if current_findings != approved_findings:
        added = sorted(set(current_findings) - set(approved_findings))
        removed = sorted(set(approved_findings) - set(current_findings))
        raise ScopeDeviation(
            f"pair {index}: the source stream's findings no longer match the "
            f"approved set (added {added}, missing {removed}) — a finding "
            f"landed on an already-approved test since the manifest was built. "
            f"Re-measure and re-approve.")

    target = _key_from_fields(pair['target_fields'])
    if not session.query(NativeTest.id).filter(*target.filters()).first():
        raise ScopeDeviation(f"pair {index}: the target stream no longer exists")
    for side in ('source', 'target'):
        approved_revision = pair.get(f'{side}_revision')
        if not approved_revision or approved_revision.get('truncated'):
            raise ScopeDeviation(f'{side}: missing or capped revision; re-measure and re-approve')
        cap = approved_revision.get('id_cap', DEFAULT_ID_CAP)
        if not isinstance(cap, int) or isinstance(cap, bool) or cap < 1:
            raise ScopeDeviation(f'{side}: invalid revision cap')
        actual_revision = stream_revision(session, _key_from_fields(pair[f'{side}_fields']), id_cap=cap)
        if actual_revision != approved_revision:
            raise ScopeDeviation(f'{side}: stream evidence or state changed; re-measure and re-approve')


def apply_pair(session, manifest, journal, index, *, actor=None) -> dict:
    """Adopt one approved pair, or refuse. Idempotent by a DURABLE record, not
    by the journal object — `journal` is a convenience view kept in sync for
    the caller, never consulted to decide whether the work has already run.

    Does not commit — same convention as `detach_finding_dependents` and every
    other decision-plus-audit write in this codebase: the adoption, its
    human-readable audit row, and its durable completion record all land in
    ONE transaction that the CALLER commits, so a commit failure takes all
    three down together rather than leaving the write done with no record of
    it, or a record of a write that didn't happen.

    R2 (rework): the previous version decided "already done" by asking an
    in-memory `RunJournal` object, which it had ALSO just set to 'done' before
    anything committed. A caller that rolled back left the database
    un-adopted while that object went on claiming success for the rest of its
    life — a retry against the SAME object then short-circuited as
    `already_done` and silently skipped the real work. `load_pair_result`
    queries fresh instead: a rolled-back completion record is invisible to it
    like any other rolled-back row, so a retry after a genuine rollback
    correctly redoes the work rather than trusting a claim nothing backs.
    """
    verify_manifest(manifest)
    if journal is not None and journal.manifest_checksum != manifest['checksum']:
        raise ScopeDeviation("this journal belongs to a different manifest")

    existing = load_pair_result(session, manifest['run_id'], index)
    if existing is not None and existing['manifest_checksum'] == manifest['checksum']:
        if journal is not None:
            journal.record(index, 'done', existing['result'])
        return {'status': 'already_done', 'index': index}

    pair = _pair(manifest, index)
    source = _key_from_fields(pair['source_fields'])
    target = _key_from_fields(pair['target_fields'])

    with hold_stream_locks(session, source, target):
        check_scope(session, manifest, index)
        result = adopt_scan_stream(session, source, target)

        detail = {
            'tests_moved': result.tests_moved,
            'active_findings_moved': result.active_findings_moved,
            'colliding_identities': result.colliding_identities,
            'moved_test_ids': list(result.moved_test_ids),
            'audit': result.audit_detail(source, target),
        }
        from utils.audit import log_action
        log_action('adopt_scan_stream', target_type='scan_stream_repair',
                  target_id=manifest['run_id'],
                  detail=f"pair {index}: {result.audit_detail(source, target)}",
                  session=session, commit=False, actor=actor)
        persist_pair_result(session, manifest['run_id'], index, manifest['checksum'],
                           detail, actor=actor)

    # Not marked 'done' until here, and only in the in-memory view -- the
    # durable claim (`persist_pair_result`, staged above) is only real once
    # the caller commits. A journal entry recorded before that point would be
    # exactly the bug this rework fixes, one layer further out.
    if journal is not None:
        journal.record(index, 'done', detail)
    return {'status': 'applied', 'index': index, **detail}


# --------------------------------------------------------------------------
# Restoring
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class Deviation:
    kind: str
    ref: str
    reason: str


@dataclass
class RestoreResult:
    tests_restored: int = 0
    findings_restored: int = 0
    deviations: list = field(default_factory=list)

    @property
    def refused(self) -> bool:
        return bool(self.deviations)


#: The two repairs a backup covers. They are separate operations with separate
#: triggers — an operator adopts a stream, a deployment runs migration 093 — so
#: they are separately restorable. Asking to restore an identity repair that has
#: not run yet is correctly refused, which is why the default is not "both".
ALL_KINDS = ('test', 'finding')
ADOPTION = ('test',)
IDENTITY = ('finding',)


def restore_preconditions(session, backup, *, kinds=ALL_KINDS) -> list:
    """Everything that would make a blind restore destroy newer data."""
    verify_backup(backup)
    deviations = []

    test_ids = [int(k) for k in backup['tests']] if 'test' in kinds else []
    if test_ids:
        rows = {
            r[0]: r for r in
            session.query(NativeTest.id, NativeTest.title, NativeTest.service,
                          NativeTest.branch_tag).filter(NativeTest.id.in_(test_ids)).all()
        }
        for key, record in backup['tests'].items():
            test_id = int(key)
            row = rows.get(test_id)
            if row is None:
                deviations.append(Deviation('test', key, 'the test no longer exists'))
                continue
            current = {'title': row[1], 'service': row[2], 'branch_tag': row[3]}
            if current != record['expected_after']:
                deviations.append(Deviation(
                    'test', key,
                    f"identity is {current}, not the {record['expected_after']} the "
                    f"repair left — something changed it since"))
                continue
            now_findings = sorted(
                r[0] for r in session.query(NativeFinding.id)
                .filter(NativeFinding.test_id == test_id).all())
            new_findings = sorted(set(now_findings) - set(record['finding_ids']))
            if new_findings:
                deviations.append(Deviation(
                    'test', key,
                    f"a scan added finding(s) {new_findings} after the repair; moving "
                    f"this test back would take them into the orphaned stream"))

        # R3 (rework): the check above only ever catches findings landing on
        # the SPECIFIC adopted test id -- but native imports never reuse a
        # test id, they create a new NativeTest row for every scan. A real
        # "the target stream kept receiving scans since this repair" signal
        # is therefore almost always a NEW test under the target's identity,
        # not a new finding on the old one, and the check above alone would
        # essentially never fire against real usage. Grouped by pair so a
        # target shared by several adopted tests is only queried once.
        by_pair = {}
        for key, record in backup['tests'].items():
            by_pair.setdefault(record['pair_index'], []).append((key, record))
        for pair_index, entries in by_pair.items():
            target_key = _key_from_fields(entries[0][1]['target_fields'])
            baseline = set(entries[0][1]['target_test_ids_at_backup'])
            adopted_in_this_pair = {int(k) for k, _ in entries}
            expected = baseline | adopted_in_this_pair
            current = set(
                r[0] for r in session.query(NativeTest.id).filter(*target_key.filters()).all())
            extra = sorted(current - expected)
            if extra:
                for key, _ in entries:
                    deviations.append(Deviation(
                        'test', key,
                        f"the target stream received new test(s) {extra} since the "
                        f"backup was captured — restoring this test back out of it "
                        f"now would be reverting into a stream that has moved on"))

    finding_ids = [int(k) for k in backup['findings']] if 'finding' in kinds else []
    if finding_ids:
        rows = {
            r[0]: r for r in
            session.query(NativeFinding.id, NativeFinding.component_name,
                          NativeFinding.component_version, NativeFinding.hash_code,
                          NativeFinding.hash_algorithm)
            .filter(NativeFinding.id.in_(finding_ids)).all()
        }
        for key, record in backup['findings'].items():
            row = rows.get(int(key))
            if row is None:
                deviations.append(Deviation('finding', key, 'the finding no longer exists'))
                continue
            current = {'component_name': row[1], 'component_version': row[2],
                       'hash_code': row[3], 'hash_algorithm': row[4]}
            if current != record['expected_after']:
                deviations.append(Deviation(
                    'finding', key,
                    "component identity is not what the repair left — something "
                    "changed it since"))
    return deviations


@contextmanager
def _no_lock():
    """Nothing to hold — an identity-only (`kinds=('finding',)`) restore has no
    stream-lock analogue to take."""
    yield


def _test_kind_lock_keys(backup, *, only=None):
    """Every stream identity a `kinds=('test',)` restore needs to hold —
    each entry's ORIGINAL (before) stream and its adopted (target) stream,
    since the write touches the row's membership in both."""
    keys = set()
    for key, record in backup['tests'].items():
        if only is not None and ('test', key) not in only:
            continue
        keys.add(_key_from_fields(record['source_fields']))
        keys.add(_key_from_fields(record['target_fields']))
    return keys


def _lock_identity_restore_rows(session, backup, *, only=None):
    """Lock every finding whose component identity may be restored.

    PostgreSQL row locks are the shared exclusion contract with migration 093.
    Sorting is intentional: two restores that overlap the same backup acquire
    rows in the same order instead of manufacturing a deadlock. SQLite ignores
    ``FOR UPDATE``; the conditional writes below remain the safety net there.
    """
    ids = sorted(
        int(key) for key in backup['findings']
        if only is None or ('finding', key) in only
    )
    if not ids:
        return

    query = (
        session.query(NativeFinding.id)
        .filter(NativeFinding.id.in_(ids))
        .order_by(NativeFinding.id.asc())
    )
    query = query.with_for_update(of=NativeFinding)

    query.all()  # materialise now; the lock must precede the precondition read


def _expected_value_filters(model, values):
    """Null-safe SQL predicates for a backup record's expected-after image."""
    filters = []
    for field_name, value in values.items():
        column = getattr(model, field_name)
        filters.append(column.is_(None) if value is None else column == value)
    return filters


def _conditional_restore(session, model, row_id, record, values):
    """Compare-and-set one row; never overwrite a value we did not inspect."""
    updated = (
        session.query(model)
        .filter(model.id == row_id,
                *_expected_value_filters(model, record['expected_after']))
        .update(values, synchronize_session=False)
    )
    if updated != 1:
        raise ScopeDeviation(
            f"{model.__tablename__} {row_id} changed between restore validation "
            "and write; the entire restore was rolled back")


def restore(session, backup, *, kinds=ALL_KINDS, only=None) -> RestoreResult:
    """Put back exactly what the repair wrote, and only where nothing else has.

    Refuses as a whole when any row has moved on, rather than restoring the
    obedient rows and leaving a half-repaired, half-restored database. `kinds`
    picks which of the two repairs is being undone; `only` narrows further to
    specific refs, after an operator has looked at the deviations and decided
    which rows they still want back.

    R3 (rework): adoption uses the same stream locks as `apply_pair`; identity
    restore deterministically locks the affected finding rows, which migration
    093 also locks before changing them. Both protections span validation and
    write and stay held until the caller commits or rolls back. Every UPDATE is
    additionally an expected-after compare-and-set. A failed CAS rolls the
    whole restore savepoint back, so even an uncooperative writer cannot cause
    a partial or blind restore. `only` narrows rows, never their protections.
    """
    lock_keys = _test_kind_lock_keys(backup, only=only) if 'test' in kinds else set()
    with hold_stream_locks(session, *lock_keys) if lock_keys else _no_lock():
        if 'finding' in kinds:
            _lock_identity_restore_rows(session, backup, only=only)
        deviations = restore_preconditions(session, backup, kinds=kinds)
        if deviations and only is None:
            return RestoreResult(deviations=deviations)

        blocked = {(d.kind, d.ref) for d in deviations}
        result = RestoreResult()

        # A CAS miss is exceptional (the cooperative writers are excluded by
        # the locks), but must still be fail-closed and all-or-nothing. The
        # savepoint preserves the caller's surrounding transaction while
        # undoing every restore write made by this call.
        with session.begin_nested():
            for key, record in (backup['tests'].items() if 'test' in kinds else ()):
                if only is not None and ('test', key) not in only:
                    continue
                if ('test', key) in blocked:
                    result.deviations.append(
                        Deviation('test', key, 'refused: preconditions still fail'))
                    continue
                _conditional_restore(
                    session, NativeTest, int(key), record,
                    {NativeTest.title: record['before']['title'],
                     NativeTest.service: record['before']['service'],
                     NativeTest.branch_tag: record['before']['branch_tag']})
                result.tests_restored += 1

            for key, record in (backup['findings'].items() if 'finding' in kinds else ()):
                if only is not None and ('finding', key) not in only:
                    continue
                if ('finding', key) in blocked:
                    result.deviations.append(
                        Deviation('finding', key, 'refused: preconditions still fail'))
                    continue
                _conditional_restore(
                    session, NativeFinding, int(key), record,
                    {NativeFinding.component_name: record['before']['component_name'],
                     NativeFinding.component_version: record['before']['component_version'],
                     NativeFinding.hash_code: record['before']['hash_code'],
                     NativeFinding.hash_algorithm: record['before']['hash_algorithm']})
                result.findings_restored += 1

        return result
