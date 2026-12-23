"""What a repair would touch, counted before anything is touched.

Stream 01 built the detection and the adoption; stream 02 built the component
identity repair. This module answers the question that has to be answered
BEFORE either is pointed at production data: exactly how much is affected, in
which projects, and in which units.

It writes nothing, and says so in a way that can fail: every measurement runs
on its own connection, in a PostgreSQL READ ONLY transaction where the database
supports one, behind a statement guard that raises on any INSERT/UPDATE/DELETE.
The caller's session is never used, so nothing this module does can flush a
pending ORM change the caller happens to be holding.

Four refusals are built into what it reports.

* **It does not claim how many findings will CLOSE.** Adoption closes nothing;
  the next real scan of the target stream decides, against a report that does
  not exist yet.

* **It does not mix units.** A finding is not an identity. The number of source
  findings, the number of distinct identities among them, the number of source
  findings that already have a twin in the target stream, and the number of
  identities the two streams share are four different quantities, and
  subtracting one from another produces a number that describes nothing. They
  are measured and reported separately. Rows with no `hash_code` have no
  identity to compare and are counted as `unknown` rather than assumed distinct.

* **It measures migration 093's real scope, not a convenient subset.** 093
  filters on scan tool and empty `component_version` — it does not filter on
  `active`. A count restricted to active rows understates what a deployment
  would write. The repairable set here is produced by the migration's own
  accept/skip rule, run over the migration's own filter.

* **It does not present overlapping flag classes as if they added up.** A
  finding can be inactive and risk-accepted and mitigated at once. Only
  active/inactive partitions a set; the rest are views of it.
"""
import hashlib
import json
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone

from sqlalchemy import case, event, func, or_, text
from sqlalchemy.orm import Session

from models.native import (NativeEnvironment, NativeFinding, NativeProduct,
                           NativeProject, NativeScanTool, NativeTest)
from services.dedup_service import DedupService
from services.parsers.base import split_archive_name
from services.scan_stream_service import (DEFAULT_STALE_DAYS, StreamKey,
                                          find_orphan_streams)

#: The scan type migration 093 and the Dependency-Check parser share.
IDENTITY_SCAN_TYPE = 'Dependency Check Scan'

#: Safety bound on how many finding ids one report will enumerate per stream.
#: Counts are always exact; only the id lists are capped, and a capped list
#: says so rather than looking complete.
DEFAULT_ID_CAP = 5000

_WRITE_VERBS = ('INSERT', 'UPDATE', 'DELETE', 'MERGE', 'TRUNCATE',
                'CREATE', 'DROP', 'ALTER')


class DryRunWriteAttempt(RuntimeError):
    """A measurement tried to write. It is a bug, not a recoverable condition."""


@contextmanager
def read_only_session(source_session):
    """A session for measurement that cannot write.

    Three independent guarantees, because each alone has a hole:

    * it is a **different session on a different connection**, so the caller's
      pending ORM changes cannot be flushed by anything measured here — the
      autoflush that would otherwise fire on the first query never sees them;
    * on PostgreSQL the connection runs in a READ ONLY transaction, so the
      database itself refuses a write;
    * a statement guard raises on any write verb, which is the only protection
      SQLite has and which names the offending statement instead of leaving a
      silent success.
    """
    bind = source_session.get_bind()
    connection = bind.connect()
    connection = connection.execution_options(postgresql_readonly=True)

    attempted = []

    def guard(conn, cursor, statement, parameters, context, executemany):
        verb = statement.strip().split(None, 1)[0].upper() if statement.strip() else ''
        if verb in _WRITE_VERBS:
            attempted.append(statement)
            raise DryRunWriteAttempt(f"a dry run must not write: {statement[:160]}")

    event.listen(connection, 'before_cursor_execute', guard)
    session = Session(bind=connection, autoflush=False, expire_on_commit=False)
    try:
        yield session
    finally:
        session.close()
        event.remove(connection, 'before_cursor_execute', guard)
        connection.close()


# --------------------------------------------------------------------------
# Units
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class StateBreakdown:
    """How a set of findings sits across the lifecycle flags.

    `active` and `inactive` partition the set. Everything else OVERLAPS: a row
    can be inactive, risk-accepted and mitigated at the same time. `overlapping`
    exists so a caller reads them as views rather than as classes, and there is
    deliberately no method that sums them.
    """
    total: int = 0
    active: int = 0
    risk_accepted: int = 0
    false_positive: int = 0
    out_of_scope: int = 0
    mitigated: int = 0
    duplicate: int = 0

    @property
    def inactive(self) -> int:
        return self.total - self.active

    @property
    def partition(self) -> dict:
        """The only two numbers that add up to `total`."""
        return {'active': self.active, 'inactive': self.inactive}

    @property
    def overlapping(self) -> dict:
        """Non-exclusive views. Summing these is meaningless."""
        return {
            'risk_accepted': self.risk_accepted,
            'false_positive': self.false_positive,
            'out_of_scope': self.out_of_scope,
            'mitigated': self.mitigated,
            'duplicate': self.duplicate,
        }


@dataclass(frozen=True)
class IdentityOverlap:
    """How one stream's active findings relate to another's, by identity.

    `with_twin + without_twin + unknown == source_active_findings`. That is a
    real partition of source rows, which is why it replaced the old
    `active_findings - colliding_identities`: the subtrahend counted distinct
    identities and the minuend counted rows, so the difference counted nothing.
    """
    source_active_findings: int = 0
    source_identities: int = 0
    target_identities: int = 0
    shared_identities: int = 0
    with_twin: int = 0
    without_twin: int = 0
    #: Active source rows with no `hash_code`. They have no identity to compare,
    #: so they are neither matched nor assumed distinct.
    unknown: int = 0
    #: True when either side's row pull hit `id_cap` — every count above is then
    #: a partial view, not an exact one, and must be presented as such. Showing
    #: the id-list cap without also flagging the counts it fed would satisfy the
    #: letter of "report truncation" while missing the actual risk: a partial
    #: pull can under-count `with_twin` (the twin was past the cap) or
    #: over-count `without_twin` for the same reason.
    truncated: bool = False


@dataclass
class StreamSide:
    """One end of a source -> target pair, with the evidence to judge it."""
    key: StreamKey
    label: str
    fields: dict
    test_count: int = 0
    last_seen: datetime | None = None
    findings: StateBreakdown = field(default_factory=StateBreakdown)
    recent_tests: list = field(default_factory=list)
    revision: dict = field(default_factory=dict)


@dataclass
class OrphanStreamPlan:
    product_name: str | None
    project_id: int | None
    project_name: str | None
    environment_id: int | None
    environment_name: str | None
    scan_tool_name: str | None
    source: StreamSide
    target: StreamSide
    days_behind: int
    #: Overlap as the data stands today.
    overlap: IdentityOverlap
    #: Overlap as it would stand after migration 093 rewrote the identity of
    #: every row it repairs. Different from `overlap` exactly when the identity
    #: defect and the stream fork touch the same rows.
    projected_overlap: IdentityOverlap
    test_ids: list = field(default_factory=list)
    finding_ids: list = field(default_factory=list)
    #: Findings in this stream that migration 093 would also rewrite — the
    #: intersection of the two defects, shown on its own.
    identity_defect_finding_ids: list = field(default_factory=list)
    ids_truncated: bool = False
    #: True when the identity-overlap computation itself (source or target row
    #: pull, `id_cap`-bounded) was truncated — distinct from `ids_truncated`,
    #: which is about the manifest's enumerated test/finding id lists.
    overlap_truncated: bool = False


@dataclass
class IdentityRepairPlan:
    project_id: int | None
    project_name: str | None
    environment_id: int | None
    environment_name: str | None
    repairable: StateBreakdown
    unresolved: StateBreakdown
    repairable_ids: list = field(default_factory=list)
    ids_truncated: bool = False

    @property
    def total(self) -> int:
        return self.repairable.total + self.unresolved.total


@dataclass
class RepairDryRun:
    measured_at: datetime
    stale_days: int
    orphan_streams: list = field(default_factory=list)
    identity_repairs: list = field(default_factory=list)
    truncated: bool = False
    #: Distinct finding ids migration 093 would rewrite, across everything.
    identity_repairable_total: int = 0
    identity_unresolved_total: int = 0
    identity_repairable_state: StateBreakdown = field(default_factory=StateBreakdown)

    @property
    def total_source_findings(self) -> int:
        """Every finding adoption would move — adoption moves tests, and a test
        carries its inactive, risk-accepted and false-positive rows too."""
        return sum(p.source.findings.total for p in self.orphan_streams)

    @property
    def total_source_active_findings(self) -> int:
        return sum(p.source.findings.active for p in self.orphan_streams)

    @property
    def total_with_twin(self) -> int:
        return sum(p.overlap.with_twin for p in self.orphan_streams)

    @property
    def total_without_twin(self) -> int:
        return sum(p.overlap.without_twin for p in self.orphan_streams)

    @property
    def total_unknown_identity(self) -> int:
        return sum(p.overlap.unknown for p in self.orphan_streams)

    @property
    def total_projected_with_twin(self) -> int:
        return sum(p.projected_overlap.with_twin for p in self.orphan_streams)


# --------------------------------------------------------------------------
# Migration 093's own rule, not an approximation of it
# --------------------------------------------------------------------------

def identity_scope_filters():
    """Exactly the rows migration 093 selects.

    Note what is NOT here: `active`. The migration repairs inactive rows too,
    and a forecast that filtered them out would understate what a deployment
    writes. See `_migrate_093_backfill_archive_named_components`.
    """
    return (
        NativeScanTool.name == IDENTITY_SCAN_TYPE,
        or_(NativeFinding.component_version.is_(None),
            NativeFinding.component_version == ''),
    )


def repairable_split(component_name):
    """The migration's accept/skip decision, reproduced exactly.

    093 skips a row when the split yields no version OR leaves the name
    unchanged. Reproducing only the first half would promise repairs the
    migration never performs.
    """
    original = component_name or ''
    name, version = split_archive_name(original)
    if not version or name == original:
        return None
    return name, version


class _Projected:
    """The fields the Dependency-Check identity is computed from.

    A plain object, deliberately: computing the post-repair hash by assigning
    to a persistent `NativeFinding` would put a pending change on the session,
    and the first query after it would try to flush that change to the database.
    A dry run cannot afford to be one autoflush away from a write.
    """
    __slots__ = ('component_name', 'component_version', 'cve', 'unique_id_from_tool')

    def __init__(self, component_name, component_version, cve, unique_id_from_tool=None):
        self.component_name = component_name
        self.component_version = component_version
        self.cve = cve
        # A row with no CVE is identified by its advisory name, read from the
        # uid suffix (BUG-06, `DedupService.dependency_check_advisory`).
        self.unique_id_from_tool = unique_id_from_tool


def projected_hash(dedup, component_name, component_version, cve, unique_id_from_tool=None) -> str:
    return dedup.compute_hash(
        _Projected(component_name, component_version, cve, unique_id_from_tool), IDENTITY_SCAN_TYPE)


# --------------------------------------------------------------------------
# Measurement
# --------------------------------------------------------------------------

_STATE_COLUMNS = (
    func.count(NativeFinding.id),
    func.sum(case((NativeFinding.active.is_(True), 1), else_=0)),
    func.sum(case((NativeFinding.risk_accepted.is_(True), 1), else_=0)),
    func.sum(case((NativeFinding.false_p.is_(True), 1), else_=0)),
    func.sum(case((NativeFinding.out_of_scope.is_(True), 1), else_=0)),
    func.sum(case((NativeFinding.mitigated.isnot(None), 1), else_=0)),
    func.sum(case((NativeFinding.duplicate.is_(True), 1), else_=0)),
)


def _breakdown_from_row(row) -> StateBreakdown:
    total, active, ra, fp, oos, mitigated, duplicate = row
    return StateBreakdown(
        total=total or 0, active=int(active or 0), risk_accepted=int(ra or 0),
        false_positive=int(fp or 0), out_of_scope=int(oos or 0),
        mitigated=int(mitigated or 0), duplicate=int(duplicate or 0),
    )


def _stream_breakdown(session, key: StreamKey) -> StateBreakdown:
    row = (
        session.query(*_STATE_COLUMNS)
        .select_from(NativeFinding)
        .join(NativeTest, NativeFinding.test_id == NativeTest.id)
        .filter(*key.filters())
        .one()
    )
    return _breakdown_from_row(row)


def _stream_tests(session, key: StreamKey, *, id_cap=DEFAULT_ID_CAP):
    """Test ids in a stream, plus the most recent few as equivalence evidence."""
    rows = (
        session.query(NativeTest.id, NativeTest.scan_date, NativeTest.created,
                      NativeTest.build_id, NativeTest.commit_hash)
        .filter(*key.filters())
        .order_by(NativeTest.id.asc())
        .limit(id_cap + 1)
        .all()
    )
    truncated = len(rows) > id_cap
    rows = rows[:id_cap]
    recent = sorted(rows, key=lambda r: (r.created or datetime.min), reverse=True)[:3]
    evidence = [
        {'test_id': r.id,
         'scan_date': r.scan_date.isoformat() if r.scan_date else None,
         'created': r.created.isoformat() if r.created else None,
         'build_id': r.build_id, 'commit_hash': r.commit_hash}
        for r in recent
    ]
    return [r.id for r in rows], evidence, truncated


def _stream_findings(session, key: StreamKey, *, id_cap=DEFAULT_ID_CAP):
    rows = (
        session.query(NativeFinding.id)
        .select_from(NativeFinding)
        .join(NativeTest, NativeFinding.test_id == NativeTest.id)
        .filter(*key.filters())
        .order_by(NativeFinding.id.asc())
        .limit(id_cap + 1)
        .all()
    )
    truncated = len(rows) > id_cap
    return [r.id for r in rows[:id_cap]], truncated


def _identity_rows(session, key: StreamKey, *, id_cap=DEFAULT_ID_CAP):
    """The active findings of one stream, with everything identity depends on.

    Bounded like every other row pull in this module (`_stream_tests`,
    `_stream_findings`, `identity_repair_plan`) — nothing here is exempt from
    `id_cap` just because it feeds a comparison rather than a listing. Returns
    `(rows, truncated)`; a caller that ignores `truncated` and presents the
    resulting counts as exact is the actual defect this bound exists to
    prevent, not the unbounded query on its own.
    """
    rows = (
        session.query(
            NativeFinding.id, NativeFinding.hash_code, NativeFinding.component_name,
            NativeFinding.component_version, NativeFinding.cve, NativeScanTool.name,
            NativeFinding.unique_id_from_tool,
        )
        .select_from(NativeFinding)
        .join(NativeTest, NativeFinding.test_id == NativeTest.id)
        .outerjoin(NativeScanTool, NativeTest.scan_tool_id == NativeScanTool.id)
        .filter(*key.filters(), NativeFinding.active.is_(True))
        .order_by(NativeFinding.id.asc())
        .limit(id_cap + 1)
        .all()
    )
    truncated = len(rows) > id_cap
    return rows[:id_cap], truncated


def _identities(rows, dedup, *, projected: bool):
    """(identity set, rows with a known identity, rows without one).

    With `projected`, a row migration 093 would repair contributes the identity
    it would carry AFTERWARDS. A row it would not touch keeps the one it has —
    including `None`, which stays unknown rather than being invented.
    """
    identities, known, unknown = set(), [], 0
    for finding_id, hash_code, name, version, cve, tool_name, uid in rows:
        value = hash_code
        if projected and tool_name == IDENTITY_SCAN_TYPE and not (version or ''):
            split = repairable_split(name)
            if split:
                value = projected_hash(dedup, split[0], split[1], cve, uid)
        if value is None:
            unknown += 1
            continue
        identities.add(value)
        known.append((finding_id, value))
    return identities, known, unknown


def _overlap(source_rows, target_rows, dedup, *, projected: bool,
             source_truncated: bool = False, target_truncated: bool = False) -> IdentityOverlap:
    source_ids, source_known, source_unknown = _identities(source_rows, dedup, projected=projected)
    target_ids, _, _ = _identities(target_rows, dedup, projected=projected)
    with_twin = sum(1 for _, value in source_known if value in target_ids)
    return IdentityOverlap(
        source_active_findings=len(source_rows),
        source_identities=len(source_ids),
        target_identities=len(target_ids),
        shared_identities=len(source_ids & target_ids),
        with_twin=with_twin,
        without_twin=len(source_known) - with_twin,
        unknown=source_unknown,
        # Truncation on EITHER side makes every count above partial: a
        # truncated source drops rows out of the partition entirely; a
        # truncated target can hide a real twin and inflate `without_twin`.
        truncated=source_truncated or target_truncated,
    )


def stream_revision(session, key: StreamKey, *, id_cap=DEFAULT_ID_CAP) -> dict:
    """Bounded, deterministic fingerprint of the exact tests and findings approved.

    Include stored evidence and lifecycle fields, not only IDs: an existing row
    can change identity or human disposition without changing stream membership.
    No raw finding content is persisted in the manifest. A capped snapshot must
    never authorize a write. Same reader for measurement and application.
    """
    digest = hashlib.sha256()
    counts = {}
    truncated = False
    for model in (NativeTest, NativeFinding):
        query = session.query(*model.__table__.columns).select_from(model)
        if model is NativeFinding:
            query = query.join(NativeTest, NativeFinding.test_id == NativeTest.id)
        query = query.filter(*key.filters()).order_by(model.id).limit(id_cap + 1)
        count = 0
        digest.update(model.__tablename__.encode())
        for row in query.yield_per(100):
            count += 1
            if count > id_cap:
                truncated = True
                break
            payload = json.dumps(list(row), sort_keys=True, separators=(',', ':'),
                                 ensure_ascii=False, default=str).encode()
            digest.update(len(payload).to_bytes(8, 'big'))
            digest.update(payload)
        counts[model.__tablename__] = count
    return {'version': 1, 'checksum': digest.hexdigest(), 'counts': counts,
            'id_cap': id_cap, 'truncated': truncated}


def _side(session, key: StreamKey, stat, *, id_cap) -> tuple[StreamSide, list, bool]:
    test_ids, evidence, tests_truncated = _stream_tests(session, key, id_cap=id_cap)
    side = StreamSide(
        key=key,
        label=key.label,
        # NULL and '' are different streams. The label renders them identically,
        # so the manifest carries the values themselves.
        fields={'environment_id': key.environment_id, 'scan_tool_id': key.scan_tool_id,
                'test_title': key.test_title, 'service': key.service,
                'branch_tag': key.branch_tag},
        test_count=stat.test_count if stat else len(test_ids),
        last_seen=stat.last_seen if stat else None,
        findings=_stream_breakdown(session, key),
        recent_tests=evidence,
        revision=stream_revision(session, key, id_cap=id_cap),
    )
    return side, test_ids, tests_truncated


def _environment_owner(session, environment_ids):
    rows = (
        session.query(NativeEnvironment.id, NativeEnvironment.name,
                      NativeProject.id, NativeProject.name, NativeProduct.name)
        .outerjoin(NativeProject, NativeEnvironment.product_id == NativeProject.id)
        .outerjoin(NativeProduct, NativeProject.prod_type_id == NativeProduct.id)
        .filter(NativeEnvironment.id.in_(environment_ids))
        .all()
    )
    return {r[0]: (r[1], r[2], r[3], r[4]) for r in rows}


def orphan_stream_plan(session, *, stale_days=DEFAULT_STALE_DAYS, now=None,
                       limit=500, id_cap=DEFAULT_ID_CAP):
    """Per-stream breakdown of what adoption would move, in separated units."""
    orphans = find_orphan_streams(session, stale_days=stale_days, now=now, limit=limit)
    if not orphans:
        return [], False

    dedup = DedupService(session)
    env_ids = {o.stream.key.environment_id for o in orphans}
    owners = _environment_owner(session, env_ids)
    tool_ids = {o.stream.key.scan_tool_id for o in orphans if o.stream.key.scan_tool_id}
    tools = {
        t.id: t.name for t in
        session.query(NativeScanTool).filter(NativeScanTool.id.in_(tool_ids)).all()
    } if tool_ids else {}

    plans = []
    for orphan in orphans:
        env_name, project_id, project_name, product_name = owners.get(
            orphan.stream.key.environment_id, (None, None, None, None))

        source, test_ids, tests_truncated = _side(
            session, orphan.stream.key, orphan.stream, id_cap=id_cap)
        target, _, _ = _side(session, orphan.successor.key, orphan.successor, id_cap=id_cap)

        finding_ids, findings_truncated = _stream_findings(
            session, orphan.stream.key, id_cap=id_cap)

        source_rows, source_rows_truncated = _identity_rows(session, orphan.stream.key, id_cap=id_cap)
        target_rows, target_rows_truncated = _identity_rows(session, orphan.successor.key, id_cap=id_cap)

        defect_ids = sorted(
            finding_id for finding_id, _, name, version, _, tool_name, _ in source_rows
            if tool_name == IDENTITY_SCAN_TYPE and not (version or '')
            and repairable_split(name)
        )

        plans.append(OrphanStreamPlan(
            product_name=product_name,
            project_id=project_id,
            project_name=project_name,
            environment_id=orphan.stream.key.environment_id,
            environment_name=env_name,
            scan_tool_name=tools.get(orphan.stream.key.scan_tool_id),
            source=source,
            target=target,
            days_behind=orphan.days_behind,
            overlap=_overlap(source_rows, target_rows, dedup, projected=False,
                             source_truncated=source_rows_truncated,
                             target_truncated=target_rows_truncated),
            projected_overlap=_overlap(source_rows, target_rows, dedup, projected=True,
                                       source_truncated=source_rows_truncated,
                                       target_truncated=target_rows_truncated),
            test_ids=test_ids,
            finding_ids=finding_ids,
            identity_defect_finding_ids=defect_ids,
            ids_truncated=tests_truncated or findings_truncated,
            overlap_truncated=source_rows_truncated or target_rows_truncated,
        ))
    return plans, any(o.truncated for o in orphans)


def identity_repair_plan(session, *, batch_size=2000, id_cap=DEFAULT_ID_CAP):
    """Per-environment breakdown of what migration 093 would change.

    Runs the migration's filter and the migration's accept/skip rule, over
    active AND inactive rows, so the forecast describes the repair that would
    actually run rather than a subset of it.
    """
    query = (
        session.query(
            NativeEnvironment.id, NativeFinding.id, NativeFinding.component_name,
            NativeFinding.active, NativeFinding.risk_accepted, NativeFinding.false_p,
            NativeFinding.out_of_scope, NativeFinding.mitigated, NativeFinding.duplicate,
        )
        .select_from(NativeFinding)
        .join(NativeTest, NativeFinding.test_id == NativeTest.id)
        .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)
        .join(NativeScanTool, NativeTest.scan_tool_id == NativeScanTool.id)
        .filter(*identity_scope_filters())
        .order_by(NativeFinding.id.asc())
        .yield_per(batch_size)
    )

    tally = {}
    for (env_id, finding_id, name, active, ra, fp, oos, mitigated, duplicate) in query:
        bucket = tally.setdefault(env_id, {'repairable': [], 'unresolved': [], 'ids': []})
        row = (int(bool(active)), int(bool(ra)), int(bool(fp)), int(bool(oos)),
               int(mitigated is not None), int(bool(duplicate)))
        if repairable_split(name):
            bucket['repairable'].append(row)
            if len(bucket['ids']) <= id_cap:
                bucket['ids'].append(finding_id)
        else:
            bucket['unresolved'].append(row)

    if not tally:
        return []

    def fold(rows) -> StateBreakdown:
        if not rows:
            return StateBreakdown()
        columns = list(zip(*rows))
        return StateBreakdown(
            total=len(rows), active=sum(columns[0]), risk_accepted=sum(columns[1]),
            false_positive=sum(columns[2]), out_of_scope=sum(columns[3]),
            mitigated=sum(columns[4]), duplicate=sum(columns[5]),
        )

    owners = _environment_owner(session, set(tally))
    plans = []
    for env_id, bucket in tally.items():
        env_name, project_id, project_name, _ = owners.get(env_id, (None, None, None, None))
        plans.append(IdentityRepairPlan(
            project_id=project_id, project_name=project_name,
            environment_id=env_id, environment_name=env_name,
            repairable=fold(bucket['repairable']), unresolved=fold(bucket['unresolved']),
            repairable_ids=bucket['ids'][:id_cap],
            ids_truncated=len(bucket['ids']) > id_cap,
        ))
    plans.sort(key=lambda p: -p.total)
    return plans


def repair_dry_run(session, *, stale_days=DEFAULT_STALE_DAYS, now=None,
                   id_cap=DEFAULT_ID_CAP) -> RepairDryRun:
    """The whole picture, measured on a connection that cannot write."""
    with read_only_session(session) as reader:
        orphan_plans, truncated = orphan_stream_plan(
            reader, stale_days=stale_days, now=now, id_cap=id_cap)
        identity_plans = identity_repair_plan(reader, id_cap=id_cap)

    repairable = [p.repairable for p in identity_plans]
    return RepairDryRun(
        measured_at=now or datetime.now(timezone.utc),
        stale_days=stale_days,
        orphan_streams=orphan_plans,
        identity_repairs=identity_plans,
        truncated=truncated,
        identity_repairable_total=sum(b.total for b in repairable),
        identity_unresolved_total=sum(p.unresolved.total for p in identity_plans),
        identity_repairable_state=StateBreakdown(
            total=sum(b.total for b in repairable),
            active=sum(b.active for b in repairable),
            risk_accepted=sum(b.risk_accepted for b in repairable),
            false_positive=sum(b.false_positive for b in repairable),
            out_of_scope=sum(b.out_of_scope for b in repairable),
            mitigated=sum(b.mitigated for b in repairable),
            duplicate=sum(b.duplicate for b in repairable),
        ),
    )


def format_dry_run(report: RepairDryRun) -> str:
    """The report an operator reads before approving anything."""
    lines = [
        f"Scan stream repair — dry run ({report.measured_at:%Y-%m-%d %H:%M %Z}, "
        f"staleness window {report.stale_days}d). Nothing was written.",
        "",
        "UNITS: findings and identities are different things. A stream's finding",
        "count and its identity count are not comparable, and the difference",
        "between them is not a quantity. Lifecycle flags below overlap — only",
        "active/inactive partitions a set.",
        "",
        "ORPHANED STREAMS (stream-01 scope)",
    ]
    if not report.orphan_streams:
        lines.append("  none")
    else:
        for plan in report.orphan_streams:
            lines.append(
                f"  {plan.product_name or '?'} / {plan.project_name or '?'}"
                f" / {plan.environment_name or '?'} (env {plan.environment_id})"
                f" [{plan.scan_tool_name or 'no scan tool'}]")
            lines.append(
                f"    source {plan.source.label!r} -> target {plan.target.label!r}"
                f" ({plan.days_behind}d behind)")
            src = plan.source.findings
            lines.append(
                f"    source findings: {src.total} total "
                f"({src.active} active, {src.inactive} inactive); adoption moves every"
                f" test, so the inactive ones move too")
            lines.append(
                f"      of those — risk accepted {src.risk_accepted}, false positive "
                f"{src.false_positive}, out of scope {src.out_of_scope}, mitigated "
                f"{src.mitigated}, duplicate {src.duplicate} (these overlap)")
            ov = plan.overlap
            lines.append(
                f"    active source rows by identity: {ov.with_twin} already have a twin"
                f" in the target, {ov.without_twin} do not, {ov.unknown} unknown (no hash)")
            lines.append(
                f"    identities: {ov.source_identities} in source, {ov.target_identities}"
                f" in target, {ov.shared_identities} shared")
            pov = plan.projected_overlap
            if (pov.with_twin, pov.shared_identities) != (ov.with_twin, ov.shared_identities):
                lines.append(
                    f"    AFTER migration 093 rewrites identities, the same comparison"
                    f" gives {pov.with_twin} with a twin and {pov.shared_identities}"
                    f" shared identities")
            if plan.identity_defect_finding_ids:
                lines.append(
                    f"    both defects: {len(plan.identity_defect_finding_ids)} of these"
                    f" findings would also be rewritten by migration 093")
            if plan.ids_truncated:
                lines.append("    NOTE: the id list for this stream was capped.")
            if plan.overlap_truncated:
                lines.append(
                    "    WARNING: the identity comparison above is PARTIAL — one side's row"
                    " pull hit its cap. with_twin/without_twin/shared_identities are not exact.")
        lines.append(
            f"  TOTAL: {len(report.orphan_streams)} stream(s); "
            f"{report.total_source_findings} findings would move "
            f"({report.total_source_active_findings} active); of the active ones "
            f"{report.total_with_twin} already have a twin, "
            f"{report.total_without_twin} do not, "
            f"{report.total_unknown_identity} have no identity to compare")
    if report.truncated:
        lines.append("  NOTE: the candidate cap was reached — this is a page, not the whole")
        lines.append("  set, and must not be approved as if it were the full inventory.")

    lines += ["", "COMPONENT IDENTITY (stream-02 scope, migration 093)"]
    if not report.identity_repairs:
        lines.append("  none")
    else:
        for plan in report.identity_repairs:
            rep, unres = plan.repairable, plan.unresolved
            lines.append(
                f"  {plan.project_name or '?'} / {plan.environment_name or '?'}"
                f" (env {plan.environment_id}): {rep.total} repairable "
                f"({rep.active} active, {rep.inactive} inactive), "
                f"{unres.total} left unresolved")
        state = report.identity_repairable_state
        lines.append(
            f"  TOTAL: {report.identity_repairable_total} repairable "
            f"({state.active} active, {state.inactive} inactive), "
            f"{report.identity_unresolved_total} unresolved "
            f"(no PURL and no unambiguous version — deliberately not guessed)")
        lines.append(
            f"  of the repairable — risk accepted {state.risk_accepted}, false positive "
            f"{state.false_positive}, out of scope {state.out_of_scope}, mitigated "
            f"{state.mitigated}, duplicate {state.duplicate} (these overlap)")
        lines.append(
            "  Migration 093 does not filter on `active`; a deployment rewrites the")
        lines.append("  inactive rows above as well.")

    lines += [
        "",
        "WHAT THIS DOES NOT SAY: how many findings will CLOSE. Adoption closes",
        "nothing; the next real scan of each target stream decides, against a",
        "report that does not exist yet. The staleness window selects candidates;",
        "whether two streams are the same scan is an operator's judgement, and the",
        "evidence for each pair is in the manifest, not in this summary.",
    ]
    return "\n".join(lines)


def dry_run_document(report: RepairDryRun) -> dict:
    """The report as data, for the manifest and for checksumming."""
    def side(s: StreamSide) -> dict:
        return {
            'label': s.label, 'fields': s.fields, 'test_count': s.test_count,
            'last_seen': s.last_seen.isoformat() if s.last_seen else None,
            'findings': {'total': s.findings.total, **s.findings.partition,
                         **s.findings.overlapping},
            'recent_tests': s.recent_tests,
            'revision': s.revision,
        }

    def overlap(o: IdentityOverlap) -> dict:
        return {
            'source_active_findings': o.source_active_findings,
            'source_identities': o.source_identities,
            'target_identities': o.target_identities,
            'shared_identities': o.shared_identities,
            'with_twin': o.with_twin, 'without_twin': o.without_twin,
            'unknown': o.unknown, 'truncated': o.truncated,
        }

    return {
        'measured_at': report.measured_at.isoformat(),
        'stale_days': report.stale_days,
        'candidate_list_truncated': report.truncated,
        'orphan_streams': [
            {
                'product_name': p.product_name,
                'project_id': p.project_id, 'project_name': p.project_name,
                'environment_id': p.environment_id, 'environment_name': p.environment_name,
                'scan_tool_name': p.scan_tool_name,
                'days_behind': p.days_behind,
                'source': side(p.source), 'target': side(p.target),
                'overlap': overlap(p.overlap),
                'projected_overlap': overlap(p.projected_overlap),
                'test_ids': p.test_ids, 'finding_ids': p.finding_ids,
                'identity_defect_finding_ids': p.identity_defect_finding_ids,
                'ids_truncated': p.ids_truncated,
                'overlap_truncated': p.overlap_truncated,
            }
            for p in report.orphan_streams
        ],
        'identity_repairs': [
            {
                'project_id': p.project_id, 'project_name': p.project_name,
                'environment_id': p.environment_id, 'environment_name': p.environment_name,
                'repairable': {'total': p.repairable.total, **p.repairable.partition,
                               **p.repairable.overlapping},
                'unresolved': {'total': p.unresolved.total, **p.unresolved.partition,
                               **p.unresolved.overlapping},
                'repairable_ids': p.repairable_ids,
                'ids_truncated': p.ids_truncated,
            }
            for p in report.identity_repairs
        ],
    }


def document_checksum(document) -> str:
    """A stable fingerprint, so an approved document and an applied document can
    be shown to be the same one."""
    return hashlib.sha256(
        json.dumps(document, sort_keys=True, ensure_ascii=False,
                   separators=(',', ':')).encode('utf-8')
    ).hexdigest()
