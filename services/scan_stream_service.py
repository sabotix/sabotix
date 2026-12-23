"""Scan stream identity: which reimport lifecycle a finding belongs to.

A reimport's lifecycle — close-old, reactivation, late-arrival ordering — is
scoped to one logical scan stream, identified by (environment, scan tool, test
title, service). Branch is provenance, not a lifecycle boundary. A Trivy Code report
must not close a Trivy Container report's findings just because both were
produced by the same parser.

Those four fields are load-bearing. Change any of them and a NEW
stream is born, and every active finding left in the old one becomes
unreachable: close-old only ever evaluates findings inside the stream being
imported, so no future scan — of any version, on any day — will close them.
They stay active forever, describing a state of the world nobody is checking
any more.

Nothing inside the import path can notice this. From within one import, a
predecessor stream that has been abandoned and a predecessor that never existed
look exactly the same: both are simply "not my stream". The signal only exists
from the outside, by comparing sibling streams under the same environment and
scan tool. That comparison is what this module is.

The stream predicate itself is NOT redefined here — it is imported from
`DedupService.scan_stream_filters`, the same function close-old uses. If
detection and close-old disagreed about what a stream is, this module would
report on streams the importer does not actually have, which is worse than not
reporting at all.
"""
import base64
import fcntl
import hashlib
import json
import logging
import os
import tempfile
import threading
import zlib
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from flask_babel import force_locale, gettext
from sqlalchemy import and_ as sa_and, false as sa_false, func, or_, text, select, union_all, literal

from models.native import NativeFinding, NativeTest
from services.dedup_service import DedupService
from services.setting_registry import default_of as _registry_default
from utils.errors import AdminInputError, N_

logger = logging.getLogger(__name__)

# How far a stream must fall behind its liveliest sibling before it is called
# orphaned, and how recently that sibling must have been imported for the
# family to count as alive at all.
DEFAULT_STALE_DAYS = 30

# Every orphan-stream closure's lifecycle reason starts with this. The metrics
# flow (services/metrics_flow_service.py) keys on it to keep a retired stream's
# closures out of "Technical fix": the finding was not fixed, its stream stopped
# being imported. Change it here only, never in the f-string below.
ORPHAN_CLOSE_REASON_PREFIX = 'Scan stream retired'

# A safety bound on how many orphan streams one call will describe. Detection
# runs two grouped aggregates regardless; this only caps the returned list.
DEFAULT_LIMIT = 200

# What a stream without a title is called. The label is data -- API responses, audit detail, logs, repair
# manifests and the queue-digest fingerprint carry it -- so it is English and never depends on anyone's language.
# Pages and e-mails show it through display_stream_label (the `stream_label` template filter).
UNTITLED_STREAM = '(untitled)'


def display_stream_label(label):
    """A stream label for a reader: the untitled placeholder in the active language, the rest as stored."""
    if not label or not (label == UNTITLED_STREAM or label.startswith(UNTITLED_STREAM + ' / ')):
        return label
    from flask_babel import gettext
    return gettext('(untitled)') + label[len(UNTITLED_STREAM):]


@dataclass(frozen=True)
class StreamKey:
    """Exact historical scan slice, including branch for repair compatibility.

    Tokens/manifests must keep selecting precisely their original rows. Live
    lifecycle consumers use branch-independent filters and freshness instead.
    """
    environment_id: int
    scan_tool_id: int | None
    test_title: str | None
    service: str | None
    branch_tag: str | None

    @property
    def label(self) -> str:
        parts = [self.test_title or UNTITLED_STREAM]
        if self.service:
            parts.append(self.service)
        if self.branch_tag:
            parts.append(self.branch_tag)
        return ' / '.join(parts)

    def filters(self, *, include_branch: bool = True):
        """Exact repair slice by default; pass False for the live lifecycle."""
        return DedupService.scan_stream_filters(
            self.environment_id, self.scan_tool_id, self.test_title,
            self.service, branch_tag=self.branch_tag, include_branch=include_branch,
        )

    def to_token(self) -> str:
        """Round-trippable form for a form field.

        Four of the five fields are nullable strings, and `None` is not the same
        stream as `''` — the whole defect this module exists for began with a
        field that was empty when it should have carried a value. Encoding the
        key as JSON keeps that distinction; separate form fields would flatten
        it on the first POST.
        """
        payload = json.dumps([
            self.environment_id, self.scan_tool_id,
            self.test_title, self.service, self.branch_tag,
        ], separators=(',', ':'))
        return base64.urlsafe_b64encode(payload.encode()).decode()

    @classmethod
    def from_token(cls, token: str) -> 'StreamKey':
        try:
            values = json.loads(base64.urlsafe_b64decode(token.encode()))
        except Exception as exc:
            raise AdminInputError(N_('Invalid stream identifier.')) from exc
        if not isinstance(values, list) or len(values) != 5:
            raise AdminInputError(N_('Invalid stream identifier.'))
        environment_id, scan_tool_id, test_title, service, branch_tag = values
        if not isinstance(environment_id, int) or isinstance(environment_id, bool):
            raise AdminInputError(N_('Invalid stream identifier.'))
        if scan_tool_id is not None and (not isinstance(scan_tool_id, int) or isinstance(scan_tool_id, bool)):
            raise AdminInputError(N_('Invalid stream identifier.'))
        for value in (test_title, service, branch_tag):
            if value is not None and not isinstance(value, str):
                raise AdminInputError(N_('Invalid stream identifier.'))
        return cls(environment_id, scan_tool_id, test_title, service, branch_tag)


@dataclass(frozen=True)
class StreamStat:
    key: StreamKey
    last_seen: datetime | None
    test_count: int
    active_findings: int


@dataclass(frozen=True)
class OrphanStream:
    """A stream that went dark while a sibling under the same environment and
    scan tool kept receiving imports."""
    stream: StreamStat
    successor: StreamStat
    days_behind: int
    #: True when the candidate cap was reached, so this list is a page rather
    #: than the whole answer. Reported instead of quietly shortening the sweep.
    truncated: bool = False
    #: When the LOGICAL stream (every branch of this title/service) last
    #: imported -- the point a successor's rounds are counted from (stream-10).
    #: `stream.last_seen` is only this branch slice's.
    logical_last_seen: datetime | None = None

    @property
    def environment_id(self) -> int:
        return self.stream.key.environment_id


@dataclass(frozen=True)
class AdoptionResult:
    tests_moved: int
    active_findings_moved: int
    #: Identities that are active in BOTH streams. The fork created these: once
    #: the old stream stopped being imported, the live stream re-recorded the
    #: same vulnerabilities as new findings, so one vulnerability now has two
    #: rows. Adoption does not create them and cannot resolve them on its own —
    #: it makes them reconcilable, which they were not before. See
    #: `docs/scan-stream-identity.md` for what the next scan then does.
    colliding_identities: int = 0
    #: The rows that moved. Without these the audit records that an adoption
    #: happened but not what it touched, and "restore from the audit trail" is
    #: an assertion rather than a procedure.
    moved_test_ids: tuple[int, ...] = ()

    def audit_detail(self, source: 'StreamKey', target: 'StreamKey') -> str:
        """A record precise enough to undo this.

        Labels are for reading, not for restoring: they render `None` and `''`
        identically and join fields with a separator those fields may contain.
        The exact values go in as JSON so the reverse update can be reconstructed
        without guessing which of the two an empty title was.
        """
        return json.dumps({
            'moved_from': _key_payload(source),
            'moved_to': _key_payload(target),
            'tests_moved': list(self.moved_test_ids),
            'active_findings_moved': self.active_findings_moved,
            'colliding_identities': self.colliding_identities,
            'finding_state_changed': False,
        }, ensure_ascii=False, sort_keys=True)


def _key_payload(key: 'StreamKey') -> dict:
    return {
        'environment_id': key.environment_id,
        'scan_tool_id': key.scan_tool_id,
        'test_title': key.test_title,
        'service': key.service,
        'branch_tag': key.branch_tag,
    }


def _naive_utc(value: datetime | None) -> datetime | None:
    """Compare timestamps on one clock.

    `DateTime` columns are `timestamp without time zone`, so a value written as
    aware UTC reads back naive, while `datetime.now(timezone.utc)` is aware.
    Comparing the two raises rather than returning a wrong answer, which is the
    good outcome — but only if we never let it happen.
    """
    if value is None:
        return None
    if value.tzinfo is None:
        return value
    return value.astimezone(timezone.utc).replace(tzinfo=None)


def stream_key_of(test: NativeTest) -> StreamKey:
    return StreamKey(
        environment_id=test.environment_id,
        scan_tool_id=test.scan_tool_id,
        test_title=test.title,
        service=test.service,
        branch_tag=test.branch_tag,
    )


_GROUP_COLUMNS = (
    NativeTest.environment_id,
    NativeTest.scan_tool_id,
    NativeTest.title,
    NativeTest.service,
    NativeTest.branch_tag,
)

#: Non-NULL only for rows the outer join matched, i.e. the active findings.
_ACTIVE_FINDING_ID = NativeFinding.id


def _tool_filter(tool_ids):
    """`scan_tool_id IN (...)`, but NULL is a value here.

    `IN` never matches NULL, and a test with no scan tool is a real stream —
    dropping it would hide exactly the kind of under-populated legacy row this
    module exists to find.
    """
    concrete = {t for t in tool_ids if t is not None}
    clauses = []
    if concrete:
        clauses.append(NativeTest.scan_tool_id.in_(concrete))
    if None in tool_ids:
        clauses.append(NativeTest.scan_tool_id.is_(None))
    if not clauses:
        return sa_false()
    return or_(*clauses)


def _live_families(session, reference: datetime, window: timedelta,
                   environment_id: int | None) -> dict[tuple[int, int | None], datetime]:
    """(environment, scan tool) pairs still receiving imports, and when last.

    One grouped aggregate returning at most one row per environment/tool pair —
    not per stream — and already filtered to the families that are alive. A
    family nobody imports into any more cannot contain an orphan, because
    nothing superseded anything there.
    """
    query = session.query(
        NativeTest.environment_id,
        NativeTest.scan_tool_id,
        func.max(NativeTest.created).label('family_last'),
    )
    if environment_id is not None:
        query = query.filter(NativeTest.environment_id == environment_id)
    rows = query.group_by(NativeTest.environment_id, NativeTest.scan_tool_id).all()

    alive = {}
    for env_id, tool_id, family_last in rows:
        last = _naive_utc(family_last)
        if last is not None and reference - last <= window:
            alive[(env_id, tool_id)] = last
    return alive


def list_scan_streams(
    session,
    *,
    environment_id: int | None = None,
    families: dict[tuple[int, int | None], datetime] | None = None,
    only_with_active_findings: bool = False,
    limit: int | None = None,
) -> tuple[list[StreamStat], bool]:
    """Scan streams with their last activity and active finding count.

    Returns `(streams, truncated)`. `truncated` is True when `limit` cut the
    result off — a cap that is reported rather than one that silently shortens
    a sweep.

    `families` restricts the scan to given (environment, scan tool) pairs, and
    `only_with_active_findings` pushes the "still holds active findings"
    requirement into SQL via HAVING. Orphan detection uses both, so the rows
    that reach Python are only the streams that could possibly be orphans,
    rather than every stream that has ever existed.
    """
    activity_q = session.query(
        *_GROUP_COLUMNS,
        func.max(NativeTest.created).label('last_seen'),
        func.count(func.distinct(NativeTest.id)).label('test_count'),
        func.count(func.distinct(_ACTIVE_FINDING_ID)).label('active_findings'),
    ).select_from(NativeTest).outerjoin(
        NativeFinding,
        (NativeFinding.test_id == NativeTest.id) & (NativeFinding.active.is_(True)),
    )

    if environment_id is not None:
        activity_q = activity_q.filter(NativeTest.environment_id == environment_id)
    if families is not None:
        if not families:
            return [], False
        # A superset filter on each column rather than a tuple IN, which SQLite
        # does not support: the exact pairing is applied when the rows are keyed.
        activity_q = activity_q.filter(
            NativeTest.environment_id.in_({env for env, _ in families}),
            _tool_filter({tool for _, tool in families}),
        )

    activity_q = activity_q.group_by(*_GROUP_COLUMNS)
    if only_with_active_findings:
        activity_q = activity_q.having(func.count(func.distinct(_ACTIVE_FINDING_ID)) > 0)
    if limit is not None:
        activity_q = activity_q.limit(limit + 1)

    rows = activity_q.all()
    truncated = limit is not None and len(rows) > limit
    if truncated:
        rows = rows[:limit]

    streams = []
    for env, tool, title, service, branch, last_seen, test_count, active_findings in rows:
        if families is not None and (env, tool) not in families:
            continue
        streams.append(StreamStat(
            key=StreamKey(env, tool, title, service, branch),
            last_seen=_naive_utc(last_seen),
            test_count=test_count,
            active_findings=active_findings,
        ))
    return streams, truncated


def find_orphan_streams(
    session,
    *,
    environment_id: int | None = None,
    stale_days: int = DEFAULT_STALE_DAYS,
    limit: int = DEFAULT_LIMIT,
    now: datetime | None = None,
) -> list[OrphanStream]:
    """Streams holding active findings that no future scan can ever close.

    A stream is orphaned when all three hold:

    1. its liveliest sibling (same environment and scan tool) was imported
       within `stale_days` — the family is still being scanned;
    2. this stream is more than `stale_days` behind that sibling — it stopped;
    3. it still holds at least one active finding — it matters.

    Staleness is measured against the SIBLING, not against now, on purpose. If
    every stream under an environment went quiet, nothing forked — the pipeline
    stopped, and closing findings there would be inventing an observation nobody
    made. What identifies a fork is that imports kept arriving, just not here.

    Condition 1 is what keeps a legitimately intermittent stream (an arm64 build
    that only runs on tags, say) from being reported the moment it is quieter
    than its sibling: it is only flagged once the sibling is current AND it has
    fallen a whole window behind. Even then this is a REPORT. Two streams under
    one tool are usually two real scans, and only an operator can tell which.

    Grouping, successor ranking and orphan eligibility run in the database.
    Only the highest-priority `limit + 1` matching pairs cross into Python;
    the extra row signals truncation. No family or hash inventory is loaded.
    """
    reference = _naive_utc(now) or datetime.now(timezone.utc).replace(tzinfo=None)
    window = timedelta(days=stale_days)

    limit = max(1, min(int(limit), DEFAULT_LIMIT))
    # Rank grouped streams inside SQL, then filter actual orphans BEFORE LIMIT.
    # A page of healthy streams must never hide a later orphan.
    grouped = session.query(
        *_GROUP_COLUMNS, func.max(NativeTest.created).label('last_seen'),
        func.count(func.distinct(NativeTest.id)).label('test_count'),
        func.count(NativeFinding.id).label('active_findings'),
        func.max(NativeTest.id).label('tie_id'),
    ).select_from(NativeTest).outerjoin(
        NativeFinding, (NativeFinding.test_id == NativeTest.id)
        & NativeFinding.active.is_(True),
    )
    if environment_id is not None:
        grouped = grouped.filter(NativeTest.environment_id == environment_id)
    slices = grouped.group_by(*_GROUP_COLUMNS).subquery()
    # Keep exact branch slices in repair links/manifests, but age them using
    # their common lifecycle. A retired feature branch is not an orphan while
    # another branch is still scanning that same environment/tool/title/service.
    stats = select(*slices.c, func.max(slices.c.last_seen).over(
        partition_by=(slices.c.environment_id, slices.c.scan_tool_id,
                      slices.c.title, slices.c.service),
    ).label('logical_last_seen')).subquery()
    ranked = select(*stats.c, func.row_number().over(
        partition_by=(stats.c.environment_id, stats.c.scan_tool_id),
        order_by=(stats.c.last_seen.desc().nulls_last(), stats.c.tie_id.desc()),
    ).label('rank')).subquery()
    source, target = stats.alias('source'), ranked.alias('target')
    seconds_behind = func.extract('epoch', target.c.last_seen - source.c.logical_last_seen)
    columns = ('environment_id', 'scan_tool_id', 'title', 'service', 'branch_tag',
               'last_seen', 'test_count', 'active_findings')
    query = select(*(source.c[c] for c in columns), *(target.c[c] for c in columns),
                   source.c.logical_last_seen).select_from(
        source.join(target, (source.c.environment_id == target.c.environment_id)
                    & source.c.scan_tool_id.is_not_distinct_from(target.c.scan_tool_id))
    ).where(target.c.rank == 1, target.c.last_seen >= reference - window,
            source.c.active_findings > 0, seconds_behind > window.total_seconds())
    rows = session.execute(query.order_by(source.c.active_findings.desc(),
                           seconds_behind.desc(), source.c.tie_id).limit(limit + 1)).all()
    truncated = len(rows) > limit

    def unpack(values):
        return StreamStat(StreamKey(*values[:5]), _naive_utc(values[5]), values[6], values[7])

    return [OrphanStream(unpack(row[:8]), unpack(row[8:16]),
                         (_naive_utc(row[13]) - _naive_utc(row[16])).days, truncated,
                         _naive_utc(row[16]))
            for row in rows[:limit]]


def stream_staleness_for_finding(
    session,
    finding: NativeFinding,
    *,
    stale_days: int = DEFAULT_STALE_DAYS,
    now: datetime | None = None,
) -> dict | None:
    """Whether THIS finding sits in a stream that is no longer being imported.

    Returned for one finding at a time, on its detail page: an active finding
    whose stream went dark is not "still open", it is unexamined, and the page
    should not present the two as the same thing.

    `None` when there is nothing to say — the stream is current, the family is
    quiet as a whole, or the finding is already closed.
    """
    from services.findings_service import FindingsService
    if not FindingsService.is_robust_active(finding):
        return None
    test = finding.test
    if test is None:
        return None

    key = stream_key_of(test)
    reference = _naive_utc(now) or datetime.now(timezone.utc).replace(tzinfo=None)
    window = timedelta(days=stale_days)

    logical_last_seen = _naive_utc(
        session.query(func.max(NativeTest.created)).filter(
            *key.filters(include_branch=False)
        ).scalar()
    )
    if logical_last_seen and reference - logical_last_seen <= window:
        return None

    mine = logical_last_seen
    family = session.query(
        *_GROUP_COLUMNS, func.max(NativeTest.created).label('last_seen')
    ).filter(
        NativeTest.environment_id == key.environment_id,
        NativeTest.scan_tool_id == key.scan_tool_id,
    ).group_by(*_GROUP_COLUMNS).all()

    siblings = [
        (StreamKey(env, tool, title, service, branch), _naive_utc(last_seen))
        for env, tool, title, service, branch, last_seen in family
    ]
    live = [(k, seen) for k, seen in siblings if k != key and seen is not None]
    if mine is None or not live:
        return None

    successor_key, successor_seen = max(live, key=lambda pair: pair[1])
    if reference - successor_seen > window:
        return None
    behind = successor_seen - mine
    if behind <= window:
        return None

    return {
        'stream_label': key.label,
        'successor_label': successor_key.label,
        'last_seen': mine,
        'successor_last_seen': successor_seen,
        'days_behind': behind.days,
    }


#: Imports that wrote no usable evidence: a report that was not this scanner's format, or a run that did not finish.
#: A finding missing from one of them says nothing about the finding.
_NO_EVIDENCE_IMPORT_STATUSES = ('format_invalid', 'incomplete')


def never_closing_stream_observation(session, finding: NativeFinding) -> dict | None:
    """DAST-17: was this finding reported in its stream's latest import?

    Only where it means something. A scanner whose imports never close old findings
    (`closing_capability` is `NEVER_CLOSES`: Burp, Nuclei, Trufflehog, every custom parser, every parser that does
    not describe a finished run) leaves a finding open for ever after the scanner stops reporting it, so the page
    shows what the observation ledger knows and a person closes it with that evidence. `None` when there is nothing
    to say: the finding is not open, its scanner closes by itself, or no import came after the finding was first seen.

    Two queries: the stream's latest usable import, then one aggregate over this finding's observations.
    """
    from models.native import NativeFindingObservation, NativeScanTool, NativeTestImport
    from services.findings_service import FindingsService
    from services.scanner_catalog_service import NEVER_CLOSES, closing_capability

    if not FindingsService.is_robust_active(finding):
        return None
    test = finding.test
    if test is None or test.scan_tool_id is None:
        return None
    tool = session.get(NativeScanTool, test.scan_tool_id)
    if tool is None or closing_capability(tool) != NEVER_CLOSES:
        return None

    latest = (
        session.query(NativeTestImport.id, NativeTestImport.created)
        .join(NativeTest, NativeTest.id == NativeTestImport.test_id)
        .filter(*stream_key_of(test).filters(include_branch=False),
                NativeTestImport.status.notin_(_NO_EVIDENCE_IMPORT_STATUSES))
        .order_by(NativeTestImport.id.desc())
        .first()
    )
    if latest is None:
        return None

    # The import that first saw the finding: its earliest observation, or (a finding from before the ledger) the
    # import of the test it was created in.
    own_import = (
        session.query(func.max(NativeTestImport.id))
        .filter(NativeTestImport.test_id == finding.test_id)
        .scalar_subquery()
    )
    first_seen, seen_in_latest = session.query(
        func.coalesce(func.min(NativeFindingObservation.test_import_id), own_import),
        func.coalesce(func.bool_or(sa_and(NativeFindingObservation.test_import_id == latest.id,
                                          NativeFindingObservation.outcome != 'closed')), False),
    ).filter(NativeFindingObservation.finding_id == finding.id).one()
    if first_seen is None or latest.id <= first_seen:
        return None
    return {'import_id': latest.id, 'last_import_at': latest.created, 'seen': bool(seen_in_latest),
            'scanner': tool.name}


_SAMPLE_PATHS = 3
_MAX_CANDIDATES = 8

# Automatic adoption needs the orphan's components to have been seen by the
# successor. Measured on dev (2026-09-24) the one-successor cases split into
# clear renames (0.54-1.00: same components under a new title/service) and cases
# where the evidence cannot tell "the vulnerabilities were fixed before the new
# stream began" from "this is a different kind of scan" (0.00-0.29). Only the
# first is safe to act on without a person; see `auto_adopt_orphan_streams`.
DEFAULT_AUTO_ADOPT_MIN_OVERLAP = _registry_default('SCAN_STREAM_AUTO_ADOPT_MIN_OVERLAP')   # SET-02
# How many runs a successor must make after a stream's last import before that stream is presumed
# stopped: for adoption at import time (stream-06) and for the daily close (stream-10, K2).
DEFAULT_AUTO_ADOPT_MIN_ROUNDS = _registry_default('SCAN_STREAM_AUTO_ADOPT_MIN_ROUNDS')   # SET-02


def _adoption_candidates(session, orphans):
    """Every stream each orphan could be adopted into, with the evidence to choose.

    A candidate is a sibling (same environment and scan tool) that was still
    being imported after the orphan stopped. `find_orphan_streams` names the
    most recently imported one, which is a coin toss when one tool feeds
    several real streams: northwind-frontend's orphaned container stream was
    offered only "Trivy Code Scan", imported one second after "Trivy Container
    Scan". The evidence per candidate:

    * `component_overlap` -- the share of the orphan's components that ever
      appeared in the candidate (any state). northwind: Container 0.88, Code
      0.38. The default is the highest overlap, recency only breaking ties.
    * `sample_paths` -- what its findings look like (`bun.lock` vs
      `...frontend:1.0.2 (alpine 3.23.4)`), for the operator's eye.
    * `first_seen` -- a candidate that was already importing while the orphan
      was alive ran in parallel with it: two real scans, not a rename.

    Three queries for the whole page, whatever its size -- the per-row version
    of this report was already once rewritten for being a load test.

    Returns ({orphan key: [candidate, ...]}, {(env, tool, title, service): [path, ...]}).
    """
    from sqlalchemy.dialects.postgresql import aggregate_order_by, array_agg

    env_ids = {o.environment_id for o in orphans}
    if not env_ids:
        return {}, {}
    streams = session.execute(
        select(NativeTest.environment_id, NativeTest.scan_tool_id, NativeTest.title,
               NativeTest.service, func.min(NativeTest.created), func.max(NativeTest.created),
               array_agg(aggregate_order_by(NativeTest.branch_tag,
                                            NativeTest.created.desc()))[1])
        .where(NativeTest.environment_id.in_(env_ids))
        .group_by(NativeTest.environment_id, NativeTest.scan_tool_id,
                  NativeTest.title, NativeTest.service)
    ).all()

    components = {}
    for env, tool, title, service, name in session.execute(
            select(NativeTest.environment_id, NativeTest.scan_tool_id, NativeTest.title,
                   NativeTest.service, func.lower(NativeFinding.component_name))
            .join(NativeFinding, NativeFinding.test_id == NativeTest.id)
            .where(NativeTest.environment_id.in_(env_ids),
                   NativeFinding.component_name.isnot(None),
                   NativeFinding.component_name != '')
            .distinct()).all():
        components.setdefault((env, tool, title, service), set()).add(name)

    paths = (
        select(NativeTest.environment_id, NativeTest.scan_tool_id, NativeTest.title,
               NativeTest.service, NativeFinding.file_path,
               func.max(NativeFinding.id).label('newest'))
        .join(NativeFinding, NativeFinding.test_id == NativeTest.id)
        .where(NativeTest.environment_id.in_(env_ids),
               NativeFinding.file_path.isnot(None), NativeFinding.file_path != '')
        .group_by(NativeTest.environment_id, NativeTest.scan_tool_id, NativeTest.title,
                  NativeTest.service, NativeFinding.file_path)
    ).subquery()
    ranked = select(paths, func.row_number().over(
        partition_by=(paths.c.environment_id, paths.c.scan_tool_id,
                      paths.c.title, paths.c.service),
        order_by=paths.c.newest.desc(),
    ).label('rn')).subquery()
    samples = {}
    for env, tool, title, service, path, _newest, _rn in session.execute(
            select(ranked).where(ranked.c.rn <= _SAMPLE_PATHS)
            .order_by(ranked.c.rn)).all():
        samples.setdefault((env, tool, title, service), []).append(path)

    candidates = {}
    for orphan in orphans:
        source = orphan.stream.key
        stopped = orphan.stream.last_seen
        own = components.get((source.environment_id, source.scan_tool_id,
                              source.test_title, source.service), set())
        rows = []
        for env, tool, title, service, first_seen, last_seen, branch in streams:
            if (env, tool) != (source.environment_id, source.scan_tool_id):
                continue
            if (title, service) == (source.test_title, source.service):
                continue
            first_seen, last_seen = _naive_utc(first_seen), _naive_utc(last_seen)
            if stopped and last_seen and last_seen < stopped:
                continue  # went quiet before the orphan did: not where it went
            theirs = components.get((env, tool, title, service), set())
            rows.append({
                'token': StreamKey(env, tool, title, service, branch).to_token(),
                'key': StreamKey(env, tool, title, service, branch),
                'label': StreamKey(env, tool, title, service, None).label,
                'first_seen': first_seen,
                'last_seen': last_seen,
                'succeeded_orphan': bool(stopped and first_seen and first_seen > stopped),
                'sample_paths': samples.get((env, tool, title, service), []),
                'orphan_components': len(own),
                'shared_components': len(own & theirs),
                'component_overlap': (len(own & theirs) / len(own)) if own else None,
                'is_default': False,
            })
        rows.sort(key=lambda c: (c['component_overlap'] or 0.0,
                                 c['last_seen'] or datetime.min), reverse=True)
        rows = rows[:_MAX_CANDIDATES]
        if rows:
            rows[0]['is_default'] = True
        candidates[source] = rows
    return candidates, samples


def orphan_stream_report(session, **kwargs) -> list[dict]:
    """`find_orphan_streams` plus the names an operator needs to judge it.

    The judgement this page asks for is "are these two the same scan or two
    different ones?", and nobody can answer that from ids.
    """
    from models.native import NativeEnvironment, NativeProject, NativeScanTool

    orphans = find_orphan_streams(session, **kwargs)
    if not orphans:
        return []

    env_ids = {o.environment_id for o in orphans}
    tool_ids = {o.stream.key.scan_tool_id for o in orphans if o.stream.key.scan_tool_id}

    environments = {
        env.id: env for env in
        session.query(NativeEnvironment).filter(NativeEnvironment.id.in_(env_ids)).all()
    }
    # `NativeEnvironment.product_id` is a foreign key to `n_product`, which is
    # NativeProject's table — NativeProduct is `n_product_type`, a different
    # table whose ids happen to occupy the same range. Reading the name from it
    # showed an unrelated portfolio when the ids collided and nothing when they
    # did not, which is worse than showing nothing: the operator would be
    # judging "are these the same scan?" against the wrong product.
    project_ids = {env.product_id for env in environments.values() if env.product_id}
    projects = {
        p.id: p.name for p in
        session.query(NativeProject).filter(NativeProject.id.in_(project_ids)).all()
    } if project_ids else {}
    tools = {
        t.id: t.name for t in
        session.query(NativeScanTool).filter(NativeScanTool.id.in_(tool_ids)).all()
    } if tool_ids else {}

    candidates, samples = _adoption_candidates(session, orphans)

    def default_target(orphan):
        rows = candidates.get(orphan.stream.key) or []
        return rows[0]['key'] if rows else orphan.successor.key

    # Counted against the target the page will actually submit by default.
    collisions = _collisions_for(
        session, [(o.stream.key, default_target(o)) for o in orphans])

    report = []
    for orphan in orphans:
        env = environments.get(orphan.environment_id)
        key = orphan.stream.key
        report.append({
            # The operator picks the target among these; the default is the
            # best-evidenced one, not merely the most recently imported.
            'candidates': candidates.get(key, []),
            'source_sample_paths': samples.get(
                (key.environment_id, key.scan_tool_id, key.test_title, key.service), []),
            'orphan': orphan,
            'product_name': projects.get(env.product_id) if env else None,
            'environment_name': env.name if env else None,
            'scan_tool_name': tools.get(orphan.stream.key.scan_tool_id),
            'source_token': orphan.stream.key.to_token(),
            'target_token': default_target(orphan).to_token(),
            # Shown before adopting, not after: how many of these findings the
            # live stream has already re-recorded under its own row.
            'colliding_identities': collisions.get(orphan.stream.key, 0),
        })
    return report


def _collisions_for(session, pairs: list[tuple[StreamKey, StreamKey]]) -> dict[StreamKey, int]:
    """How many identities each source stream shares with its target.

    One query for the whole page. The previous version asked per row — two
    unbounded hash-set queries each, 400 for a full page — which turned a
    report into a load test on the database it was reporting about.
    """
    if not pairs:
        return {}

    def identities(key):
        return select(NativeFinding.hash_code).join(
            NativeTest, NativeFinding.test_id == NativeTest.id,
        ).where(*key.filters(), NativeFinding.active.is_(True),
                NativeFinding.hash_code.isnot(None)).distinct().subquery()

    counts = []
    for index, (source, target) in enumerate(pairs):
        left, right = identities(source), identities(target)
        counts.append(select(literal(index), func.count()).select_from(
            left.join(right, left.c.hash_code == right.c.hash_code)))
    # Only one scalar per pair crosses the database boundary, never hash sets.
    return {pairs[index][0]: count for index, count in session.execute(union_all(*counts))}


def stream_lock_name(key: StreamKey) -> str:
    """The importer's per-stream lock key, byte for byte.

    `ImportService._process_scan` serialises concurrent imports of one stream on
    this string. Adoption rewrites which stream a set of tests belongs to, so it
    has to exclude the importer over the same streams — and it can only do that
    by naming the lock exactly as the importer names it. A lock built from the
    same fields in a different format would be acquired successfully, held
    faithfully, and exclude nobody.
    """
    return (f"stream:{key.environment_id}:{key.scan_tool_id}:"
            f"{key.test_title or ''}:{key.service or ''}")


#: (connection identity, lock name) -> nesting depth, for locks this THREAD
#: already holds. A caller that wants to read a stream and then act on what it
#: read has to hold the lock across both, which means it holds it while calling
#: something that takes the same lock again. `pg_advisory_xact_lock` is
#: reentrant WITHIN one backend connection; `flock` is per open file
#: description, so a second `open()` of the same lockfile from the same thread
#: blocked on a lock only that thread could release. Both need this.
#:
#: Keyed by connection identity, not by name alone: a name-only key would treat
#: a lock held by one connection as already held by an UNRELATED second
#: connection in the same thread (a read-only reporting session opened
#: alongside the caller's main session, for one) and skip acquiring it there —
#: which does not just fail to protect that second connection, it makes the
#: skip itself silently wrong, since `pg_advisory_xact_lock` on PostgreSQL is
#: scoped to the connection/transaction that calls it, not to the thread.
_HELD_LOCKS = threading.local()


def _held() -> dict:
    if not hasattr(_HELD_LOCKS, 'depths'):
        _HELD_LOCKS.depths = {}
    return _HELD_LOCKS.depths


def _connection_identity(session):
    """A key stable for the life of the DBAPI connection this session is
    currently using, and different for any other connection — including
    another session bound to the same Engine."""
    return id(session.connection().connection)


@contextmanager
def hold_stream_locks(session, *keys: StreamKey):
    """Hold the import serialization lock for each stream, deadlock-free.

    Locks are taken in a fixed order derived from the key itself, so two
    adoptions touching the same pair of streams from opposite directions cannot
    hold one lock each and wait for the other.

    Reentrant on the SAME connection: acquiring a lock this connection already
    holds counts it and returns rather than waiting for itself. A DIFFERENT
    connection in the same thread always acquires for real.

    These are transaction-scoped advisory locks: they release when the caller's
    transaction ends, which is what makes the adoption and its audit row commit
    as one guarded unit.
    """
    names = sorted({stream_lock_name(key) for key in keys})
    conn_id = _connection_identity(session)
    held = _held()

    handles = []
    acquired = []
    try:
        for name in names:
            lock_key = (conn_id, name)
            if held.get(lock_key):
                held[lock_key] += 1
                acquired.append(lock_key)
                continue
            session.execute(text('SELECT pg_advisory_xact_lock(:lock_id)'),
                            {'lock_id': zlib.crc32(name.encode('utf-8'))})

            held[lock_key] = 1
            acquired.append(lock_key)
        yield
    finally:
        for lock_key in reversed(acquired):
            depth = held.get(lock_key, 0) - 1
            if depth > 0:
                held[lock_key] = depth
            else:
                held.pop(lock_key, None)
        for handle in reversed(handles):
            try:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
                handle.close()
            except Exception:
                pass


#: The advisory-lock class of an environment-name lock (DAST-02 review). The two-integer form of
#: `pg_advisory_xact_lock` is a key space of its own, apart from the one-integer keys `hold_stream_locks` takes, so a
#: name lock never shares a key with a stream lock. ASCII 'senv' (the exclusion policy lock's class is 'seco').
ENVIRONMENT_LOCK_CLASS = 0x73656E76


def environment_lock_key(project_id: int, name: str) -> int:
    """The second key of the name lock on (`project_id`, `name`): the CRC-32 of `environment:<project id>:<name>`,
    the name exactly as stored, as the signed 32-bit integer the lock takes."""
    value = zlib.crc32(f'environment:{project_id}:{name}'.encode('utf-8'))
    return value - (1 << 32) if value >= (1 << 31) else value


def lock_environment_names(session, pairs) -> None:
    """Take the environment-name locks of these (project id, environment name) pairs, in ascending key order.

    Every writer that creates environments keeps one lock order: DAST rule rows, then environment names, then streams
    (`hold_stream_locks`). A writer that may create more than one environment takes all their name locks in one call,
    before it creates the first: the routed import (`ImportService._lock_new_environment_names`), the DAST-02 move
    (`lock_move`) and the GitLab discovery import (`apply_rows`). Two such writers then wait for each other in key
    order and never hold one name each while wanting the other's. Transaction scoped, like the stream locks; taking
    one this transaction already holds returns at once.
    """
    for key in sorted({environment_lock_key(project_id, name) for project_id, name in pairs}):
        session.execute(text('SELECT pg_advisory_xact_lock(:lock_class, :lock_key)'),
                        {'lock_class': ENVIRONMENT_LOCK_CLASS, 'lock_key': key})


def is_environment_name_conflict(error) -> bool:
    """True when this IntegrityError is the unique index on (project, environment name) (migration 183): a lost race
    or a name already in use. Any other integrity error (a foreign key, another unique key) is a bug, not a race."""
    from models.native import ENVIRONMENT_NAME_INDEX
    original = getattr(error, 'orig', None)
    if getattr(original, 'pgcode', None) != '23505':
        return False
    return getattr(getattr(original, 'diag', None), 'constraint_name', None) == ENVIRONMENT_NAME_INDEX


def get_or_create_environment(session, project_id: int, name: str, **defaults):
    """(environment, created): Project `project_id`'s environment called `name`, created when it is missing, with
    `defaults` (other NativeEnvironment columns) set on a new row only. Every writer that creates environments comes
    through here: the upload's own environment (`ImportService._upload_environment`, v2 and v3), a routed import's
    target (`ImportService._target_environment`), the DAST-02 move (`dast_route_move_service.execute_move`), the GitLab
    discovery import and the environment page's create action.

    A unique index on (product_id, name) holds one row per name (migration 183). The name lock keeps writers from
    racing into it: read, lock, read again (READ COMMITTED: a writer that held the lock has committed when it is
    released, and this read sees its row), then insert. An existing one is returned without taking the lock.

    The insert runs in a savepoint, so the caller's transaction survives a writer that inserts without the lock (a pod
    of the previous release during a rolling update, or an environment renamed onto this name): its row wins, this
    call reads it and returns it as found. Only the index on (project, name) counts as that race; any other integrity
    error propagates.
    """
    from sqlalchemy.exc import IntegrityError
    from models.native import NativeEnvironment

    def find():
        return (session.query(NativeEnvironment)
                .filter(NativeEnvironment.product_id == project_id, NativeEnvironment.name == name)
                .order_by(NativeEnvironment.id).first())

    environment = find()
    if environment is None:
        lock_environment_names(session, [(project_id, name)])
        environment = find()
    if environment is not None:
        return environment, False
    try:
        # begin_nested() flushes the session's pending changes first, so a rollback to this savepoint undoes only the
        # new environment.
        with session.begin_nested():
            environment = NativeEnvironment(product_id=project_id, name=name, **defaults)
            session.add(environment)
            session.flush()
    except IntegrityError as exc:
        if not is_environment_name_conflict(exc):
            raise
        environment = find()
        if environment is None:
            raise   # the conflicting row is gone again (renamed or deleted since): not a race this call can settle
        logger.info('[ENV] Environment %r of project %s was created by a concurrent writer; using it (id %s).',
                    name, project_id, environment.id)
        return environment, False
    return environment, True


def _active_identities(session, key: StreamKey) -> set[str]:
    """Identity hashes of the active findings in one stream.

    `hash_code` is the identity reimport matches on, so it is also what decides
    whether two rows are the same vulnerability seen twice.
    """
    rows = (
        session.query(NativeFinding.hash_code)
        .select_from(NativeFinding)
        .join(NativeTest, NativeFinding.test_id == NativeTest.id)
        .filter(*key.filters(), NativeFinding.active.is_(True),
                NativeFinding.hash_code.isnot(None))
        .distinct()
        .all()
    )
    return {row[0] for row in rows}


def adopt_scan_stream(session, source: StreamKey, target: StreamKey) -> AdoptionResult:
    """Move a stream's tests into another stream, and nothing else.

    Adoption deliberately does NOT close, mitigate or reactivate anything. It
    restores the findings' REACHABILITY and stops there, so that the next real
    scan of the target stream is what decides their fate — the same decision,
    made by the same evidence, as for every other finding in that stream. An
    adoption that closed findings itself would be asserting an observation no
    scanner made; the whole defect being repaired here is exactly that kind of
    assertion, in the opposite direction.

    Idempotent: once the source stream's tests carry the target identity, they
    no longer match the source predicate, so a second call moves nothing.
    """
    if source == target:
        raise AdminInputError(N_('The source and target streams are the same.'))
    if source.environment_id != target.environment_id:
        raise AdminInputError(N_('A stream can only be adopted within the same environment.'))
    if source.scan_tool_id != target.scan_tool_id:
        raise AdminInputError(N_('A stream can only be adopted within the same scan tool.'))
    # Branch is provenance, not stream identity, so two keys that differ only
    # in branch already share one lifecycle: there is nothing to adopt, and
    # since the move below leaves branch alone it would not even be idempotent.
    if (source.test_title, source.service) == (target.test_title, target.service):
        raise AdminInputError(N_('The source and target differ only in branch; they are already the same stream.'))

    # Everything below reads the stream, decides from what it read, and then
    # writes — so it must exclude the importer over BOTH streams for the whole
    # sequence. Without the lock an import landing in between would have its
    # tests counted and then moved out from under it, or be closed against a
    # stream membership that changed after close-old chose its candidates.
    with hold_stream_locks(session, source, target):
        # Adopting into a stream that does not exist would silently invent one
        # and move the findings somewhere no scan will ever import — the same
        # dead end, under a new name.
        target_exists = session.query(NativeTest.id).filter(*target.filters()).first()
        if not target_exists:
            raise AdminInputError(N_('Target stream not found.'))

        moved_test_ids = tuple(
            row[0] for row in
            session.query(NativeTest.id).filter(*source.filters())
            .order_by(NativeTest.id.asc()).all()
        )
        active_findings = (
            session.query(func.count(NativeFinding.id))
            .select_from(NativeFinding)
            .join(NativeTest, NativeFinding.test_id == NativeTest.id)
            .filter(*source.filters(), NativeFinding.active.is_(True))
            .scalar()
        ) or 0
        colliding = _collisions_for(session, [(source, target)])[source]

        tests_moved = (
            session.query(NativeTest)
            .filter(*source.filters())
            .update(
                # Only the two fields that define the stream. branch_tag is what
                # the test actually scanned (northwind's test 398 is a
                # 1.0.0-rc6 scan); rewriting it to the target's latest tag made
                # an old scan read as a new one, and close-old never looked at
                # it anyway (`include_branch=False`).
                {
                    NativeTest.title: target.test_title,
                    NativeTest.service: target.service,
                },
                synchronize_session=False,
            )
        )

    return AdoptionResult(tests_moved=tests_moved, active_findings_moved=active_findings,
                          colliding_identities=colliding, moved_test_ids=moved_test_ids)


AUTO_ADOPT_JOB_NAME = 'scan_stream_auto_adopt'


def _auto_adopt_blocker(orphan, candidates, min_overlap):
    """Why this orphan is left for a person, or None when it may be adopted.

    stream-01 refused automatic adoption outright: two streams under one tool
    are usually two real scans, and adopting into the wrong one lets that
    scan's next import close findings it never looked at. That still holds for
    the cases this refuses. What it allows is the one shape the evidence can
    vouch for -- a rename: a single successor that only started after the
    orphan stopped and has seen most of the same components.
    """
    if len(candidates) != 1:
        return f'{len(candidates)} candidate streams'
    cand = candidates[0]
    if not cand['succeeded_orphan']:
        return 'the candidate was already importing while this stream was alive'
    source = orphan.stream.key
    if source.service not in (None, '') and source.service != cand['key'].service:
        return 'different service'
    if cand['component_overlap'] is None:
        return 'no component evidence'
    if cand['component_overlap'] < min_overlap:
        return f"component overlap {cand['component_overlap']:.2f} < {min_overlap:.2f}"
    return None


def auto_adopt_orphan_streams(session, *, now=None, stale_days=DEFAULT_STALE_DAYS,
                              min_overlap=DEFAULT_AUTO_ADOPT_MIN_OVERLAP, actor=None) -> dict:
    """Adopt the orphans whose successor is beyond reasonable doubt; leave the rest.

    Every orphan found on dev on 2026-09-24 was a one-off cutover import
    (2026-08-09/10) whose title/service the later CI imports no longer carry,
    so no future scan could close its findings. Waiting for someone to open a
    page nobody links to left them there for six weeks.

    Each adoption commits on its own with its audit row, under a system actor,
    so one failure cannot hold back or roll back the others. Like the manual
    action it closes nothing: the target stream's next real import decides.

    A cutover stream the daily close will retire (`retiring_cutover_streams`, STREAM-11) is skipped: its findings have
    no identity a later scan could match, so adopting it would hand them to the next close-old as ordinary fixes. A
    cutover-shaped stream the close rule does not cover yet (no sibling run with close authority) is not exempt
    (review 087c S3).
    """
    from utils.audit import forward_audit, log_action, system_actor

    actor = actor or system_actor('Scan stream auto-adoption')
    orphans = find_orphan_streams(session, stale_days=stale_days, now=now)
    candidates, _ = _adoption_candidates(session, orphans)
    summary = {'adopted': [], 'left_for_operator': [], 'failed': 0}
    cutover = retiring_cutover_streams(session, orphans)
    for orphan in orphans:
        source = orphan.stream.key
        if source in cutover:
            # STREAM-11: a cutover stream is closed (daily close step), never adopted.
            continue
        rows = candidates.get(source, [])
        blocker = _auto_adopt_blocker(orphan, rows, min_overlap)
        if blocker:
            summary['left_for_operator'].append((source.label, blocker))
            continue
        moved = _adopt_with_audit(session, orphan, rows[0], actor=actor,
                                  rule=f'daily sweep: {stale_days}+ days behind a live sibling; '
                                       f'single successor, started after the orphan stopped, '
                                       f'component overlap >= {min_overlap}')
        if moved is None:
            summary['failed'] += 1
        else:
            summary['adopted'].append((source.label, rows[0]['label'], moved))
    return summary


def _adopt_with_audit(session, orphan, cand, *, actor, rule):
    """Adopt one orphan into one candidate, audited, in its own transaction.

    Returns the number of active findings moved, or None when it failed -- in
    which case nothing moved and the session has been rolled back.
    """
    from utils.audit import forward_audit, log_action

    source = orphan.stream.key
    try:
        # A refusal only reaches the log below, which stays English whatever the admin's default language.
        with force_locale('en'):
            result = adopt_scan_stream(session, source, cand['key'])
        detail = json.loads(result.audit_detail(source, cand['key']))
        detail['automatic'] = {
            'rule': rule,
            'component_overlap': round(cand['component_overlap'], 3),
            'shared_components': cand['shared_components'],
            'orphan_components': cand['orphan_components'],
        }
        entry = log_action('adopt_scan_stream', target_type='scan_stream',
                           target_id=f'env:{source.environment_id}',
                           detail=json.dumps(detail, ensure_ascii=False, sort_keys=True),
                           session=session, commit=False, actor=actor)
        session.commit()
    except Exception:
        session.rollback()
        logger.exception('Automatic adoption of scan stream %s failed; nothing moved.',
                         source.label)
        return None
    forward_audit(entry)
    return result.active_findings_moved


#: A cutover stream closes after this many valid runs of its successor instead of `SCAN_STREAM_AUTO_ADOPT_MIN_ROUNDS`
#: (STREAM-11, user decision 2026-10-10). A code constant: nobody tunes it, and the three-run rule stays for every
#: other stream.
CUTOVER_CLOSE_ROUNDS = 1

#: The import channel of a manual scan's callback (`manual_scan_callback_service`). Since RUNSCAN-01 a whole-repository
#: run closes in its own stream like any re-import, but it still never retires a cutover stream (review 087c S1): that
#: closes another stream's findings, which no run scan was made the authority for (an open question for the owner).
MANUAL_SCAN_CHANNEL = 'manual_scan_callback'


def cutover_streams(session, orphans) -> set:
    """The orphan stream keys that are a cutover stream (STREAM-11), decided from the data alone.

    On 2026-08-09 the earlier system's data was imported as streams titled `Trivy Scan` / `Dependency Check Scan` with
    an empty `service`. Every pipeline since sends a different title and a service, so the first upload an
    environment makes after the cutover opens a new stream beside the imported one, and the imported stream keeps
    its open findings until three successor runs have closed it (101 findings in 6 such streams on 2026-10-09,
    1,005 more waiting in 35 environments; `internal plan STREAM-11`).

    A logical stream (environment, scan tool, title and service, every branch) is a cutover stream when all of:

    1. its service is empty (NULL or ''), because the imported streams had none;
    2. no finding of it, in any state, carries a `unique_id_from_tool` (the cutover rows had none: 0 of 101);
    3. every import of every one of its tests is a legacy one (`import_channel` IS NULL). A channel is recorded by
       every import since provenance was kept, so a stream anything has been imported into through the API is a real,
       scanned stream, not an imported snapshot.

    `hash_code` is deliberately NOT part of the rule: 3 of the 101 cutover findings carry one (a Dependency-Check
    stream in each of two environments), so requiring its absence would leave two of the six streams open. Condition 3
    is what keeps the rule narrow instead; a stream that fails either 2 or 3 keeps the three-run rule.

    The sibling the rule also needs (a stream of the same environment and scan tool with a non-empty service and a
    valid run after this one's last import) is checked where it is counted, in `successor_rounds`; the orphan
    detection before it supplies the rest (a live sibling, this stream 30 days behind it, at least one active
    finding). Returns the keys among `orphans` that qualify.
    """
    from models.native import NativeTestImport

    found = set()
    seen = {}
    for orphan in orphans:
        key = orphan.stream.key
        if key.service:
            continue
        logical = (key.environment_id, key.scan_tool_id, key.test_title, key.service)
        if logical not in seen:
            test_filters = sa_and(*key.filters(include_branch=False))
            has_unique_id = session.execute(
                select(NativeFinding.id).join(NativeTest, NativeFinding.test_id == NativeTest.id)
                .where(test_filters, NativeFinding.unique_id_from_tool.is_not(None),
                       NativeFinding.unique_id_from_tool != '').limit(1)
            ).first() is not None
            has_channel = session.execute(
                select(NativeTestImport.id).join(NativeTest, NativeTestImport.test_id == NativeTest.id)
                .where(test_filters, NativeTestImport.import_channel.is_not(None)).limit(1)
            ).first() is not None
            seen[logical] = not has_unique_id and not has_channel
        if seen[logical]:
            found.add(key)
    return found


def retiring_cutover_streams(session, orphans) -> set:
    """The orphan keys the daily close retires under the cutover rule: `successor_rounds(...).cutover` is true.

    Review 087c S3: `cutover_streams` decides from the stream's own data, but the rule only applies once a sibling run
    with close authority exists (`successor_rounds`). Adoption is switched off for exactly these keys and no others, so
    a cutover-shaped stream the close rule does not cover yet is still adopted as before STREAM-11.
    """
    if not orphans:
        return set()
    return {key for key, evidence in successor_rounds(session, orphans).items() if evidence.cutover}


#: Import statuses that do not make a round, for adoption at import time and for the daily close alike (stream-10, K3;
#: adoption joined in stream-10b). A report that failed its format
#: check, or a scan that says it did not finish, is no evidence that its stream replaced another. 'ok', 'unknown'
#: (parsers that cannot tell) and a test with no import row at all ('legacy') count.
NOT_A_ROUND_STATUSES = ('format_invalid', 'incomplete')


def _latest_import_status():
    """Scalar subquery: status of a test's newest import row (NULL for a legacy test with none). Correlates NativeTest."""
    from models.native import NativeTestImport
    return (
        select(NativeTestImport.status)
        .where(NativeTestImport.test_id == NativeTest.id)
        .order_by(NativeTestImport.created.desc(), NativeTestImport.id.desc())
        .limit(1)
        .correlate(NativeTest)
        .scalar_subquery()
    )


def _rounds_since(created: dict, stopped: datetime, own) -> dict:
    """Per logical stream (title, service) other than `own`: how many of its runs came after `stopped`.

    The one "has this stream stopped?" count, shared by adoption at import time and the daily close so the two never
    drift: a stream is presumed stopped once a successor has run `min_rounds` times since it last did. A live stream
    resets that on its next run; a renamed one never comes back.
    """
    return {other: sum(1 for when in whens if when > stopped)
            for other, whens in created.items() if other != own}


@dataclass(frozen=True)
class SuccessorRounds:
    """How far the best successor of one orphan is towards `min_rounds` valid runs (stream-10)."""
    successor: StreamKey | None
    rounds: int
    min_rounds: int
    stopped: datetime | None
    #: Rough date of the run that will reach `min_rounds`, from the successor's own spacing since the orphan stopped.
    #: None while there are fewer than two rounds to measure a spacing from.
    estimated_ready: datetime | None = None
    #: True when the orphan is a cutover stream and the count is its cutover successor's (STREAM-11).
    cutover: bool = False
    #: Only for a cutover count: how far the ORDINARY three-run rule stands for the same orphan (its best successor of
    #: any kind, rounds counted as `NOT_A_ROUND_STATUSES` has it). A finding the cutover rule leaves alone (an
    #: ambiguous twin, a twin with its own issue) is closed only when this is ready (review 087c S2).
    ordinary_rounds: int = 0
    ordinary_min_rounds: int = 0

    @property
    def ready(self) -> bool:
        return self.rounds >= self.min_rounds

    @property
    def ordinary_ready(self) -> bool:
        return self.ordinary_min_rounds > 0 and self.ordinary_rounds >= self.ordinary_min_rounds

    @property
    def successor_label(self) -> str | None:
        return self.successor.label if self.successor is not None else None

    def reason(self) -> str:
        since = f'{self.stopped:%Y-%m-%d}' if self.stopped else 'its last import'
        if self.successor is None:
            return f'no valid run of any other stream since {since} (0/{self.min_rounds})'
        if self.cutover:
            return (f'cutover stream: {self.rounds}/{self.min_rounds} valid runs of "{self.successor_label}" '
                    f'since {since}')
        return (f'{self.rounds}/{self.min_rounds} valid runs of "{self.successor_label}" since {since}')


def _retiring_runs(session, cutover, stopped_of) -> dict:
    """{(environment, scan tool): {(title, service): [run times]}} -- the runs that may retire a cutover stream.

    Review 087c S1. The user decision of 2026-10-10 (a cutover stream closes after ONE sibling run, not three) trusts
    that run to have looked at what the stream holds, so the run must have been able to close findings itself. Its
    NEWEST import (the one `_latest_import_status` reads) must have all of:

    * a status of `ok`: the parse result had the authority to close (`may_close_old`: well-formed and complete; the
      import stores that as `ok`, and `unknown` is not permission);
    * no `close_skip_reason`: the import ran its close step, or was never asked to skip it;
    * a channel other than `manual_scan_callback`: a run scan closes in its own stream (RUNSCAN-01), but it is not
      the authority over another stream's findings;
    * at least one parsed finding: an empty report says nothing about the components this stream holds.

    A run without any import row (a legacy test) cannot show any of that and does not count. A run that does not
    qualify is still a round of the ordinary three-run rule; the stream then simply waits as before.
    """
    from models.native import NativeTestImport

    families = {(k.environment_id, k.scan_tool_id) for k in cutover}
    floor = min(stopped_of[k] for k in cutover if stopped_of.get(k) is not None)
    latest_import = (
        select(NativeTestImport.id)
        .where(NativeTestImport.test_id == NativeTest.id)
        .order_by(NativeTestImport.created.desc(), NativeTestImport.id.desc())
        .limit(1)
        .correlate(NativeTest)
        .scalar_subquery()
    )
    rows = session.execute(
        select(NativeTest.environment_id, NativeTest.scan_tool_id, NativeTest.title, NativeTest.service,
               NativeTest.created)
        .join(NativeTestImport, NativeTestImport.id == latest_import)
        .where(NativeTest.environment_id.in_({env for env, _ in families}),
               _tool_filter({tool for _, tool in families}),
               NativeTest.created > floor,
               NativeTest.service.is_not(None), NativeTest.service != '',
               NativeTestImport.is_scan(),
               NativeTestImport.status == 'ok',
               NativeTestImport.close_skip_reason.is_(None),
               or_(NativeTestImport.import_channel.is_(None),
                   NativeTestImport.import_channel != MANUAL_SCAN_CHANNEL),
               NativeTestImport.findings_parsed >= 1)
    ).all()
    runs = {}
    for env, tool, title, service, when in rows:
        if (env, tool) not in families:
            continue
        when = _naive_utc(when)
        if when is not None:
            runs.setdefault((env, tool), {}).setdefault((title, service), []).append(when)
    return runs


def successor_rounds(session, orphans, *, min_rounds=None) -> dict:
    """{orphan stream key: SuccessorRounds} -- valid runs of each orphan's best successor since it stopped.

    Counted exactly like `adopt_after_import` counts (stream-10b: one definition of "a stream presumed stopped"): per
    logical successor (title, service) in the same (environment, scan tool) family, runs after the orphan's LOGICAL
    last import, the highest count wins. A run only counts when its latest import is not
    `format_invalid`/`incomplete` (K3): one broken upload under a new title must not be what closes a stream. One query for all orphans, bounded to each family's runs since its
    earliest stop.

    A cutover stream (`cutover_streams`, STREAM-11) needs only `CUTOVER_CLOSE_ROUNDS` run, and only of a successor
    that has a service and whose run had the authority to retire it (`_retiring_run_filters`, review 087c S1); its
    `SuccessorRounds.cutover` is True. Every other stream keeps `min_rounds`, and so does a cutover stream whose
    siblings have made no such run yet.
    """
    min_rounds = max(1, int(min_rounds if min_rounds is not None else DEFAULT_AUTO_ADOPT_MIN_ROUNDS))
    if not orphans:
        return {}
    stopped_of = {o.stream.key: o.logical_last_seen or o.stream.last_seen for o in orphans}
    family_floor = {}
    for o in orphans:
        family = (o.stream.key.environment_id, o.stream.key.scan_tool_id)
        stopped = stopped_of[o.stream.key]
        if stopped is not None and (family not in family_floor or stopped < family_floor[family]):
            family_floor[family] = stopped

    latest_status = _latest_import_status()
    created = {}
    if family_floor:
        rows = session.execute(
            select(NativeTest.environment_id, NativeTest.scan_tool_id, NativeTest.title, NativeTest.service,
                   NativeTest.created)
            .where(NativeTest.environment_id.in_({env for env, _ in family_floor}),
                   _tool_filter({tool for _, tool in family_floor}),
                   NativeTest.created > min(family_floor.values()),
                   or_(latest_status.is_(None), latest_status.not_in(NOT_A_ROUND_STATUSES)))
        ).all()
        for env, tool, title, service, when in rows:
            floor = family_floor.get((env, tool))
            when = _naive_utc(when)
            if floor is None or when is None or when <= floor:
                continue
            created.setdefault((env, tool), {}).setdefault((title, service), []).append(when)

    cutover = cutover_streams(session, orphans)
    retiring = _retiring_runs(session, cutover, stopped_of) if cutover else {}

    def best_successor(family, stopped, own, *, needs_service=False):
        best = None
        for other, count in _rounds_since(family, stopped, own).items():
            if count <= 0 or (needs_service and not other[1]):
                continue
            last = max(when for when in family[other] if when > stopped)
            if best is None or (count, last) > (best[1], best[2]):
                best = (other, count, last)
        return best

    result = {}
    for o in orphans:
        key = o.stream.key
        stopped = stopped_of[key]
        family = created.get((key.environment_id, key.scan_tool_id), {})
        if stopped is None:
            result[key] = SuccessorRounds(None, 0, min_rounds, None)
            continue
        own = (key.test_title, key.service)
        # STREAM-11: a cutover stream is retired by one run of a sibling that has a service and had close authority;
        # anything the cutover rule does not cover (no such sibling yet) falls through to the ordinary count below.
        if key in cutover:
            best = best_successor(retiring.get((key.environment_id, key.scan_tool_id), {}), stopped, own,
                                  needs_service=True)
            if best is not None:
                (title, service), count, _ = best
                ordinary = best_successor(family, stopped, own)
                result[key] = SuccessorRounds(
                    StreamKey(key.environment_id, key.scan_tool_id, title, service, None),
                    count, CUTOVER_CLOSE_ROUNDS, stopped, cutover=True,
                    ordinary_rounds=ordinary[1] if ordinary else 0, ordinary_min_rounds=min_rounds)
                continue
        best = best_successor(family, stopped, own)
        if best is None:
            result[key] = SuccessorRounds(None, 0, min_rounds, stopped)
            continue
        (title, service), count, _ = best
        runs = sorted(when for when in family[(title, service)] if when > stopped)
        estimate = None
        if 2 <= count < min_rounds:
            spacing = (runs[-1] - runs[0]) / (count - 1)
            estimate = runs[-1] + spacing * (min_rounds - count)
        result[key] = SuccessorRounds(
            StreamKey(key.environment_id, key.scan_tool_id, title, service, None),
            count, min_rounds, stopped, estimate)
    return result


#: One stream's close restarts (fresh lock, fresh read) after a finding that could not be closed, with that finding
#: left out. After this many such findings the stream is given up for the day and the rest wait for the next sweep.
MAX_CLOSE_FAILURES = 5


def close_orphan_stream_findings(session, orphan: 'OrphanStream', *, actor, rule: str,
                                 evidence: 'SuccessorRounds | None' = None,
                                 stale_days: int = DEFAULT_STALE_DAYS, now: datetime | None = None) -> dict:
    """Mitigate every active finding still sitting in one orphaned stream.

    Deliberately independent of adoption and of which candidate (if any) looks
    like the successor: closing does not merge or reattribute anything, it only
    says the OLD stream stopped scanning. Whatever risk is still real will
    already show up as a fresh active finding under whichever identity is
    actually scanning the environment now -- 2026-09-25 decision (the operator
    queue this replaces sat unread for orphans going back to 2026-08-09; see
    internal plan). That is also why this can run for every
    orphan, including the ones `_auto_adopt_blocker` refuses: adoption needs
    evidence about WHERE it went, closing does not. Whether the old stream
    has stopped at all is the caller's question (`auto_close_orphan_streams`
    asks the successor for `min_rounds` valid runs first, stream-10).

    One stream is one transaction (review 087c S4 and S6). It takes the stream's import lock
    (`hold_stream_locks`, the importer's own), re-reads the stream and its active finding ids under it, and closes only
    what is still active there; a stream that is no longer an orphan (an import revived it, an adoption moved it) is
    left alone. Every close and the stream's `close_scan_stream` audit row commit together, so a close is never
    committed without its record (a decision and its audit row commit together). A finding that cannot be
    closed rolls the transaction back and the stream is closed again without it, up to `MAX_CLOSE_FAILURES` times.

    A finding is left alone, never closed, when it is urgent by CURRENT threat intel (`_urgent_by_current_intel`, S5),
    matching every other unattended-automation guardrail in this codebase (No-Fix Auto-RA, the AI review auto-FP
    gate): a stream going stale is not evidence that a KEV-listed or otherwise urgent finding stopped being real, and
    an automation is not the thing that gets to decide that silently. The stored `risk_level` is not enough, because a
    listing that arrived after the last scoring is not in it.

    Goes through `transition_finding_status` (not a direct flag flip) so the normal side effects of closing a finding
    still happen: the lifecycle event and any other consumer of the 'mitigated' event, the tracker issue close
    included. The audit row names `actor`, the sweep's system actor (AUDIT-08); `actor_email` stays unset so no app user
    is created for the sweep.

    A cutover close (`evidence.cutover`, STREAM-11) treats a finding the successor still reports (same effective CVE
    and component name, `_twin_index`) differently, so its tracker issue is not closed while the vulnerability is still
    reported (S2): with exactly one active twin that has no issue link of its own, the finding is retired without
    queuing the issue delivery and its open issue link moves to the twin, audited as `issue_link_moved`. With two or
    more twins, or a twin that has a link while the finding has an open link of its own, the finding is not retired by
    the cutover rule: it is closed only when the ordinary three-run rule is also ready (`evidence.ordinary_ready`),
    else it stays (`held_back`). A finding with no open link has nothing to move and retires normally.

    After the findings, one `close_scan_stream` audit row records the whole close -- the stream, the rule, the
    successor's rounds and every closed finding id -- so undoing a close is a procedure, not a search through
    per-finding events (stream-10, K7).

    Returns {'closed': [...ids...], 'left_urgent': [...], 'failed': [(id, error)...], 'held_back': [...],
    'moved_issue_links': [...], 'audited': bool, 'audit_error': bool, 'no_longer_orphan': bool}. When the audit row
    cannot be written the whole close is rolled back: `closed` is empty and `audit_error` is True.
    """
    source = orphan.stream.key
    reason = (f'{ORPHAN_CLOSE_REASON_PREFIX}: no import since {orphan.stream.last_seen:%Y-%m-%d} '
             f'({orphan.days_behind}+ days behind a live sibling under the same environment '
             f'and scan tool). Auto-closed by the daily orphan sweep ({rule}); current '
             f'scanning under the environment\'s active stream identity already reports any '
             f'risk that is still real.')
    failed = {}
    outcome = {}
    for _ in range(MAX_CLOSE_FAILURES + 1):
        outcome = _close_stream_attempt(session, orphan, actor=actor, rule=rule, reason=reason, evidence=evidence,
                                        stale_days=stale_days, now=now, exclude=set(failed))
        if outcome['failed_finding'] is None:
            break
        finding_id, error = outcome['failed_finding']
        failed[finding_id] = error
        logger.warning('Auto-close: finding #%s in orphan stream %s: %s', finding_id, source.label, error)
    else:
        logger.error('Auto-close: orphan stream %s given up for today after %d findings that could not be closed.',
                     source.label, len(failed))
        outcome = {**outcome, 'closed': [], 'moved_links': [], 'left_urgent': [], 'held_back': []}
    return {
        'closed': outcome['closed'], 'left_urgent': outcome['left_urgent'], 'failed': list(failed.items()),
        'held_back': outcome['held_back'], 'moved_issue_links': outcome['moved_links'],
        'audited': outcome['audited'], 'audit_error': outcome['audit_error'],
        'no_longer_orphan': outcome['no_longer_orphan'],
    }


def _close_stream_attempt(session, orphan, *, actor, rule, reason, evidence, stale_days, now, exclude) -> dict:
    """One transaction that closes one orphan stream: lock, re-read, decide, close, audit, commit (S4, S6)."""
    from models.dashboard import IssueLink
    from services.finding_state_service import transition_finding_status
    from utils.audit import commit_audited_transaction, forward_audit, log_action

    source = orphan.stream.key
    out = {'closed': [], 'left_urgent': [], 'held_back': [], 'moved_links': [], 'audited': False,
           'audit_error': False, 'no_longer_orphan': False, 'failed_finding': None}
    extra_entries = []
    left_urgent_why = {}
    twin_retired = []
    current = None
    entry = None
    try:
        with hold_stream_locks(session, source):
            # S4: whatever was read before the lock is only a candidate list. Under the lock the importer and an
            # adoption are excluded, so what is read now is what gets closed.
            if not any(o.stream.key == source for o in find_orphan_streams(
                    session, environment_id=source.environment_id, stale_days=stale_days, now=now)):
                session.rollback()
                out['no_longer_orphan'] = True
                return out
            query = (select(NativeFinding).join(NativeTest, NativeFinding.test_id == NativeTest.id)
                     .where(NativeFinding.active.is_(True), sa_and(*source.filters()))
                     .order_by(NativeFinding.id).with_for_update(of=NativeFinding)
                     .execution_options(populate_existing=True))
            if exclude:
                query = query.where(NativeFinding.id.not_in(exclude))
            findings = session.execute(query).scalars().all()

            left_urgent_why = _urgent_by_current_intel(session, findings, source.environment_id)
            out['left_urgent'] = [f.id for f in findings if f.id in left_urgent_why]
            candidates = [f for f in findings if f.id not in left_urgent_why]

            twins = _twin_index(session, evidence.successor) if (evidence is not None and evidence.cutover
                                                                  and evidence.successor is not None) else None
            for finding in candidates:
                current = finding.id
                finding_reason, destinations, move_to = reason, None, None
                if twins is not None:
                    decision = _twin_decision(session, finding, twins, IssueLink)
                    if decision['kind'] == 'held':
                        if not evidence.ordinary_ready:
                            out['held_back'].append(finding.id)
                            continue
                    elif decision['kind'] == 'twin':
                        move_to, destinations = decision, []
                        finding_reason = (f'{reason} The successor stream still reports {decision["cve"]} on '
                                          f'{decision["component"]} (finding #{decision["twin_id"]}); the finding\'s '
                                          f'issue link, if it has one, moved there.')
                ok, error = transition_finding_status(
                    session, finding.id, 'active', False,
                    actor=actor, actor_name=actor.name, actor_email=None,
                    reason=finding_reason, expected_active=True, commit=False,
                    lifecycle_destinations=destinations,
                )
                if not ok:
                    session.rollback()
                    out.update(failed_finding=(finding.id, error), closed=[], left_urgent=[], held_back=[],
                               moved_links=[])
                    return out
                if move_to is not None:
                    twin_retired.append({'finding_id': finding.id, 'twin_finding_id': move_to['twin_id']})
                    link = move_to['link']
                    if link is not None:
                        link.finding_id = move_to['twin_id']
                        session.flush()
                        out['moved_links'].append({'issue_link_id': link.id, 'from_finding_id': finding.id,
                                                   'to_finding_id': move_to['twin_id']})
                        extra_entries.append(log_action(
                            'issue_link_moved', target_type='finding', target_id=str(finding.id),
                            detail=json.dumps({
                                'from_finding_id': finding.id, 'to_finding_id': move_to['twin_id'],
                                'issue_link_id': link.id, 'tracker_type': link.tracker_type,
                                'issue_url': link.issue_url,
                                'why': 'cutover stream retired: the successor stream still reports the same '
                                       'CVE and component, so the issue stays open on the twin',
                            }, ensure_ascii=False, sort_keys=True),
                            session=session, commit=False, actor=actor))
                out['closed'].append(finding.id)
            current = None

            if not out['closed']:
                session.rollback()
                return out
            detail = _stream_close_detail(orphan, out, left_urgent_why, twin_retired, rule=rule, evidence=evidence)
            # S6: the closes and their audit row are one commit; a failed audit write rolls the closes back.
            entry = commit_audited_transaction(
                'close_scan_stream', target_type='scan_stream', target_id=f'env:{source.environment_id}',
                detail=json.dumps(detail, ensure_ascii=False, sort_keys=True), session=session, actor=actor)
    except Exception as exc:
        session.rollback()
        if current is not None:
            out.update(failed_finding=(current, type(exc).__name__), closed=[], left_urgent=[],
                       held_back=[], moved_links=[])
            logger.exception('Auto-close of finding #%s in scan stream %s failed; nothing of this attempt '
                             'was committed.', current, source.label)
            return out
        if out['closed']:
            logger.exception('Auto-close of scan stream %s could not be committed with its audit row; '
                             '%d finding(s) stay open.', source.label, len(out['closed']))
            out.update(closed=[], moved_links=[], audit_error=True)
            return out
        raise
    for extra in extra_entries:
        forward_audit(extra)
    out['audited'] = entry is not None
    return out


def _stream_close_detail(orphan, out, left_urgent_why, twin_retired, *, rule, evidence) -> dict:
    """The `close_scan_stream` audit detail, precise enough to undo the close (K7)."""
    source = orphan.stream.key
    detail = {
        'closed_from': _key_payload(source),
        'stream_last_seen': orphan.stream.last_seen.isoformat() if orphan.stream.last_seen else None,
        'logical_last_seen': orphan.logical_last_seen.isoformat() if orphan.logical_last_seen else None,
        'days_behind': orphan.days_behind,
        'rule': rule,
        'closed_finding_ids': sorted(out['closed']),
        'left_urgent_finding_ids': sorted(out['left_urgent']),
        'left_urgent_reasons': {str(fid): why for fid, why in sorted(left_urgent_why.items())},
        'finding_state_changed': True,
        'undo': 'reopen closed_finding_ids (active=True, mitigated=NULL)',
    }
    if evidence is not None:
        detail['successor'] = (_key_payload(evidence.successor) if evidence.successor is not None else None)
        detail['successor_valid_rounds'] = evidence.rounds
        detail['min_rounds'] = evidence.min_rounds
        if evidence.cutover:
            detail['cutover_stream'] = True
            detail['twin_retired'] = twin_retired
            detail['held_back_finding_ids'] = sorted(out['held_back'])
            detail['moved_issue_links'] = out['moved_links']
            if out['moved_links']:
                detail['undo'] += '; move each issue link in moved_issue_links back to from_finding_id'
    return detail


def _urgent_by_current_intel(session, findings, environment_id) -> dict:
    """{finding id: why} for the findings an automatic close must leave alone, decided from the live threat intel (S5).

    A finding is urgent when its stored `risk_level` says so, when the live `NativeVulnIntel` lists its effective CVE
    in CISA KEV, or when its score recomputed now (live KEV/EPSS, the environment's Project and its prioritization
    engine, through the same helpers that score an import) reaches `urgent`. The stored level alone is not enough: a
    KEV listing or an EPSS rise that arrived after the last scoring is in the intel table but not in the column.
    Fail-closed: when the intel lookup or the scoring cannot be done, every finding counts as urgent.
    """
    from models.native import NativeEnvironment
    from services.advisory_identity import effective_cve
    from services.priority_service import (PriorityService, _env_score, bulk_lookup_vuln_intel, compute_priority,
                                           compute_risk_level, forces_urgent)
    from services.threat_intel_service import resolve_intel

    if not findings:
        return {}
    urgent = {}
    try:
        intel_map = bulk_lookup_vuln_intel(effective_cve(f) for f in findings)
        environment = session.get(NativeEnvironment, environment_id)
        product = environment.product if environment is not None else None
        engine = PriorityService(session=session).get_engine_for_product(product.id if product else None)
        env_score = _env_score(product) if product is not None else None
        for finding in findings:
            if forces_urgent(finding):
                # MAL-01: a malicious package finding is urgent whatever its score.
                urgent[finding.id] = 'malicious_package'
                continue
            if (finding.risk_level or '').strip().lower() == 'urgent':
                urgent[finding.id] = 'stored_urgent'
                continue
            intel = resolve_intel(finding, vuln_intel_map=intel_map, session=session)
            if intel.lookup_failed:
                urgent[finding.id] = 'intel_unavailable'
            elif intel.kev:
                urgent[finding.id] = 'kev_listed'
            else:
                score = compute_priority(finding, product, engine, vuln_intel_map=intel_map, env_score=env_score)
                if compute_risk_level(score, engine, kev_listed=intel.kev) == 'urgent':
                    urgent[finding.id] = 'urgent_by_current_intel'
    except Exception:
        logger.exception('Could not rescore the findings of scan stream environment #%s against the live threat '
                         'intel; none of them is closed.', environment_id)
        return {f.id: 'intel_unavailable' for f in findings}
    return urgent


def _twin_key(cve, resolved_cve, component_name):
    """(effective CVE upper-cased, component name) or None when either is missing (S2)."""
    from services.advisory_identity import effective_cve
    effective = effective_cve({'cve': cve, 'resolved_cve': resolved_cve})
    component = (component_name or '').strip()
    if not effective or not effective.strip() or not component:
        return None
    return effective.strip().upper(), component


def _twin_index(session, successor: 'StreamKey') -> dict:
    """{(effective CVE, component name): [finding ids]} of the active findings of the successor's logical stream."""
    from services.findings_service import FindingsService
    rows = session.execute(
        select(NativeFinding.id, NativeFinding.cve, NativeFinding.resolved_cve, NativeFinding.component_name)
        .join(NativeTest, NativeFinding.test_id == NativeTest.id)
        .where(FindingsService._robust_active_filter(), sa_and(*successor.filters(include_branch=False)))
        .order_by(NativeFinding.id)
    ).all()
    index = {}
    for finding_id, cve, resolved_cve, component in rows:
        key = _twin_key(cve, resolved_cve, component)
        if key is not None:
            index.setdefault(key, []).append(finding_id)
    return index


def _twin_decision(session, finding, twins, issue_link_model) -> dict:
    """What the cutover close does with one finding (S2).

    kind 'none': no twin, it closes as before. 'twin': exactly one twin without an issue link of its own; the finding's
    open issue link (`link`, may be None) moves there. 'held': two or more twins, a twin that already has a link while
    the finding has an open link of its own (a finding without one, or with a closed one, has nothing to move and
    retires as 'none'), or a link whose creation is still in flight; the cutover rule does not retire it. A twin in an
    SCA issue group (INTG-12 part C, R12C-04) counts as a twin with a link of its own: the group's issue tracks it, and
    a member never gets an issue of its own (K55 a).
    """
    key = _twin_key(finding.cve, finding.resolved_cve, finding.component_name)
    ids = twins.get(key, []) if key is not None else []
    if not ids:
        return {'kind': 'none'}
    if len(ids) > 1:
        return {'kind': 'held', 'why': 'several twins'}
    twin_id = ids[0]
    link = (session.query(issue_link_model).filter(issue_link_model.finding_id == finding.id)
            .with_for_update().first())
    if session.query(issue_link_model.id).filter(issue_link_model.finding_id == twin_id).first() is not None:
        if link is None or (link.status or 'opened') == 'closed':
            return {'kind': 'none'}   # nothing open to move: the finding retires like any other
        return {'kind': 'held', 'why': 'the twin has its own issue link'}
    from services.issue_group_service import group_of_finding
    if group_of_finding(session, twin_id) is not None:
        if link is None or (link.status or 'opened') == 'closed':
            return {'kind': 'none'}
        return {'kind': 'held', 'why': "the twin is tracked by its issue group's issue"}
    if link is not None and (link.link_state or 'linked') == 'creating':
        return {'kind': 'held', 'why': 'the issue is still being created'}
    if link is not None and (link.status or 'opened') == 'closed':
        link = None   # a closed issue stays with the finding it belongs to; there is nothing open to carry over
    return {'kind': 'twin', 'twin_id': twin_id, 'link': link, 'cve': key[0], 'component': key[1]}


def auto_close_orphan_streams(session, *, now=None, stale_days=DEFAULT_STALE_DAYS,
                              min_rounds=DEFAULT_AUTO_ADOPT_MIN_ROUNDS, actor=None) -> dict:
    """Close every orphan the daily sweep finds, after adoption has had its turn.

    Call this AFTER `auto_adopt_orphan_streams` in the same sweep, never
    before: a stream adoption just merged reassigns its tests to the successor
    key, so re-detecting orphans here (rather than reusing the pre-adoption
    list) is what keeps a just-adopted stream from also being closed the same
    run. Streams below the risk-level guardrail with 0 closeable findings drop
    out of `find_orphan_streams` on their own next run, since it only reports
    streams that still hold at least one active finding.

    stream-10: being 30 days behind a live sibling says the old stream went
    quiet, not that anything replaced it -- on 2026-10-03 one run of a renamed
    stream was enough to close 493 findings. So an orphan is closed only once
    its best successor has made `min_rounds` valid runs since the orphan last
    imported (`successor_rounds`); until then it is reported in
    `summary['waiting']` as (label, reason) and left alone. A cutover stream (`cutover_streams`, STREAM-11) is the
    exception: one valid run of a sibling with a service closes it, and it is never adopted.
    """
    from utils.audit import system_actor

    actor = actor or system_actor('Scan stream auto-close')
    min_rounds = max(1, int(min_rounds))
    orphans = find_orphan_streams(session, stale_days=stale_days, now=now)
    rounds = successor_rounds(session, orphans, min_rounds=min_rounds)
    summary = {'closed_streams': [], 'closed_findings': 0, 'left_urgent': 0, 'failed': 0,
               'waiting': [], 'audit_failed': 0, 'held_back': 0, 'no_longer_orphan': 0, 'moved_issue_links': 0}
    for orphan in orphans:
        evidence = rounds[orphan.stream.key]
        if not evidence.ready:
            summary['waiting'].append((orphan.stream.key.label, evidence.reason()))
            continue
        needed = evidence.min_rounds
        rule = (f'{stale_days}+ days behind a live sibling; successor "{evidence.successor_label}" made '
                f'{evidence.rounds} valid runs since (>= {needed})')
        if evidence.cutover:
            rule += '; cutover stream (imported at the 2026-08 cutover: no service, no unique id, legacy imports only)'
        outcome = close_orphan_stream_findings(session, orphan, actor=actor, rule=rule, evidence=evidence,
                                               stale_days=stale_days, now=now)
        if outcome['closed']:
            summary['closed_streams'].append((orphan.stream.key.label, len(outcome['closed'])))
            summary['closed_findings'] += len(outcome['closed'])
        if outcome['audit_error']:
            summary['audit_failed'] += 1   # the stream's closes were rolled back with its audit row (S6)
        summary['left_urgent'] += len(outcome['left_urgent'])
        summary['failed'] += len(outcome['failed'])
        summary['held_back'] += len(outcome['held_back'])
        summary['moved_issue_links'] += len(outcome['moved_issue_links'])
        summary['no_longer_orphan'] += 1 if outcome['no_longer_orphan'] else 0
    return summary


def adopt_after_import(session, environment_id, scan_tool_id, *,
                       min_rounds=DEFAULT_AUTO_ADOPT_MIN_ROUNDS,
                       min_overlap=DEFAULT_AUTO_ADOPT_MIN_OVERLAP, actor=None) -> list:
    """Run the automatic-adoption rule right after an import, not 30 days later.

    northwind-frontend's orphan sat unseen for 45 days, and the daily sweep alone
    would still have waited 30 of them: `find_orphan_streams` calls a stream
    stopped only once a sibling is a whole `stale_days` window ahead of it.

    The calendar is the wrong clock here. At import time a stream that has
    STOPPED looks exactly like one that simply has not imported YET -- an amd64
    stream imported yesterday and an arm64 stream appearing for the first time
    today would satisfy every other adoption rule, and adopting would hand a
    live stream to its sibling. What separates them is missed rounds: a stream is
    presumed stopped once its would-be successor has imported `min_rounds` times
    since it last did. A live stream resets that count on its next run; a
    renamed one never comes back. For northwind (one import per tag) that is the
    third tag instead of the 45th day.

    Everything after that is the daily sweep's rule, unchanged
    (`_auto_adopt_blocker`), plus: the successor itself must be the stream that
    missed-round count came from.

    A round is a run whose latest import is not `format_invalid`/`incomplete`: the same definition the daily close
    uses (`NOT_A_ROUND_STATUSES`, stream-10b), so "a stream presumed stopped" means one thing. `ok`, `unknown` and
    legacy runs count. Best effort: callers run this after their own commit and must not fail because of it.
    """
    from utils.audit import system_actor

    actor = actor or system_actor('Scan stream auto-adoption')
    family = (NativeTest.environment_id == environment_id,
              NativeTest.scan_tool_id.is_not_distinct_from(scan_tool_id))
    latest_status = _latest_import_status()
    tests = session.execute(
        select(NativeTest.title, NativeTest.service, NativeTest.branch_tag, NativeTest.created, latest_status)
        .where(*family)
    ).all()
    active = {
        (title, service, branch): count for title, service, branch, count in session.execute(
            select(NativeTest.title, NativeTest.service, NativeTest.branch_tag,
                   func.count(NativeFinding.id))
            .join(NativeFinding, NativeFinding.test_id == NativeTest.id)
            .where(*family, NativeFinding.active.is_(True))
            .group_by(NativeTest.title, NativeTest.service, NativeTest.branch_tag)
        ).all()
    }
    if not active:
        return []

    # Logical stream = (title, service); branch slices age together, exactly as
    # in `find_orphan_streams`.
    # `created` holds every run (when a stream last ran, its last-seen dates); `valid` only the runs that count as a
    # round -- the same definition the daily close uses (`NOT_A_ROUND_STATUSES`, stream-10b).
    created = {}
    valid = {}
    for title, service, branch, when, status in tests:
        created.setdefault((title, service), []).append(_naive_utc(when))
        if status not in NOT_A_ROUND_STATUSES:
            valid.setdefault((title, service), []).append(_naive_utc(when))
    slices = {}
    for title, service, branch, when, status in tests:
        slices.setdefault((title, service, branch), []).append(_naive_utc(when))

    orphans = []
    for (title, service, branch), count in active.items():
        stopped = max(created[(title, service)])
        rounds = _rounds_since(valid, stopped, (title, service))
        best = max(rounds.items(), key=lambda kv: kv[1], default=(None, 0))
        if best[1] < min_rounds:
            continue
        key = StreamKey(environment_id, scan_tool_id, title, service, branch)
        successor = StreamKey(environment_id, scan_tool_id, best[0][0], best[0][1], None)
        orphans.append(OrphanStream(
            StreamStat(key, max(slices[(title, service, branch)]),
                       len(slices[(title, service, branch)]), count),
            StreamStat(successor, max(created[best[0]]), len(created[best[0]]), 0),
            (max(created[best[0]]) - stopped).days,
            False, stopped,
        ))
    cutover = retiring_cutover_streams(session, orphans)
    orphans = [o for o in orphans if o.stream.key not in cutover]   # STREAM-11: closed by the daily sweep, not adopted
    if not orphans:
        return []

    candidates, _ = _adoption_candidates(session, orphans)
    adopted = []
    for orphan in orphans:
        rows = candidates.get(orphan.stream.key, [])
        if _auto_adopt_blocker(orphan, rows, min_overlap):
            continue
        cand = rows[0]
        stopped = max(created[(orphan.stream.key.test_title, orphan.stream.key.service)])
        since = sum(1 for when in valid.get((cand['key'].test_title, cand['key'].service), [])
                    if when > stopped)
        if since < min_rounds:
            continue  # the rounds came from a stream that is not the one we'd adopt into
        moved = _adopt_with_audit(
            session, orphan, cand, actor=actor,
            rule=f'at import: successor imported {since} times since this stream last did '
                 f'(>= {min_rounds}); single successor, started after the orphan stopped, '
                 f'component overlap >= {min_overlap}')
        if moved is not None:
            adopted.append((orphan.stream.key.label, cand['label'], moved))
    return adopted


QUEUE_DIGEST_FINGERPRINT_KEY = 'SCAN_STREAM_QUEUE_DIGEST_FINGERPRINT'


def notify_operator_queue(session, *, stale_days=DEFAULT_STALE_DAYS, now=None, send=None,
                          min_rounds=None) -> dict:
    """Email the security team the orphans the automatic rule left for a person.

    `/config/scan-streams` had the right answer for northwind-frontend all along;
    nobody opened it for 45 days. So the queue now reaches people -- but only
    when it changes, or a standing queue would become a daily email everyone
    learns to delete. The fingerprint of the last queue sent is kept in
    `system_setting`; an empty queue clears it so the next orphan notifies again.

    Recipients are admin and sec_admin users, the same "trusted admins" set the
    analytics pipeline uses. `send` is injectable for tests; it defaults to the
    email service and must return True/False.

    `min_rounds` is passed only while the daily close is on (stream-10, K5): each
    orphan whose successor has not yet made that many valid runs is then marked
    `waiting` ("1/3 runs, ~date") -- the daily job will close it on its own, and
    the mail is the warning that gives a person time to turn the close off. The
    round count is part of the fingerprint only for waiting streams, so a queue
    with nothing waiting fingerprints exactly as before.
    """
    from flask import current_app
    from models import User

    settings = current_app.config.get('SETTINGS_SERVICE')
    report = orphan_stream_report(session, stale_days=stale_days, now=now)
    waiting = {}
    if min_rounds is not None and report:
        waiting = {key: rounds for key, rounds in successor_rounds(
            session, [row['orphan'] for row in report], min_rounds=min_rounds).items() if not rounds.ready}

    def waiting_of(orphan):
        rounds = waiting.get(orphan.stream.key)
        if rounds is None:
            return None
        return {'rounds': rounds.rounds, 'min_rounds': rounds.min_rounds,
                'successor': rounds.successor_label,
                'estimated_close': rounds.estimated_ready.date() if rounds.estimated_ready else None}

    streams = [{
        'product_name': row['product_name'],
        'environment_name': row['environment_name'],
        'stream_label': row['orphan'].stream.key.label,
        'active_findings': row['orphan'].stream.active_findings,
        'suggested_target': row['candidates'][0]['label'] if row['candidates'] else None,
        'waiting': waiting_of(row['orphan']),
    } for row in report]
    total = sum(s['active_findings'] for s in streams)
    last = (settings.get(QUEUE_DIGEST_FINGERPRINT_KEY) if settings else None) or ''

    if not streams:
        if last and settings:
            settings.set(QUEUE_DIGEST_FINGERPRINT_KEY, '')
        return {'sent': False, 'streams': 0, 'findings': 0, 'reason': 'queue empty'}

    def fingerprint_row(row):
        rounds = waiting.get(row['orphan'].stream.key)
        if rounds is None:
            return [row['source_token'], row['orphan'].stream.active_findings]
        return [row['source_token'], row['orphan'].stream.active_findings, rounds.rounds, rounds.min_rounds]

    fingerprint = hashlib.sha256(json.dumps(sorted(
        fingerprint_row(row) for row in report
    )).encode()).hexdigest()
    if fingerprint == last:
        return {'sent': False, 'streams': len(streams), 'findings': total, 'reason': 'unchanged'}

    recipients = [email for (email,) in session.query(User.email).filter(
        User.role.in_(['admin', 'sec_admin']), User.email.isnot(None), User.email != '').all()]
    if send is None:
        from services.email_service import send_scan_stream_queue_digest as send
    sent = bool(send(recipients, streams, total))
    if sent and settings:
        settings.set(QUEUE_DIGEST_FINGERPRINT_KEY, fingerprint)
    return {'sent': sent, 'streams': len(streams), 'findings': total,
            'reason': None if sent else 'send failed'}


def _setting_bool(settings, key):
    from services.settings_service import parse_bool
    default = _registry_default(key)
    return parse_bool(settings.get(key), default, key=key) if settings else default


def _setting_number(settings, key, kind, default):
    try:
        value = settings.get(key, '') if settings else ''
        return kind(value) if value not in (None, '') else default
    except (TypeError, ValueError):
        return default


def run_daily_stream_sweep(session, settings, *, today=None, now=None, send=None) -> dict:
    """The daily orphan-stream job (app.py `scan_stream_auto_adopt_job`): adopt, then close, then the digest.

    The two switches are read independently (stream-10, K6). Until 2026-10-04 the job returned before the close
    step whenever adoption was off, so `SCAN_STREAM_AUTO_CLOSE_ENABLED` only worked while adoption was on too. With
    both off nothing runs and no daily slot is claimed.

    One `ScheduledJobClaim` per day (the atomic claim) before any work, under the same
    job name as before so a deploy day cannot run twice; each step then records its own `job_run`, so one appearing
    to fail in Job Health never hides the other. Both report `processed` as findings: moved by adoption, closed by
    the close.
    """
    from datetime import date
    from services.job_health_service import job_run
    from services.vuln_intel_service import _claim_vuln_intel_daily_slot

    adopt_enabled = _setting_bool(settings, 'SCAN_STREAM_AUTO_ADOPT_ENABLED')
    close_enabled = _setting_bool(settings, 'SCAN_STREAM_AUTO_CLOSE_ENABLED')
    result = {'claimed': False, 'adopt': None, 'close': None, 'digest': None}
    if not adopt_enabled and not close_enabled:
        return result
    if not _claim_vuln_intel_daily_slot(session, today or date.today(), job_name=AUTO_ADOPT_JOB_NAME):
        return result
    result['claimed'] = True

    if adopt_enabled:
        with job_run('scan_stream_auto_adopt') as outcome:
            min_overlap = _setting_number(settings, 'SCAN_STREAM_AUTO_ADOPT_MIN_OVERLAP', float, 0)
            summary = auto_adopt_orphan_streams(
                session, now=now, min_overlap=min_overlap or DEFAULT_AUTO_ADOPT_MIN_OVERLAP)
            outcome.report(succeeded=len(summary['adopted']), failed=summary['failed'],
                           processed=sum(moved for _, _, moved in summary['adopted']))
            logger.info("Scan stream auto-adoption: adopted=%s left_for_operator=%d failed=%d",
                        summary['adopted'], len(summary['left_for_operator']), summary['failed'])
            result['adopt'] = summary

    # 2026-09-25: whatever adoption did not claim is closed instead of parked in the operator queue, once its
    # successor has made `min_rounds` valid runs (stream-10). Runs after adoption, never before: it re-detects
    # orphans, so a stream adopted a moment ago is not also closed.
    min_rounds = max(1, _setting_number(settings, 'SCAN_STREAM_AUTO_ADOPT_MIN_ROUNDS', int,
                                        DEFAULT_AUTO_ADOPT_MIN_ROUNDS))
    if close_enabled:
        with job_run('scan_stream_auto_close') as outcome:
            summary = auto_close_orphan_streams(session, now=now, min_rounds=min_rounds)
            outcome.report(succeeded=len(summary['closed_streams']),
                           failed=summary['failed'] + summary['audit_failed'],
                           skipped=len(summary['waiting']), processed=summary['closed_findings'])
            logger.info("Scan stream auto-close: closed_streams=%s closed_findings=%d left_urgent=%d "
                        "waiting=%s failed=%d audit_failed=%d held_back=%d moved_issue_links=%d "
                        "no_longer_orphan=%d",
                        summary['closed_streams'], summary['closed_findings'], summary['left_urgent'],
                        summary['waiting'], summary['failed'], summary['audit_failed'], summary['held_back'],
                        summary['moved_issue_links'], summary['no_longer_orphan'])
            result['close'] = summary

    # What is left after adoption and closing reaches people, but only when it changes: urgent findings the close
    # skipped, close failures, and -- while the close is on -- the streams still waiting for their successor's runs.
    try:
        result['digest'] = notify_operator_queue(session, now=now, send=send,
                                                 min_rounds=min_rounds if close_enabled else None)
        logger.info("Scan stream queue digest: %s", result['digest'])
    except Exception as digest_err:
        session.rollback()
        logger.error("Scan stream queue digest failed: %s", digest_err)
    return result


def orphaned_finding_ids(session, environment_ids, finding_ids, *, now=None) -> set:
    """Which of these findings sit in a stream no import belongs to any more.

    For the project page: northwind-frontend's Tag Release showed 12 open Trivy
    findings while its Scan Coverage looked clean, because coverage reads each
    stream's latest scan and the page reads every active finding. Marking the
    rows is what makes the two screens stop contradicting each other silently.

    Cost is bounded by the environments, never by the findings: one detection
    pass per environment (a project has a handful), then one query for the
    whole page.
    """
    finding_ids = [fid for fid in finding_ids if fid is not None]
    if not finding_ids or not environment_ids:
        return set()
    orphans = []
    for environment_id in set(environment_ids):
        orphans.extend(find_orphan_streams(session, environment_id=environment_id, now=now))
    if not orphans:
        return set()
    slices = or_(*[sa_and(*o.stream.key.filters()) for o in orphans])
    return {fid for (fid,) in session.execute(
        select(NativeFinding.id)
        .join(NativeTest, NativeFinding.test_id == NativeTest.id)
        .where(NativeFinding.id.in_(finding_ids), NativeFinding.active.is_(True), slices)
    ).all()}
