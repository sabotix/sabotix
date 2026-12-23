"""RPT-06 part 2: the comparison (delta) report's engine: two points of one Environment, and what changed between them.

A customer puts a report next to an earlier one and asks what was fixed, what is new, what is still open and what a
person decided in between. This module answers from the database; the template (part 3) and the routes (part 4) come
later. `resolve_delta_scope` checks that the two points belong together, `collect_delta` reads one JSON-safe dict that
`scan_report_service.snapshot_hash` fingerprints like an environment report's data, and `count_rows_delta` is the
request-time row cap.

The two points (user decision K1: run to run, and report to report or to now)
    * Baseline: a ready environment report of this environment (`report:<id>`) or one of its scan runs
      (`import:<id>`).
    * Target: `latest` (the newest run of each stream, states as they are now), a later report, or a later run.
    * A run baseline fixes the scan stream: the target is a later run of that stream or its latest run. A report
      baseline keeps the report's streams (its scanner, its single run, or every stream of the scanner); a report on
      the environment's current state is compared only with another such report or with now.

Membership: which findings each point holds
    * A run point: the findings its scan runs observed (`NativeFindingObservation`), less the ones that run closed
      (outcome `closed`: "not seen, so closed"). A report point uses the runs the report covered: the ones its stored
      snapshot names, its single run, or for a "latest run" report the newest run of each stream at the time it was
      generated (`streams_as_of`). The current-state point: every finding of the environment's streams that existed
      then.
    * Duplicates and findings under review are never in a customer document; the minimum severity applies to both
      points. Both are the finding row's flags and severity now.
    * Identity across runs is the finding row (`n_finding.id`): dedup matches a scanner's result to the stored row
      (the tool's id first, then the identity hash, then the SAST-05 line move of a false positive), keeps the row,
      and writes a `seen_*`, `reactivated` or `relocated` observation. Two streams never share an identity.

The state of a finding at each point
    * `latest`: its state now (`scan_report_service._state_of`, the robust-active rule for open).
    * A report with a stored snapshot (K2): the state that report printed. The snapshot is trusted only when its hash
      equals the report's `snapshot_sha256`; otherwise the comparison is refused (the data was altered).
    * Otherwise it is reconstructed from dated records (K4), in `_state_of`'s order: false positive (a decision bundle
      in force then), risk accepted (an approved revision listing it, until a lifecycle event moved it out), out of
      scope (lifecycle events), fixed (a closing observation or decision, until a reopening one), else open. A
      decision no record dates (a flag set by an old path, an acceptance whose end is not recorded) is taken as it is
      now and the finding is listed as `uncertain` with the reason, so the document can say what it cannot know.

The buckets (B0 and B1: what each point holds and had not been fixed by then)
    * new: in B1, not in B0 (`reopened` when it existed and was fixed at the baseline);
    * fixed: in B0, not in B1, and fixed at the target;
    * changed: in B0 with another state at the target (risk accepted, false positive, out of scope, or back to open);
    * ongoing: in both, same state;
    * unseen_open: in B0, not seen by the target's runs, and not fixed. K3: never counted as fixed. A scoped, failed
      or late run (a run scan included, RUNSCAN-01) does not close what it did not look at.
    A finding record deleted since the baseline is seen only through a snapshot: it is matched to a new finding of the
    target by its scanner id and location when exactly one fits (`matched_by='scanner_id'`), else listed as removed.
    A finding dedup later merged into another (`duplicate`) leaves both points; with a snapshot it is listed as
    removed with that reason.
"""
import hmac
import json
import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone

from sqlalchemy import and_, not_, or_
from sqlalchemy.orm import load_only

from models import db
from models.native import (
    NativeFalsePositive, NativeFalsePositiveFinding, NativeFinding, NativeFindingLifecycleEvent,
    NativeFindingObservation, NativeRiskAcceptance, NativeRiskAcceptanceFinding, NativeRiskAcceptanceRevision,
    NativeScanReport, NativeTest, NativeTestImport,
)
from services import scan_report_audit
from services import scan_report_service as base
from services.scan_report_service import (
    DEFAULT_MIN_SEVERITY, RUN_CURRENT, RUN_IMPORT, RUN_LATEST, SCAN_REPORT_MAX_DETAILED, SCAN_REPORT_TABLE_PDF_FROM_ROWS,
    SEVERITIES, SNAPSHOT_SCHEMA, STATES, NoScanRun, ScanReportError, ScopeTooLarge,
)
from utils.errors import N_

SCAN_REPORT_MAX_ROWS = SCAN_REPORT_TABLE_PDF_FROM_ROWS

logger = logging.getLogger(__name__)

#: `data['kind']` and `n_scan_report.kind` of a comparison (K6: the same `SR-` number series).
KIND = NativeScanReport.KIND_DELTA

POINT_LATEST, POINT_REPORT, POINT_IMPORT = 'latest', 'report', 'import'
MEMBERSHIP_RUN, MEMBERSHIP_CURRENT = 'run', 'current'

BUCKET_NEW, BUCKET_FIXED, BUCKET_UNSEEN, BUCKET_ONGOING, BUCKET_CHANGED = (
    'new', 'fixed', 'unseen_open', 'ongoing', 'changed')
#: The buckets in the order the document prints their tables (plan 3.5, sections 5-9).
BUCKETS = (BUCKET_NEW, BUCKET_FIXED, BUCKET_CHANGED, BUCKET_ONGOING, BUCKET_UNSEEN)
_BUCKET_RANK = {name: rank for rank, name in enumerate(BUCKETS)}

#: Where a point's states come from.
SOURCE_CURRENT, SOURCE_SNAPSHOT, SOURCE_RECONSTRUCTED = 'current', 'snapshot', 'reconstructed'

#: Why a reconstructed state is uncertain: the record that would date the decision does not exist, so the state at
#: the point is taken as it is now. One code per kind of decision.
UNDATED_FALSE_POSITIVE = 'false_positive_undated'
UNDATED_RISK_ACCEPTANCE = 'risk_acceptance_undated'
UNDATED_OUT_OF_SCOPE = 'out_of_scope_undated'
UNDATED_CLOSURE = 'closure_undated'

#: What the document must say it could not see (`data['limits']`; the template words them).
LIMIT_BASELINE_RECONSTRUCTED = 'baseline_reconstructed'        # no snapshot: the baseline states come from dates
LIMIT_BASELINE_PARTLY = 'baseline_partly_reconstructed'        # a snapshot, but some findings were not in it
LIMIT_TARGET_RECONSTRUCTED = 'target_reconstructed'
LIMIT_DELETED_UNSEEN = 'deleted_findings_unseen'               # no snapshot: a deleted finding record is invisible
LIMIT_UNDATED = 'undated_decisions'                            # some findings are `uncertain`
LIMIT_NO_RUN = 'current_state_membership'                      # no runs compared: nothing can be "not seen"

#: Why a finding the baseline snapshot listed is in neither point.
REMOVED_DELETED, REMOVED_DUPLICATE = 'deleted', 'duplicate'

_STATE_FIXED, _STATE_OPEN = 'fixed', 'open'
#: `_state_of`'s order: the first decision in force names the state.
_DIMENSIONS = (('fp', 'false_positive', UNDATED_FALSE_POSITIVE), ('ra', 'risk_accepted', UNDATED_RISK_ACCEPTANCE),
               ('oos', 'out_of_scope', UNDATED_OUT_OF_SCOPE), ('closed', _STATE_FIXED, UNDATED_CLOSURE))
#: The observation outcomes that date an opening or a closing (a `seen_*` one changes nothing for a closed finding
#: that was not reopened).
_DATING_OUTCOMES = ('new', 'reactivated', 'closed')
_OPTION_KEYS = ('min_severity', 'detail', 'appendix_b', 'language', 'classification', 'prepared_for', 'title')
_REMOVED_KEYS = ('id', 'title', 'severity', 'state', 'tool', 'location', 'line', 'cwe', 'cve', 'scanner_id',
                 'owasp_2025', 'owasp_2025_source', 'category')


class SnapshotMismatch(ScanReportError):
    """A report's stored data snapshot does not hash to the report's `snapshot_sha256`: refused, never trusted."""


# -- points and scope -----------------------------------------------------------------------------------------------

def _naive(value):
    """A datetime as the database keeps it: naive UTC."""
    if value is None or not isinstance(value, datetime):
        return value
    if value.tzinfo is not None:
        value = value.astimezone(timezone.utc).replace(tzinfo=None)
    return value


def parse_point(value):
    """`(kind, id)` of a point: `latest` (or empty) is `('latest', None)`, `report:<id>` and `import:<id>` name a row;
    a `NativeScanReport` or `NativeTestImport` names itself. Anything else is refused (a form posts fixed values)."""
    if value is None or value == '' or value == POINT_LATEST:
        return POINT_LATEST, None
    if isinstance(value, NativeScanReport):
        return POINT_REPORT, value.id
    if isinstance(value, NativeTestImport):
        return POINT_IMPORT, value.id
    text = str(value).strip()
    kind, separator, raw = text.partition(':')
    if separator and kind in (POINT_REPORT, POINT_IMPORT) and raw.isascii() and raw.isdigit() and len(raw) <= 12:
        return kind, int(raw)
    raise ScanReportError(N_('Unknown comparison point: %(point)s.'), point=text[:40])


@dataclass
class Point:
    """One side of a comparison. `moment` is when it was (None for `latest`: now, read as the rows are now);
    `snapshot` is the report's verified data snapshot, when it has one."""
    kind: str
    moment: datetime | None = None
    report: NativeScanReport | None = None
    test_import: NativeTestImport | None = None
    snapshot: dict | None = None

    @property
    def token(self):
        if self.kind == POINT_REPORT:
            return f'{POINT_REPORT}:{self.report.id}'
        if self.kind == POINT_IMPORT:
            return f'{POINT_IMPORT}:{self.test_import.id}'
        return POINT_LATEST

    @property
    def state_source(self):
        """Where this side's states come from, as a whole (a finding missing from a snapshot is reconstructed)."""
        if self.kind == POINT_LATEST:
            return SOURCE_CURRENT
        return SOURCE_SNAPSHOT if self.snapshot is not None else SOURCE_RECONSTRUCTED


@dataclass
class DeltaScope:
    """What a comparison covers: one environment, its scanner (None: every scanner of the report), the scan streams
    (`tests`), the two points, how membership is read (`run` or `current`) and the normalised options. `report` is
    the queued row when there is one (it supplies the document control section)."""
    environment: object
    project: object
    scan_tool: object
    baseline: Point
    target: Point
    membership: str
    tests: list
    options: dict
    report: NativeScanReport | None = None
    notes: list = field(default_factory=list)

    #: Part 4: `scan_report_service.enqueue`, `collect_for` and `runs_without_scan_metadata` pick their path by it
    #: (a class attribute, not a field, as on `ReportScope`).
    kind = KIND

    @property
    def mode(self):
        return KIND


def normalize_delta_options(options=None, baseline_report=None):
    """The comparison form's choices, every key present. There is no state choice: the buckets are the states. The
    minimum severity defaults to the baseline report's, else `DEFAULT_MIN_SEVERITY`."""
    raw = dict(options or {})
    floor = ((baseline_report.options or {}).get('min_severity') if baseline_report is not None else None)
    if floor not in SEVERITIES:
        floor = DEFAULT_MIN_SEVERITY
    picked = {key: raw.get(key) for key in _OPTION_KEYS}
    picked['min_severity'] = raw.get('min_severity') or floor
    normalised = base.normalize_options(picked)
    return {key: normalised[key] for key in _OPTION_KEYS}


def _environment_report(s, environment, report_id):
    report = s.get(NativeScanReport, report_id)
    if report is None or report.environment_id is None or report.environment_id != environment.id:
        raise ScanReportError(N_('The chosen report does not belong to this environment.'))
    if report.kind != NativeScanReport.KIND_ENVIRONMENT:
        raise ScanReportError(N_('Only an environment report can be compared.'))
    if report.status != NativeScanReport.STATUS_READY or report.generated_at is None:
        raise ScanReportError(N_('The chosen report is not ready.'))
    return report


def _environment_import(s, environment, import_id):
    run = s.get(NativeTestImport, import_id)
    if run is None or run.test is None or run.test.environment_id != environment.id:
        raise ScanReportError(N_('The chosen scan run does not belong to this environment.'))
    if (run.routing or {}).get(NativeTestImport.MOVE_TWIN_KEY) is not None:
        raise ScanReportError(N_('The chosen entry is not a scan run.'))
    return run


def _report_streams(s, environment, report):
    """`(scan_tool, membership, tests)` of an environment report: the streams it spoke about, as `resolve_scope` and
    `_streams` chose them. Refused when the scanner or the single run it covered no longer exists."""
    options = report.options or {}
    run = options.get('run') or RUN_LATEST
    if report.scan_tool_id is None and options.get('scan_tool_id'):
        raise ScanReportError(N_('The scanner that report covered no longer exists.'))
    if run == RUN_IMPORT or report.test_import_id is not None:
        if report.test_import is None or report.test_import.test is None:
            raise ScanReportError(N_('The scan run that report covered no longer exists.'))
        test = report.test_import.test
        return report.scan_tool or test.scan_tool, MEMBERSHIP_RUN, [test]
    query = s.query(NativeTest).filter(NativeTest.environment_id == environment.id)
    if run != RUN_CURRENT:
        query = query.filter(NativeTest.scan_tool_id != None)                                    # noqa: E711
    if report.scan_tool is not None:
        query = query.filter(NativeTest.scan_tool_id == report.scan_tool.id)
    membership = MEMBERSHIP_CURRENT if run == RUN_CURRENT else MEMBERSHIP_RUN
    return report.scan_tool, membership, query.order_by(NativeTest.id).all()


def verified_snapshot(report):
    """The report's stored data snapshot when it can be trusted, None when it has none (made before migration 217,
    or over the size limit) or holds a layout this reader does not know. Raises `SnapshotMismatch` when the stored
    bytes do not read or do not hash to `snapshot_sha256`: that is altered evidence, and a comparison built on it
    would be too."""
    if report.snapshot_data is None:
        return None
    data = base.load_snapshot(report)
    expected = (report.snapshot_sha256 or '').strip().lower()
    if data is None or not expected or not hmac.compare_digest(base.snapshot_hash(data), expected):
        logger.warning('Scan report %s: its stored snapshot does not match its hash; the comparison is refused.',
                       report.report_no)
        raise SnapshotMismatch(N_('The stored data of report %(report_no)s does not match its fingerprint, so it '
                                  'cannot be the baseline of a comparison.'), report_no=report.report_no)
    findings = data.get('findings')
    if (data.get('kind', NativeScanReport.KIND_ENVIRONMENT) != NativeScanReport.KIND_ENVIRONMENT
            or not isinstance(findings, list)
            or not all(isinstance(r, dict) and isinstance(r.get('id'), int) for r in findings)):
        logger.info('Scan report %s: its snapshot layout is not one a comparison reads; states are reconstructed.',
                    report.report_no)
        return None
    return data


def resolve_delta_scope(environment, baseline, target=POINT_LATEST, options=None, report=None, session=None):
    """The scope of a comparison of `environment` from `baseline` to `target` (tokens `report:<id>`, `import:<id>`,
    `latest`, or the rows themselves). Access is the caller's business; this checks that the pieces belong together
    and refuses with a `ScanReportError` otherwise: a point of another environment, a report that is not a ready
    environment report, a target that is not later than the baseline, the same run or report twice, a run of another
    stream, a current-state report against runs, and a stored snapshot that does not match its hash."""
    s = session if session is not None else db.session
    if environment is None:
        raise ScanReportError(N_('The environment does not exist.'))
    project = environment.product          # NativeEnvironment.product_id, never .engagement
    if project is None:
        raise ScanReportError(N_('This environment is not linked to a project.'))
    b_kind, b_id = parse_point(baseline)
    t_kind, t_id = parse_point(target)
    if b_kind == POINT_LATEST:
        raise ScanReportError(N_('Choose a baseline: an earlier report or scan run of this environment.'))

    baseline_report = None
    if b_kind == POINT_REPORT:
        baseline_report = _environment_report(s, environment, b_id)
        scan_tool, membership, tests = _report_streams(s, environment, baseline_report)
        b_point = Point(POINT_REPORT, _naive(baseline_report.generated_at), report=baseline_report,
                        snapshot=verified_snapshot(baseline_report))
    else:
        run = _environment_import(s, environment, b_id)
        scan_tool, membership, tests = run.test.scan_tool, MEMBERSHIP_RUN, [run.test]
        b_point = Point(POINT_IMPORT, _naive(run.created), test_import=run)
    stream_ids = {t.id for t in tests}

    if t_kind == POINT_LATEST:
        t_point = Point(POINT_LATEST)
    elif t_kind == POINT_REPORT:
        if b_kind != POINT_REPORT:
            raise ScanReportError(N_('A comparison that starts at a scan run ends at a later run of the same scan '
                                     'stream, or at its latest run.'))
        target_report = _environment_report(s, environment, t_id)
        if target_report.id == baseline_report.id:
            raise ScanReportError(N_('The baseline and the target are the same report.'))
        if target_report.scan_tool_id != baseline_report.scan_tool_id:
            raise ScanReportError(N_('Both reports must cover the same scanner.'))
        _tool, t_membership, t_tests = _report_streams(s, environment, target_report)
        if t_membership != membership:
            raise ScanReportError(N_('A report on the current state is compared only with another report on the '
                                     'current state, or with now.'))
        single = (baseline_report.test_import_id is not None or target_report.test_import_id is not None)
        if single and {t.id for t in t_tests} != stream_ids:
            raise ScanReportError(N_('A report on a single scan run is compared only with a report on the same scan '
                                     'stream.'))
        t_point = Point(POINT_REPORT, _naive(target_report.generated_at), report=target_report,
                        snapshot=verified_snapshot(target_report))
    else:
        run = _environment_import(s, environment, t_id)
        if membership != MEMBERSHIP_RUN:
            raise ScanReportError(N_('A report on the current state is compared only with another report on the '
                                     'current state, or with now.'))
        if b_kind == POINT_IMPORT and run.id == b_point.test_import.id:
            raise ScanReportError(N_('The baseline and the target are the same scan run.'))
        if run.test_id not in stream_ids:
            raise ScanReportError(N_('The target run does not belong to the scan stream of the baseline.'))
        t_point = Point(POINT_IMPORT, _naive(run.created), test_import=run)

    if t_point.moment is not None and (b_point.moment is None or t_point.moment <= b_point.moment):
        raise ScanReportError(N_('The target must be later than the baseline.'))

    opts = normalize_delta_options(options, baseline_report=baseline_report)
    opts['baseline'], opts['target'] = b_point.token, t_point.token
    opts['scan_tool_id'] = scan_tool.id if scan_tool is not None else None
    return DeltaScope(environment=environment, project=project, scan_tool=scan_tool, baseline=b_point,
                      target=t_point, membership=membership, tests=tests, options=opts, report=report)


def scope_for_delta_report(report, session=None):
    """The scope a stored comparison row asks for: its baseline column, its target and options, the row's language,
    label, recipient and title laid over them, and the row itself (for the document control section)."""
    if report.kind != KIND:
        raise ScanReportError(N_('This report is not a comparison.'))
    options = dict(report.options or {})
    options.update(language=report.language, classification=report.classification,
                   prepared_for=report.prepared_for, title=report.title)
    if report.baseline_report_id is not None:
        baseline = f'{POINT_REPORT}:{report.baseline_report_id}'
    elif report.baseline_test_import_id is not None:
        baseline = f'{POINT_IMPORT}:{report.baseline_test_import_id}'
    else:
        raise ScanReportError(N_('The baseline of this comparison no longer exists.'))
    return resolve_delta_scope(report.environment, baseline, options.get('target') or POINT_LATEST, options,
                               report=report, session=session)


def row_values(scope):
    """The `n_scan_report` columns a comparison request writes besides the RPT-01 ones (for `enqueue`, part 4):
    the kind, the baseline (report or run), the target run when the target is one, and the options with both
    points as tokens."""
    target_run = scope.target.test_import if scope.target.kind == POINT_IMPORT else None
    return {
        'kind': KIND,
        'baseline_report_id': scope.baseline.report.id if scope.baseline.kind == POINT_REPORT else None,
        'baseline_test_import_id': (scope.baseline.test_import.id if scope.baseline.kind == POINT_IMPORT else None),
        'test_import_id': target_run.id if target_run is not None else None,
        'scan_tool_id': scope.scan_tool.id if scope.scan_tool is not None else None,
        'options': dict(scope.options),
    }


# -- membership -----------------------------------------------------------------------------------------------------

def streams_as_of(s, tests, moment):
    """{test id: its newest scan run created at or before `moment`}: what "the latest run" meant then. One row per
    test, like `scan_report_service._latest_imports`."""
    from sqlalchemy import func
    ids = [t.id for t in tests]
    if not ids:
        return {}
    ranked = (s.query(NativeTestImport.id.label('import_id'),
                      func.row_number().over(partition_by=NativeTestImport.test_id,
                                             order_by=(NativeTestImport.created.desc(),
                                                       NativeTestImport.id.desc())).label('rank'))
              .filter(NativeTestImport.test_id.in_(ids), NativeTestImport.is_scan(),
                      NativeTestImport.created <= moment)
              .subquery())
    runs = (s.query(NativeTestImport).join(ranked, ranked.c.import_id == NativeTestImport.id)
            .filter(ranked.c.rank == 1).all())
    return {run.test_id: run for run in runs}


def side_imports(s, scope, point):
    """{test id: the scan run} a point stands for, per stream of the scope."""
    if point.kind == POINT_LATEST:
        return base._latest_imports(s, scope.tests)
    stream_ids = {t.id for t in scope.tests}
    if point.kind == POINT_REPORT and point.snapshot is not None:
        ids = [st['import']['id'] for st in point.snapshot.get('streams') or []
               if isinstance(st, dict) and isinstance(st.get('import'), dict)
               and isinstance(st['import'].get('id'), int)]
        runs = s.query(NativeTestImport).filter(NativeTestImport.id.in_(ids or [-1])).all()
        return {run.test_id: run for run in runs if run.test_id in stream_ids}
    if point.kind == POINT_REPORT and point.report.test_import is not None:
        run = point.report.test_import
        return {run.test_id: run}
    runs = streams_as_of(s, scope.tests, point.moment)
    if point.kind == POINT_IMPORT:
        runs[point.test_import.test_id] = point.test_import
    return runs


def _finding_conditions(scope):
    n = NativeFinding
    conditions = [n.duplicate == False, n.under_review == False]                                 # noqa: E712
    if scope.options['min_severity'] != SEVERITIES[-1]:
        conditions.append(n.severity.in_(SEVERITIES[:SEVERITIES.index(scope.options['min_severity']) + 1]))
    return conditions


_OUTCOME_RANK = {'seen_unchanged': 1, 'seen_updated': 2, 'relocated': 3, 'reactivated': 4, 'new': 5}


def run_members(s, scope, import_ids):
    """{finding id: its outcome in those runs} for the findings the runs observed and did not close, within the
    scope's severity floor, never a duplicate or a finding under review."""
    if not import_ids:
        return {}
    obs = NativeFindingObservation
    rows = (s.query(obs.finding_id, obs.outcome).join(NativeFinding, NativeFinding.id == obs.finding_id)
            .filter(obs.test_import_id.in_(import_ids), obs.environment_id == scope.environment.id,
                    obs.outcome != 'closed', *_finding_conditions(scope)).all())
    members = {}
    for finding_id, outcome in rows:
        if _OUTCOME_RANK.get(outcome, 0) >= _OUTCOME_RANK.get(members.get(finding_id), 0):
            members[finding_id] = outcome
    return members


def current_members(s, scope, moment=None):
    """{finding id: None} for the current-state point: the findings of the scope's streams that existed at `moment`
    and were not certainly fixed by then (a `mitigated` at or before it; reconstruction decides the rest). With no
    `moment`: the ones that exist now and are not fixed."""
    n = NativeFinding
    query = (s.query(n.id).filter(n.test_id.in_([t.id for t in scope.tests] or [-1]), *_finding_conditions(scope)))
    if moment is None:
        query = query.filter(not_(base._state_predicates()['fixed']))
    else:
        query = query.filter(or_(n.created <= moment, and_(n.created == None, n.date <= moment.date())),  # noqa: E711
                             or_(n.mitigated == None, n.mitigated > moment))                              # noqa: E711
    return {row[0]: None for row in query.all()}


def members(s, scope, point):
    """`(members, runs)` of a point: {finding id: outcome or None} and {test id: scan run}."""
    runs = side_imports(s, scope, point)
    if scope.membership == MEMBERSHIP_CURRENT:
        return current_members(s, scope, point.moment), runs
    return run_members(s, scope, [run.id for run in runs.values()]), runs


def count_rows_delta(scope, session=None):
    """How many findings the two points hold together, before states are read: what `SCAN_REPORT_MAX_ROWS` caps at
    request time (`collect_delta` refuses on the same number)."""
    s = session if session is not None else db.session
    held_before, _runs = members(s, scope, scope.baseline)
    held_after, _runs = members(s, scope, scope.target)
    return len(set(held_before) | set(held_after))


# -- the state at a point -------------------------------------------------------------------------------------------

@dataclass
class _History:
    """The dated records of a set of findings, each a list of `(when, on)` signals per decision dimension."""
    fp_bundles: dict = field(default_factory=dict)       # finding id -> [(created_at, retired_at)]
    signals: dict = field(default_factory=dict)          # (finding id, dimension) -> [(when, on)]
    observed: dict = field(default_factory=dict)         # finding id -> earliest run time it was observed

    def add(self, finding_id, dimension, when, on):
        if when is not None:
            self.signals.setdefault((finding_id, dimension), []).append((_naive(when), on))


_PAYLOAD_DIMENSIONS = {'false_p': 'fp', 'risk_accepted': 'ra', 'out_of_scope': 'oos'}
#: `finding_state_service._state_label`'s order: an event's state is the first of these that holds, so every label
#: before it did not hold then. 'active' is first; 'closed' is an inactive finding with no flag at all.
_LABEL_ORDER = ('active', 'false_positive', 'risk_accepted', 'mitigated', 'out_of_scope', 'duplicate', 'closed')
_LABEL_DIMENSION = {'false_positive': 'fp', 'risk_accepted': 'ra', 'mitigated': 'closed', 'out_of_scope': 'oos',
                    'closed': 'closed'}
_EVENT_TYPE_SIGNAL = {'false_positive': ('fp', True), 'risk_accepted': ('ra', True), 'out_of_scope': ('oos', True),
                      'mitigated': ('closed', True), 'ra_expired_reopened': ('ra', False)}


def event_signals(event_type, old_state, new_state, payload_json):
    """{dimension: on} a lifecycle event says, most explicit source first: the transition's own payload
    (`status_type`, `value`), then the event type, then the state label it left the finding in (that label held and
    every label before it in `_state_label`'s order did not: a risk-accepted finding marked false positive is still
    risk accepted underneath, so that event says nothing about the acceptance), and only for an unknown new label the
    label it left."""
    found = {}
    payload = None
    if payload_json:
        try:
            payload = json.loads(payload_json)
        except ValueError:
            payload = None
    if isinstance(payload, dict) and isinstance(payload.get('value'), bool):
        kind = payload.get('status_type')
        if kind in _PAYLOAD_DIMENSIONS:
            found[_PAYLOAD_DIMENSIONS[kind]] = payload['value']
        elif kind == 'active':
            found['closed'] = not payload['value']
    if event_type in _EVENT_TYPE_SIGNAL:
        found.setdefault(*_EVENT_TYPE_SIGNAL[event_type])
    if new_state == 'active':
        for dimension in ('fp', 'ra', 'oos', 'closed'):
            found.setdefault(dimension, False)
    elif new_state in _LABEL_ORDER:
        held = _LABEL_DIMENSION.get(new_state)
        if held is not None:
            found.setdefault(held, True)
        for label in _LABEL_ORDER[1:_LABEL_ORDER.index(new_state)]:
            dimension = _LABEL_DIMENSION.get(label)          # 'duplicate' is no decision a report reads
            if dimension is not None and dimension != held:
                found.setdefault(dimension, False)
    elif old_state in _LABEL_DIMENSION and old_state != 'closed':
        found.setdefault(_LABEL_DIMENSION[old_state], False)
    return found


def _load_history(s, findings):
    """Every dated record of `findings` that says when a decision began or ended or when the finding was closed or
    reopened: false-positive bundles, approved risk-acceptance revisions, lifecycle events, observations that opened
    or closed it, and its `mitigated` time."""
    history = _History()
    ids = list(findings)
    for part in base._chunks(ids):
        for finding_id, created_at, retired_at in (
                s.query(NativeFalsePositiveFinding.finding_id, NativeFalsePositive.created_at,
                        NativeFalsePositive.retired_at)
                .join(NativeFalsePositive, NativeFalsePositive.id == NativeFalsePositiveFinding.false_positive_id)
                .filter(NativeFalsePositiveFinding.finding_id.in_(part)).all()):
            history.fp_bundles.setdefault(finding_id, []).append((_naive(created_at), _naive(retired_at)))

        links = (s.query(NativeRiskAcceptanceFinding.finding_id, NativeRiskAcceptance.id,
                         NativeRiskAcceptance.approved_at)
                 .join(NativeRiskAcceptance, NativeRiskAcceptance.id == NativeRiskAcceptanceFinding.risk_acceptance_id)
                 .filter(NativeRiskAcceptanceFinding.finding_id.in_(part),
                         NativeRiskAcceptance.approved_at != None).all())                         # noqa: E711
        revisions = {}
        ra_ids = sorted({ra_id for _finding_id, ra_id, _approved_at in links})
        for ra_id, decided_at, listed in (
                s.query(NativeRiskAcceptanceRevision.risk_acceptance_id, NativeRiskAcceptanceRevision.decided_at,
                        NativeRiskAcceptanceRevision.finding_ids_json)
                .filter(NativeRiskAcceptanceRevision.risk_acceptance_id.in_(ra_ids or [-1]),
                        NativeRiskAcceptanceRevision.status.in_(('approved', 'superseded')),
                        NativeRiskAcceptanceRevision.decided_at != None).all()):                 # noqa: E711
            try:
                listed_ids = {int(x) for x in json.loads(listed or '[]')}
            except (TypeError, ValueError):
                listed_ids = set()
            revisions.setdefault(ra_id, []).append((decided_at, listed_ids))
        for finding_id, ra_id, approved_at in links:
            # Each approval of a revision that lists the finding starts (or renews) its acceptance; a bundle with no
            # revision listing it (made before revisions) starts at its approval.
            starts = [when for when, listed in revisions.get(ra_id, ()) if finding_id in listed] or [approved_at]
            for when in starts:
                history.add(finding_id, 'ra', when, True)

        for finding_id, event_type, old_state, new_state, payload_json, created_at in (
                s.query(NativeFindingLifecycleEvent.finding_id, NativeFindingLifecycleEvent.event_type,
                        NativeFindingLifecycleEvent.old_state, NativeFindingLifecycleEvent.new_state,
                        NativeFindingLifecycleEvent.payload_json, NativeFindingLifecycleEvent.created_at)
                .filter(NativeFindingLifecycleEvent.finding_id.in_(part)).all()):
            for dimension, on in event_signals(event_type, old_state, new_state, payload_json).items():
                history.add(finding_id, dimension, created_at, on)

        obs = NativeFindingObservation
        for finding_id, outcome, run_created in (
                s.query(obs.finding_id, obs.outcome, NativeTestImport.created)
                .join(NativeTestImport, NativeTestImport.id == obs.test_import_id)
                .filter(obs.finding_id.in_(part), obs.outcome.in_(_DATING_OUTCOMES)).all()):
            history.add(finding_id, 'closed', run_created, outcome == 'closed')
            when = _naive(run_created)
            if when is not None and (finding_id not in history.observed or when < history.observed[finding_id]):
                history.observed[finding_id] = when

    for finding in findings.values():
        if finding.mitigated is not None:
            history.add(finding.id, 'closed', finding.mitigated, True)
    for key in history.signals:
        history.signals[key].sort(key=lambda signal: signal[0])
    return history


def _current_flags(finding):
    closed = finding.mitigated is not None or not (finding.active or finding.false_p or finding.risk_accepted
                                                   or finding.out_of_scope)
    return {'fp': bool(finding.false_p), 'ra': bool(finding.risk_accepted), 'oos': bool(finding.out_of_scope),
            'closed': bool(closed)}


def _dimension_at(signals, moment, current):
    """`(on at moment, uncertain)` from a dimension's dated signals. The last signal at or before `moment` decides;
    with none, the decision was not in force (a finding starts open and undecided). When the records do not explain
    the flag as it is now (it is on with no dated start, or off while the last record says on), a change happened at
    a time nothing records: if that unrecorded change may lie before `moment`, the state is taken as it is now and
    reported as uncertain."""
    before = [on for when, on in signals if when <= moment]
    value = before[-1] if before else False
    last = signals[-1] if signals else None
    explained = (last[1] == current) if last is not None else not current
    if not explained and (last is None or last[0] <= moment):
        return current, True
    return value, False


def _false_positive_at(bundles, moment, current):
    """A false-positive bundle is an interval (created, retired): exact when every bundle is dated and the bundles in
    force now agree with the flag."""
    if any(created is None for created, _retired in bundles):
        return current, True
    live_now = any(retired is None for _created, retired in bundles)
    if live_now != current:
        return current, True
    return any(created <= moment and (retired is None or retired > moment) for created, retired in bundles), False


def state_at(finding, history, moment):
    """`(state, uncertain codes, fixed at)` of a finding at `moment`, reconstructed from dated records in
    `_state_of`'s order. Only the uncertainty of the decisions that were read to reach the state is reported."""
    current = _current_flags(finding)
    uncertain = []
    for dimension, state, code in _DIMENSIONS:
        if dimension == 'fp' and finding.id in history.fp_bundles:
            on, unsure = _false_positive_at(history.fp_bundles[finding.id], moment, current['fp'])
        else:
            on, unsure = _dimension_at(history.signals.get((finding.id, dimension), []), moment, current[dimension])
        if unsure:
            uncertain.append(code)
        if on:
            fixed_at = None
            if dimension == 'closed':
                closings = [when for when, closing in history.signals.get((finding.id, 'closed'), [])
                            if closing and when <= moment]
                fixed_at = closings[-1] if closings else _naive(finding.mitigated)
            return state, uncertain, fixed_at
    return _STATE_OPEN, uncertain, None


def existed_at(finding, history, moment):
    """Whether the finding existed at `moment`: its row was created, or a run observed it, by then."""
    created = _naive(finding.created)
    if created is not None and created <= moment:
        return True
    if created is None and finding.date is not None and finding.date <= moment.date():
        return True
    first = history.observed.get(finding.id)
    return first is not None and first <= moment


def point_states(point, findings, history, ids, held=()):
    """{finding id: {'state', 'source', 'uncertain', 'fixed_on'}} at a point for `ids` (a finding that did not exist
    then is left out; one in `held`, which a point holds, existed). `latest`: the state now; a verified snapshot: the
    state the report printed; otherwise reconstructed (`state_at`)."""
    listed = {}
    if point.snapshot is not None:
        listed = {row['id']: row for row in point.snapshot.get('findings') or []
                  if isinstance(row, dict) and row.get('state') in STATES}
    out = {}
    for finding_id in ids:
        finding = findings[finding_id]
        if point.kind == POINT_LATEST:
            state = base._state_of(finding)
            fixed_on = finding.mitigated if state == _STATE_FIXED else None
            out[finding_id] = {'state': state, 'source': SOURCE_CURRENT, 'uncertain': [],
                               'fixed_on': base._iso(fixed_on.date()) if fixed_on else None}
        elif finding_id in listed:
            row = listed[finding_id]
            out[finding_id] = {'state': row['state'], 'source': SOURCE_SNAPSHOT, 'uncertain': [],
                               'fixed_on': row.get('closed_on') if row['state'] == _STATE_FIXED else None}
        elif finding_id in held or existed_at(finding, history, point.moment):
            state, uncertain, fixed_at = state_at(finding, history, point.moment)
            out[finding_id] = {'state': state, 'source': SOURCE_RECONSTRUCTED, 'uncertain': uncertain,
                               'fixed_on': base._iso(fixed_at.date()) if fixed_at else None}
    return out


def baseline_states(s, scope, finding_ids):
    """{finding id: state entry} at the baseline (plan 3.4): from its snapshot, else reconstructed from dates."""
    findings = _load_findings(s, finding_ids)
    history = _load_history(s, findings) if scope.baseline.kind != POINT_LATEST else _History()
    return point_states(scope.baseline, findings, history, list(findings), held=set(findings))


_STATE_COLUMNS = ('id', 'active', 'mitigated', 'false_p', 'risk_accepted', 'out_of_scope', 'duplicate', 'created',
                  'date', 'severity')


def _load_findings(s, ids):
    found = {}
    for part in base._chunks(sorted(ids)):
        for finding in (s.query(NativeFinding).options(load_only(*[getattr(NativeFinding, c) for c in _STATE_COLUMNS]))
                        .filter(NativeFinding.id.in_(part)).all()):
            found[finding.id] = finding
    return found


# -- the comparison -------------------------------------------------------------------------------------------------

def bucket_of(in_baseline, in_target, baseline_state, target_state):
    """The bucket of one finding. `in_baseline` / `in_target`: held by that point and not fixed by then."""
    if in_target and not in_baseline:
        return BUCKET_NEW
    if not in_baseline:
        return None
    if in_target:
        return BUCKET_ONGOING if baseline_state == target_state else BUCKET_CHANGED
    if target_state == _STATE_FIXED:
        return BUCKET_FIXED
    if target_state != baseline_state:
        return BUCKET_CHANGED
    return BUCKET_UNSEEN


def _point_info(point):
    info = {'kind': point.kind, 'moment': base._iso(point.moment), 'state_source': point.state_source,
            'report_id': None, 'report_no': None, 'generated_at': None, 'snapshot_sha256': None, 'run': None,
            'import_id': None, 'imported_at': None, 'import_status': None}
    if point.report is not None:
        info.update(report_id=point.report.id, report_no=point.report.report_no,
                    generated_at=base._iso(point.report.generated_at),
                    snapshot_sha256=point.report.snapshot_sha256 if point.snapshot is not None else None,
                    run=(point.report.options or {}).get('run') or RUN_LATEST)
    if point.test_import is not None:
        info.update(import_id=point.test_import.id, imported_at=base._iso(point.test_import.created),
                    import_status=point.test_import.status)
    return info


def _stream_rows(s, runs, appendix_b):
    ordered = sorted(runs.values(), key=lambda run: (run.test_id, run.id))
    import_ids = [run.id for run in ordered]
    dates = base._scan_dates(s, import_ids)
    manual = base._manual_scan_info(s, import_ids)
    return [base._stream_row(run.test, run, dates, manual, appendix_b) for run in ordered]


def _removed_rows(s, scope, snapshot, held_ids):
    """The findings the baseline snapshot listed (not fixed, within the severity floor) that neither point holds
    because their record was deleted or dedup merged it into another: `[snapshot row + 'reason']`."""
    floor = SEVERITIES[:SEVERITIES.index(scope.options['min_severity']) + 1]
    candidates = {row['id']: row for row in snapshot.get('findings') or []
                  if isinstance(row, dict) and isinstance(row.get('id'), int) and row['id'] not in held_ids
                  and row.get('state') in STATES and row['state'] != _STATE_FIXED and row.get('severity') in floor}
    if not candidates:
        return []
    duplicates = set()
    existing = set()
    for part in base._chunks(sorted(candidates)):
        for finding_id, duplicate in (s.query(NativeFinding.id, NativeFinding.duplicate)
                                      .filter(NativeFinding.id.in_(part)).all()):
            existing.add(finding_id)
            if duplicate:
                duplicates.add(finding_id)
    removed = []
    for finding_id, row in sorted(candidates.items()):
        if finding_id not in existing:
            reason = REMOVED_DELETED
        elif finding_id in duplicates:
            reason = REMOVED_DUPLICATE
        else:
            continue            # still a finding, just not held now (under review, or no longer seen): not removed
        removed.append({**{key: row.get(key) for key in _REMOVED_KEYS}, 'reason': reason})
    return removed


def _match_removed(removed, rows):
    """Pair a deleted baseline finding with a new finding of the target that has the same scanner id and location,
    when exactly one of each fits (the same Fortify InstanceID after a re-import recreated the row). Returns
    {new row id: removed row}; the pairs leave `removed`."""
    def key(row):
        return (row.get('scanner_id'), row.get('location') or '') if row.get('scanner_id') else None

    deleted = {}
    for row in removed:
        if row['reason'] == REMOVED_DELETED and key(row):
            deleted.setdefault(key(row), []).append(row)
    fresh = {}
    for row in rows:
        if row['bucket'] == BUCKET_NEW and key(row):
            fresh.setdefault(key(row), []).append(row)
    pairs = {}
    for k, olds in deleted.items():
        if len(olds) == 1 and len(fresh.get(k, ())) == 1:
            pairs[fresh[k][0]['id']] = olds[0]
    taken = {id(old) for old in pairs.values()}
    removed[:] = [row for row in removed if id(row) not in taken]
    return pairs


def _owasp_comparison(rows, removed):
    """Per OWASP Top 10 2025 category (and "not mapped"): open at the baseline, open at the target, new, fixed."""
    table = {code: {'code': code, 'baseline_open': 0, 'target_open': 0, 'new': 0, 'fixed': 0}
             for code in base.OWASP_CODES + (base.OWASP_UNMAPPED,)}

    def code_of(row):
        return row['owasp_2025'][0] if row.get('owasp_2025') else base.OWASP_UNMAPPED

    for row in rows:
        entry = table[code_of(row)]
        if row['in_baseline'] and row['baseline_state'] == _STATE_OPEN:
            entry['baseline_open'] += 1
        if row['in_target'] and row['state'] == _STATE_OPEN:
            entry['target_open'] += 1
        if row['bucket'] == BUCKET_NEW:
            entry['new'] += 1
        elif row['bucket'] == BUCKET_FIXED:
            entry['fixed'] += 1
    for row in removed:
        if row['state'] == _STATE_OPEN:
            table[code_of(row)]['baseline_open'] += 1
    return [table[code] for code in base.OWASP_CODES + (base.OWASP_UNMAPPED,)]


def _side_summary(rows, side):
    state_key, source_key = ('baseline_state', 'baseline_state_source') if side == 'baseline' else (
        'state', 'state_source')
    held_key = 'in_baseline' if side == 'baseline' else 'in_target'
    sources = {SOURCE_CURRENT: 0, SOURCE_SNAPSHOT: 0, SOURCE_RECONSTRUCTED: 0}
    uncertain = {}
    for row in rows:
        if not row[held_key] and row.get(state_key) is None:
            continue
        if row.get(source_key) in sources:
            sources[row[source_key]] += 1
        for code in row['uncertain'].get(side, []):
            uncertain[code] = uncertain.get(code, 0) + 1
    return {'rows': sources, 'uncertain': dict(sorted(uncertain.items()))}


def collect_delta(scope, session=None):
    """Everything the comparison document prints, as one JSON-safe dict that does not depend on the language (the
    layout `kind='delta'` names under the current `SNAPSHOT_SCHEMA`, as the portfolio report's `kind` does).
    `data['document']` is the only part that is not scope data, so `snapshot_hash` gives the same hash for the same
    comparison whenever it is read.

    Raises `ScopeTooLarge` when the two points hold more than the report format's row limit (`base.row_limit`)
    findings together and `NoScanRun` when the baseline has no scan run. RPT-02: a CSV report carries the detail text
    of every new and changed finding, not only the first `SCAN_REPORT_MAX_DETAILED`."""
    from utils.helpers import get_app_version

    s = session if session is not None else db.session
    opts = scope.options
    fmt = base.format_of(scope)
    with s.no_autoflush:
        held_before, runs_before = members(s, scope, scope.baseline)
        if scope.membership == MEMBERSHIP_RUN and not runs_before:
            raise NoScanRun(N_('No scan run was found for the baseline of this comparison.'))
        held_after, runs_after = members(s, scope, scope.target)
        candidates = set(held_before) | set(held_after)
        if len(candidates) > _row_limit(fmt):
            raise _too_many_rows(len(candidates), fmt)

        findings = _load_findings(s, candidates)
        needs_history = any(p.kind != POINT_LATEST for p in (scope.baseline, scope.target))
        history = _load_history(s, findings) if needs_history else _History()
        before = point_states(scope.baseline, findings, history, sorted(findings), held=set(held_before))
        after = point_states(scope.target, findings, history, sorted(findings),
                             held=set(held_before) | set(held_after))

        in_before = {f for f in held_before if f in before and before[f]['state'] != _STATE_FIXED}
        in_after = {f for f in held_after if f in after and after[f]['state'] != _STATE_FIXED}
        buckets = {}
        for finding_id in in_before | in_after:
            # A finding the target holds but whose state there is unknown cannot be bucketed; `point_states` gives
            # every target member a state, so this is a guard, not a path.
            state_after = after.get(finding_id, {}).get('state')
            state_before = before.get(finding_id, {}).get('state')
            bucket = bucket_of(finding_id in in_before, finding_id in in_after, state_before, state_after)
            if bucket is not None and state_after is not None:
                buckets[finding_id] = bucket

        # The rows the environment report builds (`rows_for_ids`, then `enrich_rows` for the decisions and Fortify's
        # folder), with each row's state now; the state at the target is laid over it below.
        rows = base.rows_for_ids(s, sorted(buckets), light=False)
        base.enrich_rows(s, rows)
        for row in rows:
            finding_id = row['id']
            was, now = before.get(finding_id), after[finding_id]
            row['current_state'] = row['state']
            row['state'] = now['state']
            row['state_source'] = now['source']
            row['baseline_state'] = was['state'] if was else None
            row['baseline_state_source'] = was['source'] if was else None
            row['bucket'] = buckets[finding_id]
            row['in_baseline'] = finding_id in in_before
            row['in_target'] = finding_id in in_after
            row['reopened'] = bool(row['bucket'] == BUCKET_NEW and (
                (was is not None and was['state'] == _STATE_FIXED) or held_after.get(finding_id) == 'reactivated'))
            row['matched_by'] = None
            row['baseline_id'] = None
            row['uncertain'] = {side: entry['uncertain'] for side, entry in (('baseline', was), ('target', now))
                                if entry is not None and entry['uncertain']}
            # A decision's detail is the one in force now; it is printed only where the target state is that decision.
            if row['state'] != 'risk_accepted':
                row['risk_acceptance'] = None
            if row['state'] != 'false_positive':
                row['false_positive'] = None
            row['closed_on'] = now['fixed_on'] if row['state'] == _STATE_FIXED else None

        removed = []
        if scope.baseline.snapshot is not None:
            removed = _removed_rows(s, scope, scope.baseline.snapshot, set(findings))
            for row_id, old in _match_removed(removed, rows).items():
                row = next(r for r in rows if r['id'] == row_id)
                row.update(baseline_state=old['state'], baseline_state_source=SOURCE_SNAPSHOT, in_baseline=True,
                           matched_by='scanner_id', baseline_id=old['id'], reopened=False,
                           bucket=BUCKET_ONGOING if old['state'] == row['state'] else BUCKET_CHANGED)
                buckets[row_id] = row['bucket']
        rows.sort(key=lambda r: (_BUCKET_RANK[r['bucket']],) + base._sort_key(r))

        by_bucket = {name: [r for r in rows if r['bucket'] == name] for name in BUCKETS}
        target_rows = [r for r in rows if r['in_target']]
        baseline_rows = [{**r, 'state': r['baseline_state']} for r in rows if r['in_baseline']]
        counts = {name: base._counts(by_bucket[name]) for name in BUCKETS}
        open_before = sum(1 for r in baseline_rows if r['state'] == _STATE_OPEN) + sum(
            1 for r in removed if r['state'] == _STATE_OPEN)
        open_after = sum(1 for r in target_rows if r['state'] == _STATE_OPEN)
        counts.update({
            'total': len(rows),
            'total_b0': len(baseline_rows) + len(removed),
            'total_b1': len(target_rows),
            'open_b0': open_before, 'open_b1': open_after, 'net_open': open_after - open_before,
            'kev_open_new': sum(1 for r in by_bucket[BUCKET_NEW] if r['state'] == _STATE_OPEN and r['kev']),
            'reopened': sum(1 for r in by_bucket[BUCKET_NEW] if r['reopened']),
            'baseline_removed': len(removed),
            'target': base._counts(target_rows),
            'baseline': base._counts([r for r in baseline_rows if r['state'] in STATES]),
        })

        detailed = []
        if opts['detail']:
            # K5: the detail section is for the new and the changed findings only.
            wanted = [r['id'] for r in by_bucket[BUCKET_NEW] + by_bucket[BUCKET_CHANGED]]
            detailed = wanted if fmt == NativeScanReport.FORMAT_CSV else wanted[:SCAN_REPORT_MAX_DETAILED]
            texts = base.finding_texts(s, detailed)
            for r in rows:
                if r['id'] in texts:
                    r['text'] = texts[r['id']]

        limits = []
        if scope.membership == MEMBERSHIP_CURRENT:
            limits.append(LIMIT_NO_RUN)
        if scope.baseline.snapshot is None:
            limits += [LIMIT_BASELINE_RECONSTRUCTED, LIMIT_DELETED_UNSEEN]
        elif any(r['baseline_state_source'] == SOURCE_RECONSTRUCTED for r in rows):
            limits.append(LIMIT_BASELINE_PARTLY)
        if scope.target.kind != POINT_LATEST and any(r['state_source'] == SOURCE_RECONSTRUCTED for r in rows):
            limits.append(LIMIT_TARGET_RECONSTRUCTED)
        if any(r['uncertain'] for r in rows):
            limits.append(LIMIT_UNDATED)

        stream_before = _stream_rows(s, runs_before, opts['appendix_b'])
        stream_after = _stream_rows(s, runs_after, opts['appendix_b'])
        scan_dates = sorted(r['scan_date'] for r in stream_after if r['scan_date'])
        env = scope.environment
        data = {
            'schema': SNAPSHOT_SCHEMA,
            'kind': KIND,
            'scope': {
                'product': scope.project.product.name if scope.project.product else None,
                'project': scope.project.name,
                'environment': env.name, 'environment_type': env.type, 'environment_id': env.id,
                'scm_uri': env.source_code_management_uri,
                'scanner': scope.scan_tool.name if scope.scan_tool else None,
                'mode': KIND,
                'membership': scope.membership,
                'baseline': _point_info(scope.baseline),
                'target': _point_info(scope.target),
                'baseline_state_source': scope.baseline.state_source,
                'scan_date_from': scan_dates[0] if scan_dates else None,
                'scan_date_to': scan_dates[-1] if scan_dates else None,
            },
            'options': {key: opts[key] for key in ('baseline', 'target', 'min_severity', 'detail', 'appendix_b')},
            'streams': {'baseline': stream_before, 'target': stream_after},
            'buckets': {name: sorted(r['id'] for r in by_bucket[name]) for name in BUCKETS},
            'counts': counts,
            'owasp': {**{name: base._owasp_section(by_bucket[name]) for name in BUCKETS},
                      'target': base._owasp_section(target_rows),
                      'comparison': _owasp_comparison(rows, removed)},
            'states': {'baseline': _side_summary(rows, 'baseline'), 'target': _side_summary(rows, 'target')},
            'limits': limits,
            'standards': base._standards(target_rows),
            'findings': rows,
            'baseline_removed': removed,
            'detailed': ({'shown': len(detailed), 'total': len(by_bucket[BUCKET_NEW]) + len(by_bucket[BUCKET_CHANGED])}
                         if opts['detail'] else None),
        }
        data['scope_statement'] = scan_report_audit.collect_scope_statement(s, [env], {env.id: stream_after})
        data['document'] = base._document(scope, get_app_version())
    return data


def delta_summary(data):
    """The headline numbers of a comparison: how many fixed, new, changed, ongoing and not seen but still open, and
    the change in open findings (target minus baseline). Numbers only; the template words them."""
    counts = data['counts']
    summary = {name: counts[name]['total'] for name in BUCKETS}
    summary['net_open'] = counts['net_open']
    return summary


def target_view(data):
    """The target side as an environment report's data looks (`counts`, `findings`, `owasp`), so the executive
    summary's `overall_risk_level` and `recommendations` read the target's open set by RPT-01's rules."""
    return {'counts': data['counts']['target'], 'findings': [r for r in data['findings'] if r['in_target']],
            'owasp': data['owasp']['target']}


# -- the request (part 4) -------------------------------------------------------------------------------------------

def _request_summary(scope):
    """The audit detail of a comparison request: where, which scanner, from which point to which (tokens, no names
    of findings)."""
    scanner = scope.scan_tool.name if scope.scan_tool is not None else 'all scanners'
    return (f'delta: {scope.project.name}/{scope.environment.name}, {scanner}, '
            f'{scope.baseline.token} → {scope.target.token}')


def _row_limit(fmt):
    """`base.row_limit` for a comparison, read through this module's `SCAN_REPORT_MAX_ROWS` (the document limit)."""
    return base.SCAN_REPORT_MAX_ROWS_CSV if fmt == NativeScanReport.FORMAT_CSV else SCAN_REPORT_MAX_ROWS


def _too_many_rows(rows, fmt):
    """The refusal of a comparison above the report format's row limit: a document's sentence names the CSV file as the
    way to get the whole list, a CSV file's does not (RPT-02 K10 (a)). Logged once."""
    limit = _row_limit(fmt)
    logger.info('scan report: a %s comparison of %d findings was refused (limit %d)', fmt, rows, limit)
    if fmt == NativeScanReport.FORMAT_CSV:
        return ScopeTooLarge(N_('The comparison would list %(rows)d findings and the limit is %(limit)d. Narrow '
                                'the scope: one scanner, a single run or a higher minimum severity.'),
                             rows=rows, limit=limit)
    if fmt == NativeScanReport.FORMAT_DOCX:
        return ScopeTooLarge(N_('The comparison would list %(rows)d findings and the Word limit is %(limit)d. Ask for '
                                'the findings as a CSV file (up to %(csv_limit)d), or narrow the scope: one scanner, '
                                'a single run or a higher minimum severity.'),
                             rows=rows, limit=limit, csv_limit=base.SCAN_REPORT_MAX_ROWS_CSV)
    return ScopeTooLarge(N_('The comparison would list %(rows)d findings and the PDF limit is %(limit)d. Ask for the '
                            'findings as a CSV file (up to %(csv_limit)d), or narrow the scope: one scanner, a '
                            'single run or a higher minimum severity.'),
                         rows=rows, limit=limit, csv_limit=base.SCAN_REPORT_MAX_ROWS_CSV)


def enqueue_delta(scope, user, session=None, *, fmt=None):
    """Write the queued comparison row and audit it (`scan_report_service.enqueue` hands a `DeltaScope` here).

    The request-time refusals of an environment report, for two points: a baseline with no scan run (`NoScanRun`) and
    more than `SCAN_REPORT_MAX_ROWS` findings in the two points together (`ScopeTooLarge`, the number `collect_delta`
    refuses on). The row gets `kind='delta'`, the baseline column (report or run), the target run when the target is
    one, and the options with both points as tokens (`row_values`); its number is the same `SR-` series (K6) and its
    revision counts the comparisons of this environment and scanner. The audit row names the person
    (`human_actor`) and commits with the row; the commit also releases the person's pending lock the route took.
    """
    from sqlalchemy import func
    from utils.audit import human_actor, log_action
    s = session if session is not None else db.session
    if user is None:
        raise ScanReportError(N_('A report is requested by a signed-in user.'))
    if scope.membership == MEMBERSHIP_RUN and not side_imports(s, scope, scope.baseline):
        raise NoScanRun(N_('No scan run was found for the baseline of this comparison.'))
    fmt = base.normalize_format(fmt)
    rows = count_rows_delta(scope, session=s)
    if rows > _row_limit(fmt):
        raise _too_many_rows(rows, fmt)
    scan_tool_id = scope.scan_tool.id if scope.scan_tool is not None else None
    revision = (s.query(func.max(NativeScanReport.revision))
                .filter(NativeScanReport.environment_id == scope.environment.id,
                        NativeScanReport.scan_tool_id == scan_tool_id,
                        NativeScanReport.kind == KIND)
                .scalar() or 0) + 1
    opts = scope.options
    report = NativeScanReport(
        report_no=NativeScanReport.next_report_no(s), revision=revision,
        environment_id=scope.environment.id, project_id=scope.project.id,
        language=opts['language'], classification=opts['classification'] or None,
        prepared_for=opts['prepared_for'] or None, title=opts['title'] or None, format=fmt,
        status=NativeScanReport.STATUS_QUEUED, requested_by_id=user.id, **row_values(scope))
    format_note = '' if fmt == NativeScanReport.FORMAT_PDF else f'; {fmt}'
    try:
        s.add(report)
        log_action('scan_report_requested', target_type='environment', target_id=scope.environment.id,
                   detail=f'{report.report_no} ({_request_summary(scope)}{format_note})', session=s, commit=False,
                   actor=human_actor(user))
        s.commit()
    except Exception:
        s.rollback()
        raise
    return report


def describe_points(report, session=None):
    """`{'baseline': point, 'target': point}` of a stored comparison row, for its page and its e-mail. A point is
    `{'kind': 'report', 'id', 'report_no', 'when'}`, `{'kind': 'import', 'id', 'when', 'tool'}`, `{'kind': 'latest'}`
    or `{'kind': 'gone'}` (deleted since, or not in the row's own environment and project, which the request never
    writes). Reads two rows by id and draws nothing; the caller has already checked that the reader may open
    `report`."""
    s = session if session is not None else db.session

    def from_report(report_id):
        row = s.get(NativeScanReport, report_id) if report_id else None
        if row is None or row.environment_id != report.environment_id or row.project_id != report.project_id:
            return {'kind': 'gone'}
        return {'kind': POINT_REPORT, 'id': row.id, 'report_no': row.report_no, 'when': row.generated_at}

    def from_run(import_id):
        run = s.get(NativeTestImport, import_id) if import_id else None
        if run is None or run.test is None or run.test.environment_id != report.environment_id:
            return {'kind': 'gone'}
        tool = run.test.scan_tool.name if run.test.scan_tool is not None else None
        return {'kind': POINT_IMPORT, 'id': run.id, 'when': run.created, 'tool': tool}

    if report.baseline_report_id is not None:
        baseline = from_report(report.baseline_report_id)
    elif report.baseline_test_import_id is not None:
        baseline = from_run(report.baseline_test_import_id)
    else:
        baseline = {'kind': 'gone'}
    try:
        t_kind, t_id = parse_point((report.options or {}).get('target'))
    except ScanReportError:
        t_kind, t_id = 'gone', None
    if t_kind == POINT_LATEST:
        target = {'kind': POINT_LATEST}
    elif t_kind == POINT_REPORT:
        target = from_report(t_id)
    elif t_kind == POINT_IMPORT:
        # The row's own target run column: SET NULL when the run is deleted, so a deleted run reads as gone.
        target = from_run(report.test_import_id if report.test_import_id == t_id else None)
    else:
        target = {'kind': 'gone'}
    return {'baseline': baseline, 'target': target}


def runs_without_metadata(scope, session=None):
    """How many of the scan runs the two points stand for carry no `scan_metadata` (the report page's notice, as
    `scan_report_service.runs_without_scan_metadata` counts it for an environment report)."""
    s = session if session is not None else db.session
    runs = {}
    for point in (scope.baseline, scope.target):
        for run in side_imports(s, scope, point).values():
            runs[run.id] = run
    from services.parsers import scan_meta
    return sum(1 for run in runs.values() if not scan_meta.recorded(run.scan_metadata))
