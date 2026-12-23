import logging
from datetime import datetime, timezone, timedelta, date
from sqlalchemy import and_, func, select, DateTime
from models.native import NativeProject, NativeEnvironment, NativeTest, NativeScanTool, NativeTestImport
from services.settings_service import SettingsService
from services.setting_registry import COVERAGE_CATEGORIES, SettingValueError, default_of, parse, spec_for

logger = logging.getLogger(__name__)

SCAN_TYPE_CATEGORY = {
    "Trivy Scan": "SCA",
    "Snyk Scan": "SCA",
    "Dependency Check Scan": "SCA",
    "CycloneDX SBOM": "SBOM",
    "SARIF": "SAST",
    "Semgrep": "SAST",
    "Semgrep Scan": "SAST",
    "Semgrep SARIF": "SAST",
    "OSV Scan": "SCA",
    "OSV-Scanner": "SCA",
    "Fortify Scan": "SAST",
    "Fortify": "SAST",
    "Fortify (FPR)": "SAST",
    "ZAP Scan": "DAST",
    "Gitleaks Scan": "Secrets",
    "Trufflehog Scan": "Secrets",
    # PARSE-01
    "Semgrep JSON Report": "SAST",
    "Bandit Scan": "SAST",
    "Gosec Scanner": "SAST",
    "SonarQube Scan": "SAST",
    "SonarQube Scan detailed": "SAST",
    # PARSE-02
    "Anchore Grype": "SCA",
    "NPM Audit v7+ Scan": "SCA",
    "pip-audit Scan": "SCA",
    "GitLab SAST Report": "SAST",
    "GitLab Dependency Scanning Report": "SCA",
    "GitLab Container Scan": "SCA",
    "GitLab Secret Detection Report": "Secrets",
    "GitLab DAST Report": "DAST",
    # PARSE-03
    "Checkov Scan": "IaC",
    "KICS Scan": "IaC",
    "Nuclei Scan": "DAST",
    "Burp Scan": "DAST",
    "Tenable Scan": "DAST",
    "OpenVAS Parser": "DAST",
    "OpenVAS Parser v2": "DAST",
    # PARSE-13
    "Snyk Code Scan": "SAST",
    # Lowercase / normalized aliases
    "trivy": "SCA",
    "snyk": "SCA",
    "semgrep": "SAST",
    "gitleaks": "Secrets",
    "trufflehog": "Secrets",
    "zap": "DAST",
    "cyclonedx": "SBOM",
}

CATEGORIES = list(COVERAGE_CATEGORIES)
CRITICAL_GAP_CATEGORIES = ["Secrets", "SCA"]
#: Categories shown only where they say something: when a target in view has a
#: scan in them, or an admin made them expected. IaC (Checkov, KICS) is its own
#: category rather than SAST, so a Checkov-only project does not read as
#: SAST-covered; it is never a gap unless COVERAGE_EXPECTED_CATEGORIES names it
#: (PARSE-03).
SHOWN_WHEN_PRESENT = ("IaC",)
DEFAULT_FRESHNESS_DAYS = default_of('COVERAGE_FRESHNESS_DAYS')
COVERAGE_FRESHNESS_DAYS = DEFAULT_FRESHNESS_DAYS


def _registry_value(key):
    """A Coverage policy setting (SET-02 group F), parsed by the registry; an unreadable value falls back to its
    default."""
    spec = spec_for(key)
    try:
        return parse(spec, SettingsService().get(key, spec.default))
    except (SettingValueError, TypeError, ValueError):
        return spec.default
    except Exception:
        logger.warning("Could not read %s; using its default.", key, exc_info=True)
        return spec.default


def get_freshness_threshold_days() -> int:
    """How many days a last successful scan counts as fresh (`COVERAGE_FRESHNESS_DAYS`)."""
    return _registry_value('COVERAGE_FRESHNESS_DAYS')


FRESHNESS_KEY = 'COVERAGE_FRESHNESS_DAYS'
EXPECTED_KEY = 'COVERAGE_EXPECTED_CATEGORIES'


def read_coverage_policy():
    """`(freshness days, expected categories)` in one settings query (AUD-01: a report reads the policy once and hands
    it to `get_scan_coverage_matrix`, which would otherwise read each key by itself). Each value is parsed and falls
    back exactly as `_registry_value` does."""
    raw = SettingsService().get_many([FRESHNESS_KEY, EXPECTED_KEY])
    values = []
    for key in (FRESHNESS_KEY, EXPECTED_KEY):
        spec = spec_for(key)
        try:
            value = raw.get(key)
            values.append(parse(spec, spec.default if value is None else value))
        except (SettingValueError, TypeError, ValueError):
            values.append(spec.default)
    return values[0], values[1].split(',')


def get_expected_categories() -> list[str]:
    """The scan categories every project is expected to have (`COVERAGE_EXPECTED_CATEGORIES`), in CATEGORIES
    order."""
    return _registry_value('COVERAGE_EXPECTED_CATEGORIES').split(',')


def _normalize_utc(dt_val):
    if dt_val is None:
        return None
    if isinstance(dt_val, date) and not isinstance(dt_val, datetime):
        return datetime.combine(dt_val, datetime.min.time()).replace(tzinfo=timezone.utc)
    if dt_val.tzinfo is None:
        return dt_val.replace(tzinfo=timezone.utc)
    return dt_val.astimezone(timezone.utc)


def _latest_definition_runs(session, product_ids=None, environment_id=None):
    """SCANCFG-01 phase 6: for each (environment id, scanner name) the saved-definition settings of its latest import, kept
    only when that run left something out (`services/scan_left_out.is_narrowing`). The latest import is the latest of
    all, with or without a definition, so a later scan without one clears the chip. Reads only the nine run-setting
    keys out of `scan_metadata`, never the whole document. Runs in a savepoint and answers {} when it cannot read:
    the chip is an extra and must not take the matrix down."""
    from services import scan_left_out
    from services.parsers.scan_meta import RUN_SETTING_KEYS
    try:
        with session.begin_nested():
            stmt = (
                select(NativeTest.environment_id.label('environment_id'), NativeScanTool.name.label('tool_name'),
                       *[NativeTestImport.scan_metadata[key].label(key) for key in RUN_SETTING_KEYS])
                .select_from(NativeTestImport)
                .join(NativeTest, NativeTest.id == NativeTestImport.test_id)
                .join(NativeScanTool, NativeScanTool.id == NativeTest.scan_tool_id)
                .join(NativeEnvironment, NativeEnvironment.id == NativeTest.environment_id)
                .where(~NativeTestImport.is_move_twin_test(NativeTest.id))
                .distinct(NativeTest.environment_id, NativeScanTool.name)
                .order_by(NativeTest.environment_id, NativeScanTool.name,
                          NativeTestImport.created.desc().nulls_last(), NativeTestImport.id.desc())
            )
            if product_ids is not None:
                stmt = stmt.where(NativeEnvironment.product_id.in_(product_ids))
            if environment_id is not None:
                stmt = stmt.where(NativeEnvironment.id == environment_id)
            rows = session.execute(stmt).all()
    except Exception:
        logger.warning('scan coverage: the definition chips could not be read', exc_info=True)
        return {}
    out = {}
    for row in rows:
        settings = {key: getattr(row, key) for key in RUN_SETTING_KEYS if getattr(row, key) not in (None, '', [], {})}
        if scan_left_out.is_narrowing(settings):
            out[(row.environment_id, row.tool_name)] = settings
    return out


def _env_detail(env_id, name, status, env_runs, last_success, last_success_at, latest_attempt):
    """COV-UX-01: what one environment contributed to a category cell, so the page can say why the cell reads as it
    does. Built from the runs the aggregation already holds (no query); the dates are UTC-aware, `tools` are the
    scanners that ever imported this category into the environment, `last_success_tool` the one behind
    `last_success_at`, `legacy_at` the newest import from before the completeness check."""
    legacy_at = [r['at'] for r in env_runs if r['status'] == 'legacy' and r['at'] is not None]
    attempt_at = latest_attempt.get('at') if latest_attempt else None
    return {
        'environment_id': env_id,
        'name': name,
        'status': status,
        'last_success_at': last_success_at,
        'last_success_tool': last_success['tool'] if last_success else None,
        'last_attempt_at': _normalize_utc(attempt_at) if attempt_at else None,
        'last_attempt_status': latest_attempt.get('status') if latest_attempt else None,
        'legacy_at': _normalize_utc(max(legacy_at)) if legacy_at else None,
        'tools': sorted({r['tool'] for r in env_runs}),
    }


def get_scan_coverage_matrix(session, product_ids=None, environment_id=None, include_environments=False,
                             raise_errors=False, with_left_out=False, freshness_days=None, expected_categories=None):
    """
    Returns scan coverage matrix for products (or filtered by product_ids / environment_id).
    Single efficient SQL query; no N+1 query per project or environment.

    Each row dict contains:
    - id: project_id (or environment_id if include_environments=True)
    - name: project_name (or environment_name)
    - project_id, project_name (always present)
    - categories: {'SAST': bool, 'SCA': bool, 'DAST': bool, 'Secrets': bool, 'SBOM': bool} (backwards compatible)
    - category_status: {cat: {'status': 'current'|'stale'|'unverified'|'failed'|'none'|'not_applicable',
                              'last_success_at': datetime|None,
                              'last_attempt_at': datetime|None,
                              'last_attempt_status': str|None,
                              'latest_failed': bool,
                              'tools': [str],
                              'is_expected': bool}}
    - category_status[cat]['left_out']: the run settings of the latest scan when it came from a saved scan definition
      that left something out, else None (`_latest_definition_runs`). Read only with `with_left_out=True`, by the two
      pages that draw the chip (Scan coverage, Operations); every other caller gets None and pays no statement for it.
    - tools: [str] (sorted list of active tools)
    - has_custom: bool

    `freshness_days` and `expected_categories` (from `read_coverage_policy`) spare the two settings reads; both
    default to the settings.

    On a database error this logs, rolls back and returns [] -- which a caller
    rendering gaps reads as "nothing is missing". A caller that must tell
    "unavailable" from "fully covered" passes raise_errors=True.
    """
    if product_ids is not None and len(product_ids) == 0:
        return []

    try:
        if freshness_days is None:
            freshness_days = get_freshness_threshold_days()
        expected_cats = set(get_expected_categories() if expected_categories is None else expected_categories)
        now = datetime.now(timezone.utc)

        # Base query joining project -> environment -> test -> scan_tool -> test_import. A DAST-02 move's twin test
        # is not a scan (its import row only carries the moved run's position), so it is not joined: its environment
        # still is, as one without that run.
        stmt = (
            select(
                NativeProject.id.label('project_id'),
                NativeProject.name.label('project_name'),
                NativeEnvironment.id.label('environment_id'),
                NativeEnvironment.name.label('environment_name'),
                NativeScanTool.name.label('tool_name'),
                func.coalesce(NativeTestImport.status, 'legacy').label('import_status'),
                func.max(func.coalesce(NativeTestImport.created, NativeTest.created, func.cast(NativeTest.scan_date, DateTime))).label('latest_at')
            )
            .select_from(NativeProject)
            .outerjoin(NativeEnvironment, NativeProject.id == NativeEnvironment.product_id)
            .outerjoin(NativeTest, and_(NativeEnvironment.id == NativeTest.environment_id,
                                        ~NativeTestImport.is_move_twin_test(NativeTest.id)))
            .outerjoin(NativeScanTool, NativeTest.scan_tool_id == NativeScanTool.id)
            .outerjoin(NativeTestImport, NativeTest.id == NativeTestImport.test_id)
        )

        if product_ids is not None:
            stmt = stmt.filter(NativeProject.id.in_(product_ids))
        if environment_id is not None:
            stmt = stmt.filter(NativeEnvironment.id == environment_id)

        stmt = stmt.group_by(
            NativeProject.id,
            NativeProject.name,
            NativeEnvironment.id,
            NativeEnvironment.name,
            NativeScanTool.name,
            func.coalesce(NativeTestImport.status, 'legacy')
        )

        rows = session.execute(stmt).all()
        definition_runs = _latest_definition_runs(session, product_ids, environment_id) if with_left_out else {}

        # Group rows by target entity key
        # If include_environments is True and environments exist, group by (project_id, environment_id)
        matrix = {}
        for r in rows:
            pid = r.project_id
            pname = r.project_name
            eid = r.environment_id
            ename = r.environment_name
            tool_name = r.tool_name
            import_status = r.import_status
            latest_at = r.latest_at

            if include_environments and eid is not None:
                key = f"env_{eid}"
                entity_id = eid
                entity_name = f"{ename} ({pname})"
            else:
                key = f"proj_{pid}"
                entity_id = pid
                entity_name = pname

            if key not in matrix:
                matrix[key] = {
                    'id': entity_id,
                    'name': entity_name,
                    'project_id': pid,
                    'project_name': pname,
                    'environment_id': eid,
                    'environment_name': ename,
                    'categories': {cat: False for cat in CATEGORIES},
                    'category_status': {},
                    'has_custom': False,
                    'tools': set(),
                    '_environments': {},
                    '_cat_runs': {cat: [] for cat in CATEGORIES},
                    '_cat_env_runs': {cat: {} for cat in CATEGORIES},
                    '_custom_tools': set()
                }

            if eid is not None:
                matrix[key]['_environments'][eid] = ename

            if tool_name:
                matrix[key]['tools'].add(tool_name)
                cat = SCAN_TYPE_CATEGORY.get(tool_name, "Custom")
                run_info = {
                    'tool': tool_name,
                    'status': import_status,
                    'at': latest_at,
                    'environment_id': eid
                }
                if cat in matrix[key]['_cat_runs']:
                    matrix[key]['_cat_runs'][cat].append(run_info)
                    if eid is not None:
                        matrix[key]['_cat_env_runs'][cat].setdefault(eid, []).append(run_info)
                else:
                    matrix[key]['has_custom'] = True
                    matrix[key]['_custom_tools'].add(tool_name)

        # Post-process categories for each entity
        result = []
        for key in sorted(matrix.keys()):
            item = matrix[key]
            item['tools'] = sorted(list(item['tools']))
            envs = item['_environments']

            for cat in CATEGORIES:
                runs = item['_cat_runs'][cat]
                cat_tools = sorted(list({r['tool'] for r in runs}))
                is_expected = (cat in expected_cats)

                if not runs:
                    status = 'none' if is_expected else 'not_applicable'
                    item['categories'][cat] = False
                    item['category_status'][cat] = {
                        'status': status,
                        'last_success_at': None,
                        'last_attempt_at': None,
                        'last_attempt_status': None,
                        'latest_failed': False,
                        'tools': [],
                        'is_expected': is_expected
                    }
                    continue

                # When aggregating multiple environments for a single project (include_environments=False)
                # and multiple environments exist, evaluate coverage per environment first.
                if not include_environments and len(envs) > 1:
                    env_statuses = {}
                    env_failed_map = {}
                    env_detail = []
                    for env_id in envs:
                        env_runs = item['_cat_env_runs'][cat].get(env_id, [])
                        if not env_runs:
                            env_statuses[env_id] = 'none' if is_expected else 'not_applicable'
                            env_detail.append(_env_detail(env_id, envs[env_id], env_statuses[env_id], [], None, None, {}))
                            continue

                        e_success = [r for r in env_runs if r['status'] == 'ok' and r['at'] is not None]
                        e_legacy = [r for r in env_runs if r['status'] == 'legacy' and r['at'] is not None]
                        e_valid = [r for r in env_runs if r['at'] is not None]
                        e_last_success = max(e_success, key=lambda r: r['at']) if e_success else None
                        e_last_success_at = _normalize_utc(e_last_success['at']) if e_last_success else None
                        e_latest_attempt = max(e_valid, key=lambda r: r['at']) if e_valid else (env_runs[0] if env_runs else {})
                        e_failed = (e_latest_attempt.get('status') in ('incomplete', 'format_invalid'))
                        env_failed_map[env_id] = e_failed

                        if e_last_success_at is not None:
                            diff_days = (now - e_last_success_at).days
                            env_statuses[env_id] = 'current' if diff_days <= freshness_days else 'stale'
                        elif e_legacy:
                            env_statuses[env_id] = 'unverified'
                        elif e_failed:
                            env_statuses[env_id] = 'failed'
                        else:
                            env_statuses[env_id] = 'none' if is_expected else 'not_applicable'
                        env_detail.append(_env_detail(env_id, envs[env_id], env_statuses[env_id], env_runs,
                                                      e_last_success, e_last_success_at, e_latest_attempt))

                    # Check overall category status across all project environments
                    unique_env_statuses = set(env_statuses.values())
                    if unique_env_statuses == {'current'}:
                        status = 'current'
                    elif unique_env_statuses == {'stale'}:
                        status = 'stale'
                    elif any(s in ('current', 'stale') for s in unique_env_statuses):
                        # Some environments have scans but not all are current/stale
                        status = 'partial'
                    elif unique_env_statuses == {'none'}:
                        status = 'none' if is_expected else 'not_applicable'
                    elif 'failed' in unique_env_statuses:
                        status = 'failed'
                    elif 'unverified' in unique_env_statuses:
                        status = 'unverified'
                    else:
                        status = 'none' if is_expected else 'not_applicable'

                    # Aggregated dates across all runs
                    success_runs = [r for r in runs if r['status'] == 'ok' and r['at'] is not None]
                    last_success = max(success_runs, key=lambda r: r['at']) if success_runs else None
                    last_success_at = _normalize_utc(last_success['at']) if last_success else None

                    valid_runs = [r for r in runs if r['at'] is not None]
                    latest_attempt = max(valid_runs, key=lambda r: r['at']) if valid_runs else (runs[0] if runs else {})
                    last_attempt_at = _normalize_utc(latest_attempt['at']) if latest_attempt.get('at') else None
                    last_attempt_status = latest_attempt.get('status')
                    latest_failed = any(env_failed_map.values()) if env_failed_map else (last_attempt_status in ('incomplete', 'format_invalid'))

                    item['categories'][cat] = (status == 'current')
                    item['category_status'][cat] = {
                        'status': status,
                        'last_success_at': last_success_at,
                        'last_attempt_at': last_attempt_at,
                        'last_attempt_status': last_attempt_status,
                        'latest_failed': latest_failed,
                        'tools': cat_tools,
                        'is_expected': is_expected,
                        'env_statuses': env_statuses,
                        # COV-UX-01: the same, with dates and scanners, in the order of the environment names
                        'env_detail': sorted(env_detail, key=lambda d: (d['name'] or '').lower()),
                        'left_out': definition_runs.get((latest_attempt.get('environment_id'),
                                                         latest_attempt.get('tool')))
                    }
                    continue

                # Single environment or environment-level view
                success_runs = [r for r in runs if r['status'] == 'ok' and r['at'] is not None]
                legacy_runs = [r for r in runs if r['status'] == 'legacy' and r['at'] is not None]
                last_success = max(success_runs, key=lambda r: r['at']) if success_runs else None
                last_success_at = _normalize_utc(last_success['at']) if last_success else None

                valid_runs = [r for r in runs if r['at'] is not None]
                latest_attempt = max(valid_runs, key=lambda r: r['at']) if valid_runs else (runs[0] if runs else {})
                last_attempt_at = _normalize_utc(latest_attempt['at']) if latest_attempt.get('at') else None
                last_attempt_status = latest_attempt.get('status')
                latest_failed = (last_attempt_status in ('incomplete', 'format_invalid'))

                if last_success_at is not None:
                    diff_days = (now - last_success_at).days
                    is_fresh = (diff_days <= freshness_days)
                    status = 'current' if is_fresh else 'stale'
                    item['categories'][cat] = (status == 'current')
                elif legacy_runs:
                    status = 'unverified'
                    item['categories'][cat] = False
                elif latest_failed:
                    status = 'failed'
                    item['categories'][cat] = False
                else:
                    status = 'none' if is_expected else 'not_applicable'
                    item['categories'][cat] = False

                item['category_status'][cat] = {
                    'status': status,
                    'last_success_at': last_success_at,
                    'last_attempt_at': last_attempt_at,
                    'last_attempt_status': last_attempt_status,
                    'latest_failed': latest_failed,
                    'tools': cat_tools,
                    'is_expected': is_expected,
                    # COV-UX-01: this one environment's own line (the name is the environment's, or the sole
                    # environment of the project); no environment row means the project has none to name
                    'env_detail': [_env_detail(
                        item['environment_id'] if include_environments else next(iter(envs), None),
                        item['environment_name'] if include_environments else next(iter(envs.values()), None),
                        status, runs, last_success, last_success_at, latest_attempt)],
                    # SCANCFG-01 phase 6: the latest scan came from a saved definition that left something out
                    # (the raw run settings; the page words them in its own language, `left_out_title`).
                    'left_out': definition_runs.get((latest_attempt.get('environment_id'), latest_attempt.get('tool')))
                }

            del item['_environments']
            del item['_cat_runs']
            del item['_cat_env_runs']
            del item['_custom_tools']
            result.append(item)

        return result
    except Exception as e:
        logger.error(f"Error building scan coverage matrix: {e}")
        session.rollback()
        if raise_errors:
            raise
        return []


def display_categories(matrix) -> list[str]:
    """The category columns a coverage table shows for `matrix`, in order.

    Every category except those in SHOWN_WHEN_PRESENT; one of those joins when
    some row has a scan in it or it is expected. A page with no IaC stream
    therefore looks exactly as it did before IaC existed.
    """
    shown = [c for c in CATEGORIES if c not in SHOWN_WHEN_PRESENT]
    for cat in SHOWN_WHEN_PRESENT:
        for item in matrix or []:
            status = (item.get('category_status') or {}).get(cat) or {}
            if status.get('is_expected') or status.get('status') not in (None, 'none', 'not_applicable'):
                shown.append(cat)
                break
    return shown


def critical_gap_categories() -> list[str]:
    """The categories whose absence makes a target a coverage gap."""
    expected = get_expected_categories()
    return [c for c in expected if c in CRITICAL_GAP_CATEGORIES] or CRITICAL_GAP_CATEGORIES


def missing_critical_categories(item, critical) -> list[str]:
    """The critical categories one coverage-matrix row lacks.

    Only a verified, current scan covers a category: `none` (missing),
    `unverified` (legacy only), `failed`, `stale` (beyond freshness window),
    and `partial` (some environments lack fresh scans) are all coverage gaps.
    """
    gaps = []
    for cat in critical:
        status = item.get('category_status', {}).get(cat, {}).get('status')
        if status != 'current':
            gaps.append(cat)
    return gaps


def get_scan_coverage_summary(session, product_ids=None, environment_id=None,
                             include_environments=False, matrix=None, raise_errors=False):
    """
    Produces a single normalized coverage summary for metrics posture and operations.
    Calculates verified current coverage vs expected categories across targets in scope.
    """
    if matrix is None:
        try:
            matrix = get_scan_coverage_matrix(
                session,
                product_ids=product_ids,
                environment_id=environment_id,
                include_environments=include_environments,
                raise_errors=True
            )
        except Exception as e:
            logger.error(f"Error fetching coverage matrix for summary: {e}")
            if raise_errors:
                raise
            return {
                'error': True,
                'target_unit': 'environments' if include_environments or environment_id else 'projects',
                'target_count': 0,
                'expected_categories': get_expected_categories(),
                'total_pairs': 0,
                'covered_pairs': 0,
                'display_ratio': '—',
                'display_percent': '—',
                'targets_fully_covered': 0,
                'targets_with_gaps': 0,
                'targets_unscanned': 0,
                'by_project': {},
            }

    expected_cats = get_expected_categories()
    target_unit = 'environments' if include_environments or environment_id else 'projects'
    target_count = len(matrix)
    total_pairs = target_count * len(expected_cats)

    if total_pairs == 0:
        return {
            'target_unit': target_unit,
            'target_count': 0,
            'expected_categories': expected_cats,
            'total_pairs': 0,
            'covered_pairs': 0,
            'stale_pairs': 0,
            'failed_pairs': 0,
            'missing_pairs': 0,
            'partial_pairs': 0,
            'coverage_rate': None,
            'display_ratio': '—',
            'display_percent': '—',
            'targets_fully_covered': 0,
            'targets_with_gaps': 0,
            'targets_unscanned': 0,
            'by_project': {},
        }

    covered_pairs = 0
    stale_pairs = 0
    failed_pairs = 0
    missing_pairs = 0
    partial_pairs = 0

    targets_fully_covered = 0
    targets_with_gaps = 0
    targets_unscanned = 0
    by_project = {}

    for item in matrix:
        cat_statuses = [item.get('category_status', {}).get(c, {}).get('status') for c in expected_cats]
        is_fully_covered = all(s == 'current' for s in cat_statuses)
        is_unscanned = all(s in ('none', 'not_applicable') for s in cat_statuses)
        has_stale = any(s == 'stale' for s in cat_statuses)
        has_failed = any(s == 'failed' for s in cat_statuses)

        if is_fully_covered:
            targets_fully_covered += 1
        if is_unscanned:
            targets_unscanned += 1
        if any(s != 'current' for s in cat_statuses):
            targets_with_gaps += 1

        for s in cat_statuses:
            if s == 'current':
                covered_pairs += 1
            elif s == 'stale':
                stale_pairs += 1
            elif s == 'failed':
                failed_pairs += 1
            elif s == 'partial':
                partial_pairs += 1
            else:
                missing_pairs += 1

        covered_count = sum(1 for s in cat_statuses if s == 'current')
        ratio_str = f"{covered_count}/{len(expected_cats)}"
        status_val = 'current' if is_fully_covered else ('unscanned' if is_unscanned else ('stale' if has_stale else ('failed' if has_failed else 'partial')))

        pid = item.get('project_id', item.get('id'))
        by_project[pid] = {
            'is_fully_covered': is_fully_covered,
            'is_unscanned': is_unscanned,
            'has_stale': has_stale,
            'has_failed': has_failed,
            'covered_count': covered_count,
            'total_categories': len(expected_cats),
            'ratio_str': ratio_str,
            'status': status_val,
            'gaps': item.get('gaps', []),
        }

    coverage_rate = round((covered_pairs / total_pairs) * 100, 1)
    display_ratio = f"{covered_pairs}/{total_pairs}"
    display_percent = f"{coverage_rate}%"

    return {
        'target_unit': target_unit,
        'target_count': target_count,
        'expected_categories': expected_cats,
        'total_pairs': total_pairs,
        'covered_pairs': covered_pairs,
        'stale_pairs': stale_pairs,
        'failed_pairs': failed_pairs,
        'missing_pairs': missing_pairs,
        'partial_pairs': partial_pairs,
        'coverage_rate': coverage_rate,
        'display_ratio': display_ratio,
        'display_percent': display_percent,
        'targets_fully_covered': targets_fully_covered,
        'targets_with_gaps': targets_with_gaps,
        'targets_unscanned': targets_unscanned,
        'by_project': by_project,
    }


def get_coverage_gaps_for_products(session, product_ids=None, environment_id=None):
    """
    Returns products/environments missing critical scanning categories (Secrets and SCA by default).
    Scope is strictly respected: passing product_ids only evaluates those products.
    """
    matrix = get_scan_coverage_matrix(session, product_ids=product_ids, environment_id=environment_id)
    critical = critical_gap_categories()

    gaps = []
    for item in matrix:
        missing = missing_critical_categories(item, critical)
        if missing:
            gaps.append({
                'id': item['id'],
                'name': item['name'],
                'project_id': item.get('project_id', item['id']),
                'missing_categories': missing
            })
    return gaps


def get_scanner_health_metrics(session, product_ids=None, environment_id=None, days=30, raise_errors=False):
    """
    Aggregates scanner reliability and execution health metrics over the given time window.
    Single SQL aggregation; no per-tool or per-project N+1 queries.

    raise_errors: see get_scan_coverage_matrix -- the default answers a
    database error with zero runs, which reads as "nothing ran".
    """
    if product_ids is not None and len(product_ids) == 0:
        return {
            'total_runs': 0, 'successful_runs': 0, 'failed_runs': 0,
            'success_rate': None, 'active_scanners_count': 0, 'tools': {}
        }

    try:
        now = datetime.now(timezone.utc)
        cutoff = now - timedelta(days=days)

        stmt = (
            select(
                NativeScanTool.name.label('tool_name'),
                func.coalesce(NativeTestImport.status, 'unknown').label('status'),
                func.count(NativeTestImport.id).label('run_count'),
                func.max(NativeTestImport.created).label('last_run_at')
            )
            .select_from(NativeTestImport)
            .join(NativeTest, NativeTestImport.test_id == NativeTest.id)
            .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)
            .outerjoin(NativeScanTool, NativeTest.scan_tool_id == NativeScanTool.id)
            .filter(NativeTestImport.created >= cutoff, NativeTestImport.is_scan())   # a move's twin is not a run
        )

        if product_ids is not None:
            stmt = stmt.filter(NativeEnvironment.product_id.in_(product_ids))
        if environment_id is not None:
            stmt = stmt.filter(NativeEnvironment.id == environment_id)

        stmt = stmt.group_by(NativeScanTool.name, func.coalesce(NativeTestImport.status, 'unknown'))
        rows = session.execute(stmt).all()

        total_runs = sum(r.run_count for r in rows)
        successful_runs = sum(r.run_count for r in rows if r.status == 'ok')
        failed_runs = sum(r.run_count for r in rows if r.status in ('incomplete', 'format_invalid'))
        unverified_runs = sum(r.run_count for r in rows if r.status == 'legacy')
        success_rate = round((successful_runs / total_runs) * 100, 1) if total_runs > 0 else None

        tools_map = {}
        for r in rows:
            tname = r.tool_name or "Custom / In-House"
            if tname not in tools_map:
                tools_map[tname] = {
                    'total': 0,
                    'success': 0,
                    'failed': 0,
                    'unverified': 0,
                    'last_run_at': None
                }
            tools_map[tname]['total'] += r.run_count
            if r.status == 'ok':
                tools_map[tname]['success'] += r.run_count
            elif r.status == 'legacy':
                tools_map[tname]['unverified'] += r.run_count
            elif r.status in ('incomplete', 'format_invalid'):
                tools_map[tname]['failed'] += r.run_count

            run_dt = _normalize_utc(r.last_run_at)
            if run_dt and (tools_map[tname]['last_run_at'] is None or run_dt > tools_map[tname]['last_run_at']):
                tools_map[tname]['last_run_at'] = run_dt

        for tname, stats in tools_map.items():
            stats['success_rate'] = round((stats['success'] / stats['total']) * 100, 1) if stats['total'] > 0 else None

        by_tool_list = [
            {
                'tool': tname,
                'runs': stats['total'],
                'successful': stats['success'],
                'failed': stats['failed'],
                'unverified': stats['unverified'],
                'success_rate': stats['success_rate'],
                'last_run_at': stats['last_run_at']
            }
            for tname, stats in sorted(tools_map.items())
        ]

        return {
            'total_runs': total_runs,
            'successful_runs': successful_runs,
            'failed_runs': failed_runs,
            'unverified_runs': unverified_runs,
            'success_rate': success_rate,
            'active_scanners_count': len(tools_map),
            'tools': tools_map,
            'by_tool': by_tool_list,
        }
    except Exception as e:
        logger.error(f"Error computing scanner health metrics: {e}")
        session.rollback()
        if raise_errors:
            raise
        return {
            'total_runs': 0, 'successful_runs': 0, 'failed_runs': 0, 'unverified_runs': 0,
            'success_rate': None, 'active_scanners_count': 0, 'tools': {}, 'by_tool': []
        }


def get_scan_execution_health_metrics(session, product_ids=None, environment_id=None, days=30, raise_errors=False):
    """
    Aggregates scan execution health across managed runner jobs (ManualScanJob / ManualScanTask).
    Distinguishes execution outcomes (pre-import runner crashes, image pull errors, timeouts,
    cancellations, in-progress jobs) from report ingestion quality.
    """
    if product_ids is not None and len(product_ids) == 0:
        return {
            'total_jobs': 0, 'terminal_jobs': 0, 'succeeded': 0, 'partial_success': 0,
            'failed': 0, 'timed_out': 0, 'cancelled': 0, 'active': 0,
            'success_rate': None, 'display_rate': '—', 'display_ratio': '—',
            'has_external_telemetry': False, 'by_scanner': []
        }

    try:
        from models.manual_scan import ManualScanJob, ManualScanTask
        now = datetime.now(timezone.utc)
        cutoff = now - timedelta(days=days)

        # Jobs by status and tasks by scanner and status come back from one statement (MCON-07 step 6): the two
        # grouped queries are the branches of a UNION ALL, told apart by `kind`; a job row has no scanner.
        from sqlalchemy import literal, null, String, cast
        stmt = (
            select(
                literal('job').label('kind'),
                ManualScanJob.status.label('status'),
                cast(null(), String).label('scanner'),
                func.count(ManualScanJob.id).label('job_count')
            )
            .select_from(ManualScanJob)
            .filter(ManualScanJob.created_at >= cutoff)
        )

        if product_ids is not None:
            stmt = stmt.filter(ManualScanJob.project_id.in_(product_ids))
        if environment_id is not None:
            stmt = stmt.filter(ManualScanJob.environment_id == environment_id)

        stmt = stmt.group_by(ManualScanJob.status)

        task_stmt = (
            select(
                literal('task'),
                ManualScanTask.status,
                ManualScanTask.scanner,
                func.count(ManualScanTask.id)
            )
            .select_from(ManualScanTask)
            .join(ManualScanJob, ManualScanTask.job_id == ManualScanJob.id)
            .filter(ManualScanJob.created_at >= cutoff)
        )
        if product_ids is not None:
            task_stmt = task_stmt.filter(ManualScanJob.project_id.in_(product_ids))
        if environment_id is not None:
            task_stmt = task_stmt.filter(ManualScanJob.environment_id == environment_id)

        task_stmt = task_stmt.group_by(ManualScanTask.scanner, ManualScanTask.status)
        all_rows = session.execute(stmt.union_all(task_stmt)).all()
        rows = [r for r in all_rows if r.kind == 'job']
        task_rows = [r for r in all_rows if r.kind == 'task']

        counts = {r.status: r.job_count for r in rows}

        succeeded = counts.get(ManualScanJob.STATUS_SUCCEEDED, 0)
        partial_success = counts.get(ManualScanJob.STATUS_PARTIAL_SUCCESS, 0)
        failed = counts.get(ManualScanJob.STATUS_FAILED, 0) + counts.get(ManualScanJob.STATUS_DEAD_LETTER, 0)
        timed_out = counts.get(ManualScanJob.STATUS_TIMED_OUT, 0)
        cancelled = counts.get(ManualScanJob.STATUS_CANCELLED, 0)
        active = sum(counts.get(s, 0) for s in ManualScanJob.ACTIVE_STATUSES)

        terminal_jobs = succeeded + partial_success + failed + timed_out + cancelled
        total_jobs = terminal_jobs + active

        success_rate = round((succeeded / terminal_jobs) * 100, 1) if terminal_jobs > 0 else None
        display_rate = f"{success_rate}%" if success_rate is not None else "—"
        display_ratio = f"{succeeded}/{terminal_jobs}" if terminal_jobs > 0 else "—"

        # By-scanner breakdown from ManualScanTask: the `task` rows of the statement above, their count in
        # `job_count`.
        scanners_map = {}
        for r in task_rows:
            s_name = r.scanner
            if s_name not in scanners_map:
                scanners_map[s_name] = {'scanner': s_name, 'total': 0, 'succeeded': 0, 'failed': 0, 'timed_out': 0, 'active': 0}
            scanners_map[s_name]['total'] += r.job_count
            if r.status == ManualScanTask.STATUS_SUCCEEDED:
                scanners_map[s_name]['succeeded'] += r.job_count
            elif r.status in (ManualScanTask.STATUS_FAILED, 'dead_letter'):
                scanners_map[s_name]['failed'] += r.job_count
            elif r.status == ManualScanTask.STATUS_TIMED_OUT:
                scanners_map[s_name]['timed_out'] += r.job_count
            else:
                scanners_map[s_name]['active'] += r.job_count

        by_scanner = sorted(scanners_map.values(), key=lambda s: (-s['failed'], s['scanner']))

        return {
            'total_jobs': total_jobs,
            'terminal_jobs': terminal_jobs,
            'succeeded': succeeded,
            'partial_success': partial_success,
            'failed': failed,
            'timed_out': timed_out,
            'cancelled': cancelled,
            'active': active,
            'success_rate': success_rate,
            'display_rate': display_rate,
            'display_ratio': display_ratio,
            'has_external_telemetry': False,
            'by_scanner': by_scanner,
        }
    except Exception as e:
        logger.error(f"Error computing scan execution health metrics: {e}")
        session.rollback()
        if raise_errors:
            raise
        return {
            'total_jobs': 0, 'terminal_jobs': 0, 'succeeded': 0, 'partial_success': 0,
            'failed': 0, 'timed_out': 0, 'cancelled': 0, 'active': 0,
            'success_rate': None, 'display_rate': '—', 'display_ratio': '—',
            'has_external_telemetry': False, 'by_scanner': []
        }
