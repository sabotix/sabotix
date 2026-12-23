"""Standards Route — Internal Security Standards & Offline OWASP Knowledge Base.

Provides developers and security analysts with self-contained, offline-first security
guidance, secure coding patterns, vulnerable vs remediated code examples, and
live links to affected findings within Sabotix.

OWASP-07: the pages show the 2025 edition only; 2021 URLs redirect to the 2025
equivalent. Two scopes, never summed: `code` counts weaknesses in our code (by
tag or CWE, as before), `dependency` counts third-party components under A03.
"""

from __future__ import annotations

import logging
import re
from typing import Any, Dict, List, Optional
from flask import Blueprint, abort, redirect, render_template, request, url_for
from flask_login import login_required
from sqlalchemy import and_, func, not_

from models import db
from models.native import NativeEnvironment, NativeFinding, NativeProject, NativeTest
from services.findings_service import FindingsService
from services.taxonomy_service import TaxonomyService

logger = logging.getLogger(__name__)

standards_bp = Blueprint('standards', __name__, url_prefix='/standards')

EDITION = '2025'
SCOPES = ('code', 'dependency')
#: Where OWASP files vulnerable third-party components: A03:2025 Software
#: Supply Chain Failures (A06:2021 Vulnerable and Outdated Components).
DEPENDENCY_CATEGORY = FindingsService.DEPENDENCY_OWASP_CODE
#: `/findings?category=` value for each dependency kind (see
#: FindingsService.DEPENDENCY_CATEGORIES).
_KIND_CATEGORY = {kind: category for category, kind in FindingsService.DEPENDENCY_CATEGORIES.items()}
_SEVERITY_ORDER = ('Critical', 'High', 'Medium', 'Low', 'Info')


def _scope() -> str:
    scope = (request.args.get('scope') or '').strip().lower()
    return scope if scope in SCOPES else 'code'


def _scope_args(scope: str) -> Dict[str, str]:
    """Query args that carry the scope; the default stays out of the URL."""
    return {'scope': scope} if scope != 'code' else {}


def _code_category_filter(item: Dict[str, Any]):
    """Active code findings matching this OWASP category by tag or CWE, or None.

    The matching itself is FindingsService.owasp_code_filter, which `/findings?owasp=` applies too (OWASP-08): the
    count on this page and the list its link opens are one condition, not two that must be kept alike. Dependency
    findings are excluded there (OWASP-07); robust-active is the workbench's default `active_only`.
    """
    condition = FindingsService.owasp_code_filter(item.get('code', ''), item.get('version', EDITION))
    if condition is None:
        return None
    return and_(FindingsService._robust_active_filter(), condition)


def _cwe_mapping_rows(version: str, code: str) -> Optional[List[Dict[str, Any]]]:
    """Every CWE the official mapping files under this category, with its open code-finding count.

    One GROUP BY query. The count is the set `/findings?cwe=<n>&category=code`
    lists: robust-active, not a dependency finding (the page's code scope),
    and the same CWE predicate (FindingsService._cwe_filter). Count None when
    the query fails, so the page does not show a 0 that reads like a real count.
    """
    from services.cwe_catalog import short_name
    from services.standards_data import CWE_TO_OWASP_2021, CWE_TO_OWASP_2025
    source = CWE_TO_OWASP_2021 if version == '2021' else CWE_TO_OWASP_2025
    numbers = sorted(n for n, codes in source.items() if code in codes)
    counts: Optional[Dict[int, int]] = {}
    if numbers:
        try:
            rows = (db.session.query(NativeFinding.cwe, func.count(NativeFinding.id))
                    .filter(FindingsService._robust_active_filter(),
                            not_(FindingsService._dependency_finding_filter(None)),
                            FindingsService._cwe_filter(numbers))
                    .group_by(NativeFinding.cwe).all())
            for raw, n in rows:
                number = int(str(raw).upper().removeprefix('CWE-'))
                counts[number] = counts.get(number, 0) + n
        except Exception as exc:
            logger.warning("[STANDARDS] Error counting findings per CWE for %s: %s", code, exc)
            db.session.rollback()
            counts = None
    return [{'number': n, 'name': short_name(n),
             'count': None if counts is None else counts.get(n, 0)} for n in numbers]


def _get_active_finding_count_for_category(item: Dict[str, Any]) -> int:
    """Safely return count of active code findings matching the given OWASP category."""
    try:
        condition = _code_category_filter(item)
        if condition is None:
            return 0
        return db.session.query(NativeFinding).filter(condition).count()
    except Exception as exc:
        logger.warning("[STANDARDS] Error counting active findings for category %s: %s", item.get('code', ''), exc)
        db.session.rollback()
        return 0


#: How long the overview's ten category counts are reused. The counts are not scoped to the viewer today (the
#: query reads every active code finding), so one entry serves every viewer; if the page ever scopes them, the
#: scope belongs in this key.
CATEGORY_COUNTS_TTL_SECONDS = 300


def _active_counts_for_categories(items: List[Dict[str, Any]]) -> Dict[str, int]:
    """Open code-finding count per OWASP category code, in one statement, cached for five minutes.

    Each count is ``count(*) FILTER (WHERE <the category's owasp_code_filter>)`` over the robust-active findings,
    which is the set the former per-category ``count()`` returned (same condition, same ``and_`` with the
    robust-active filter). A category without a condition counts 0. A failed query answers 0 for every category,
    as each per-category query did, and is not cached.
    """
    from flask import current_app
    from services.cache_scope_service import scoped_cache_key
    codes = [item.get('code', '') for item in items]
    cache = current_app.config.get('CACHE')
    cache_key = scoped_cache_key(f'standards-category-counts:{EDITION}', db.session) if cache else None
    if cache:
        try:
            cached = cache.get(cache_key)
            if cached is not None and all(code in cached for code in codes):
                return {code: cached[code] for code in codes}
        except Exception:
            pass
    counts = {code: 0 for code in codes}
    columns = []
    for item in items:
        condition = FindingsService.owasp_code_filter(item.get('code', ''), item.get('version', EDITION))
        if condition is not None:
            columns.append(func.count(NativeFinding.id).filter(condition).label(f"c_{len(columns)}"))
            counts[item.get('code', '')] = None   # filled from the row below
    if not columns:
        return counts
    try:
        row = (db.session.query(*columns)
               .select_from(NativeFinding)
               .filter(FindingsService._robust_active_filter()).one())
    except Exception as exc:
        logger.warning("[STANDARDS] Error counting active findings per category: %s", exc)
        db.session.rollback()
        return {code: 0 for code in codes}
    values = iter(row)
    for code in codes:
        if counts[code] is None:
            counts[code] = int(next(values) or 0)
    if cache:
        try:
            cache.set(cache_key, counts, timeout=CATEGORY_COUNTS_TTL_SECONDS)
        except Exception:
            pass
    return counts


def _get_recent_findings_for_category(item: Dict[str, Any], limit: int = 5) -> List[NativeFinding]:
    """Return a preview list of up to `limit` active code findings matching this category."""
    try:
        condition = _code_category_filter(item)
        if condition is None:
            return []
        return db.session.query(NativeFinding).filter(condition).order_by(
            NativeFinding.id.desc()).limit(limit).all()
    except Exception as exc:
        logger.warning("[STANDARDS] Error getting recent findings for category %s: %s", item.get('code', ''), exc)
        db.session.rollback()
        return []


def _get_active_finding_count_for_tag(tag_str: str) -> int:
    """Backward compatibility helper."""
    return _get_active_finding_count_for_category({'tag': tag_str})


def _get_recent_findings_for_tag(tag_str: str, limit: int = 5) -> List[NativeFinding]:
    """Backward compatibility helper."""
    return _get_recent_findings_for_category({'tag': tag_str}, limit=limit)


def _dependency_summary(kind: str, top_limit: int = 6) -> Optional[Dict[str, Any]]:
    """One dependency row: count by severity, projects, the top findings by priority.

    None when the query fails -- the page then says so instead of showing a 0
    that reads like a real count.
    """
    condition = and_(FindingsService._robust_active_filter(),
                     FindingsService._dependency_finding_filter(kind))
    project = NativeEnvironment.product_id
    try:
        by_severity = dict(db.session.query(NativeFinding.severity, func.count(NativeFinding.id))
                           .filter(condition).group_by(NativeFinding.severity).all())
        projects = (db.session.query(func.count(func.distinct(project)))
                    .select_from(NativeFinding)
                    .join(NativeTest, NativeTest.id == NativeFinding.test_id)
                    .join(NativeEnvironment, NativeEnvironment.id == NativeTest.environment_id)
                    .filter(condition, project.isnot(None)).scalar())
        # With the project name: the same CVE in the same package shows up in
        # many projects, and without it the list reads as duplicates.
        top = [{'id': f.id, 'title': f.title, 'severity': f.severity, 'project': name}
               for f, name in (db.session.query(NativeFinding, NativeProject.name)
                               .outerjoin(NativeTest, NativeTest.id == NativeFinding.test_id)
                               .outerjoin(NativeEnvironment, NativeEnvironment.id == NativeTest.environment_id)
                               .outerjoin(NativeProject, NativeProject.id == NativeEnvironment.product_id)
                               .filter(condition)
                               .order_by(NativeFinding.priority.desc().nulls_last(), NativeFinding.date.desc(),
                                         NativeFinding.id.desc())
                               .limit(top_limit).all())] if top_limit else []
    except Exception as exc:
        logger.warning("[STANDARDS] Error summarising %s dependency findings: %s", kind, exc)
        db.session.rollback()
        return None
    severities = [(s, by_severity.pop(s)) for s in _SEVERITY_ORDER if s in by_severity]
    severities += sorted(by_severity.items(), key=lambda kv: str(kv[0]))
    return {
        'kind': kind,
        'category': _KIND_CATEGORY[kind],
        'total': sum(n for _, n in severities),
        'by_severity': severities,
        'projects': int(projects or 0),
        'top': top,
    }


def _dependency_rows(top_limit: int = 6) -> List[Optional[Dict[str, Any]]]:
    """The dependency rows, one per kind. Shown side by side, never summed."""
    return [_dependency_summary(kind, top_limit=top_limit) for kind in FindingsService.DEPENDENCY_KINDS]


@standards_bp.route('')
@standards_bp.route('/owasp')
@login_required
def owasp_index():
    """Security Standards overview catalog displaying the OWASP Top 10:2025 categories."""
    scope = _scope()
    catalog = TaxonomyService.get_owasp_catalog(EDITION)

    from services.standards_data import localized_guide
    categories = []
    for code, item in catalog.items():
        # OWASP-09b: the card's summary (and the filter's search text) in the reader's language.
        categories.append(localized_guide(item))
    if scope == 'code':
        counts = _active_counts_for_categories(categories)
        for item_copy in categories:
            item_copy['active_findings_count'] = counts[item_copy.get('code', '')]
    categories.sort(key=lambda c: c.get('code', ''))

    return render_template(
        'standards/index.html',
        version=EDITION,
        scope=scope,
        scope_args=_scope_args(scope),
        dependency_category=DEPENDENCY_CATEGORY,
        dependency_rows=_dependency_rows(top_limit=0) if scope == 'dependency' else [],
        categories=categories,
        active_tab='standards'
    )


@standards_bp.route('/owasp/<version>/<code>')
@login_required
def owasp_detail(version: str, code: str):
    """Detailed category guidance page with remediation instructions and code examples."""
    version_clean = version.strip()
    code_clean = code.strip().upper()
    if not code_clean.startswith('A') and code_clean.isdigit():
        code_clean = f"A{code_clean.zfill(2)}"

    scope = _scope()
    if version_clean == '2021':
        # OWASP-07: 2021 is no longer shown. Its code numbers mean different
        # categories in 2025, so the equivalence table decides where to go.
        from services.standards_data import owasp_2021_to_2025
        target = owasp_2021_to_2025(code_clean)
        if target is None:
            return redirect(url_for('standards.owasp_index', **_scope_args(scope)))
        return redirect(url_for('standards.owasp_detail', version=EDITION, code=target, **_scope_args(scope)))

    guide = TaxonomyService.get_guide('OWASP', version_clean, code_clean)
    if not guide:
        abort(404)

    is_dependency_category = version_clean == EDITION and code_clean == DEPENDENCY_CATEGORY
    active_count = None
    recent_findings = []
    dependency_rows = []
    cwe_rows = []
    if scope == 'code':
        active_count = _get_active_finding_count_for_category(guide)
        recent_findings = _get_recent_findings_for_category(guide, limit=6)
        cwe_rows = _cwe_mapping_rows(version_clean, code_clean)
    elif is_dependency_category:
        dependency_rows = _dependency_rows(top_limit=6)

    # All categories for navigation sidebar / quick switcher
    all_categories = list(TaxonomyService.get_owasp_catalog(version_clean).values())
    all_categories.sort(key=lambda c: c.get('code', ''))

    from services.standards_data import localized_guide
    return render_template(
        'standards/detail.html',
        # OWASP-09b: the prose in the reader's language; code examples, names and CWEs as they are.
        guide=localized_guide(guide),
        version=version_clean,
        code=code_clean,
        scope=scope,
        scope_args=_scope_args(scope),
        is_dependency_category=is_dependency_category,
        dependency_category=DEPENDENCY_CATEGORY,
        active_count=active_count,
        recent_findings=recent_findings,
        dependency_rows=dependency_rows,
        cwe_rows=cwe_rows,
        all_categories=all_categories,
        active_tab='standards'
    )


@standards_bp.route('/<identifier>')
@login_required
def standards_redirect(identifier: str):
    """Convenience alias route resolving tags like OWASP-A01:2025 or A01 to the detail page."""
    clean = (identifier or '').strip().upper()

    # Pattern: OWASP-A01:2025 or OWASP-A01:2021
    m = re.match(r'^OWASP-([A-Z0-9]+)(?::(\d{4}))?$', clean)
    if m:
        code = m.group(1)
        version = m.group(2) or EDITION
        if version == '2021':
            from services.standards_data import owasp_2021_to_2025
            code = owasp_2021_to_2025(code)
            if code is None:
                return redirect(url_for('standards.owasp_index'))
            version = EDITION
        return redirect(url_for('standards.owasp_detail', version=version, code=code))

    # Pattern: A01..A10
    if re.match(r'^A\d{2}$', clean):
        return redirect(url_for('standards.owasp_detail', version=EDITION, code=clean))

    return redirect(url_for('standards.owasp_index'))
