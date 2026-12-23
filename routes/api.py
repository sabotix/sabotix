from flask import Blueprint, jsonify, current_app, request, url_for
from flask_login import login_required, current_user
from functools import wraps
from datetime import datetime, timezone
from models import db
from utils.errors import internal_error_response
from utils.api_paging import PAGE_DEFAULT, PAGE_MAX, limit_error, page_params, page_response
from utils.helpers import ascii_int

api_bp = Blueprint('api', __name__, url_prefix='/api/v1')

def api_key_or_login_required(required_scope='read'):
    def decorator(f):
        @wraps(f)
        def decorated(*args, **kwargs):
            from services.api_token_service import resolve_api_token, token_has_scope
            from services.rate_limiter import record_and_check_auth_failure
            from flask import g
            auth_header = request.headers.get('Authorization', '')
            api_key = (request.headers.get('X-API-Key') or auth_header.replace('Token ', '').replace('Bearer ', '')).strip()

            if api_key:
                token_obj = resolve_api_token(api_key)
                if not token_obj:
                    allowed, msg = record_and_check_auth_failure()
                    if not allowed:
                        return jsonify({'error': msg}), 429
                    return jsonify({'error': 'Invalid or revoked API Key'}), 401
                scope_to_check = required_scope if isinstance(required_scope, str) else 'read'
                if scope_to_check and not token_has_scope(token_obj, scope_to_check):
                    return jsonify({'error': f'Token missing required scope: {scope_to_check}'}), 403
                g.api_token = token_obj
                g.api_client = getattr(token_obj, 'name', 'api_client')
                return f(*args, **kwargs)

            # 2. Fallback to Session Auth (Browser access)
            if not current_user.is_authenticated:
                allowed, msg = record_and_check_auth_failure()
                if not allowed:
                    return jsonify({'error': msg}), 429
                return jsonify({'error': 'Authentication required. Provide X-API-Key or login.'}), 401

            # CSRF protection for session-authenticated state-changing methods
            if request.method in ('POST', 'PUT', 'DELETE', 'PATCH'):
                csrf_token = request.headers.get('X-CSRFToken') or request.form.get('csrf_token')
                from flask_wtf.csrf import validate_csrf, ValidationError
                try:
                    validate_csrf(csrf_token)
                except ValidationError:
                    return jsonify({'error': 'CSRF token missing or invalid'}), 400

            g.api_client = getattr(current_user, 'email', 'session_user')
            return f(*args, **kwargs)
        return decorated

    if callable(required_scope):
        fn = required_scope
        required_scope = 'read'
        return decorator(fn)
    return decorator

def _token_project_ids():
    """TOK-01 part 2: None (no restriction: a signed-in session, the shared key, an all-projects token) or the ids
    of the projects the request's token may read. The product cache stays the whole list; it is narrowed after the
    read, per request, so one token's view never lands in the shared cache."""
    from flask import g
    from services.api_token_service import allowed_project_ids
    return allowed_project_ids(g.get('api_token'), 'read')


def _token_products(products, ids):
    """`products` narrowed to `ids`, the caller's `_token_project_ids()` (None: no restriction). The caller resolves
    them once and passes them on, so a request never resolves the token's projects twice."""
    return products if ids is None else [p for p in products if p['info']['id'] in ids]


def _outside_token_projects(project_id):
    ids = _token_project_ids()
    return ids is not None and project_id not in ids


@api_bp.route('/products')
@api_key_or_login_required
def list_products():
    """List all products with security stats."""
    from routes.dashboard import get_cached_products
    try:
        products = _token_products(get_cached_products()['products'], _token_project_ids())
        return jsonify({
            'count': len(products),
            'products': products
        })
    except Exception as e:
        db.session.rollback()
        return internal_error_response('API_V1_ERROR', e, legacy_error_key=True)
@api_bp.route('/products/<int:product_id>')
@api_key_or_login_required
def get_product(product_id):
    """Get detailed product info."""
    from routes.dashboard import get_cached_products
    cached = get_cached_products()
    product = next((p for p in cached['products'] if p['info']['id'] == product_id), None)
    if not product or _outside_token_projects(product_id):          # TOK-01 K7: reads like a missing one
        return jsonify({'error': 'Product not found'}), 404
    return jsonify(product)

def _finding_for_json(finding):
    """One row of `get_findings_for_product()` as JSON.

    The row carries the active `NativeNoFixAutoRA` ORM object under `no_fix_auto_ra` (the project page reads attributes
    off it), which `jsonify` cannot serialise: the endpoint answered 500 for any product with a no-fix acceptance.
    The API gets the fields that say what the acceptance rests on, and `null` when there is none.
    """
    row = finding.get('no_fix_auto_ra')
    if row is None or isinstance(row, dict):
        return finding
    return dict(finding, no_fix_auto_ra={
        'id': row.id,
        'status': row.status,
        'outcome': row.outcome,
        'ecosystem': row.ecosystem,
        'package_name': row.package_name,
        'installed_version': row.installed_version,
        'risk_acceptance_id': row.risk_acceptance_id,
        'last_checked_at': row.last_checked_at,
    })


#: The section of the help page (docs/api-v2-findings.md) that describes this list; the `rel="deprecation"` link names it.
PRODUCT_FINDINGS_DOC_ANCHOR = "reading-the-project-findings-list-api-v1"


@api_bp.route('/products/<int:product_id>/findings')
@api_key_or_login_required
def get_product_findings(product_id):
    """List current findings for a product, one page at a time (owner decision Q2, 2026-10-17).

    `limit` (1 to 1000, default 1000) and `offset` page the list; it is ordered as before with `id` as the last key,
    so pages do not overlap. The filters (`start`, `end`) and the token's projects apply before the page is cut."""
    dojo_service = current_app.config['DOJO_SERVICE']
    limit, offset, limit_given, bad = page_params()
    if bad is not None:
        return bad
    start = request.args.get('start')
    end = request.args.get('end')
    deprecation_href = url_for("help.api_v2_findings") + "#" + PRODUCT_FINDINGS_DOC_ANCHOR
    if _outside_token_projects(product_id):
        # TOK-01 K7: an unknown product id lists no findings; a project outside the token's reads the same.
        return page_response({'count': 0, 'findings': []}, count=0, total=0, limit=limit, offset=offset,
                             limit_given=limit_given, noun="findings", deprecation_href=deprecation_href)
    try:
        rows, total = dojo_service.get_findings_for_product(
            product_id, start_date=start, end_date=end, return_total=True, limit=limit, offset=offset)
        findings = [_finding_for_json(f) for f in rows]
        return page_response({'count': len(findings), 'findings': findings}, count=len(findings), total=total,
                             limit=limit, offset=offset, limit_given=limit_given, noun="findings",
                             deprecation_href=deprecation_href)
    except Exception as e:
        db.session.rollback()
        return internal_error_response('API_V1_ERROR', e, legacy_error_key=True)

@api_bp.route('/metrics/summary')
@api_key_or_login_required
def metrics_summary():
    """Global security metrics summary."""
    from routes.dashboard import get_cached_products
    from services.analytics import get_global_stats
    dojo_service = current_app.config['DOJO_SERVICE']
    
    cached = get_cached_products()
    ids = _token_project_ids()                                      # TOK-01: once, for the list and the summary
    products = _token_products(cached['products'], ids)

    from utils.helpers import get_date_range
    start, end, _ = get_date_range(request)
    # TOK-01: the finding summary is filtered in its query by the same projects, so every total matches the list.
    # PERF: one aggregate statement; this used to load every finding row into Python (about a second at 88k rows).
    summary = dojo_service.get_findings_summary_totals(start, end, product_ids=None if ids is None else sorted(ids))
    
    stats = get_global_stats(products, summary)
    return jsonify(stats)

@api_bp.route('/health')
def health():
    """Unauthenticated health check."""
    return jsonify({
        'status': 'healthy',
        'timestamp': datetime.now(timezone.utc).isoformat(),
        'version': '1.1.0'
    })



@api_bp.route('/products/<int:product_id>/sla')
@api_key_or_login_required
def product_sla_status(product_id):
    """Check SLA breach status for a specific product.
    Returns HTTP 422 if breaches exist (for CI/CD quality gate usage with curl --fail).
    """
    from routes.dashboard import get_cached_products
    try:
        cached = get_cached_products()
        product = next((p for p in cached['products'] if p['info']['id'] == product_id), None)
        if not product or _outside_token_projects(product_id):      # TOK-01 K7
            return jsonify({'error': 'Product not found'}), 404
        
        breaches = product['stats']['breaches']
        payload = {
            'product_id': product_id,
            'product_name': product['info']['name'],
            'has_breach': breaches > 0,
            'breach_count': breaches,
            'active_findings': product['stats']['active'],
            'critical': product['stats']['critical'],
            'high': product['stats']['high'],
            'grade': product['stats']['grade'],
            'last_scan': product['info']['last_scan_iso'],
            'checked_at': datetime.now(timezone.utc).isoformat()
        }
        
        if breaches > 0:
            return jsonify(payload), 422
        return jsonify(payload), 200
    except Exception as e:
        db.session.rollback()
        return internal_error_response('API_V1_ERROR', e, legacy_error_key=True)

@api_bp.route('/products/sla/summary')
@api_key_or_login_required
def sla_summary():
    """Summary of all products with SLA breaches."""
    from routes.dashboard import get_cached_products
    try:
        cached = get_cached_products()
        # Org-wide roll-up: parked projects are not somebody's SLA problem.
        # /products still lists them, with out_of_development in the payload.
        from services.scope_service import metric_scope
        products = metric_scope(_token_products(cached['products'], _token_project_ids()))  # TOK-01
        breaching = [p for p in products if p['stats']['breaches'] > 0]
        
        return jsonify({
            'total_products': len(products),
            'breaching_products': len(breaching),
            'has_breaches': len(breaching) > 0,
            'checked_at': datetime.now(timezone.utc).isoformat(),
            'breaches': [{
                'product_id': p['info']['id'],
                'product_name': p['info']['name'],
                'breach_count': p['stats']['breaches'],
                'active_findings': p['stats']['active'],
                'critical': p['stats']['critical'],
                'high': p['stats']['high'],
                'grade': p['stats']['grade'],
                'technical_contact': p['info']['contacts']['technical']
            } for p in breaching]
        })
    except Exception as e:
        db.session.rollback()
        return internal_error_response('API_V1_ERROR', e, legacy_error_key=True)


def _diagnostic_limit():
    """The `limit` of a diagnostic list: a whole number from 1 to 1000, default 1000; None when it is anything else
    (0, a negative number, above 1000, text), which the caller answers with a 400 (owner decision Q3, 2026-10-17)."""
    if 'limit' not in request.args:
        return PAGE_DEFAULT
    return ascii_int(request.args.get('limit'), minimum=1, maximum=PAGE_MAX)


@api_bp.route('/findings/orphaned-risk-accepted')
@api_key_or_login_required
def orphaned_risk_accepted_findings():
    """Read-only detection of findings with risk_accepted=True lacking an active RA container."""
    from models import db
    from services.risk_approval_service import find_orphaned_risk_accepted_findings

    limit = _diagnostic_limit()
    if limit is None:
        return limit_error()

    try:
        orphaned = find_orphaned_risk_accepted_findings(db.session, limit=limit,
                                                        project_ids=_token_project_ids())   # TOK-01
        return jsonify({
            'count': len(orphaned),
            'limit': limit,
            'orphaned_findings': orphaned,
            'checked_at': datetime.now(timezone.utc).isoformat(),
        })
    except Exception as e:
        db.session.rollback()
        return internal_error_response('API_V1_ERROR', e, legacy_error_key=True)


@api_bp.route('/findings/inconsistent-flags')
@api_key_or_login_required
def inconsistent_finding_flags():
    """Read-only detection of findings with contradictory/inconsistent status flags."""
    from models import db
    from services.finding_state_service import find_inconsistent_finding_flags

    limit = _diagnostic_limit()
    if limit is None:
        return limit_error()

    try:
        inconsistent = find_inconsistent_finding_flags(db.session, limit=limit,
                                                       project_ids=_token_project_ids())   # TOK-01
        return jsonify({
            'count': len(inconsistent),
            'limit': limit,
            'inconsistent_findings': inconsistent,
            'checked_at': datetime.now(timezone.utc).isoformat(),
        })
    except Exception as e:
        db.session.rollback()
        return internal_error_response('API_V1_ERROR', e, legacy_error_key=True)


@api_bp.route('/findings/<int:finding_id>/lifecycle-events')
@api_key_or_login_required
def finding_lifecycle_events(finding_id):
    """Retrieve immutable lifecycle event history for a finding."""
    from models import db
    from models.native import NativeFindingLifecycleEvent

    try:
        query = db.session.query(NativeFindingLifecycleEvent).filter_by(finding_id=finding_id)
        ids = _token_project_ids()
        if ids is not None:
            # TOK-01 K7: a finding outside the token's projects has no events, like an unknown finding id.
            from models.native import NativeFinding
            from services.findings_service import findings_of_projects
            query = query.filter(NativeFindingLifecycleEvent.finding_id.in_(
                db.session.query(NativeFinding.id).filter(findings_of_projects(ids))))
        events = query.order_by(NativeFindingLifecycleEvent.created_at.asc()).all()

        return jsonify({
            'finding_id': finding_id,
            'count': len(events),
            'events': [{
                'id': e.id,
                'event_type': e.event_type,
                'old_state': e.old_state,
                'new_state': e.new_state,
                'actor_id': e.actor_id,
                'actor_email': e.actor_email,
                'actor_name': e.actor_name,
                'decision_ref': e.decision_ref,
                'reason': e.reason,
                'created_at': e.created_at.isoformat() if e.created_at else None,
            } for e in events],
        })
    except Exception as e:
        db.session.rollback()
        return internal_error_response('API_V1_ERROR', e, legacy_error_key=True)
