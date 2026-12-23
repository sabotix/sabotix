"""CI-facing v3 import API (IAV-02). Contract: services/import_v3_service.py."""
import logging
import uuid

from flask import Blueprint, g, jsonify, request

from models import db
from routes.api_v2 import require_token
from services.licence_usage_service import LicenceProjectLimit, project_limit_body
from services.import_service import ImportProvenance, ScanValidationError
from services.import_v3_service import V3ImportError, parse_request, preflight, run_import
from services.parsers import ParseError
from services.project_policy_service import ProjectExcludedError
from services.rate_limiter import enforce_import_limit, enforce_preflight_limit, enforce_scan_trigger_limit
from services.upload_rejection_service import mark, mark_import_recorded, record_response
from utils.errors import log_internal_error

logger = logging.getLogger(__name__)

api_v3_bp = Blueprint('api_v3', __name__, url_prefix='/api/v3')
# SCANS-10: every refused import or preflight is counted in n_upload_rejection; the branches below name why.
api_v3_bp.after_request(record_response)


def _refused(exc):
    """The rejection code of a V3ImportError: what its body already says was wrong."""
    if exc.extra.get('missing_fields'):
        return 'missing_fields'
    if exc.extra.get('unknown_fields'):
        return 'unknown_fields'
    if exc.extra.get('field'):
        return f"field_invalid:{exc.extra['field']}"
    return 'field_invalid'


def _provenance():
    from routes.api_v2 import _import_project_ids
    from utils.audit import api_token_actor
    return ImportProvenance(
        channel='api_v3',
        actor=api_token_actor(g.api_token),
        executor_name='API import service',
        audit_namespace='api',
        import_project_ids=_import_project_ids(),    # DAST-01/TOK-01: routing stays within the token's projects
    )


def _import_refusal(req):
    """TOK-01: v3 names the portfolio `product_name` and the project `project_name` (v2's `_import_refusal`).

    v3 never moves a project: one that lives under another Product is a 409 for every token
    (import_v3_service.resolve_target). So the move rule, which exists for v2's re-parenting, is not asked here.
    """
    from routes.api_v2 import _import_refusal as refusal_for
    return refusal_for(req.project_name, req.product_name, moves_projects=False)


@api_v3_bp.route('/import-scan/', methods=['POST'])
def import_scan():
    ok, err_resp, code = require_token('import')
    if not ok:
        return err_resp, code
    enforce_import_limit()
    try:
        req = parse_request(request.form, request.files)
        refusal = _import_refusal(req)
        if refusal:
            return refusal
        payload, status = run_import(db.session, req, _provenance())
        if status >= 400:
            mark_import_recorded()   # format_invalid: accepted, recorded as an import
        return jsonify(payload), status
    except V3ImportError as exc:
        db.session.rollback()
        mark(_refused(exc))
        return jsonify(exc.body()), exc.status
    except LicenceProjectLimit as exc:
        # PROD-05 (K19 a): the new Project does not fit the licence; nothing was written.
        db.session.rollback()
        mark('licence_project_limit')
        return jsonify(project_limit_body(exc)), 403
    except ProjectExcludedError as exc:
        db.session.rollback()
        mark(f'project_excluded:{exc.verdict.reason_code}')
        return jsonify(exc.to_dict()), exc.http_status
    except ScanValidationError as exc:
        db.session.rollback()
        mark('scan_validation')
        return jsonify({'detail': str(exc), 'scan_status': 'rejected'}), 422
    except ParseError as exc:
        # The client's own file, described for the client.
        db.session.rollback()
        mark('parse_error')
        return jsonify({'detail': str(exc)}), 400
    except ValueError as exc:
        # SEC-10: any other ValueError can come from anywhere in the pipeline; its text stays in the log.
        db.session.rollback()
        mark('value_error')
        correlation_id = log_internal_error('API_V3_IMPORT_ERROR', exc)
        return jsonify({'detail': f'Import failed (reference {correlation_id}).',
                        'correlation_id': correlation_id}), 400
    except Exception as exc:
        db.session.rollback()
        mark('internal_error')
        correlation_id = uuid.uuid4().hex[:12]
        logger.exception(f"[API_V3_IMPORT_ERROR] [correlation_id={correlation_id}] {exc}")
        return jsonify({
            'detail': f"An unexpected internal error occurred during scan import (correlation ID: {correlation_id}).",
            'correlation_id': correlation_id,
        }), 500


@api_v3_bp.route('/import-scan/preflight/', methods=['POST'])
def import_scan_preflight():
    """What an import with these fields would resolve to and create; writes nothing (IAV-03)."""
    ok, err_resp, code = require_token('import')
    if not ok:
        return err_resp, code
    enforce_preflight_limit()
    try:
        req = parse_request(request.form, request.files, require_file=False)
        refusal = _import_refusal(req)
        if refusal:
            return refusal
        from routes.api_v2 import _import_project_ids
        return jsonify(preflight(db.session, req, import_project_ids=_import_project_ids())), 200
    except V3ImportError as exc:
        db.session.rollback()
        mark(_refused(exc))
        return jsonify(exc.body()), exc.status
    except ProjectExcludedError as exc:
        db.session.rollback()
        mark(f'project_excluded:{exc.verdict.reason_code}')
        return jsonify(exc.to_dict()), exc.http_status
    except Exception as exc:
        db.session.rollback()
        mark('internal_error')
        correlation_id = uuid.uuid4().hex[:12]
        logger.exception(f"[API_V3_PREFLIGHT_ERROR] [correlation_id={correlation_id}] {exc}")
        return jsonify({
            'detail': f"An unexpected internal error occurred during preflight (correlation ID: {correlation_id}).",
            'correlation_id': correlation_id,
        }), 500


@api_v3_bp.route('/dast-route-sources/', methods=['POST'])
def dast_route_sources():
    """DAST-04 part 5 (S3): a Product's routing source (a Kubernetes Ingress/HTTPRoute list or an OpenAPI document) sent
    from CI; the page's parser, limits and storing path (services/dast_route_source_ci.py). Writes no rule."""
    ok, err_resp, code = require_token('import')
    if not ok:
        return err_resp, code
    enforce_import_limit()
    from services import dast_route_source_ci as ci
    from services.dast_route_sources import DastRouteSourceError, DastRouteSourceTooLarge, limit_request
    from utils.audit import api_token_actor
    try:
        # Before `request.form` is touched: reading it parses the whole body, now under the cap (SEC-082b I7).
        limit_request(request)
        body, status = ci.submit(db.session, request.form, request.files, token=g.api_token,
                                 actor=api_token_actor(g.api_token))
        db.session.commit()
        return jsonify(body), status
    except ci.CiSourceError as exc:
        db.session.rollback()
        return jsonify(exc.body), exc.status
    except DastRouteSourceTooLarge as exc:
        db.session.rollback()
        return jsonify({'detail': exc.user_message()}), 413
    except DastRouteSourceError as exc:
        # The client's own file, described for the client (an AdminInputError: never a library's text).
        db.session.rollback()
        return jsonify({'detail': exc.user_message()}), 400
    except Exception as exc:
        db.session.rollback()
        correlation_id = log_internal_error('API_V3_DAST_ROUTE_SOURCE_ERROR', exc)
        return jsonify({'detail': f'The routing source could not be stored (correlation ID: {correlation_id}).',
                        'correlation_id': correlation_id}), 500


# CIGEN-05: the scan start, status, readiness and log endpoints. One implementation, shared with the v2 routes
# (routes/api_v2.py): same token scopes (`scan`, `read`, `scan_logs`), same project rows, same gates, same bodies. The
# only addition is the route limit on the start (SCAN_TRIGGER_LIMIT), counted after the token is accepted.
@api_v3_bp.route('/scans/', methods=['POST'])
def scan_start():
    from routes.api_v2 import manual_scan_trigger
    return manual_scan_trigger(after_auth=enforce_scan_trigger_limit)


@api_v3_bp.route('/scans/readiness/', methods=['GET'])
def scan_readiness():
    from routes.api_v2 import scan_readiness as shared
    return shared()


@api_v3_bp.route('/scans/definitions/', methods=['GET'])
def scan_definitions():
    """SCANCFG-01 phase 5: the saved scan definitions this `scan` token may trigger with `definition`.

    SCANCFG-02 K6: the effective list per Project. Live, turned-on definitions of the Projects the token acts on: each
    Project's own and the templates it inherits from its Product (`source` `project` or `product`; a template a Project
    overrides or turned off is not listed for it). `?environment_id=` narrows to the ones that Environment may run: its
    Project, bound to it or to no Environment. Each row names the definition, its scanner, its Project and Environment,
    its version and its source, and nothing else: no options, extra arguments or scope (CI sends only a name, and the
    definition page is where those are read). Paged like the token API's other lists; a new endpoint has no unlimited
    form, so no `Deprecation` header and no warning."""
    from routes.api_v2 import _listed_scan_project_ids, _scope_refusal, _token_allows
    from models.native import NativeEnvironment
    from services import scan_definition_service as sds
    from utils.api_paging import page_params, page_response
    from utils.helpers import ascii_int
    ok, err_resp, code = require_token('scan')
    if not ok:
        return err_resp, code
    refusal = _scope_refusal('scan')
    if refusal:
        return refusal
    limit, offset, _limit_given, bad = page_params()
    if bad is not None:
        return bad
    environment = None
    if 'environment_id' in request.args:
        environment_id = ascii_int(request.args.get('environment_id'), minimum=1)
        if environment_id is None:
            return jsonify({'detail': 'environment_id must be a whole number.', 'field': 'environment_id'}), 400
        environment = db.session.get(NativeEnvironment, environment_id)
        # The same 404 for an Environment that does not exist and one the token has no row for.
        if environment is None or not _token_allows(environment.product_id, 'scan'):
            return jsonify({'detail': 'Environment not found.'}), 404
    rows, total = sds.list_for_api(db.session, _listed_scan_project_ids(), environment=environment,
                                   limit=limit, offset=offset)
    results = [{
        'id': row.id, 'name': row.name, 'scanner': row.scanner, 'project_id': project_id,
        'project': project_name, 'environment_id': row.environment_id, 'environment': environment_name,
        'version': row.version, 'source': source,
    } for row, project_id, project_name, environment_name, source in rows]
    return page_response({'count': len(results), 'results': results}, count=len(results), total=total, limit=limit,
                         offset=offset, limit_given=True, noun='scan definitions', deprecation_href='')


@api_v3_bp.route('/scans/<int:job_id>/', methods=['GET'])
def scan_status(job_id):
    from routes.api_v2 import manual_scan_status
    return manual_scan_status(job_id)


@api_v3_bp.route('/scans/<int:job_id>/logs/', methods=['GET'])
def scan_logs(job_id):
    from routes.api_v2 import manual_scan_logs
    return manual_scan_logs(job_id)


@api_v3_bp.route('/openapi.json', methods=['GET'])
def openapi_json():
    """The v3 contract as OpenAPI 3.1 (CIGEN-01), for a signed-in user or any valid API token, whatever its scope."""
    from flask_login import current_user
    if not current_user.is_authenticated:
        ok, err_resp, code = require_token()
        if not ok:
            return err_resp, code
    from services.api_v3_contract import openapi
    from services.settings_service import get_dashboard_url
    from utils.helpers import get_app_version
    response = jsonify(openapi(server_url=get_dashboard_url(), version=get_app_version()))
    response.headers['Cache-Control'] = 'private, no-store'
    return response
