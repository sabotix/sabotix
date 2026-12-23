import logging
import os
import uuid
from flask import Blueprint, request, jsonify, current_app, url_for
from sqlalchemy import func
from services.licence_usage_service import LicenceProjectLimit, project_limit_body
from services.import_service import ImportProvenance, ImportService, ScanValidationError
from services.project_policy_service import ProjectExcludedError
from services.parsers import ParseError
from services.rate_limiter import enforce_import_limit
from services.scan_stream_service import StreamKey
from services.upload_rejection_service import mark, mark_import_recorded, record_response
from models import (
    db, NativeProject, NativeEnvironment,
    NativeTest, NativeFinding, NativeScanTool, NativeProduct,
    NativeTestImport, NativeFindingObservation
)
from utils.helpers import parse_object_id, InvalidObjectId
from utils.errors import internal_error_response, log_internal_error
from utils.safe_links import http_repository_url
from utils.api_paging import PAGE_DEFAULT, PAGE_MAX, known_total, page_params, page_response

logger = logging.getLogger(__name__)

api_v2_bp = Blueprint('api_v2', __name__, url_prefix='/api/v2')


#: IAV-04: every v2 import response says where to go next. The body keeps all of
#: its fields; only this line and the headers below are added.
V2_DEPRECATION_WARNING = (
    "API v2 import is deprecated. Move to POST /api/v3/import-scan/, where product_name is the Product, "
    "project_name the Project and environment the Environment (see docs/import-api-v3.md).")
_V2_IMPORT_ENDPOINTS = frozenset({'api_v2.import_scan_api', 'api_v2.reimport_scan_api'})


@api_v2_bp.after_request
def _mark_v2_import_deprecated(response):
    if request.endpoint in _V2_IMPORT_ENDPOINTS:
        response.headers['Deprecation'] = 'true'
        response.headers['Link'] = '</api/v3/import-scan/>; rel="successor-version"'
    return response


# SCANS-10: a refused import/reimport is counted in n_upload_rejection (only _V2_IMPORT_ENDPOINTS;
# the other v2 endpoints are not uploads). The branches below name why.
api_v2_bp.after_request(record_response)


def _scan_stream_identity_error(test_title, service, close_old_findings):
    """Reject lifecycle imports whose boundary would be ambiguous.

    ``test_title`` and ``service`` are not presentation-only metadata: together
    with environment and scan tool they select which existing findings a scan
    may close.  Accepting an empty value creates a second stream that later,
    better-populated imports can never reach.  Non-authoritative/manual uploads
    explicitly use ``close_old_findings=false`` and remain backwards compatible.
    """
    if not close_old_findings:
        return None
    missing = []
    if not isinstance(test_title, str) or not test_title.strip():
        missing.append('test_title')
    if not isinstance(service, str) or not service.strip():
        missing.append('service')
    if not missing:
        return None
    fields = ', '.join(missing)
    return (
        "Lifecycle imports (close_old_findings=true) require a stable scan "
        f"stream identity; missing or blank field(s): {fields}. Send both "
        "test_title and service, or set close_old_findings=false for a "
        "non-authoritative/manual upload."
    )


def _field_width_error(**values):
    """IMPORT-FIELD-WIDTHS: a 422 naming the first identity or stream field longer than its column (and the width,
    never the value), or None. Called before anything is resolved or written, so a refusal leaves no row behind;
    without it the flush raised `DataError` and the client got an opaque 500."""
    from services.import_field_limits import V2_LIMITS, first_over_limit, too_long_sentence
    over = first_over_limit(V2_LIMITS, values)
    if over is None:
        return None
    field, limit = over
    mark(f'field_invalid:{field}')
    return jsonify({"detail": too_long_sentence(field, limit), "field": field, "scan_status": "rejected"}), 422


def require_token(required_scope=None):
    from services.api_token_service import resolve_api_token, token_has_scope
    auth_header = request.headers.get("Authorization", "")
    api_key_header = request.headers.get("X-API-Key", "")
    raw_token = (api_key_header or auth_header.replace("Token ", "").replace("Bearer ", "")).strip()

    if not raw_token:
        from services.rate_limiter import record_and_check_auth_failure
        allowed, msg = record_and_check_auth_failure()
        if not allowed:
            mark('rate_limited')
            return False, jsonify({"detail": msg}), 429
        mark('auth_invalid')
        return False, jsonify({"detail": "Authentication credentials were not provided or are invalid."}), 401

    token_obj = resolve_api_token(raw_token)
    if not token_obj:
        from services.rate_limiter import record_and_check_auth_failure
        allowed, msg = record_and_check_auth_failure()
        if not allowed:
            mark('rate_limited')
            return False, jsonify({"detail": msg}), 429
        mark('auth_invalid')
        return False, jsonify({"detail": "Authentication credentials were not provided or are invalid."}), 401

    from flask import g
    from services.api_token_service import LEGACY_SCAN_REFUSAL, PROJECT_SCOPED_ONLY, _is_legacy
    if required_scope in PROJECT_SCOPED_ONLY and _is_legacy(token_obj):
        # TOK-01 K6: the shared key reads, imports and gates; scanning needs a scoped token, and it says so.
        g.upload_rejection_token = token_obj
        mark('scope_missing')
        return False, jsonify({"detail": LEGACY_SCAN_REFUSAL}), 403
    if required_scope and not token_has_scope(token_obj, required_scope):
        # SCANS-10: the token is valid, so the refusal is recorded under it (g.api_token stays unset).
        g.upload_rejection_token = token_obj
        mark('scope_missing')
        return False, jsonify({"detail": f"Token missing required scope: '{required_scope}'."}), 403

    g.api_token = token_obj
    g.api_client = getattr(token_obj, 'name', 'api_client')
    return True, None, 200


#: TOK-01: the answers when a token's projects do not cover the request.
NO_PROJECT_SCOPE = 'Token has no project scope for scanning; an administrator must assign projects to it.'
NOT_SCOPED = 'Token is not scoped to this project.'
NOT_MOVABLE = 'Token may import into this project but not move it to that portfolio (product_type_name).'
NOT_MOVABLE_OUT = ('Token may import into this project but is not scoped to the portfolio it is in now, '
                   'so it cannot move it out of that portfolio.')


def _scope_refusal(scope):
    """TOK-01 K2: a scanning scope on a token with no project row is refused with the reason (403), before any
    lookup, instead of every project reading as missing."""
    from flask import g
    from services.api_token_service import project_scope_missing
    if project_scope_missing(g.get('api_token'), scope):
        return jsonify({'detail': NO_PROJECT_SCOPE}), 403
    return None


def _token_allows(project_id, scope):
    """TOK-01: may the request's token use `scope` on this project (api_token_service.token_allows_project)."""
    from flask import g
    from services.api_token_service import token_allows_project
    return token_allows_project(g.get('api_token'), project_id, scope)


def _listed_project_ids():
    """TOK-01 part 2: None (no restriction) or the project ids a list endpoint may return for this token."""
    from flask import g
    from services.api_token_service import allowed_project_ids
    return allowed_project_ids(g.get('api_token'), 'read')


def _listed_scan_project_ids():
    """The project ids a list endpoint for a `scan` token may return (`allowed_project_ids` with the scan scope)."""
    from flask import g
    from services.api_token_service import allowed_project_ids
    return allowed_project_ids(g.get('api_token'), 'scan')


def _import_refusal(project_name, portfolio_name, *, moves_projects=True):
    """TOK-01: an import outside the token's projects gets one 403, whether or not the project exists (import has
    no "not found" to reuse; one answer for both keeps K7's point). An import that would move a project the token
    may use to a portfolio it may not create projects in gets a 403 of its own (NOT_MOVABLE), and so does one that
    would take it out of a portfolio the token's scope does not cover (NOT_MOVABLE_OUT, which does not name that
    portfolio): the token already reaches the project, so saying so leaks nothing. v3 never moves a project and
    passes `moves_projects=False`."""
    from flask import g
    from services.api_token_service import IMPORT_MOVE_OUT_REFUSED, IMPORT_MOVE_REFUSED, import_scope_refusal
    reason = import_scope_refusal(db.session, g.get('api_token'), project_name, portfolio_name,
                                  moves_projects=moves_projects)
    if reason is None:
        return None
    if reason == IMPORT_MOVE_REFUSED:
        mark('project_move')
        return jsonify({'detail': NOT_MOVABLE}), 403
    if reason == IMPORT_MOVE_OUT_REFUSED:
        mark('project_move_out')
        return jsonify({'detail': NOT_MOVABLE_OUT}), 403
    mark('project_scope')
    return jsonify({'detail': NOT_SCOPED}), 403


def _api_import_provenance():
    """Snapshot the authenticated token without retaining its secret/hash."""
    from flask import g
    from utils.audit import api_token_actor
    return ImportProvenance(
        channel='api_v2',
        actor=api_token_actor(g.api_token),
        executor_name='API import service',
        audit_namespace='api',
        import_project_ids=_import_project_ids(),
    )


def _import_project_ids():
    """DAST-01/TOK-01: the projects the request's token may import into, read once per request; None when nothing
    restricts it (an all-projects token, the shared API_KEY). DAST routing writes only into these."""
    from flask import g
    from services.api_token_service import allowed_project_ids
    allowed = allowed_project_ids(g.get('api_token'), 'import')
    return None if allowed is None else frozenset(allowed)

def get_active_stats(prod_id=None):
    res = {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    if not prod_id:
        return res
        
    # NativeEnvironment.product_id alone: production check 2026-10-17, 0 of 143 environments with an engagement
    # differ from it (tests/test_engagement_or_cleanup.py). Open is the shared robust-active filter.
    from services.findings_service import FindingsService
    findings = db.session.query(NativeFinding).join(NativeTest).join(NativeEnvironment).filter(
        NativeEnvironment.product_id == prod_id,
        FindingsService._robust_active_filter()
    ).all()
    
    res["total"] = len(findings)
    for f in findings:
        sev = str(f.severity).lower()
        if sev in res:
            res[sev] += 1
            
    return res


RECOGNIZED_IMPORT_FIELDS = {
    "product_name",
    "engagement_name",
    "project_name",
    "environment",
    "scan_type",
    "product_type_name",
    "tags",
    "branch_tag",
    "commit_hash",
    "build_id",
    "service",
    "source_code_management_uri",
    "minimum_severity",
    # FDI-R6: the run's own declaration of which scanners it executed. A Trivy
    # report cannot say (its arrays are `omitempty`), so without this a clean
    # scan has no authority to close anything.
    "scan_scope",
    "test_title",
    "version",
    "verified",
    "close_old_findings",
    "do_not_reactivate",
    "scan_date",
}

# Known harmless legacy DefectDojo form fields sent by CI templates that are
# accepted without error and without polluting warnings/ignored_fields.
HARMLESS_LEGACY_FIELDS = {
    "auto_create_context",
    "apply_tags_to_findings",
    "deduplication_on_engagement",
    "lead",
    "group_by",
    "active",
}


def _validate_required_import_fields(form, files) -> tuple[list[str], str] | None:
    missing_fields = []
    missing_labels = []

    product_name = form.get("product_name")
    if not isinstance(product_name, str) or not product_name.strip():
        missing_fields.append("product_name")
        missing_labels.append("product_name")

    engagement_name = form.get("engagement_name")
    project_name = form.get("project_name") or engagement_name
    if not isinstance(project_name, str) or not project_name.strip():
        missing_fields.append("project_name")
        missing_labels.append("project_name (or engagement_name)")

    scan_type = form.get("scan_type")
    if not isinstance(scan_type, str) or not scan_type.strip():
        missing_fields.append("scan_type")
        missing_labels.append("scan_type")

    if 'file' not in files or not getattr(files['file'], 'filename', None):
        missing_fields.append("file")
        missing_labels.append("file")

    if not missing_fields:
        return None

    detail = f"Missing required field(s): {', '.join(missing_labels)}."
    return missing_fields, detail


def _extract_ignored_fields(form) -> list[str]:
    ignored = []
    for key in form.keys():
        if key not in RECOGNIZED_IMPORT_FIELDS and key not in HARMLESS_LEGACY_FIELDS:
            ignored.append(key)
    return sorted(ignored)


def _build_scan_response(
    test_import,
    before_stats,
    scan_type,
    test_title,
    service,
    close_old_findings,
    ignored_fields,
    extra_warnings=(),
):
    test = db.session.get(NativeTest, test_import.test_id)
    env = db.session.get(NativeEnvironment, test.environment_id)
    product_id = env.product_id
    environment_id = env.id

    after_stats = get_active_stats(product_id)
    delta_stats = {k: after_stats[k] - before_stats[k] for k in before_stats}

    stream_key = StreamKey(
        environment_id=environment_id,
        scan_tool_id=test.scan_tool_id,
        test_title=test.title,
        service=test.service,
        branch_tag=test.branch_tag,
    )
    stream_label = stream_key.label

    prior_test = (
        db.session.query(NativeTest.id)
        .filter(
            NativeTest.environment_id == environment_id,
            NativeTest.scan_tool_id == test.scan_tool_id,
            NativeTest.title == test.title if test.title is not None else NativeTest.title.is_(None),
            NativeTest.service == test.service if test.service is not None else NativeTest.service.is_(None),
            NativeTest.id != test.id,
        )
        .first()
    )
    stream_created = prior_test is None

    scan_stream = {
        "test_title": test.title,
        "service": test.service,
        "branch_tag": test.branch_tag,
        "environment_id": environment_id,
        "scan_tool": test.scan_tool.name if test.scan_tool else scan_type,
    }

    warnings = [V2_DEPRECATION_WARNING, *extra_warnings]
    if ignored_fields:
        warnings.append(
            f"Ignored unrecognized form field(s): {', '.join(ignored_fields)}."
        )

    if not close_old_findings:
        missing_identity = []
        if not isinstance(test_title, str) or not test_title.strip():
            missing_identity.append("test_title")
        if not isinstance(service, str) or not service.strip():
            missing_identity.append("service")
        if missing_identity:
            warnings.append(
                f"Non-lifecycle import (close_old_findings=false) is missing scan stream "
                f"identity field(s): {', '.join(missing_identity)}. "
                f"This import opens a separate stream '{stream_label}' without automatic finding closure."
            )

    payload = {
        "import_id": test_import.id,
        "test": test_import.test_id,
        "engagement": environment_id,
        "environment_id": environment_id,
        "product": product_id,
        "scan_status": test_import.status,
        "diagnostics": test_import.diagnostics,
        "scan_stream": scan_stream,
        "stream_label": stream_label,
        "stream_created": stream_created,
        "statistics": {
            "new": test_import.findings_new,
            "closed": test_import.findings_closed,
            "reactivated": test_import.findings_reactivated,
            "untouched": test_import.findings_untouched,
            "before": before_stats,
            "after": after_stats,
            "delta": delta_stats,
        },
        "idempotent_replay": bool(getattr(test_import, '_idempotent_replay', False)),
        # IAV-02: why nothing was closed, when nothing was. Additive; see
        # NativeTestImport.close_skip_reason for the values.
        "close_skip_reason": getattr(test_import, 'close_skip_reason', None),
    }
    if warnings:
        payload["warnings"] = warnings
    if ignored_fields:
        payload["ignored_fields"] = ignored_fields

    if test_import.status == "format_invalid":
        payload["detail"] = (
            f"Uploaded file is not a valid {scan_type} report; nothing was imported and no "
            f"existing finding was closed. {test_import.diagnostics or ''}".strip()
        )
        return payload, 422

    return payload, 201


@api_v2_bp.route('/import-scan/', methods=['POST'])
def import_scan_api():
    """
    CI-Facing API Import Endpoint.
    Wire-Level Form Field Mapping (Unchanged for backwards compatibility with GitLab CI):
      - product_type_name : Maps to Top-Level Product Portfolio (NativeProduct, table n_product_type)
      - product_name      : Maps to Project (NativeProject, table n_product)
      - project_name / engagement_name : Maps to Unified Environment (NativeEnvironment, table n_environment)
      - environment       : Legacy DD_ENV alias (read for debugging/log, merged into unified environment)
    """
    ok, err_resp, code = require_token('import')
    if not ok:
        return err_resp, code
    enforce_import_limit()

    ignored_fields = _extract_ignored_fields(request.form)

    req_err = _validate_required_import_fields(request.form, request.files)
    if req_err:
        missing_fields, detail_msg = req_err
        mark('missing_fields')
        err_resp = {"detail": detail_msg, "missing_fields": missing_fields}
        if ignored_fields:
            err_resp["ignored_fields"] = ignored_fields
        return jsonify(err_resp), 400

    product_name = request.form.get("product_name")
    engagement_name = request.form.get("engagement_name")
    project_name = request.form.get("project_name") or engagement_name
    environment_name = request.form.get("environment") or "Default"
    scan_type = request.form.get("scan_type")
    product_type_name = request.form.get("product_type_name")
    file = request.files['file']

    tags_str = request.form.get("tags", "")
    tags = [t.strip() for t in tags_str.split(",")] if tags_str else []

    branch_tag = request.form.get("branch_tag")
    commit_hash = request.form.get("commit_hash")
    build_id = request.form.get("build_id")
    service = request.form.get("service")
    # SEC-04: a non-http(s) address is not stored (it reaches href attributes).
    source_code_management_uri, scm_warning = http_repository_url(request.form.get("source_code_management_uri"))
    minimum_severity = request.form.get("minimum_severity")
    test_title = request.form.get("test_title")
    version = request.form.get("version")

    verified_str = request.form.get("verified", "false")
    verified = verified_str.lower() == "true"

    close_old_findings_str = request.form.get("close_old_findings", "true")
    close_old_findings = close_old_findings_str.lower() == "true"

    stream_identity_error = _scan_stream_identity_error(
        test_title, service, close_old_findings)
    if stream_identity_error:
        mark('stream_identity_missing')
        err_payload = {
            "detail": stream_identity_error,
            "scan_status": "rejected",
        }
        if ignored_fields:
            err_payload["ignored_fields"] = ignored_fields
        return jsonify(err_payload), 422

    width_error = _field_width_error(
        product_type_name=product_type_name, product_name=product_name,
        **{("project_name" if request.form.get("project_name") else "engagement_name"): project_name},
        test_title=test_title, service=service, branch_tag=branch_tag, commit_hash=commit_hash,
        build_id=build_id, version=version, source_code_management_uri=source_code_management_uri)
    if width_error:
        return width_error

    do_not_reactivate_str = request.form.get("do_not_reactivate", "false")
    do_not_reactivate = do_not_reactivate_str.lower() == "true"

    refusal = _import_refusal(product_name, product_type_name)      # TOK-01
    if refusal:
        return refusal

    existing_product = db.session.query(NativeProject).filter_by(name=product_name).first()
    prod_id_before = existing_product.id if existing_product else None
    before_stats = get_active_stats(prod_id_before)

    import_svc = ImportService(db.session)
    provenance = _api_import_provenance()
    try:
        test_import = import_svc.import_scan(
            product_name=product_name,
            project_name=project_name,
            environment_name=environment_name,
            scan_type=scan_type,
            file_obj=file.stream,
            filename=file.filename,
            tags=tags,
            branch_tag=branch_tag,
            commit_hash=commit_hash,
            build_id=build_id,
            service=service,
            product_type_name=product_type_name,
            source_code_management_uri=source_code_management_uri,
            scan_scope=request.form.get("scan_scope"),
            minimum_severity=minimum_severity,
            verified=verified,
            test_title=test_title,
            version=version,
            close_old_findings=close_old_findings,
            do_not_reactivate=do_not_reactivate,
            provenance=provenance,
        )

        payload, status_code = _build_scan_response(
            test_import=test_import,
            before_stats=before_stats,
            scan_type=scan_type,
            test_title=test_title,
            service=service,
            close_old_findings=close_old_findings,
            ignored_fields=ignored_fields,
            extra_warnings=([scm_warning] if scm_warning else []) + import_svc.address_warnings,
        )
        if status_code >= 400:
            mark_import_recorded()   # format_invalid: accepted, recorded as an import
        return jsonify(payload), status_code
    except LicenceProjectLimit as e:
        # PROD-05 (K19 a): the new Project does not fit the licence; nothing was written.
        db.session.rollback()
        mark('licence_project_limit')
        return jsonify(project_limit_body(e)), 403
    except ProjectExcludedError as e:
        db.session.rollback()
        mark(f'project_excluded:{e.verdict.reason_code}')
        err_payload = e.to_dict()
        if ignored_fields:
            err_payload["ignored_fields"] = ignored_fields
        return jsonify(err_payload), e.http_status
    except ScanValidationError as e:
        db.session.rollback()
        mark('scan_validation')
        err_payload = {"detail": str(e), "scan_status": "rejected"}
        if ignored_fields:
            err_payload["ignored_fields"] = ignored_fields
        return jsonify(err_payload), 422
    except ParseError as e:
        # The client's own file, described for the client.
        db.session.rollback()
        mark('parse_error')
        err_payload = {"detail": str(e)}
        if ignored_fields:
            err_payload["ignored_fields"] = ignored_fields
        return jsonify(err_payload), 400
    except ValueError as e:
        # SEC-10: any other ValueError can come from anywhere in the pipeline; its text stays in the log.
        db.session.rollback()
        mark('value_error')
        correlation_id = log_internal_error('API_IMPORT_ERROR', e)
        err_payload = {"detail": f"Import failed (reference {correlation_id}).", "correlation_id": correlation_id}
        if ignored_fields:
            err_payload["ignored_fields"] = ignored_fields
        return jsonify(err_payload), 400
    except Exception as e:
        db.session.rollback()
        mark('internal_error')
        correlation_id = uuid.uuid4().hex[:12]
        logger.exception(
            f"[API_IMPORT_ERROR] [correlation_id={correlation_id}] Unexpected error during scan import: {e}"
        )
        err_payload = {
            "detail": f"An unexpected internal error occurred during scan import (correlation ID: {correlation_id}).",
            "correlation_id": correlation_id,
        }
        if ignored_fields:
            err_payload["ignored_fields"] = ignored_fields
        return jsonify(err_payload), 500


@api_v2_bp.route('/reimport-scan/', methods=['POST'])
def reimport_scan_api():
    ok, err_resp, code = require_token('import')
    if not ok:
        return err_resp, code
    enforce_import_limit()

    ignored_fields = _extract_ignored_fields(request.form)

    req_err = _validate_required_import_fields(request.form, request.files)
    if req_err:
        missing_fields, detail_msg = req_err
        mark('missing_fields')
        err_resp = {"detail": detail_msg, "missing_fields": missing_fields}
        if ignored_fields:
            err_resp["ignored_fields"] = ignored_fields
        return jsonify(err_resp), 400

    product_name = request.form.get("product_name")
    engagement_name = request.form.get("engagement_name")
    project_name = request.form.get("project_name") or engagement_name
    environment_name = request.form.get("environment") or "Default"
    scan_type = request.form.get("scan_type")
    product_type_name = request.form.get("product_type_name")
    file = request.files['file']

    tags_str = request.form.get("tags", "")
    tags = [t.strip() for t in tags_str.split(",")] if tags_str else []

    branch_tag = request.form.get("branch_tag")
    commit_hash = request.form.get("commit_hash")
    build_id = request.form.get("build_id")
    service = request.form.get("service")
    # SEC-04: a non-http(s) address is not stored (it reaches href attributes).
    source_code_management_uri, scm_warning = http_repository_url(request.form.get("source_code_management_uri"))
    minimum_severity = request.form.get("minimum_severity")
    test_title = request.form.get("test_title")
    version = request.form.get("version")

    verified_str = request.form.get("verified", "false")
    verified = verified_str.lower() == "true"

    close_old_findings_str = request.form.get("close_old_findings", "true")
    close_old_findings = close_old_findings_str.lower() == "true"

    stream_identity_error = _scan_stream_identity_error(
        test_title, service, close_old_findings)
    if stream_identity_error:
        mark('stream_identity_missing')
        err_payload = {
            "detail": stream_identity_error,
            "scan_status": "rejected",
        }
        if ignored_fields:
            err_payload["ignored_fields"] = ignored_fields
        return jsonify(err_payload), 422

    width_error = _field_width_error(
        product_type_name=product_type_name, product_name=product_name,
        **{("project_name" if request.form.get("project_name") else "engagement_name"): project_name},
        test_title=test_title, service=service, branch_tag=branch_tag, commit_hash=commit_hash,
        build_id=build_id, version=version, source_code_management_uri=source_code_management_uri)
    if width_error:
        return width_error

    do_not_reactivate_str = request.form.get("do_not_reactivate", "false")
    do_not_reactivate = do_not_reactivate_str.lower() == "true"

    refusal = _import_refusal(product_name, product_type_name)      # TOK-01
    if refusal:
        return refusal

    existing_product = db.session.query(NativeProject).filter_by(name=product_name).first()
    prod_id_before = existing_product.id if existing_product else None
    before_stats = get_active_stats(prod_id_before)

    import_svc = ImportService(db.session)
    provenance = _api_import_provenance()
    try:
        test_import = import_svc.reimport_scan(
            product_name=product_name,
            project_name=project_name,
            environment_name=environment_name,
            scan_type=scan_type,
            file_obj=file.stream,
            filename=file.filename,
            tags=tags,
            branch_tag=branch_tag,
            commit_hash=commit_hash,
            build_id=build_id,
            service=service,
            product_type_name=product_type_name,
            source_code_management_uri=source_code_management_uri,
            scan_scope=request.form.get("scan_scope"),
            minimum_severity=minimum_severity,
            verified=verified,
            test_title=test_title,
            version=version,
            close_old_findings=close_old_findings,
            do_not_reactivate=do_not_reactivate,
            provenance=provenance,
        )

        payload, status_code = _build_scan_response(
            test_import=test_import,
            before_stats=before_stats,
            scan_type=scan_type,
            test_title=test_title,
            service=service,
            close_old_findings=close_old_findings,
            ignored_fields=ignored_fields,
            extra_warnings=([scm_warning] if scm_warning else []) + import_svc.address_warnings,
        )
        if status_code >= 400:
            mark_import_recorded()   # format_invalid: accepted, recorded as an import
        return jsonify(payload), status_code
    except LicenceProjectLimit as e:
        # PROD-05 (K19 a): the new Project does not fit the licence; nothing was written.
        db.session.rollback()
        mark('licence_project_limit')
        return jsonify(project_limit_body(e)), 403
    except ProjectExcludedError as e:
        db.session.rollback()
        mark(f'project_excluded:{e.verdict.reason_code}')
        err_payload = e.to_dict()
        if ignored_fields:
            err_payload["ignored_fields"] = ignored_fields
        return jsonify(err_payload), e.http_status
    except ScanValidationError as e:
        db.session.rollback()
        mark('scan_validation')
        err_payload = {"detail": str(e), "scan_status": "rejected"}
        if ignored_fields:
            err_payload["ignored_fields"] = ignored_fields
        return jsonify(err_payload), 422
    except ParseError as e:
        # The client's own file, described for the client.
        db.session.rollback()
        mark('parse_error')
        err_payload = {"detail": str(e)}
        if ignored_fields:
            err_payload["ignored_fields"] = ignored_fields
        return jsonify(err_payload), 400
    except ValueError as e:
        # SEC-10: any other ValueError can come from anywhere in the pipeline; its text stays in the log.
        db.session.rollback()
        mark('value_error')
        correlation_id = log_internal_error('API_IMPORT_ERROR', e)
        err_payload = {"detail": f"Import failed (reference {correlation_id}).", "correlation_id": correlation_id}
        if ignored_fields:
            err_payload["ignored_fields"] = ignored_fields
        return jsonify(err_payload), 400
    except Exception as e:
        db.session.rollback()
        mark('internal_error')
        correlation_id = uuid.uuid4().hex[:12]
        logger.exception(
            f"[API_IMPORT_ERROR] [correlation_id={correlation_id}] Unexpected error during scan reimport: {e}"
        )
        err_payload = {
            "detail": f"An unexpected internal error occurred during scan import (correlation ID: {correlation_id}).",
            "correlation_id": correlation_id,
        }
        if ignored_fields:
            err_payload["ignored_fields"] = ignored_fields
        return jsonify(err_payload), 500


@api_v2_bp.route('/products/', methods=['GET'])
def get_products():
    ok, err_resp, code = require_token('read')
    if not ok:
        return err_resp, code
    
    query = db.session.query(NativeProject)
    ids = _listed_project_ids()                                   # TOK-01: the token's projects only
    if ids is not None:
        query = query.filter(NativeProject.id.in_(ids))
    products = query.all()
    results = [{"id": p.id, "name": p.name, "description": p.description} for p in products]
    return jsonify({"count": len(results), "results": results})


@api_v2_bp.route('/projects/', methods=['GET'])
@api_v2_bp.route('/engagements/', methods=['GET'])
def get_projects():
    ok, err_resp, code = require_token('read')
    if not ok:
        return err_resp, code
    
    query = db.session.query(NativeProject)
    ids = _listed_project_ids()                                   # TOK-01
    if ids is not None:
        query = query.filter(NativeProject.id.in_(ids))
    projects = query.all()
    results = [{"id": p.id, "product_id": p.prod_type_id, "name": p.name, "description": p.description} for p in projects]
    return jsonify({"count": len(results), "results": results})


@api_v2_bp.route('/environments/', methods=['GET'])
def get_environments():
    ok, err_resp, code = require_token('read')
    if not ok:
        return err_resp, code
    
    query = db.session.query(NativeEnvironment)
    ids = _listed_project_ids()                                   # TOK-01
    if ids is not None:
        query = query.filter(NativeEnvironment.product_id.in_(ids))
    envs = query.all()
    results = [{"id": e.id, "project_id": e.product_id, "name": e.name} for e in envs]
    return jsonify({"count": len(results), "results": results})


@api_v2_bp.route('/tests/', methods=['GET'])
def get_tests():
    ok, err_resp, code = require_token('read')
    if not ok:
        return err_resp, code

    limit, offset, limit_given, bad = page_params()
    if bad is not None:
        return bad

    # Only the six returned columns are read (a test row's other columns stay in the table).
    query = db.session.query(NativeTest.id, NativeTest.environment_id, NativeTest.scan_tool_id, NativeTest.branch_tag,
                             NativeTest.commit_hash, NativeTest.scan_date)
    ids = _listed_project_ids()                                   # TOK-01: in the query, before the page is cut
    if ids is not None:
        from services.findings_service import tests_of_projects
        query = query.filter(tests_of_projects(ids))
    # A page, not the table, ordered by id so pages do not overlap (owner decision Q3, 2026-10-17).
    tests = query.order_by(NativeTest.id).limit(limit).offset(offset).all()
    results = [{"id": t.id, "environment_id": t.environment_id, "scan_tool_id": t.scan_tool_id, "branch_tag": t.branch_tag, "commit_hash": t.commit_hash, "scan_date": str(t.scan_date)} for t in tests]
    total = known_total(len(tests), limit, offset)
    if total is None:
        total = query.order_by(None).with_entities(func.count(NativeTest.id)).scalar() or 0
    return page_response(
        {"count": len(results), "results": results}, count=len(results), total=total, limit=limit, offset=offset,
        limit_given=limit_given, noun="tests",
        deprecation_href=url_for("help.api_v2_findings") + "#" + TESTS_DOC_ANCHOR)


#: The finding fields the list returns, in the order of the response (PERF-3: these are the only columns loaded).
_FINDING_FIELDS = ("id", "test_id", "title", "severity", "active", "false_p", "risk_accepted", "duplicate", "cve",
                   "file_path", "line", "priority", "risk_level")
FINDINGS_PAGE_DEFAULT = PAGE_DEFAULT
FINDINGS_PAGE_MAX = PAGE_MAX

#: The section of the help page (`help.api_v2_findings`, docs/api-v2-findings.md) that the scan list's
#: `rel="deprecation"` link names (the findings list's link names the page, whose first section it is).
TESTS_DOC_ANCHOR = "reading-the-scan-list-api-v2"


@api_v2_bp.route('/findings/', methods=['GET'])
def get_findings():
    ok, err_resp, code = require_token('read')
    if not ok:
        return err_resp, code

    limit, offset, limit_given, bad = page_params()
    if bad is not None:
        return bad

    query = db.session.query(NativeFinding)
    ids = _listed_project_ids()                                   # TOK-01: in the query, before any other filter
    if ids is not None:
        from services.findings_service import findings_of_projects
        query = query.filter(findings_of_projects(ids))

    active_filter = request.args.get("active")
    if active_filter is not None:
        is_active = active_filter.lower() == "true"
        query = query.filter(NativeFinding.active == is_active)

    product_id_filter = request.args.get("product_id")
    if product_id_filter:
        # NativeEnvironment.product_id alone, never the engagement hop (the gate below does the same).
        # Migration 061 copied each engagement's product_id into its environment and nothing changes it afterwards,
        # so the old `OR engagement.has(product_id=...)` branch matched no row the first condition missed. It also
        # cost ~85 ms: its selectivity guess let the planner walk n_finding_pkey in id order for ORDER BY id LIMIT,
        # reading every active finding to collect a few hundred (tests/test_v2_findings_product_filter.py).
        query = (
            query.join(NativeTest).join(NativeEnvironment)
            .filter(NativeEnvironment.product_id == product_id_filter)
        )

    # risk_level/min_priority — for CI/CD policy gates that want to fail a
    # build on anything above a given risk tier, not just by severity.
    risk_level_filter = request.args.get("risk_level")
    if risk_level_filter:
        query = query.filter(NativeFinding.risk_level == risk_level_filter)

    min_priority = request.args.get("min_priority", type=int)
    if min_priority is not None:
        query = query.filter(NativeFinding.priority >= min_priority)

    search = request.args.get("search", "").strip()
    if search:
        like = f"%{search}%"
        query = query.filter(
            NativeFinding.title.ilike(like) |
            NativeFinding.cve.ilike(like) |
            NativeFinding.component_name.ilike(like) |
            NativeFinding.file_path.ilike(like) |   # DC-TITLE-01-F1
            NativeFinding.description.ilike(like)
        )

    # PERF-3: a page, not the table. The page is the only thing loaded, as the columns the response names.
    rows = (
        query.with_entities(*(getattr(NativeFinding, name) for name in _FINDING_FIELDS))
        .order_by(NativeFinding.id)
        .limit(limit).offset(offset)
        .all()
    )
    results = [dict(zip(_FINDING_FIELDS, row)) for row in rows]
    total = known_total(len(rows), limit, offset)     # the last page says the total itself; no count statement
    if total is None:
        total = query.with_entities(func.count(NativeFinding.id)).scalar() or 0
    return page_response(
        {"count": len(results), "results": results}, count=len(results), total=total, limit=limit, offset=offset,
        limit_given=limit_given, noun="findings",
        deprecation_href=url_for("help.api_v2_findings"))


@api_v2_bp.route('/test_types/', methods=['GET'])
def get_test_types():
    ok, err_resp, code = require_token('read')
    if not ok:
        return err_resp, code
    
    tools = db.session.query(NativeScanTool).all()
    results = [{"id": t.id, "name": t.name} for t in tools]
    return jsonify({"count": len(results), "results": results})




class _GateParamError(ValueError):
    """A gate parameter was supplied and cannot be used as given."""


def _strict_int(raw):
    """int(raw) that refuses anything but a plain optionally-signed integer."""
    text = raw.strip()
    body = text[1:] if text[:1] in "+-" else text
    if not body or not all('0' <= ch <= '9' for ch in body):
        raise ValueError(f"not a plain integer: {raw!r}")
    return int(text)


def _pending_evaluations(dismissed_ids_select):
    """Finding ids whose recorded state is still waiting on an automated call.

    `dismissed_ids_select` is a `select(NativeFinding.id)` of the dismissed (false-positive or risk-accepted)
    candidates. The match runs in the database, so the candidates are never loaded into the worker.

    A pending AI review can still overturn the decision that is currently
    keeping a finding out of the gate's set. Reading only the live flags meant
    "a human or a machine has dismissed this, and a machine is still deciding
    whether that dismissal was right" evaluated as clean — the gate answered a
    question that was still open.
    """
    from models.dashboard import AIReview
    try:
        # A savepoint: a failed statement must not abort the caller's transaction.
        with db.session.begin_nested():
            rows = (db.session.query(AIReview.finding_id)
                    .filter(AIReview.finding_id.in_(dismissed_ids_select),
                            AIReview.verdict == 'pending')
                    .distinct()
                    .all())
        return {r[0] for r in rows}
    except Exception:
        # Cannot establish whether anything is pending -> treat every candidate
        # as pending rather than as settled.
        return set(db.session.execute(dismissed_ids_select).scalars().all())

def _observation_gate_scope(product_id, test_id):
    """((query, scan_status, test_import_id), None) or (None, error_response).

    Resolves what a scan-scoped gate is allowed to say. Every step that cannot
    be established fails the gate rather than narrowing it: a gate that answers
    "nothing found" because it could not find anything to look at is the most
    dangerous answer this endpoint can give.
    """
    from services.findings_service import FindingsService
    from services.parsers.base import SCAN_OK

    test = db.session.get(NativeTest, test_id)
    if test is None:
        return None, (jsonify({
            "passed": False,
            "detail": f"test_id {test_id} does not exist.",
            "reason": "unknown_test",
        }), 404)

    env = db.session.get(NativeEnvironment, test.environment_id) if test.environment_id else None
    if env is None or env.product_id != product_id:
        # Silently returning zero findings for another project's test id is how
        # a mistyped pipeline variable produced a green gate.
        return None, (jsonify({
            "passed": False,
            "detail": f"test_id {test_id} does not belong to product_id {product_id}.",
            "reason": "test_product_mismatch",
        }), 400)

    # A DAST-02 move's twin test has only the move's bookkeeping row: no scan was observed there.
    test_import = (
        db.session.query(NativeTestImport)
        .filter(NativeTestImport.test_id == test.id, NativeTestImport.is_scan())
        .order_by(NativeTestImport.id.desc())
        .first()
    )
    if test_import is None:
        return None, (jsonify({
            "passed": False,
            "detail": f"test_id {test_id} has no recorded import, so there is no observed "
                      f"finding set to evaluate.",
            "reason": "no_observed_scan",
        }), 422)

    status = getattr(test_import, 'status', None) or SCAN_OK
    if status != SCAN_OK:
        # A report that was rejected, truncated or whose completeness could not
        # be established says nothing about what still exists.
        return None, (jsonify({
            "passed": False,
            "detail": f"The scan for test_id {test_id} is not a completed, valid report "
                      f"(status={status}).",
            "reason": "scan_not_evaluable",
            "scan_status": status,
            "diagnostics": (getattr(test_import, 'diagnostics', None) or None),
        }), 422)

    observed = (
        db.session.query(NativeFinding)
        .join(NativeFindingObservation,
              NativeFindingObservation.finding_id == NativeFinding.id)
        .filter(
            NativeFindingObservation.test_import_id == test_import.id,
            NativeFindingObservation.outcome != 'closed',
            FindingsService._robust_active_filter(),
        )
    )

    # Every finding this scan observed, including the ones a dismissal is
    # currently keeping out of `observed`. A dismissal with an automated review
    # still in flight is not a settled outcome.
    dismissed_ids = (
        db.select(NativeFinding.id)
        .join(NativeFindingObservation,
              NativeFindingObservation.finding_id == NativeFinding.id)
        .where(NativeFindingObservation.test_import_id == test_import.id,
               NativeFindingObservation.outcome != 'closed',
               db.or_(NativeFinding.false_p == True,
                      NativeFinding.risk_accepted == True))
    )
    pending = _pending_evaluations(dismissed_ids)
    return (observed, status, test_import.id, sorted(pending)), None


@api_v2_bp.route('/gate/', methods=['GET'])
def evaluate_policy_gate():
    ok, err_resp, code = require_token('gate')
    if not ok:
        return err_resp, code

    # `type=int` returns None for a value it cannot convert, which makes an
    # unusable parameter indistinguishable from an absent one. So
    # `max_critical=oops` silently became "no critical limit" and passed, and
    # `test_id=oops` silently widened a scan-scoped request to the whole
    # product. A parameter that was supplied and cannot be used is an error.
    def _bad(detail):
        return jsonify({"passed": False, "detail": detail, "reason": "invalid_policy"}), 400

    def _int_arg(name, *, positive=False):
        raw = request.args.get(name)
        if raw is None or raw.strip() == "":
            if raw is not None:
                raise _GateParamError(f"{name} was supplied but empty.")
            return None
        try:
            value = parse_object_id(raw) if positive else _strict_int(raw)
        except (InvalidObjectId, ValueError):
            raise _GateParamError(
                f"{name} must be a {'positive' if positive else 'non-negative'} integer, "
                f"got {raw!r}.")
        if not positive and value < 0:
            raise _GateParamError(f"{name} must be zero or greater, got {raw!r}.")
        return value

    def _bool_arg(name, default=False):
        raw = request.args.get(name)
        if raw is None:
            return default
        normalized = raw.strip().lower()
        if normalized in ("true", "1", "yes"):
            return True
        if normalized in ("false", "0", "no"):
            return False
        raise _GateParamError(f"{name} must be true or false, got {raw!r}.")

    try:
        product_id = _int_arg("product_id", positive=True)
        if product_id is None:
            return jsonify({"passed": False, "detail": "product_id parameter is required.",
                            "reason": "invalid_policy"}), 400
        test_id = _int_arg("test_id", positive=True)
        max_critical = _int_arg("max_critical")
        max_high = _int_arg("max_high")
        max_medium = _int_arg("max_medium")
        fail_on_sla_breach = _bool_arg("fail_on_sla_breach")
    except _GateParamError as exc:
        return _bad(str(exc))

    max_risk_level = request.args.get("max_risk_level")
    if max_risk_level is not None and not max_risk_level.strip():
        return _bad("max_risk_level was supplied but empty.")

    from services.findings_service import FindingsService

    # A policy parameter that cannot be applied is not an absent policy. An
    # unrecognised max_risk_level used to fall through the `in risk_hierarchy`
    # check and quietly evaluate no rule at all, so a typo in a pipeline turned
    # the gate green.
    RISK_HIERARCHY = ["low", "medium", "needs_action", "urgent"]
    if max_risk_level is not None and max_risk_level.strip().lower() not in RISK_HIERARCHY:
        return jsonify({
            "passed": False,
            "detail": f"max_risk_level must be one of {RISK_HIERARCHY}.",
            "reason": "invalid_policy",
        }), 400
    # A project that does not exist is not a project with no findings. The
    # product-wide query simply returned zero rows for an unknown id, so a
    # mistyped product_id read as a clean project.
    # TOK-01 K7: a project outside the token's projects reads exactly like an unknown one.
    if db.session.get(NativeProject, product_id) is None or not _token_allows(product_id, 'gate'):
        return jsonify({
            "passed": False,
            "detail": f"product_id {product_id} does not exist.",
            "reason": "unknown_project",
        }), 404

    # NativeEnvironment.product_id, not the NativeEngagement hop: with the hop a
    # project whose environments have no engagement row matched nothing, and the
    # gate came back green however much it was actually carrying.
    product_scope = (
        db.session.query(NativeFinding).join(NativeTest).join(NativeEnvironment).filter(
            NativeEnvironment.product_id == product_id,
            FindingsService._robust_active_filter(),
        )
    )

    scope = "product"
    scan_status = None
    evaluated_import_id = None
    pending_evaluations = []

    if test_id:
        # The evaluated set is what the scan OBSERVED, not what it created.
        #
        # A reimport matches each reported finding against the row already in
        # the stream, so a finding first seen three imports ago and still
        # reported today keeps the ORIGINAL test_id. Filtering on
        # `NativeFinding.test_id == test_id` therefore returned only the rows
        # that upload happened to create — and a pipeline gating on its own
        # latest test id saw an empty set and went green while the finding it
        # had just reported was still open.
        gate_scope, error = _observation_gate_scope(product_id, test_id)
        if error is not None:
            return error
        product_scope, scan_status, evaluated_import_id, pending_evaluations = gate_scope
        scope = "scan_observation"
    else:
        # Product-wide scope must also evaluate pending dismissals (FP / RA)
        # under review rather than quietly treating them as settled clean outcomes.
        dismissed_ids = (
            db.select(NativeFinding.id)
            .join(NativeTest, NativeFinding.test_id == NativeTest.id)
            .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)
            .where(
                NativeEnvironment.product_id == product_id,
                db.or_(NativeFinding.false_p == True,
                       NativeFinding.risk_accepted == True)
            )
        )
        pending_evaluations = sorted(_pending_evaluations(dismissed_ids))

    # The response is counts only, so the database counts. One grouped statement over the evaluated set returns
    # (severity, risk level) groups with their finding counts and how many of them breach their SLA;
    # no finding row is loaded. Every finding has one severity and one risk level, so the groups partition the set
    # and `count(distinct id)` keeps the one-row-per-finding count the entity query gave.
    from services.sla_service import SLAService
    distinct_ids = db.func.count(db.distinct(NativeFinding.id))
    # The breach count is `SLAService.breach_filter`, the one SQL definition (RETRO-02): robust-active, deadline before
    # today, policy enabled for the (project, severity). Both scopes belong to this one project, so its id is a literal.
    # Computed only when the policy asks for it, so the policy subqueries do not run on every call.
    # The policy is joined as a derived table, not tested with `IN (subquery)` (see SLAService.enabled_pairs_table()); the
    # table holds one row per project and severity, so the join repeats no finding.
    if fail_on_sla_breach:
        pairs = SLAService.enabled_pairs_table()
        project_literal = db.literal(product_id, db.Integer)
        breached = distinct_ids.filter(SLAService.breach_filter(
            project_literal, NativeFinding.severity, SLAService.today(), pairs=pairs))
        product_scope = product_scope.outerjoin(
            pairs, SLAService.pairs_join_condition(pairs, project_literal, NativeFinding.severity))
    else:
        breached = db.literal(0)
    groups = (
        product_scope
        .with_entities(NativeFinding.severity, NativeFinding.risk_level, distinct_ids, breached)
        .group_by(NativeFinding.severity, NativeFinding.risk_level)
        .all()
    )
    evaluated_findings = sum(total for _sev, _lvl, total, _late in groups)

    violations = []

    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for severity, _level, total, _late in groups:
        sev = str(severity).lower()
        if sev in sev_counts:
            sev_counts[sev] += total

    if max_critical is not None and sev_counts["critical"] > max_critical:
        violations.append({"rule": "max_critical", "limit": max_critical, "actual": sev_counts["critical"]})

    if max_high is not None and sev_counts["high"] > max_high:
        violations.append({"rule": "max_high", "limit": max_high, "actual": sev_counts["high"]})

    if max_medium is not None and sev_counts["medium"] > max_medium:
        violations.append({"rule": "max_medium", "limit": max_medium, "actual": sev_counts["medium"]})

    if max_risk_level:
        max_idx = RISK_HIERARCHY.index(max_risk_level.strip().lower())
        violating_count = 0
        for _severity, risk_level, total, _late in groups:
            level = str(risk_level).lower() if risk_level else ""
            if level not in RISK_HIERARCHY:
                # Unscored is not "below the limit" — see the fail-closed note
                # in threat_intel_service.auto_action_blocker.
                violating_count += total
            elif RISK_HIERARCHY.index(level) > max_idx:
                violating_count += total
        if violating_count > 0:
            violations.append({"rule": "max_risk_level", "limit": max_risk_level, "actual": violating_count})

    if fail_on_sla_breach:
        # Same evaluated set as every other rule — the gate must not answer one
        # question about the scan and another about the whole product.
        breaches_count = sum(late for _severity, _lvl, _total, late in groups)
        if breaches_count > 0:
            violations.append({"rule": "fail_on_sla_breach", "limit": 0, "actual": breaches_count})

    # A dismissal whose automated review has not finished leaves the gate's
    # answer undetermined, so it is not a pass. Stated as its own violation
    # rather than folded into a count, because the fix is to wait or to look,
    # not to raise a limit.
    if pending_evaluations:
        violations.append({
            "rule": "pending_evaluation",
            "limit": 0,
            "actual": len(pending_evaluations),
            "finding_ids": pending_evaluations,
        })

    passed = len(violations) == 0
    from utils.audit import api_token_actor, log_action, principal_label
    from flask import g
    # AUDIT-10: under the calling token (the legacy key included), not as anonymous.
    actor = api_token_actor(g.api_token)
    log_action('api_gate_eval', target_type='product', target_id=str(product_id),
               detail=f"CI/CD gate evaluated via {principal_label(actor)}; passed={passed}",
               actor=actor)

    response_data = {
        "passed": passed,
        "product_id": product_id,
        "test_id": test_id,
        "violations": violations,
        # What was actually evaluated, so a green gate is readable rather than
        # merely reassuring.
        "scope": scope,
        "evaluated_findings": evaluated_findings,
        "scan_status": scan_status,
        "test_import_id": evaluated_import_id,
        "pending_evaluations": pending_evaluations,
        "policy": {
            "max_critical": max_critical,
            "max_high": max_high,
            "max_medium": max_medium,
            "max_risk_level": max_risk_level,
            "fail_on_sla_breach": fail_on_sla_breach,
        },
    }
    status_code = 200 if passed else 422
    return jsonify(response_data), status_code
# ---------------------------------------------------------------------------
# Manual Scan API — trigger and status
# ---------------------------------------------------------------------------

#: K7 (SCANCFG-01): the 400 for a `definition` sent with the fields it replaces. A fixed sentence.
DEFINITION_IS_THE_SOURCE = ('definition is the one source of the scanner, scope and Semgrep rulesets; do not send '
                            'scanner, scope or semgrep_rulesets with it.')


@api_v2_bp.route('/manual-scans/', methods=['POST'])
@api_v2_bp.route('/scans/', methods=['POST'])
def api_manual_scan_trigger():
    return manual_scan_trigger()


def manual_scan_trigger(after_auth=None):
    """Trigger a manual scan via API token. CIGEN-05: the one implementation behind ``/api/v2/scans/`` and
    ``/api/v3/scans/``; ``after_auth`` runs once the token has the scope and a project row (v3 passes its route
    limit here, v2 passes nothing and stays as it was).

    Requires ``scan`` scope and a project or portfolio row covering the
    Environment's project (TOK-01; ``admin`` is no longer a scope).
    Existing ``read,import,gate`` tokens do **not** gain this capability.

    JSON body:
        environment_id (int, required): Target Environment.
        ref (str, required): Branch or tag to scan. Not for a DAST (ZAP) definition: it scans a saved web address, so
            ``ref`` is absent or empty, and a ref sent with one is a 400 (DAST-20-C).
        scope (str, optional): Comma/newline-separated paths; defaults to root.
        scanner (str, optional): Scanner name; defaults to the instance default.
        semgrep_rulesets (list[str], optional): Semgrep policy packs to combine. A Semgrep Registry pack (p/default,
            a URL) answers 409 unless an administrator turned on Semgrep Registry rules (PROD-02-F2-4).
        image_ref (str, optional): Container image digest for image scanning.
        definition (str or int, optional): SCANCFG-01 phase 5. A saved scan definition of the Environment's Project, by
            its name or its id. It is the one source of the scanner, scope and Semgrep rulesets: sending ``scanner``,
            ``scope`` or ``semgrep_rulesets`` with it is a 400 (K7). A definition of another Project, a deleted one
            and one that does not exist all answer 404. ``image_ref`` stays allowed (Trivy Image).
        image_registry_id (int or "none", optional): MS-07C-SEL. The private registry login of a Trivy Image scan: an
            enabled container image registry profile on the image's host that the Environment's Project may use, or
            ``"none"`` for no login (409 otherwise). Without it the image's host decides: its only usable login, and a
            409 naming this field when the Project may use several. A definition that keeps a login is its source.

    Returns 201 with the job summary on success; a run from a definition adds ``definition``
    (``{"id", "name", "version"}``). A DAST scan adds ``target``, the host only (never the path), and its summary
    holds no address with a path. Owner decision Q2: a token made by a developer cannot start a DAST scan (403,
    ``dast_scan_service.token_can_start``); the host allow-list and the per-host limit answer as on Run scan.
    """
    ok, error, status = require_token('scan')
    if not ok:
        return error, status
    refusal = _scope_refusal('scan')
    if refusal:
        return refusal
    if after_auth is not None:
        after_auth()

    if not request.is_json:
        return jsonify({'detail': 'Request body must be JSON.'}), 400
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify({'detail': 'Request body must be a JSON object.'}), 400
    for field in ('ref', 'scope', 'scanner', 'image_ref'):
        if field in body and not isinstance(body[field], str):
            return jsonify({'detail': f'{field} must be a string.'}), 400
    semgrep_rulesets = body.get('semgrep_rulesets')
    if semgrep_rulesets is not None and (
            not isinstance(semgrep_rulesets, list)
            or not all(isinstance(value, str) for value in semgrep_rulesets)):
        return jsonify({'detail': 'semgrep_rulesets must be an array of strings.'}), 400
    definition_ref = None
    if 'definition' in body:
        definition_ref = body['definition']
        # An empty or null value is refused, never read as "no definition": a CI variable that came out empty must not
        # turn a definition run into a default scan.
        if (isinstance(definition_ref, bool) or not isinstance(definition_ref, (str, int))
                or (isinstance(definition_ref, str) and not definition_ref.strip())):
            return jsonify({'detail': 'definition must be a scan definition name or id.'}), 400
        if ((body.get('scanner') or '').strip() or (body.get('scope') or '').strip() or semgrep_rulesets):
            return jsonify({'detail': DEFINITION_IS_THE_SOURCE}), 400
    image_registry_id = None
    if 'image_registry_id' in body:
        # MS-07C-SEL: the Trivy Image registry login, a profile id or "none". An empty or null value is refused, never
        # read as "not sent" (which lets the image's host decide).
        from services.manual_scan_service import parse_image_registry_choice
        try:
            image_registry_id = parse_image_registry_choice(body['image_registry_id'])
        except ValueError:
            image_registry_id = None
        if image_registry_id is None:
            return jsonify({'detail': 'image_registry_id must be a registry profile id or "none".'}), 400

    environment_id = body.get('environment_id')
    if not environment_id:
        return jsonify({'detail': 'environment_id is required'}), 400

    try:
        environment_id = int(environment_id)
    except (TypeError, ValueError):
        return jsonify({'detail': 'environment_id must be an integer.'}), 400

    environment = db.session.get(NativeEnvironment, environment_id)
    # TOK-01 K7: an environment outside the token's projects reads exactly like one that does not exist.
    if environment is None or not _token_allows(environment.product_id, 'scan'):
        return jsonify({'detail': f'Environment {environment_id} not found.'}), 404

    # DAST-20-C: the definition is found before `ref` is judged, because a ZAP definition scans a web address and has no
    # ref. Inside the Environment's Project only (the token's scope reached it above): another Project's definition
    # reads exactly like one that does not exist.
    from services import dast_scan_service
    from services import scan_definition_service as sds
    definition = None
    if definition_ref is not None:
        try:
            definition = sds.find_for_api(db.session, environment, definition_ref)
        except sds.ScanDefinitionNotFound as exc:
            return jsonify({'detail': str(exc)}), exc.http_status
    is_dast = definition is not None and definition.scanner in sds.DEFINITION_ONLY_SCANNERS

    ref = (body.get('ref') or '').strip()
    if is_dast:
        # Refused, never ignored: a pipeline that sends a branch to a DAST definition believes it scans that branch.
        if ref:
            return jsonify({'detail': dast_scan_service.DAST_REF_REFUSED, 'field': 'ref'}), 400
        if (body.get('image_ref') or '').strip() or 'image_registry_id' in body:
            return jsonify({'detail': dast_scan_service.DAST_FIELDS_REFUSED}), 400
    elif not ref:
        return jsonify({'detail': 'ref is required.'}), 400

    scope_raw = body.get('scope') or ''
    scanner = (body.get('scanner') or '').strip()
    scanners = [scanner] if scanner else None
    image_ref = (body.get('image_ref') or '').strip()

    # Build a minimal requested-by from the token identity
    from flask import g as flask_g
    token = flask_g.get('api_token')
    if token is None:
        return jsonify({'detail': 'Authentication required.'}), 401

    # The acting principal is the token, not a user. `role` is set explicitly
    # because the audit row records it, and an API-triggered scan that lands in
    # the log as role 'unknown' is indistinguishable from a failed lookup.
    from types import SimpleNamespace
    requested_by = SimpleNamespace(
        id=f'api:{token.name}',
        email=f'api:{token.name}@api',
        name=token.name,
        role='api_token',
        actor_type='api_token',
        api_token_id=(None if getattr(token, 'id', None) == 0 else token.id),
        api_token_prefix=getattr(token, 'token_prefix', None),
    )

    from services import manual_scan_scm_service as scm
    from services import manual_scan_service as ms

    from utils.audit import api_token_actor
    audit_actor = api_token_actor(token)
    if is_dast and not dast_scan_service.token_can_start(token, environment.product_id):
        # Owner decision Q2: after the 404 above, so a developer's token learns nothing about another Project's rows.
        return jsonify({'detail': dast_scan_service.DAST_TOKEN_REFUSED}), 403
    try:
        settings = ms.get_settings(current_app)
        job = scm.prepare_and_enqueue(
            db.session, environment, ref=ref or None, scope_paths=scope_raw,
            scanners=scanners, requested_by=requested_by, settings=settings,
            image_ref=image_ref if image_ref else None,
            semgrep_rulesets=None if definition is not None else semgrep_rulesets,
            definition=definition,
            image_registry_id=image_registry_id,
            # A DAST definition: the address is the definition's own (no override from CI); who may start it was
            # decided above (`token_can_start`); the allow-list and the host's in-flight limit apply at enqueue.
            dast={'override_url': None} if is_dast else None,
            audit_action='api_manual_scan_triggered',
            audit_actor=audit_actor,
            audit_detail=(f'Manual scan triggered via API for environment {environment.id} '
                          f'({environment.name}) by token {token.name}'),
        )
    except ms.ManualScanDisabled as exc:
        db.session.rollback()
        return jsonify({'detail': str(exc)}), exc.http_status
    except ms.ManualScanConflict as exc:
        db.session.rollback()
        return jsonify({'detail': str(exc)}), exc.http_status
    except ms.ScmTargetError as exc:
        db.session.rollback()
        return jsonify({'detail': str(exc)}), 422
    except ms.ScopeError as exc:
        db.session.rollback()
        return jsonify({'detail': str(exc)}), exc.http_status
    except ms.ManualScanError as exc:
        db.session.rollback()
        return jsonify({'detail': str(exc)}), exc.http_status
    except Exception as exc:
        db.session.rollback()
        return internal_error_response('API_MANUAL_SCAN_TRIGGER', exc, what='the scan request')

    try:
        from services import scan_runner_service as runner
        runner.dispatch_job(db.session, job, settings=settings)
    except Exception as exc:
        # Non-fatal: reconcile sweep will pick it up
        db.session.rollback()
        current_app.logger.warning('API manual scan %s: inline dispatch failed: %s', job.id, exc)

    summary = dast_scan_service.api_view(ms.job_summary(job, settings=settings), job)
    if definition is not None:
        summary['definition'] = {'id': job.definition_id, 'name': definition.name, 'version': job.definition_version,
                                 'source': sds.definition_source(definition)}
    return jsonify(summary), 201


@api_v2_bp.route('/manual-scans/<int:job_id>/')
@api_v2_bp.route('/scans/<int:job_id>/')
def api_manual_scan_status(job_id):
    return manual_scan_status(job_id)


def manual_scan_status(job_id):
    """Return the status of a manual scan job.

    Requires ``read`` scope, on the job's project (TOK-01).

    Returns the same structure as `job_summary()`, the same contract as the
    UI's ``status.json`` endpoint.
    """
    ok, error, status_code = require_token('read')
    if not ok:
        return error, status_code

    from models.manual_scan import ManualScanJob
    job = db.session.get(ManualScanJob, job_id)
    # TOK-01 K3/K7: a job outside the token's projects reads exactly like a missing one.
    if job is None or not _token_allows(job.project_id, 'read'):
        return jsonify({'detail': f'Manual scan job {job_id} not found.'}), 404

    # Access follows the token's projects (TOK-01, api_token_service.token_allows_project): a project row, or a
    # row for the job's portfolio, reads the job; an all-projects token and the shared API_KEY read every job,
    # including one whose environment has no project (project_id NULL), which no row reaches. `read` is not a
    # scanning scope, so all-projects reaches it; triggering and logs need a project row.
    from services import manual_scan_service as ms
    settings = ms.get_settings(current_app) if current_app else ms.get_settings()
    from services import dast_scan_service
    summary = dast_scan_service.api_view(ms.job_summary(job, settings=settings), job)
    summary['tasks'] = [
        {
            'id': task.id,
            'scanner': task.scanner,
            'status': task.status,
            'attempt': task.attempt,
            'exit_code': task.exit_code,
            'error': task.error,
            'reports': [
                {'report_kind': r.report_kind, 'status': r.status,
                 'import_id': r.result_test_import_id, 'attempt': r.attempt}
                for r in task.reports
            ],
        }
        for task in job.tasks
    ]
    return jsonify(summary), 200


@api_v2_bp.route('/scans/readiness/')
def api_scan_readiness():
    return scan_readiness()


def scan_readiness():
    ok, error, status = require_token('scan')
    if not ok:
        return error, status
    refusal = _scope_refusal('scan')
    if refusal:
        return refusal
    environment_id = request.args.get('environment_id', type=int)
    environment = db.session.get(NativeEnvironment, environment_id) if environment_id else None
    if environment_id and (environment is None or not _token_allows(environment.product_id, 'scan')):
        return jsonify({'detail': 'Environment not found.'}), 404
    from services import manual_scan_service as ms
    from services.scan_readiness_service import check_readiness
    return jsonify(check_readiness(db.session, environment=environment,
                                   settings=ms.get_settings(current_app))), 200


@api_v2_bp.route('/manual-scans/<int:job_id>/logs/')
@api_v2_bp.route('/scans/<int:job_id>/logs/')
def api_manual_scan_logs(job_id):
    return manual_scan_logs(job_id)


def manual_scan_logs(job_id):
    """Return bounded runner output; ``scan_logs`` is an explicit opt-in scope."""
    ok, error, status = require_token('scan_logs')
    if not ok:
        return error, status
    refusal = _scope_refusal('scan_logs')
    if refusal:
        return refusal
    from models.manual_scan import ManualScanJob
    from services import manual_scan_service as ms
    from services.scan_log_service import get_job_logs
    job = db.session.get(ManualScanJob, job_id)
    if job is None or not _token_allows(job.project_id, 'scan_logs'):
        return jsonify({'detail': f'Manual scan job {job_id} not found.'}), 404
    try:
        result = get_job_logs(
            db.session, job, container=request.args.get('container'),
            attempt=request.args.get('attempt', type=int),
            settings=ms.get_settings(current_app))
    except ms.ManualScanError as exc:
        return jsonify({'detail': str(exc)}), exc.http_status
    result.pop('message_i18n', None)       # page-only (I18N-08 F5): the API keeps its English `message`
    response = jsonify(result)
    response.headers['Cache-Control'] = 'no-store'
    return response
