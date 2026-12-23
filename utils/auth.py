import time
import logging
from flask import session, current_app, url_for, request
from flask_babel import gettext

logger = logging.getLogger(__name__)

def get_gitlab_token():
    """
    Retrieves the global GitLab Personal Access Token (PAT) from settings.
    Since native GitLab OAuth was removed in favor of Keycloak broker, 
    we use a system-wide service account PAT for API integrations (like issue creation).
    Returns:
        access_token (str) or None if not configured.
    """
    from services.settings_service import SettingsService
    settings = SettingsService(current_app)
    
    # SEC-24: no default. `get()` answers the environment when there is no row; a stored token that cannot be opened
    # answers the default, and the environment's token as the default would be another credential.
    token = settings.get('GITLAB_API_TOKEN')
    
    if not token:
        logger.warning("GITLAB_API_TOKEN is not configured in settings or environment.")
        return None
        
    return token


def _resolve_environment_project_id(ne):
    """NativeEnvironment -> its NativeProject id. Prefers the direct
    `.product_id` FK (populated for every environment, old and new, since
    migration 061's backfill) and falls back to the legacy
    `.project_id` -> NativeEngagement -> `.product_id` chain only when
    `.product_id` is unset -- covers hand-built fixtures/edge cases that
    only set the legacy field. Never resolve via the legacy chain alone:
    it's absent for every environment created after the merge."""
    if ne is None:
        return None
    if ne.product_id:
        return ne.product_id
    if ne.project_id:
        from models import db
        from models.native import NativeEngagement
        neng = db.session.get(NativeEngagement, ne.project_id)
        if neng:
            return neng.product_id
    return None


def resolve_finding_project_id(finding_or_id, session=None):
    """Resolves a NativeFinding (or its integer ID) to its parent NativeProject id."""
    if finding_or_id is None:
        return None
    from models import db
    from models.native import NativeFinding, NativeTest, NativeEnvironment
    session = session or db.session
    if isinstance(finding_or_id, int):
        nf = session.get(NativeFinding, finding_or_id)
    else:
        nf = finding_or_id
    if not nf or not getattr(nf, 'test_id', None):
        return None
    nt = session.get(NativeTest, nf.test_id)
    if not nt or not getattr(nt, 'environment_id', None):
        return None
    ne = session.get(NativeEnvironment, nt.environment_id)
    return _resolve_environment_project_id(ne)


def resolve_findings_project_ids(finding_ids, session=None):
    """Batch-resolves an iterable of finding IDs to their parent NativeProject IDs.
    Returns dict mapping {finding_id: project_id}. Any finding that does not exist
    or cannot resolve to a project is omitted from the mapping.
    Uses a single batch query with dialect-agnostic joins.
    """
    if not finding_ids:
        return {}
    from models import db
    from models.native import NativeFinding, NativeTest, NativeEnvironment, NativeEngagement
    session = session or db.session

    distinct_ids = list(dict.fromkeys(fid for fid in finding_ids if isinstance(fid, int) and fid > 0))
    if not distinct_ids:
        return {}

    rows = (
        session.query(
            NativeFinding.id,
            NativeEnvironment.product_id,
            NativeEngagement.product_id
        )
        .join(NativeTest, NativeFinding.test_id == NativeTest.id)
        .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)
        .outerjoin(NativeEngagement, NativeEnvironment.project_id == NativeEngagement.id)
        .filter(NativeFinding.id.in_(distinct_ids))
        .all()
    )

    mapping = {}
    for fid, env_prod_id, eng_prod_id in rows:
        pid = env_prod_id if env_prod_id is not None else eng_prod_id
        if pid is not None:
            mapping[fid] = pid
    return mapping


_ACCESS_LEVELS = ('viewer', 'developer', 'maintainer', 'owner')


def _level_meets(access_level, required_level):
    """True when `access_level` is at least `required_level` (an unknown required level reads as viewer, an unknown
    access level as none), the comparison `require_product_access` makes."""
    have = _ACCESS_LEVELS.index(access_level) if access_level in _ACCESS_LEVELS else -1
    need = _ACCESS_LEVELS.index(required_level) if required_level in _ACCESS_LEVELS else 0
    return have >= need


def _log_hidden_refusal(resource, resource_id):
    """A refusal answered as 404 (review 088) still leaves a line for whoever reads the log."""
    from flask_login import current_user
    logger.info('Access refused as not found: %s %s for user %s', resource, resource_id,
                getattr(current_user, 'id', None))


def require_product_access(required_level='viewer', *, resource):
    """
    Explicit resource access control decorator.
    resource:
      'product'                    -> product_id/prod_id kwarg, NativeProduct id
      'product_via_project_kwarg'  -> project_id kwarg, YİNE NativeProduct id (/project/<id> ailesi)
      'native_project'             -> proj_id kwarg, gerçek NativeProject (child asset) id
      'finding'                    -> finding_id kwarg, Finding->Test->Environment->Project zinciriyle çözülür
      'risk_acceptance'            -> ra_id kwarg, kapsadığı TÜM project'lerde yetki gerektirir (multi-project bundle)
      'false_positive'             -> fp_id kwarg, kapsadığı TÜM project'lerde yetki gerektirir (multi-project bundle)
      'scan_report'                -> report_id kwarg, NativeScanReport satırının project_id'si (RPT-01); project_id NULL
                                      portföy raporu: scan_report_access.may_open_report (RPT-08)
      'scan_report_schedule'       -> schedule_id kwarg, NativeScanReportSchedule satırının project_id'si (RPT-04)
    The two scan report resources answer a row the caller may not open with 404, exactly as a missing row (review
    088: no id enumeration); every other resource keeps the redirect with a flash.
    """
    from functools import wraps
    from flask import abort, flash, redirect, url_for
    from flask_login import current_user
    from services.access_service import get_project_access_level, get_product_access_level

    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            if not current_user.is_authenticated:
                return redirect(url_for('auth.login'))

            if current_user.role in ('admin', 'sec_admin'):
                return f(*args, **kwargs)

            proj_id = None
            prod_id = None

            if resource in ('product', 'product_via_project_kwarg', 'project'):
                proj_id = kwargs.get('product_id') or kwargs.get('project_id') or kwargs.get('prod_id')
            elif resource in ('product_type', 'portfolio'):
                prod_id = kwargs.get('product_type_id') or kwargs.get('prod_type_id') or kwargs.get('product_id')
            elif resource == 'native_project':
                proj_id = kwargs.get('proj_id')
            elif resource == 'finding':
                finding_id = kwargs.get('finding_id')
                if finding_id:
                    try:
                        proj_id = resolve_finding_project_id(finding_id)
                    except Exception:
                        pass
            elif resource == 'scan_report':
                # RPT-01: a generated scan report, by the project stored on its row (`NativeScanReport.project_id`,
                # `NativeEnvironment.product_id` when it was requested). RPT-08 part 4: a portfolio report has no
                # project (`project_id` NULL); its rule is `scan_report_access.may_open_report` (an owner grant on the
                # portfolio, or owner of every project the request froze; owner satisfies any lower level asked here).
                # Review 088: a report the caller may not open answers exactly as one that does not exist (404, no
                # flash), so report ids cannot be enumerated; the decision is made here and never reaches the
                # generic refusal below.
                report_id = kwargs.get('report_id')
                row = None
                if report_id:
                    from models import db
                    from models.native import NativeScanReport
                    row = (db.session.query(NativeScanReport.project_id, NativeScanReport.kind,
                                            NativeScanReport.product_type_id, NativeScanReport.scope_json)
                           .filter(NativeScanReport.id == report_id).first())
                if row is None:
                    abort(404)
                from utils.roles import is_read_only
                if row.project_id is None or is_read_only(current_user):
                    # KC-03: a manager's grants count for nothing; the report's own rule lets them open every report
                    # (a write on a report is a POST, which the read-only guard refuses first).
                    from services.scan_report_access import may_open_report
                    allowed = may_open_report(current_user, row)
                else:
                    allowed = _level_meets(get_project_access_level(current_user, row.project_id), required_level)
                if not allowed:
                    _log_hidden_refusal(resource, report_id)
                    abort(404)
                return f(*args, **kwargs)
            elif resource == 'scan_report_schedule':
                # RPT-04: a scheduled scan report, by the project stored on the schedule row
                # (`NativeScanReportSchedule.project_id`), as `scan_report` does for a report. Review 088: a schedule
                # the caller may not see answers exactly as one that does not exist (404, no flash).
                schedule_id = kwargs.get('schedule_id')
                schedule_project_id = None
                if schedule_id:
                    from models import db
                    from models.native import NativeScanReportSchedule
                    schedule_project_id = db.session.query(NativeScanReportSchedule.project_id).filter(
                        NativeScanReportSchedule.id == schedule_id).scalar()
                if schedule_project_id is None:
                    abort(404)
                if not _level_meets(get_project_access_level(current_user, schedule_project_id), required_level):
                    _log_hidden_refusal(resource, schedule_id)
                    abort(404)
                return f(*args, **kwargs)
            elif resource == 'risk_acceptance':
                ra_id = kwargs.get('ra_id')
                if ra_id:
                    try:
                        from models import db
                        from models.native import NativeRiskAcceptance
                        ra = db.session.get(NativeRiskAcceptance, ra_id)
                        if ra and ra.findings:
                            ra_fids = [nf.id for nf in ra.findings if nf]
                            ra_mapping = resolve_findings_project_ids(ra_fids, session=db.session)
                            ra_proj_ids = set(ra_mapping.values())
                            if len(ra_proj_ids) == 1:
                                proj_id = next(iter(ra_proj_ids))
                            elif len(ra_proj_ids) > 1:
                                levels = ['viewer', 'developer', 'maintainer', 'owner']
                                req_idx = levels.index(required_level) if required_level in levels else 0
                                for pid in ra_proj_ids:
                                    lvl = get_project_access_level(current_user, pid)
                                    lvl_idx = levels.index(lvl) if lvl in levels else -1
                                    if lvl_idx < req_idx:
                                        flash(gettext("Access denied: insufficient privileges on all projects covered by this bundle."), "danger")
                                        return redirect(url_for('dashboard.index'))
                                return f(*args, **kwargs)
                    except Exception:
                        pass
            elif resource == 'false_positive':
                fp_id = kwargs.get('fp_id')
                if fp_id:
                    try:
                        from models import db
                        from models.native import NativeFalsePositive
                        fp = db.session.get(NativeFalsePositive, fp_id)
                        if fp and fp.findings:
                            fp_fids = [fpf.finding_id for fpf in fp.findings if fpf.finding_id]
                            fp_mapping = resolve_findings_project_ids(fp_fids, session=db.session)
                            fp_proj_ids = set(fp_mapping.values())
                            if len(fp_proj_ids) == 1:
                                proj_id = next(iter(fp_proj_ids))
                            elif len(fp_proj_ids) > 1:
                                levels = ['viewer', 'developer', 'maintainer', 'owner']
                                req_idx = levels.index(required_level) if required_level in levels else 0
                                for pid in fp_proj_ids:
                                    lvl = get_project_access_level(current_user, pid)
                                    lvl_idx = levels.index(lvl) if lvl in levels else -1
                                    if lvl_idx < req_idx:
                                        flash(gettext("Access denied: insufficient privileges on all projects covered by this bundle."), "danger")
                                        return redirect(url_for('dashboard.index'))
                                return f(*args, **kwargs)
                    except Exception:
                        pass

            if proj_id is not None:
                access_lvl = get_project_access_level(current_user, proj_id)
            elif prod_id is not None:
                access_lvl = get_product_access_level(current_user, prod_id)
            else:
                flash(gettext("Access denied: missing context."), "danger")
                return redirect(url_for('dashboard.index'))

            levels = ['viewer', 'developer', 'maintainer', 'owner']
            user_idx = levels.index(access_lvl) if access_lvl in levels else -1
            req_idx = levels.index(required_level) if required_level in levels else 0

            if user_idx < req_idx:
                flash(gettext("Access denied: insufficient privileges for this action."), "danger")
                return redirect(url_for('dashboard.index'))

            return f(*args, **kwargs)
        return decorated_function
    return decorator


