import hashlib

from flask import Blueprint, Response, abort, current_app, flash, jsonify, redirect, render_template, request, url_for
from flask_babel import gettext, ngettext
from flask_login import login_required, current_user
from models import db, IssueLink, NativeFinding, NativeTest, NativeEnvironment, NativeProject, NativeProduct
from services import rate_limiter
from utils.auth import require_product_access
from utils.content_disposition import content_disposition

reports_bp = Blueprint('reports', __name__, url_prefix='/reports')

#: INTG-09 part C: the Issues report's Tracker filter, the values of `IssueLink.tracker_health` (agrees, differs, not
#: answering, gone). Anything else lists every row (a report filter, not a bulk-action set).
TRACKER_FILTERS = ('agree', 'drift', 'stale', 'gone')


def _linked_issue_rows(scope, status_filter):
    """(link, finding, project) for every linked finding in `scope`, newest link first.

    `scope` is `granted_project_scope`'s answer: None lists every project, a list only those, and an empty list
    lists nothing, without a query. A link whose finding is gone drops out of the inner join, as before.
    """
    if scope is not None and not scope:
        return []
    # NativeTest has no project_id -- it hangs off an environment, and the environment off the project (canonical
    # since migration 061); the join through the engagement raised InvalidRequestError.
    # A `creating` row is a claim with no issue behind it yet (INTG-02, part A), not a linked issue. An `orphaned`
    # one is listed: its issue is gone from the tracker, which is what this page reports (part C).
    from models.dashboard import LINK_LINKED, LINK_ORPHANED
    query = (db.session.query(IssueLink, NativeFinding, NativeProject)
             .join(NativeFinding, IssueLink.finding_id == NativeFinding.id)
             .join(NativeTest, NativeFinding.test_id == NativeTest.id)
             .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)
             .join(NativeProject, NativeEnvironment.product_id == NativeProject.id)
             .filter(IssueLink.link_state.in_((LINK_LINKED, LINK_ORPHANED))))
    if scope is not None:
        query = query.filter(NativeProject.id.in_(scope))
    if status_filter in ('opened', 'closed'):
        query = query.filter(IssueLink.status == status_filter)
    return query.order_by(IssueLink.created_at.desc(), IssueLink.id.desc()).all()


@reports_bp.route('/issues', methods=['GET'])
@login_required
def issues():
    """
    Renders the Issue Tracking page: the tracker issues linked to findings, with the finding's title, severity and
    project, for the projects the viewer may see.

    The page is scoped like the workbench (INTG-01, H2): admin and sec_admin see every project, everyone else the
    projects they hold an explicit grant on, and a viewer with no grant sees nothing. It used to show every
    project's linked findings to any signed-in user, and to render a GitHub, Jira or Azure DevOps link as "#None"
    with a GitLab icon, since it read the GitLab-only columns.
    """
    from services.access_service import granted_project_scope

    # Fetch filters
    project_id = request.args.get('project_id', type=int)
    product_type_id = request.args.get('product_type_id', type=int)
    status_filter = request.args.get('status')
    tracker_filter = (request.args.get('tracker') or '').strip().lower() or None
    if tracker_filter not in TRACKER_FILTERS:
        tracker_filter = None

    scope = granted_project_scope(current_user)

    # The filter lists only what the viewer may see: a project name is information too. It is the page's own scope
    # (`view`, the grant family `granted_project_scope` answers above), so the control never offers a Project the table
    # cannot list (SELECTOR-STD-01 P7, F4).
    from services.scope_options_service import options_for
    project_options = options_for(current_user, 'view', kind='project')

    # 1. Fetch the issue links in scope, with their findings and projects, newest first
    enriched_issues = []
    # The tiles count the rows the project, portfolio and status filters leave; the Tracker filter narrows the table
    # only, so "Differ from tracker" keeps its number while the table shows those rows (INTG-09 part C).
    stats = {
        'total': 0,
        'opened': 0,
        'closed': 0,
        'drift': 0,
        'drift_closed': 0,
        'drift_opened': 0,
    }

    # INTG-12 part D: an SCA group's issue is one row (the finding rows' newest-first order is kept by merging).
    from services.issue_group_reader_service import group_issue_rows
    rows = [(link, finding, proj, None) for link, finding, proj in _linked_issue_rows(scope, status_filter)]
    rows += [(group_row.link, None, group_row.project, group_row)
             for group_row in group_issue_rows(db.session, scope=scope, status=status_filter)]
    rows.sort(key=lambda row: (row[0].created_at is not None, row[0].created_at, row[0].id), reverse=True)

    for link, finding, proj, group_row in rows:
        if project_id and proj.id != project_id:
            continue

        if product_type_id and proj.prod_type_id != product_type_id:
            continue

        stats['total'] += 1
        if link.status == 'opened':
            stats['opened'] += 1
        else:
            stats['closed'] += 1
        health = link.tracker_health
        if health == 'drift':
            stats['drift'] += 1
            stats['drift_' + link.tracker_drift] += 1
        if tracker_filter is not None and health != tracker_filter:
            continue

        contact = proj.technical_contact
        enriched_issues.append({
            'finding_id': link.finding_id,
            'group_id': group_row.group.id if group_row is not None else None,
            'group_note': (ngettext('%(n)s finding (%(open)s open)', '%(n)s findings (%(open)s open)',
                                    group_row.member_count, n=group_row.member_count, open=group_row.open_count)
                           if group_row is not None else None),
            'finding_title': group_row.title if group_row is not None else finding.title,
            'finding_severity': group_row.severity if group_row is not None else finding.severity,
            'product_name': proj.name,
            'product_id': proj.id,
            'assignee_name': f"{contact.first_name} {contact.last_name}" if contact else "Unassigned",
            # Every tracker, not the GitLab-only columns: the model's display properties fall back to those.
            'tracker_type': link.tracker_type,
            'tracker_icon': link.tracker_icon,
            'issue_number': link.display_issue_number,
            'issue_url': link.display_issue_url,
            'status': link.status,
            # INTG-09 part C: the link itself, for `ui.tracker_chip` (K8 a: reported, not applied).
            'link': link,
            'tracker_label': link.tracker_label,
            'created_at': link.created_at.strftime('%Y-%m-%d %H:%M') if link.created_at else 'N/A',
            'closed_at': link.closed_at.strftime('%Y-%m-%d %H:%M') if link.closed_at else None
        })

    import math
    # The same resolver the other list routes use. This one already guarded the
    # zero and negative cases but had no upper bound, so it was the remaining
    # place a caller could ask for an arbitrarily large page.
    from utils.helpers import resolve_pagination
    page, per_page = resolve_pagination(request.args.get('page'),
                                        request.args.get('per_page'))

    total_count = len(enriched_issues)
    total_pages = math.ceil(total_count / per_page) if total_count > 0 else 1
    if page > total_pages:
        page = total_pages

    start_index = (page - 1) * per_page
    end_index = min(start_index + per_page, total_count)
    paginated_issues = enriched_issues[start_index:end_index]

    return render_template(
        'reports/issues.html',
        issues=paginated_issues,
        stats=stats,
        project_options=project_options,
        current_project_id=project_id,
        current_product_type_id=product_type_id,
        current_status=status_filter,
        current_tracker=tracker_filter,
        page=page,
        total_pages=total_pages,
        total_count=total_count,
        start_index=start_index + 1 if total_count > 0 else 0,
        end_index=end_index
    )


# -- RPT-01 part 4: scan reports ------------------------------------------------------------------------------------
#
# A customer-facing PDF for one Environment. The request only writes a queued row (`scan_report_service.enqueue`); the
# minute sweep (`services/scan_report_jobs.py`) draws the PDF and e-mails the requester a link to its page here. The
# PDF leaves the application only through `download` and `preview`, behind sign-in and the K1 rule, never by e-mail.
#
# K1 (user decision, 2026-10-07): admin, sec_admin and the project's owners request, list, open and download; a
# maintainer, developer or viewer does none of it. Every route that names a project or a report goes through
# `require_product_access('owner', ...)` (by the project in the URL, or by the report row's `project_id`); the list
# reads the same grants through `access_service.project_scope_at_level(user, 'owner')`, where `[]` means "sees
# nothing", never "no restriction".

#: The access level K1 asks for on the report's project.
SCAN_REPORT_ACCESS_LEVEL = 'owner'
#: Scan runs the form offers for one environment, newest first.
SCAN_REPORT_FORM_RUNS = 50
#: How often the detail page asks for the status while the report is queued or being generated (milliseconds).
SCAN_REPORT_POLL_MS = 5000

#: One per-person budget for every way a person queues a report: the request form and a schedule's "Run now" (RPT-04)
#: count against the same `SCAN_REPORT_REQUEST_LIMIT` bucket.
_scan_report_request_limit = rate_limiter.limiter.shared_limit(
    lambda: rate_limiter.SCAN_REPORT_REQUEST_LIMIT, scope='scan_report_request', key_func=rate_limiter.user_key)


def _pending_refusal(user):
    """The sentence refusing a new report to `user` while `SCAN_REPORT_MAX_PENDING_PER_USER` of the reports they
    asked for are still queued or being generated, else None. The request form and "Run now" both ask it.

    RPT-01-F1: counted under the person's advisory lock (`scan_report_jobs.pending_count`), which `db.session`'s
    transaction keeps until `enqueue` commits the new row (or the request rolls back), so the count and the insert are
    one step. Nothing between this call and `enqueue` may commit."""
    from services.scan_report_jobs import SCAN_REPORT_MAX_PENDING_PER_USER, pending_count
    pending = pending_count(db.session, user.id)
    if pending >= SCAN_REPORT_MAX_PENDING_PER_USER:
        return gettext('You already have %(n)d reports waiting. Let them finish before you ask for another.',
                       n=pending)
    return None


def _scan_report_scope(user):
    """The projects whose reports and schedules `user` may see (K1): None for admin and sec_admin, else a list."""
    from services.access_service import project_scope_at_level
    return project_scope_at_level(user, SCAN_REPORT_ACCESS_LEVEL)


def _scan_report_list_scope(user):
    """The report list's scope, `scan_report_access.list_scope`: None for admin and sec_admin, else the projects the
    user owns plus the portfolio reports the same rule as a report's page lets them open (RPT-08)."""
    from services.scan_report_access import list_scope
    return list_scope(user)


def _scan_report_rows(scope, *, project_id=None, page=1, per_page=50, with_packs=True):
    """(rows, total) of the scan reports `scope` may see, newest request first. `scope` is `_scan_report_scope`'s
    answer: None every report; a `ListScope` the reports of its projects and its portfolio report ids; a plain list
    project ids only. An empty scope is no rows, without a query. The PDF bytes are deferred on the model and never
    read here."""
    from sqlalchemy import or_
    from models.native import NativeScanReport
    from services.scan_report_access import ListScope
    if isinstance(scope, (list, tuple)):
        scope = ListScope(project_ids=list(scope))
    if scope is not None and scope.empty:
        return [], 0
    query = db.session.query(NativeScanReport)
    if scope is None and not with_packs:
        # AUD-01 part 5, K3: `None` is "every report" for a manager too, who may not open an evidence pack.
        query = query.filter(NativeScanReport.kind != NativeScanReport.KIND_EVIDENCE_PACK)
    if scope is not None:
        visible = []
        if scope.project_ids:
            visible.append(NativeScanReport.project_id.in_(scope.project_ids))
        if scope.report_ids:
            visible.append(NativeScanReport.id.in_(scope.report_ids))
        query = query.filter(or_(*visible))
    if project_id:
        query = query.filter(NativeScanReport.project_id == project_id)
    total = query.count()
    rows = (query.order_by(NativeScanReport.requested_at.desc(), NativeScanReport.id.desc())
            .offset((page - 1) * per_page).limit(per_page).all())
    return rows, total


def _scan_report_or_404(report_id):
    from models.native import NativeScanReport
    report = db.session.get(NativeScanReport, report_id)
    if report is None:
        abort(404)
    return report


def _project_environment_or_404(project_id, environment_id):
    """The environment, when it belongs to the project in the URL (by `NativeEnvironment.product_id`, never the old
    engagement link); 404 otherwise, so a project's owner cannot reach another project's environment."""
    if not environment_id:
        return None
    environment = db.session.get(NativeEnvironment, environment_id)
    if environment is None or environment.product_id != project_id:
        abort(404)
    return environment


def _environment_scanners(environment):
    from models.native import NativeScanTool
    if environment is None:
        return []
    # IN, not JOIN + DISTINCT: the tool row has JSON columns, which PostgreSQL cannot compare for DISTINCT.
    used = db.session.query(NativeTest.scan_tool_id).filter(NativeTest.environment_id == environment.id)
    return (db.session.query(NativeScanTool).filter(NativeScanTool.id.in_(used))
            .order_by(NativeScanTool.name, NativeScanTool.id).all())


def _environment_runs(environment):
    from sqlalchemy.orm import joinedload
    from models.native import NativeTestImport
    from services.locale_service import import_status_key
    if environment is None:
        return []
    runs = (db.session.query(NativeTestImport)
            .options(joinedload(NativeTestImport.test).joinedload(NativeTest.scan_tool))
            .join(NativeTest, NativeTestImport.test_id == NativeTest.id)
            .filter(NativeTest.environment_id == environment.id, NativeTestImport.is_scan())
            .order_by(NativeTestImport.created.desc(), NativeTestImport.id.desc())
            .limit(SCAN_REPORT_FORM_RUNS).all())
    # CIH-01-F2: the `import_status` label key each option prints ("inventory only" for a BOM with no vulnerabilities
    # array), set here so the templates print a field and run no logic. A plain attribute, not a column.
    for run in runs:
        run.status_label_key = import_status_key(run.status, run.scan_metadata)
    return runs


def _current_language():
    from flask_babel import get_locale
    from services.locale_service import default_locale, normalize_locale
    return normalize_locale(str(get_locale() or '')) or default_locale()


def _form_choices(form):
    """The posted form as `scan_report_service` options, plus the scanner and run it names. A checkbox that is not
    ticked is not posted, so `detail`, `appendix_b`, `compliance` and `regulatory_context` are read as ticked or not, never as "use the default"."""
    run = (form.get('run') or 'latest').strip()
    test_import_id = None
    if run.startswith('import:'):
        try:
            test_import_id = int(run.split(':', 1)[1])
        except ValueError:
            test_import_id = -1
        run = 'import'
    options = {
        'run': run,
        'states': form.getlist('states'),
        'min_severity': form.get('min_severity'),
        'detail': form.get('detail') == '1',
        'appendix_b': form.get('appendix_b') == '1',
        'compliance': form.get('compliance') == '1',
        'regulatory_context': form.get('regulatory_context') == '1',
        'group_by': form.get('group_by'),
        'language': form.get('language'),
        'classification': form.get('classification'),
        'prepared_for': form.get('prepared_for'),
        'title': form.get('title'),
    }
    return options, form.get('scan_tool_id', type=int), test_import_id


#: RPT-02: the file formats a request form offers, in the order it shows them (`scan_report_service.AVAILABLE_FORMATS`).
def _format_choice(form):
    """The format the posted form asks for. Not an option of the report (it is the row's `format`), so it is read apart
    from `_form_choices`. A value the service does not know is its refusal (400, form kept), never a silent PDF."""
    return (form.get('format') or 'pdf').strip().lower()[:20]


def _report_environment_options(project):
    """The Environments of `project` a report may be requested for: `options_for(user, 'report')`, the owner rule of
    RPT-01 K1 (the decorator of every report route already asked it of the Project). The environment step's control
    draws exactly this set and every POST that names an Environment asks `require_offered` of it (SELECTOR-STD-01
    P7, A15)."""
    from services.scope_options_service import options_for
    return options_for(current_user, 'report', kind='environment', project_id=project.id)


def _require_offered_environment(options, environment):
    """403 when `environment` (already known to belong to the Project in the address) is not in `options`; nothing has
    been written yet when it runs."""
    from services.scope_options_service import require_offered
    require_offered(options, 'environment', environment.id)


def _render_scan_report_form(project, environment, *, values=None, error=None, status=200, test_import_id=None,
                             environment_options=None):
    from services import scan_report_service as srs
    from services.locale_service import LOCALE_NAMES
    if environment_options is None:
        environment_options = _report_environment_options(project)
    runs = _environment_runs(environment)
    if values is None:
        selected_run = 'latest'
        if test_import_id and any(r.id == test_import_id for r in runs):
            selected_run = f'import:{test_import_id}'
        values = {'run': selected_run, 'scan_tool_id': None, 'states': list(srs.DEFAULT_STATES),
                  'min_severity': srs.DEFAULT_MIN_SEVERITY, 'detail': True, 'appendix_b': False,
                  'compliance': False, 'regulatory_context': False, 'group_by': srs.GROUP_BY_SEVERITY, 'language': _current_language(), 'classification': '',
                  'prepared_for': '', 'title': '', 'format': 'pdf'}
    return render_template('reports/scan_new.html', project=project, environment=environment,
                           environment_options=environment_options, scanners=_environment_scanners(environment), runs=runs,
                           values=values, error=error, states=srs.STATES, severities=srs.SEVERITIES,
                           what_you_get=_what_you_get(),
                           group_choices=srs.GROUP_BY_CHOICES, languages=LOCALE_NAMES, max_rows=srs.SCAN_REPORT_MAX_ROWS,
                           max_rows_csv=srs.SCAN_REPORT_MAX_ROWS_CSV, max_rows_word=srs.SCAN_REPORT_TABLE_PDF_FROM_ROWS, formats=srs.AVAILABLE_FORMATS,
                           max_detailed=srs.SCAN_REPORT_MAX_DETAILED), status


@reports_bp.route('/scan/', methods=['GET'])
@login_required
def scan_reports():
    """The scan report history: every report the viewer may open (admin and sec_admin: all; a project owner: their
    projects'; anyone else: none), with its status and, when ready, its download."""
    from utils.helpers import resolve_pagination
    import math
    scope = _scan_report_list_scope(current_user)
    project_id = request.args.get('project_id', type=int)
    page, per_page = resolve_pagination(request.args.get('page'), request.args.get('per_page'))
    from services.scan_report_access import may_open_pack_form, may_see_packs
    rows, total = _scan_report_rows(scope, project_id=project_id, page=page, per_page=per_page,
                                    with_packs=may_see_packs(current_user))
    total_pages = max(1, math.ceil(total / per_page))
    return render_template('reports/scan_list.html', reports=rows, total_count=total, page=page,
                           total_pages=total_pages, current_project_id=project_id,
                           start_index=(page - 1) * per_page + 1 if total else 0,
                           end_index=min(page * per_page, total), no_scope=(scope is not None and scope.empty),
                           report_schedules=_report_schedules(rows), may_request_pack=may_open_pack_form(current_user))


def _report_schedules(reports):
    """{schedule_id: schedule} for the scheduled reports among `reports`, in one query (RPT-04: the list and the
    detail page name the schedule a report came from). A deleted schedule is simply absent."""
    from models.native import NativeScanReportSchedule
    ids = {r.schedule_id for r in reports if r.schedule_id}
    if not ids:
        return {}
    return {row.id: row for row in db.session.query(NativeScanReportSchedule)
            .filter(NativeScanReportSchedule.id.in_(ids)).all()}


@reports_bp.route('/scan/project/<int:project_id>/new', methods=['GET'])
@login_required
@require_product_access(SCAN_REPORT_ACCESS_LEVEL, resource='product_via_project_kwarg')
def scan_report_new(project_id):
    """The request form (plan 5.1). `environment_id` preselects the environment, `test_import_id` the run."""
    project = db.session.get(NativeProject, project_id)
    if project is None:
        abort(404)
    environment = _project_environment_or_404(project_id, request.args.get('environment_id', type=int))
    return _render_scan_report_form(project, environment, test_import_id=request.args.get('test_import_id', type=int))


@reports_bp.route('/scan/project/<int:project_id>/new', methods=['POST'])
@_scan_report_request_limit
@login_required
@require_product_access(SCAN_REPORT_ACCESS_LEVEL, resource='product_via_project_kwarg')
def scan_report_create(project_id):
    """Queue a report (K3): write the row, audit `scan_report_requested`, answer 303 to its page. No PDF is drawn
    here. Refused at once, with the form kept: an unknown choice, a scope over the row limit, no scan run, or a
    person who already has `SCAN_REPORT_MAX_PENDING_PER_USER` reports waiting."""
    from models.native import NativeScanTool, NativeTestImport
    from services import scan_report_service as srs
    from utils.errors import N_

    project = db.session.get(NativeProject, project_id)
    if project is None:
        abort(404)
    environment = _project_environment_or_404(project_id, request.form.get('environment_id', type=int))
    if environment is None:
        abort(404)
    environment_options = _report_environment_options(project)
    _require_offered_environment(environment_options, environment)
    options, scan_tool_id, test_import_id = _form_choices(request.form)
    fmt = _format_choice(request.form)
    values = dict(options, scan_tool_id=scan_tool_id, format=fmt,
                  run=f'import:{test_import_id}' if test_import_id else options['run'])

    message = _pending_refusal(current_user)
    if message is not None:
        return _render_scan_report_form(project, environment, values=values, error=message, status=429,
                                        environment_options=environment_options)

    try:
        scan_tool = None
        if scan_tool_id:
            scan_tool = db.session.get(NativeScanTool, scan_tool_id)
            if scan_tool is None:
                raise srs.ScanReportError(N_('This scanner has no scan stream in the environment.'))
        test_import = None
        if test_import_id:
            test_import = db.session.get(NativeTestImport, test_import_id)
            if test_import is None:
                raise srs.ScanReportError(N_('The chosen scan run does not belong to this environment.'))
        scope = srs.resolve_scope(environment, scan_tool=scan_tool, test_import=test_import, options=options)
        report = srs.enqueue(scope, user=current_user, fmt=fmt)
    except srs.ScanReportError as exc:
        db.session.rollback()
        return _render_scan_report_form(project, environment, values=values, error=exc.user_message(), status=400,
                                        environment_options=environment_options)

    flash(gettext('Report %(report_no)s is queued. You will get an e-mail with a link when it is ready.',
                  report_no=report.report_no), 'success')
    return redirect(url_for('reports.scan_report_detail', report_id=report.id), code=303)


# -- RPT-08 part 4: project and portfolio scan reports ----------------------------------------------------------------
#
# One PDF for every environment of a project (`kind='project'`) or of a portfolio's projects (`kind='portfolio'`).
# Who may: `services/scan_report_access.py`, the one rule. A project report is RPT-01's K1 (the project's owners, the
# same decorator). A portfolio report is for an owner grant on the portfolio or the owner of every one of its projects;
# `require_product_access(resource='portfolio')` knows only the first half, so these routes ask the service instead.
# The request queues a row (`scan_report_portfolio.enqueue_portfolio`, audited as the person in the same transaction)
# under the same pending limit and the same shared rate limit as an environment report.

def _require_portfolio_report_access(f):
    """`scan_report_access.may_request_portfolio` for the `product_type_id` in the URL, answered like
    `require_product_access` (the dashboard, with a flash)."""
    from functools import wraps

    @wraps(f)
    def wrapped(*args, **kwargs):
        from services.scan_report_access import may_request_portfolio
        if not may_request_portfolio(current_user, kwargs.get('product_type_id')):
            flash(gettext('Access denied: insufficient privileges for this action.'), 'danger')
            return redirect(url_for('dashboard.index'))
        return f(*args, **kwargs)
    return wrapped


def _summary_form_choices(form):
    """The posted project or portfolio report form as `scan_report_portfolio` options. An unticked checkbox is not
    posted, so `detail` is read as ticked or not."""
    return {
        'run': (form.get('run') or 'latest').strip(),
        'environment_type': (form.get('environment_type') or 'all').strip(),
        'states': form.getlist('states'),
        'min_severity': form.get('min_severity'),
        'detail': form.get('detail') == '1',
        'language': form.get('language'),
        'classification': form.get('classification'),
        'prepared_for': form.get('prepared_for'),
        'title': form.get('title'),
    }


def _summary_root_or_404(kind, root_id):
    from models.native import NativeScanReport
    root = db.session.get(NativeProject if kind == NativeScanReport.KIND_PROJECT else NativeProduct, root_id)
    if root is None:
        abort(404)
    return root


def _summary_environments(kind, root):
    """(projects, environments) the form describes: the root's projects and their environments, by
    `NativeEnvironment.product_id` (never the old engagement link)."""
    from models.native import NativeScanReport
    if kind == NativeScanReport.KIND_PROJECT:
        projects = [root]
    else:
        projects = (db.session.query(NativeProject).filter(NativeProject.prod_type_id == root.id)
                    .order_by(NativeProject.name, NativeProject.id).all())
    ids = [p.id for p in projects]
    environments = (db.session.query(NativeEnvironment).filter(NativeEnvironment.product_id.in_(ids))
                    .order_by(NativeEnvironment.name, NativeEnvironment.id).all()) if ids else []
    return projects, environments


def _render_summary_form(kind, root, *, values=None, error=None, status=200):
    from services import scan_report_portfolio as srp
    from services import scan_report_service as srs
    from services.locale_service import LOCALE_NAMES
    projects, environments = _summary_environments(kind, root)
    if values is None:
        values = {'run': 'latest', 'environment_type': 'all', 'states': list(srs.DEFAULT_STATES),
                  'min_severity': srp.PORTFOLIO_DEFAULT_MIN_SEVERITY, 'detail': False,
                  'language': _current_language(), 'classification': '', 'prepared_for': '', 'title': '',
                  'format': 'pdf'}
    type_counts = {t: sum(1 for e in environments if e.type == t) for t in ('ci_cd', 'pentest')}
    return render_template('reports/scan_portfolio_new.html', kind=kind, root=root, projects=projects,
                           environments=environments, type_counts=type_counts, values=values, error=error,
                           states=srs.STATES, severities=srs.SEVERITIES, languages=LOCALE_NAMES,
                           formats=srs.AVAILABLE_FORMATS, what_you_get=_what_you_get(),
                           max_environments=srp.PORTFOLIO_MAX_ENVIRONMENTS, max_rows=srp.PORTFOLIO_MAX_ROWS,
                           top_findings=srp.PORTFOLIO_TOP_FINDINGS), status


def _summary_create(kind, root):
    """Queue a project or portfolio report: the pending limit, the scope (refused at once when empty, over the
    environment or row limit), the access rule again on the projects the request freezes, the row and its audit row in
    one transaction (`enqueue_portfolio`), then 303 to the report's page."""
    from models.native import NativeScanReport
    from services import scan_report_portfolio as srp
    from services import scan_report_service as srs
    from services.scan_report_access import may_request_portfolio
    options = _summary_form_choices(request.form)
    fmt = _format_choice(request.form)
    values = dict(options, format=fmt)
    message = _pending_refusal(current_user)
    if message is not None:
        return _render_summary_form(kind, root, values=values, error=message, status=429)
    try:
        scope = srp.resolve_portfolio_scope(root, kind, options)
        if kind == NativeScanReport.KIND_PORTFOLIO and not may_request_portfolio(
                current_user, root.id, [p['id'] for p in scope.projects]):
            flash(gettext('Access denied: insufficient privileges for this action.'), 'danger')
            return redirect(url_for('dashboard.index'))
        report = srs.enqueue(scope, user=current_user, fmt=fmt)
    except srs.ScanReportError as exc:
        db.session.rollback()
        return _render_summary_form(kind, root, values=values, error=exc.user_message(), status=400)
    flash(gettext('Report %(report_no)s is queued. You will get an e-mail with a link when it is ready.',
                  report_no=report.report_no), 'success')
    return redirect(url_for('reports.scan_report_detail', report_id=report.id), code=303)


@reports_bp.route('/scan/project/<int:project_id>/summary/new', methods=['GET'])
@login_required
@require_product_access(SCAN_REPORT_ACCESS_LEVEL, resource='product_via_project_kwarg')
def scan_project_report_new(project_id):
    """The project report form: every environment of the project in one PDF (RPT-08, K5)."""
    from models.native import NativeScanReport
    return _render_summary_form(NativeScanReport.KIND_PROJECT,
                                _summary_root_or_404(NativeScanReport.KIND_PROJECT, project_id))


@reports_bp.route('/scan/project/<int:project_id>/summary/new', methods=['POST'])
@_scan_report_request_limit
@login_required
@require_product_access(SCAN_REPORT_ACCESS_LEVEL, resource='product_via_project_kwarg')
def scan_project_report_create(project_id):
    from models.native import NativeScanReport
    return _summary_create(NativeScanReport.KIND_PROJECT,
                           _summary_root_or_404(NativeScanReport.KIND_PROJECT, project_id))


@reports_bp.route('/scan/portfolio/<int:product_type_id>/new', methods=['GET'])
@login_required
@_require_portfolio_report_access
def scan_portfolio_report_new(product_type_id):
    """The portfolio report form: every environment of every project of the portfolio in one PDF (RPT-08)."""
    from models.native import NativeScanReport
    return _render_summary_form(NativeScanReport.KIND_PORTFOLIO,
                                _summary_root_or_404(NativeScanReport.KIND_PORTFOLIO, product_type_id))


@reports_bp.route('/scan/portfolio/<int:product_type_id>/new', methods=['POST'])
@_scan_report_request_limit
@login_required
@_require_portfolio_report_access
def scan_portfolio_report_create(product_type_id):
    from models.native import NativeScanReport
    return _summary_create(NativeScanReport.KIND_PORTFOLIO,
                           _summary_root_or_404(NativeScanReport.KIND_PORTFOLIO, product_type_id))


# -- AUD-01 part 6: the audit evidence pack form ------------------------------------------------------------------------
#
# One zip of the evidence an auditor asks for, for a scope (product, projects, environments) and a period. The request
# queues a row of `kind='evidence_pack'` (`services/audit_evidence_pack.enqueue_pack`, audited as the person in the same
# transaction); the zip is made in the background, read back through the ordinary report page and download. Who may:
# `scan_report_access.may_request_evidence_pack` (K3 a: admin, sec_admin, or owner of every project in the scope); a
# manager has no pack access. The form lists only what the person may request (`options_for(user, 'report')`, the same
# object the POST asks `require_offered` of), and the queue checks the rule again.

def _pack_options():
    """What the pack form offers and its POST accepts: the Projects the person owns (admin and sec_admin: every one),
    their Environments, and a Product only when every Project in it is owned (SELECTOR-STD-01 P7, A17)."""
    from services.scope_options_service import options_for
    return options_for(current_user, 'report', kind='project', with_environments=True)


def _pack_refusal(options, chosen):
    """None when every ticked id is offered by `options`, else `'unknown'` (an id that names no row) or `'denied'` (a row
    the person may not put in a pack): `require_offered`'s 404 and 403, kept as the form's own answers so the person
    keeps what they typed. Asked before the pending count and before anything is queued."""
    from werkzeug.exceptions import Forbidden, NotFound
    from services.scope_options_service import require_offered
    denied = False
    for kind, name in (('product', 'product_type_id'), ('project', 'project_id'), ('environment', 'environment_id')):
        for value in chosen.get(name) or ():
            try:
                require_offered(options, kind, value)
            except NotFound:
                return 'unknown'
            except Forbidden:
                denied = True
    return 'denied' if denied else None


def _pack_denied_sentence():
    return gettext('You may request an evidence pack only for projects you own. Remove the others from the scope, or ask '
                   'an owner or an administrator.')


def _render_pack_form(*, values=None, error=None, status=200, preselect=None, options=None):
    from services import audit_evidence_pack as pack
    from services import audit_evidence_pack_form as pack_form
    from services.locale_service import LOCALE_NAMES
    if options is None:
        options = _pack_options()
    if values is None:
        period_from, period_to = pack_form.default_period()
        values = {'chosen': preselect or {'product_type_id': [], 'project_id': [], 'environment_id': []},
                  'period_from': period_from, 'period_to': period_to, 'language': _current_language(),
                  'prepared_for': ''}
    return render_template('reports/scan_evidence_pack_new.html', options=options, values=values, error=error,
                           languages=LOCALE_NAMES, max_days=pack.EVIDENCE_PACK_MAX_DAYS,
                           what_you_get=_what_you_get(), max_reports=pack.EVIDENCE_PACK_MAX_REPORTS,
                           max_audit_rows=pack.EVIDENCE_PACK_MAX_AUDIT_ROWS), status


def _require_pack_form_access():
    """A person with nothing to request (a manager, or someone who owns no project) gets the 403 page."""
    from services.scan_report_access import may_open_pack_form
    if not may_open_pack_form(current_user):
        abort(403)


@reports_bp.route('/scan/evidence-pack/new', methods=['GET'])
@login_required
def scan_evidence_pack_new():
    """The pack request form. `product_type_id`, `project_id` or `environment_id` in the query tick that box."""
    _require_pack_form_access()
    preselect = {'product_type_id': [], 'project_id': [], 'environment_id': []}
    for name in preselect:
        value = request.args.get(name, type=int)
        if value:
            preselect[name] = [value]
    return _render_pack_form(preselect=preselect)


@reports_bp.route('/scan/evidence-pack/new', methods=['POST'])
@_scan_report_request_limit
@login_required
def scan_evidence_pack_create():
    """Queue a pack: the access gate, the scope and period (refused at once with the form kept: nothing ticked, an
    unknown id, a period that is not two dates or is longer than `EVIDENCE_PACK_MAX_DAYS`), the pending limit (429,
    `SCAN_REPORT_MAX_PENDING_PER_USER`), then `enqueue` (a scope with a project the person does not own is 403 with a
    fixed reason). No zip is made here; 303 to the pack's page."""
    from services import audit_evidence_pack as pack
    from services import audit_evidence_pack_form as pack_form
    from services import scan_report_service as srs
    from utils.safe_redirect import safe_local_path
    _require_pack_form_access()
    values = pack_form.form_values(request.form, _current_language())
    options = _pack_options()
    try:
        scope = pack_form.pack_scope(values)
    except srs.ScanReportError as exc:
        db.session.rollback()
        return _render_pack_form(values=values, error=exc.user_message(), status=400, options=options)
    refusal = _pack_refusal(options, values['chosen'])
    if refusal == 'unknown':
        return _render_pack_form(values=values, status=400, options=options, error=gettext(
            'The scope names a product, project or environment that does not exist.'))
    if refusal == 'denied':
        return _render_pack_form(values=values, status=403, options=options, error=_pack_denied_sentence())
    message = _pending_refusal(current_user)
    if message is not None:
        return _render_pack_form(values=values, error=message, status=429, options=options)
    try:
        report = srs.enqueue(scope, user=current_user)
    except pack.PackAccessDenied:
        db.session.rollback()
        return _render_pack_form(values=values, status=403, error=_pack_denied_sentence(), options=options)
    except srs.ScanReportError as exc:
        db.session.rollback()
        return _render_pack_form(values=values, error=exc.user_message(), status=400, options=options)
    flash(gettext('Evidence pack %(report_no)s is queued. You will get an e-mail with a link when it is ready.',
                  report_no=report.report_no), 'success')
    target = safe_local_path(url_for('reports.scan_report_detail', report_id=report.id)) or url_for('reports.scan_reports')
    return redirect(target, code=303)


def _scan_report_status_payload(report):
    from utils.stored_text import i18n_text
    from models.native import NativeScanReport
    return {
        'status': report.status,
        'ready': report.status == NativeScanReport.STATUS_READY,
        'finished': report.status not in NativeScanReport.UNFINISHED_STATUSES,
        'finished_at': report.finished_at.isoformat() if report.finished_at else None,
        'attempts': report.attempts,
        'error': i18n_text(report.error, report.error_i18n) if report.error else None,
    }


def _frozen_scope_rows(report):
    """RPT-08: a project or product report's covered environments as `[{'project', 'environments': [names],
    'removed'}]`, from the scope its request froze (`scope_json`), in its order. An environment deleted or moved to
    another project since is counted, not named; a project deleted since keeps the name the request stored. [] for an
    environment report."""
    from services.scan_report_access import frozen_project_ids
    frozen = report.scope_json if isinstance(report.scope_json, dict) else None
    if report.kind not in ('project', 'portfolio', 'evidence_pack') or frozen is None:
        return []
    try:
        env_ids = [int(i) for i in frozen.get('environment_ids') or []]
    except (TypeError, ValueError):
        env_ids = []
    environments = {e.id: e for e in db.session.query(NativeEnvironment)
                    .filter(NativeEnvironment.id.in_(env_ids or [-1])).all()}
    names = {}
    for item in frozen.get('projects') or []:
        if isinstance(item, dict) and isinstance(item.get('id'), int):
            names[item['id']] = item.get('name')
    if report.kind == 'evidence_pack':
        # AUD-01 part 6: a pack freezes ids only; the names are read now (a deleted project shows as its number).
        ids = frozen_project_ids(report)
        names = {p.id: p.name for p in db.session.query(NativeProject.id, NativeProject.name)
                 .filter(NativeProject.id.in_(ids or [-1])).all()}
    rows, placed = [], set()
    for project_id in frozen_project_ids(report):
        covered = [environments[i] for i in env_ids if i in environments and environments[i].product_id == project_id]
        placed.update(e.id for e in covered)
        rows.append({'project': names.get(project_id) or f'#{project_id}',
                     'environments': [e.name for e in covered], 'removed': 0})
    gone = sum(1 for i in env_ids if i not in placed)
    if gone:
        rows.append({'project': None, 'environments': [], 'removed': gone})
    return rows


@reports_bp.route('/scan/<int:report_id>/', methods=['GET'])
@login_required
@require_product_access(SCAN_REPORT_ACCESS_LEVEL, resource='scan_report')
def scan_report_detail(report_id):
    """The report's page: status and times, the document control fields, the hashes, the failure reason, Download and
    Open in browser once ready, and "Generate again" (a new revision with the same choices)."""
    from models.native import NativeScanReport
    from services.locale_service import LOCALE_NAMES
    from services.scan_report_jobs import SCAN_REPORT_MAX_ATTEMPTS, compared_report
    from services.scan_report_service import runs_without_scan_metadata
    report = _scan_report_or_404(report_id)
    # RPT-04: an `unchanged` report has no PDF; its page links the report that still holds, the same one its e-mail
    # linked. Only its number is shown here; its own page checks K1 again.
    # RPT-02 part 3: the report that held when this one was made, even if its file has been removed since (the band
    # says so); the comparison itself skips removed files.
    # Review 086 R4: the report it was compared with, stored when it was made.
    previous_report = (compared_report(db.session, report)
                       if report.status == NativeScanReport.STATUS_UNCHANGED else None)
    unfinished = report.status in NativeScanReport.UNFINISHED_STATUSES
    # "Generate again" posts to the project in the URL, which must still be the environment's project (the create
    # route answers 404 otherwise); offered once this report is finished. RPT-08: a project report posts to its
    # project's summary form, a portfolio report to its portfolio's, while the root still exists and the viewer may
    # still ask for it (a portfolio may have gained a project the viewer does not own).
    can_regenerate = False
    if not unfinished:
        if report.kind == NativeScanReport.KIND_PROJECT:
            can_regenerate = report.project is not None
        elif report.kind == NativeScanReport.KIND_PORTFOLIO:
            from services.scan_report_access import may_request_portfolio
            can_regenerate = (report.portfolio is not None
                              and may_request_portfolio(current_user, report.product_type_id))
        else:
            can_regenerate = (report.environment is not None
                              and report.environment.product_id == report.project_id)
    pack_files, pack_period = [], None
    if report.kind == NativeScanReport.KIND_EVIDENCE_PACK:
        from services import audit_evidence_pack
        pack_files = audit_evidence_pack.file_list(report, audit_evidence_pack.stored_manifest(report))
        frozen = report.scope_json if isinstance(report.scope_json, dict) else {}
        pack_period = (frozen.get('period_from'), frozen.get('period_to'))
    return render_template('reports/scan_detail.html', report=report, options=report.options or {},
                           scope_rows=_frozen_scope_rows(report), pack_files=pack_files, pack_period=pack_period,
                           unfinished=unfinished, can_regenerate=can_regenerate, poll_ms=SCAN_REPORT_POLL_MS,
                           languages=LOCALE_NAMES, max_attempts=SCAN_REPORT_MAX_ATTEMPTS,
                           runs_without_metadata=runs_without_scan_metadata(report),
                           report_schedules=_report_schedules([report]), previous_report=previous_report,
                           removed_sentence=scan_report_removed_sentence(report) if report.pruned_at else None,
                           signing_on=_signing_on(), tsa_reason=_tsa_reason)


def _tsa_reason(code):
    from services.scan_report_signing import tsa_reason_text
    return tsa_reason_text(code)


def _signing_on():
    """RPT-03: whether a signing key is installed now (the detail page says why an old PDF has no seal). Reads no
    key; a failure to read says no."""
    from services import scan_report_signing
    from utils.errors import log_internal_error
    try:
        return scan_report_signing.is_configured()
    except Exception as exc:
        db.session.rollback()
        log_internal_error('SCAN_REPORT_SIGNING_STATUS', exc)
        return False


def _what_you_get():
    """AUD-01 part 3: the data of the "What you get" panel every report request form carries (`_signing_on` is the
    only read: one setting row, no key)."""
    from services import scan_report_audit
    return scan_report_audit.what_you_get(signing_on=_signing_on())


@reports_bp.route('/scan/<int:report_id>/status', methods=['GET'])
@login_required
@require_product_access(SCAN_REPORT_ACCESS_LEVEL, resource='scan_report')
def scan_report_status(report_id):
    """`{status, ready, finished, finished_at, attempts, error}`: what the detail page polls (`initScanReportStatus`)."""
    response = jsonify(_scan_report_status_payload(_scan_report_or_404(report_id)))
    response.headers['Cache-Control'] = 'no-store'
    return response


def scan_report_removed_sentence(report):
    """RPT-02 part 3: what the download, the preview and the report page say about a file the retention job removed:
    when (Turkey time, in the reader's language), and that the hash still checks a copy."""
    from datetime import timezone
    from services.locale_service import format_ldate
    from services.schedule import ZONE
    when = format_ldate(report.pruned_at.replace(tzinfo=timezone.utc).astimezone(ZONE), 'yMMMd')
    return gettext('The file was removed on %(date)s under the retention policy. Its SHA-256 stays on record: you can '
                   'check a copy you hold on the verification page.', date=when)


#: RPT-02: what a report file is sent as, by `n_scan_report.format`: media type and file extension.
FORMAT_MEDIA = {
    'pdf': ('application/pdf', 'pdf'),
    'docx': ('application/vnd.openxmlformats-officedocument.wordprocessingml.document', 'docx'),
    'csv': ('text/csv; charset=utf-8', 'csv'),
    # AUD-01 part 5: the audit evidence pack. Not an `AVAILABLE_FORMATS` format; only a pack row has it.
    'zip': ('application/zip', 'zip'),
}


def _send_scan_report_file(report_id, inline):
    """The stored report file in its format, once the report is ready (409 before), audited as
    `scan_report_downloaded` (the format is in the detail). The audit row is committed before a byte is sent, so a
    failed audit sends nothing. Only a PDF can be opened in the browser: another format asked inline is 409
    `not_previewable` (a browser would save it anyway, and a CSV shown as text is not the file)."""
    from sqlalchemy.orm import undefer
    from models.native import NativeScanReport
    from utils.audit import commit_audited_transaction, human_actor, log_action
    report = (db.session.query(NativeScanReport).options(undefer(NativeScanReport.pdf_data))
              .filter(NativeScanReport.id == report_id).first())
    if report is None:
        abort(404)
    if report.pruned_at is not None:
        # RPT-02 part 3: the retention job removed the file; the row, its number and its hashes stay (K7 a).
        return jsonify({'error': 'file_removed', 'status': report.status,
                        'pruned_at': report.pruned_at.isoformat(),
                        'detail': scan_report_removed_sentence(report)}), 410
    if report.status != NativeScanReport.STATUS_READY or not report.file_data:
        return jsonify({'error': 'not_ready', 'status': report.status,
                        'detail': gettext('The report is not ready yet.')}), 409
    media, extension = FORMAT_MEDIA.get(report.format or 'pdf', FORMAT_MEDIA['pdf'])
    if inline and extension != 'pdf':
        return jsonify({'error': 'not_previewable', 'format': report.format,
                        'detail': gettext('This report file cannot be opened in the browser. Download it instead.')}), 409
    payload = bytes(report.file_data)
    if report.kind == NativeScanReport.KIND_EVIDENCE_PACK:
        # AUD-01 part 5, K12 (a): a pack carries named people in bulk, so its download is audited like an SBOM export:
        # the row and its commit come first, and a failed audit sends nothing (it propagates).
        commit_audited_transaction('audit_evidence_pack_downloaded', target_type='scan_report',
                                   target_id=str(report.id), detail=f'{report.report_no} (downloaded, zip)',
                                   session=db.session, actor=human_actor(current_user))
    else:
        log_action('scan_report_downloaded', target_type='scan_report', target_id=report.id,
                   detail=(f"{report.report_no} ({'opened in the browser' if inline else 'downloaded'}"
                           f"{'' if extension == 'pdf' else ', ' + extension})"),
                   session=db.session, commit=False, actor=human_actor(current_user))
        db.session.commit()
    disposition = 'inline' if inline else 'attachment'
    return Response(payload, content_type=media, headers={
        'Content-Disposition': content_disposition(f'{report.report_no}.{extension}', disposition),
        'Content-Length': str(len(payload)),
        'Cache-Control': 'private, no-store',
        'X-Content-Type-Options': 'nosniff',
    })


@reports_bp.route('/scan/<int:report_id>/download', methods=['GET'])
@login_required
@require_product_access(SCAN_REPORT_ACCESS_LEVEL, resource='scan_report')
def scan_report_download(report_id):
    return _send_scan_report_file(report_id, inline=False)


@reports_bp.route('/scan/<int:report_id>/preview', methods=['GET'])
@login_required
@require_product_access(SCAN_REPORT_ACCESS_LEVEL, resource='scan_report')
def scan_report_preview(report_id):
    return _send_scan_report_file(report_id, inline=True)


#: RPT-01-F1: the verify POST has its own per-person bucket (`SCAN_REPORT_VERIFY_LIMIT`); the page itself (GET) is not
#: limited.
_scan_report_verify_limit = rate_limiter.limiter.limit(
    lambda: rate_limiter.SCAN_REPORT_VERIFY_LIMIT, key_func=rate_limiter.user_key, methods=['POST'])


@reports_bp.route('/scan/verify', methods=['GET', 'POST'])
@_scan_report_verify_limit
@login_required
def scan_report_verify():
    """K4: is this file the report issued under this number? Signed-in users only. The answer is match or not; the
    report's project and environment are named only to someone who may open the report (K1).

    RPT-01-F1: whether a number exists, and whether its report is finished, failed or unchanged, is told only to
    someone who may open that report (for an unknown number: admin and sec_admin, who may open every report). Anyone
    else gets the mismatch answer for all of these, so posting numbers does not count the reports or show which are
    finished."""
    from services import scan_report_service as srs
    from services.audit_evidence_pack import EVIDENCE_PACK_MAX_BYTES
    from services.scan_report_jobs import SCAN_REPORT_MAX_FILE_BYTES
    # A file larger than any stored report cannot be one: an audit evidence pack (AUD-01 part 5) is the largest.
    largest_file = max(SCAN_REPORT_MAX_FILE_BYTES, EVIDENCE_PACK_MAX_BYTES)
    result, report, report_no, shown_hash, file_too_large = None, None, '', '', False
    if request.method == 'POST':
        report_no = (request.form.get('report_no') or '').strip()[:32]
        upload = request.files.get('file')
        if upload is not None and upload.filename:
            # Hashed in chunks; a file larger than any stored report cannot be one, so reading stops there.
            digest = hashlib.sha256()
            size = 0
            for chunk in iter(lambda: upload.stream.read(1024 * 1024), b''):
                size += len(chunk)
                if size > largest_file:
                    file_too_large = True
                    break
                digest.update(chunk)
            shown_hash = '' if file_too_large else digest.hexdigest()
        else:
            shown_hash = (request.form.get('sha256') or '').strip().lower()[:128]
        if file_too_large:
            result = srs.VERIFY_MISMATCH
        else:
            answer = srs.verify(report_no, shown_hash)
            result, report = answer['result'], answer['report']
    # RPT-08: the report's own rule, every kind (`scan_report_access.may_open_report`).
    from services.scan_report_access import may_open_report
    may_see = report is not None and may_open_report(current_user, report)
    if result is not None:
        from utils.roles import reads_everything
        sees_all = reads_everything(current_user)   # KC-03: a manager too
        result = srs.answer_for(result, full=may_see or (report is None and sees_all))
    return render_template('reports/scan_verify.html', result=result, report=report if may_see else None,
                           report_no=report_no, shown_hash=shown_hash, file_too_large=file_too_large)


# -- RPT-06 part 4: comparison (delta) reports ----------------------------------------------------------------------
#
# Two points of one environment side by side (plan 3.1, 3.6): a baseline (an earlier ready environment report of the
# environment, or one of its scan runs) and a target (now, a later report, or a later run). The request queues a row
# with `kind='delta'` through the same `scan_report_service.enqueue`, the same pending limit and the same per-person
# rate limit as the environment report; the minute sweep draws it with the delta engine. Access is K1, exactly as for
# the report: `require_product_access('owner', resource='product_via_project_kwarg')` on the form, and the report's
# own routes (detail, status, download, preview) by the row's `project_id`.
#
# Ids in the form are never trusted for scope: a baseline or target report must be a row of this environment and this
# project, and a run a run of this environment, or the answer is 404 (an id of another project's report must not say
# whether it exists). A point of the right environment that does not fit (not ready, not later than the baseline, the
# same run twice, another stream) is the service's refusal: 400 with the form kept.

#: Ready environment reports the comparison form offers as baseline or target, newest first (plan section 4).
DELTA_FORM_REPORTS = 20


def _environment_reports(environment):
    """The ready environment reports of `environment`, newest first, at most `DELTA_FORM_REPORTS`. The PDF and the
    snapshot are deferred on the model and never read here."""
    from models.native import NativeScanReport
    if environment is None:
        return []
    return (db.session.query(NativeScanReport)
            .filter(NativeScanReport.environment_id == environment.id,
                    NativeScanReport.kind == NativeScanReport.KIND_ENVIRONMENT,
                    NativeScanReport.status == NativeScanReport.STATUS_READY,
                    NativeScanReport.generated_at.isnot(None))
            .order_by(NativeScanReport.generated_at.desc(), NativeScanReport.id.desc())
            .limit(DELTA_FORM_REPORTS).all())


def _delta_point_or_404(project, environment, token):
    """404 unless the point `token` names is a row of this environment (and, for a report, of this project). A
    malformed token passes: `resolve_delta_scope` refuses it with its own sentence (400). `latest` names no row."""
    from models.native import NativeScanReport, NativeTestImport
    from services.scan_report_delta import POINT_IMPORT, POINT_REPORT, parse_point
    from services.scan_report_service import ScanReportError
    try:
        kind, row_id = parse_point(token)
    except ScanReportError:
        return
    if kind == POINT_REPORT:
        row = db.session.get(NativeScanReport, row_id)
        if row is None or row.environment_id != environment.id or row.project_id != project.id:
            abort(404)
    elif kind == POINT_IMPORT:
        run = db.session.get(NativeTestImport, row_id)
        if run is None or run.test is None or run.test.environment_id != environment.id:
            abort(404)


def _delta_choices(form):
    """The posted comparison form as `resolve_delta_scope` options plus the two point tokens. An unticked checkbox is
    not posted, so `detail` and `appendix_b` are read as ticked or not."""
    options = {
        'min_severity': form.get('min_severity') or None,
        'detail': form.get('detail') == '1',
        'appendix_b': form.get('appendix_b') == '1',
        'language': form.get('language'),
        'classification': form.get('classification'),
        'prepared_for': form.get('prepared_for'),
        'title': form.get('title'),
    }
    baseline = (form.get('baseline') or '').strip()[:40]
    target = (form.get('target') or 'latest').strip()[:40]
    return options, baseline, target


def _render_delta_form(project, environment, *, values=None, preselect=None, error=None, status=200,
                       environment_options=None):
    from services import scan_report_service as srs
    from services.locale_service import LOCALE_NAMES
    if environment_options is None:
        environment_options = _report_environment_options(project)
    reports = _environment_reports(environment)
    runs = _environment_runs(environment)
    if values is None:
        values = dict(_delta_defaults(reports, runs), **(preselect or {}))
    return render_template('reports/scan_delta_new.html', project=project, environment=environment,
                           environment_options=environment_options, reports=reports, runs=runs, values=values, error=error,
                           what_you_get=_what_you_get(),
                           severities=srs.SEVERITIES, languages=LOCALE_NAMES, max_rows=srs.SCAN_REPORT_TABLE_PDF_FROM_ROWS,
                           max_rows_csv=srs.SCAN_REPORT_MAX_ROWS_CSV, formats=srs.AVAILABLE_FORMATS,
                           max_detailed=srs.SCAN_REPORT_MAX_DETAILED), status


@reports_bp.route('/scan/project/<int:project_id>/delta/new', methods=['GET'])
@login_required
@require_product_access(SCAN_REPORT_ACCESS_LEVEL, resource='product_via_project_kwarg')
def scan_report_delta_new(project_id):
    """The comparison form (plan 3.1). `environment_id` preselects the environment; `baseline` and `target`
    (`report:<id>`, `import:<id>`, `latest`) preselect the points and are checked like a posted one (404 outside the
    environment)."""
    project = db.session.get(NativeProject, project_id)
    if project is None:
        abort(404)
    environment = _project_environment_or_404(project_id, request.args.get('environment_id', type=int))
    preselect = {}
    if environment is not None:
        for key in ('baseline', 'target'):
            token = (request.args.get(key) or '').strip()[:40]
            if token:
                _delta_point_or_404(project, environment, token)
                preselect[key] = token
    return _render_delta_form(project, environment, preselect=preselect)


def _delta_defaults(reports, runs):
    """The form's first values (plan 3.1): baseline the newest ready report, without one the run before the latest
    (with a single run, that run: it is then compared with today's states); target now."""
    if reports:
        baseline = f'report:{reports[0].id}'
    elif runs:
        baseline = f'import:{runs[1].id if len(runs) > 1 else runs[0].id}'
    else:
        baseline = ''
    return {'baseline': baseline, 'target': 'latest', 'min_severity': '', 'detail': True, 'appendix_b': False,
            'language': _current_language(), 'classification': '', 'prepared_for': '', 'title': '', 'format': 'pdf'}


@reports_bp.route('/scan/project/<int:project_id>/delta/new', methods=['POST'])
@_scan_report_request_limit
@login_required
@require_product_access(SCAN_REPORT_ACCESS_LEVEL, resource='product_via_project_kwarg')
def scan_report_delta_create(project_id):
    """Queue a comparison: write the row (`kind='delta'`), audit `scan_report_requested`, answer 303 to its page. A
    point outside this environment is 404; the pending cap per person is 429 and a refused choice (target not later
    than the baseline, a report that is not ready, a scope over the row limit) is 400, both with the form kept."""
    from services import scan_report_service as srs
    from services.scan_report_delta import resolve_delta_scope

    project = db.session.get(NativeProject, project_id)
    if project is None:
        abort(404)
    environment = _project_environment_or_404(project_id, request.form.get('environment_id', type=int))
    if environment is None:
        abort(404)
    environment_options = _report_environment_options(project)
    _require_offered_environment(environment_options, environment)
    options, baseline, target = _delta_choices(request.form)
    _delta_point_or_404(project, environment, baseline)
    _delta_point_or_404(project, environment, target)
    fmt = _format_choice(request.form)
    values = dict(options, baseline=baseline, target=target, min_severity=options['min_severity'] or '', format=fmt)

    message = _pending_refusal(current_user)
    if message is not None:
        return _render_delta_form(project, environment, values=values, error=message, status=429,
                                  environment_options=environment_options)

    try:
        scope = resolve_delta_scope(environment, baseline, target, options)
        report = srs.enqueue(scope, user=current_user, fmt=fmt)
    except srs.ScanReportError as exc:
        db.session.rollback()
        return _render_delta_form(project, environment, values=values, error=exc.user_message(), status=400,
                                  environment_options=environment_options)

    flash(gettext('Comparison report %(report_no)s is queued. You will get an e-mail with a link when it is ready.',
                  report_no=report.report_no), 'success')
    return redirect(url_for('reports.scan_report_detail', report_id=report.id), code=303)


@reports_bp.app_template_global('scan_delta_points')
def scan_delta_points(report):
    """The two points of a comparison row for its page and its e-mail (`scan_report_delta.describe_points`); None for
    any other report. A template global, so the e-mail (rendered by the queue, outside a request) reads it too."""
    from models.native import NativeScanReport
    if report is None or getattr(report, 'kind', None) != NativeScanReport.KIND_DELTA:
        return None
    from services.scan_report_delta import describe_points
    return describe_points(report)


# -- RPT-04 part 3: scheduled scan reports --------------------------------------------------------------------------
#
# A schedule asks for one environment's report every week or every month; the dispatch job (part 2) queues it on the
# day, at the time the timetable gives `scan_report_schedule_job`, and its e-mail goes to the people who may open the
# report. Setting one up follows K1 exactly as the report does: admin, sec_admin and the project's owners. Every route
# that names a project or a schedule goes through `require_product_access('owner', ...)` (the project in the URL, or
# the schedule row's `project_id`); the list reads `project_scope_at_level(user, 'owner')`, where `[]` is "sees
# nothing". Every write goes through `scan_report_schedule_service`, which audits it in the same transaction.

def _schedule_month_days():
    """The form's day-of-month choices: 1 to the service's maximum (28, so February needs no rule)."""
    from services.scan_report_schedule_service import SCAN_REPORT_SCHEDULE_MAX_DAY_OF_MONTH
    return list(range(1, SCAN_REPORT_SCHEDULE_MAX_DAY_OF_MONTH + 1))


def _weekday_names():
    """Monday..Sunday in the viewer's language (CLDR), index = `NativeScanReportSchedule.weekday`."""
    from babel.dates import get_day_names
    from flask_babel import get_locale
    names = get_day_names('wide', locale=get_locale() or 'en')
    return tuple(names[i] for i in range(7))


def _schedule_send_clock():
    """'HH:MM' (Turkey time) the dispatch runs at: the timetable's, through the service (never typed here)."""
    from services.scan_report_schedule_service import send_time
    return send_time().strftime('%H:%M')


def _schedule_or_404(schedule_id):
    from models.native import NativeScanReportSchedule
    row = db.session.get(NativeScanReportSchedule, schedule_id)
    if row is None:
        abort(404)
    return row


def _schedule_rows(scope, *, page=1, per_page=50):
    """(rows, total) of the schedules `scope` may see (`project_scope_at_level`'s answer: None every project, a list
    only those, `[]` nothing and no query), ordered by project, environment and cadence."""
    from sqlalchemy.orm import joinedload
    from models.native import NativeScanReportSchedule
    if scope is not None and not scope:
        return [], 0
    query = (db.session.query(NativeScanReportSchedule)
             .join(NativeProject, NativeScanReportSchedule.project_id == NativeProject.id)
             .join(NativeEnvironment, NativeScanReportSchedule.environment_id == NativeEnvironment.id))
    if scope is not None:
        query = query.filter(NativeScanReportSchedule.project_id.in_(scope))
    total = query.count()
    rows = (query.options(joinedload(NativeScanReportSchedule.project), joinedload(NativeScanReportSchedule.environment),
                          joinedload(NativeScanReportSchedule.scan_tool),
                          joinedload(NativeScanReportSchedule.last_report))
            .order_by(NativeProject.name, NativeEnvironment.name, NativeScanReportSchedule.cadence.desc(),
                      NativeScanReportSchedule.id)
            .offset((page - 1) * per_page).limit(per_page).all())
    return rows, total


def _whole_or_none(value):
    try:
        return int(value) if value not in (None, '') else None
    except (TypeError, ValueError):
        return None


def _schedule_form(form, *, environment_id, project_id):
    """The posted schedule form as the mapping `scan_report_schedule_service.validate` reads: the report options of
    the request form (`_form_choices`: a list of states, ticked boxes) plus the cadence, its day, the environment, the
    project and the scanner. A posted single run reads as `run='import'`, which the service refuses."""
    options, scan_tool_id, test_import_id = _form_choices(form)
    data = dict(options)
    data.update(cadence=form.get('cadence'), weekday=form.get('weekday'), day_of_month=form.get('day_of_month'),
                environment_id=environment_id, project_id=project_id, scan_tool_id=scan_tool_id)
    if test_import_id:
        data['test_import_id'] = test_import_id
    return data


def _schedule_values(data):
    """What the form shows again after a refusal: the posted choices, with the numbers as numbers."""
    values = dict(data)
    values['cadence'] = (data.get('cadence') or 'weekly').strip().lower()
    values['weekday'] = _whole_or_none(data.get('weekday'))
    values['day_of_month'] = _whole_or_none(data.get('day_of_month'))
    return values


def _schedule_row_values(row):
    values = dict(row.options or {})
    values.update(cadence=row.cadence, weekday=row.weekday, day_of_month=row.day_of_month,
                  scan_tool_id=row.scan_tool_id)
    return values


def _render_schedule_form(project, environment, *, schedule=None, values=None, error=None, status=200,
                          environment_options=None):
    """The schedule form, for a new schedule (`schedule` None) or an edit. The recipient preview is the same
    `recipients()` the dispatch calls, read now; a new schedule is previewed with the viewer as its creator."""
    from types import SimpleNamespace
    from services import scan_report_service as srs
    from services import scan_report_schedule_service as schedules
    from services.locale_service import LOCALE_NAMES
    if schedule is None and environment_options is None:
        environment_options = _report_environment_options(project)
    if values is None:
        values = {'cadence': schedules.CADENCE_WEEKLY, 'weekday': 0, 'day_of_month': 1, 'run': srs.RUN_LATEST,
                  'scan_tool_id': None, 'states': list(srs.DEFAULT_STATES), 'min_severity': srs.DEFAULT_MIN_SEVERITY,
                  'detail': True, 'appendix_b': False, 'compliance': False, 'regulatory_context': False,
                  'group_by': srs.GROUP_BY_SEVERITY, 'language': _current_language(), 'classification': '',
                  'prepared_for': '', 'title': ''}
    preview = None
    if environment is not None:
        target = schedule if schedule is not None else SimpleNamespace(project_id=project.id,
                                                                       created_by_id=current_user.id)
        preview = schedules.recipients(db.session, target)
    return render_template('reports/scan_schedule_form.html', project=project, environment=environment,
                           environment_options=environment_options, schedule=schedule, scanners=_environment_scanners(environment),
                           runs=[], schedule_form=True, values=values, error=error, states=srs.STATES,
                           severities=srs.SEVERITIES, group_choices=srs.GROUP_BY_CHOICES, languages=LOCALE_NAMES,
                           max_detailed=srs.SCAN_REPORT_MAX_DETAILED, cadences=schedules.CADENCES,
                           weekday_names=_weekday_names(), month_days=_schedule_month_days(),
                           send_clock=_schedule_send_clock(), recipients=preview), status


@reports_bp.route('/scan/schedules', methods=['GET'])
@login_required
def scan_report_schedules():
    """Every schedule the viewer may manage (admin and sec_admin: all; a project owner: their projects'; anyone else:
    none), with its next and last run, its last report and its last error."""
    from services.locale_service import LOCALE_NAMES
    from services.scope_options_service import options_for
    from utils.helpers import resolve_pagination
    import math
    scope = _scan_report_scope(current_user)
    page, per_page = resolve_pagination(request.args.get('page'), request.args.get('per_page'))
    rows, total = _schedule_rows(scope, page=page, per_page=per_page)
    total_pages = max(1, math.ceil(total / per_page))
    return render_template('reports/scan_schedules.html', schedules=rows, total_count=total, page=page,
                           total_pages=total_pages, start_index=(page - 1) * per_page + 1 if total else 0,
                           end_index=min(page * per_page, total), no_scope=(scope == []),
                           project_options=options_for(current_user, 'report', kind='project'), weekday_names=_weekday_names(),
                           send_clock=_schedule_send_clock(), languages=LOCALE_NAMES)


@reports_bp.route('/scan/schedules/new', methods=['GET'])
@login_required
def scan_report_schedule_start():
    """The list's "New schedule" picker: on to the chosen project's form, whose own check decides access."""
    from services.scope_options_service import options_for, require_offered
    raw = request.args.get('project_id')
    if not raw:
        return redirect(url_for('reports.scan_report_schedules'))
    project_id = require_offered(options_for(current_user, 'report', kind='project'), 'project', raw)
    return redirect(url_for('reports.scan_report_schedule_new', project_id=project_id))


@reports_bp.route('/scan/project/<int:project_id>/schedules/new', methods=['GET'])
@login_required
@require_product_access(SCAN_REPORT_ACCESS_LEVEL, resource='product_via_project_kwarg')
def scan_report_schedule_new(project_id):
    """The schedule form. `environment_id` preselects the environment (404 when it is another project's)."""
    project = db.session.get(NativeProject, project_id)
    if project is None:
        abort(404)
    environment = _project_environment_or_404(project_id, request.args.get('environment_id', type=int))
    return _render_schedule_form(project, environment)


@reports_bp.route('/scan/project/<int:project_id>/schedules/new', methods=['POST'])
@login_required
@require_product_access(SCAN_REPORT_ACCESS_LEVEL, resource='product_via_project_kwarg')
def scan_report_schedule_create(project_id):
    """Create a schedule (`scan_report_schedule_created`, audited with the person as actor in the same transaction)
    and answer 303 to the list. A refusal (a single run, a day out of range, a second weekly or monthly schedule for
    the same environment and scanner, an unknown choice) shows on the form with the choices kept."""
    from services import scan_report_schedule_service as schedules
    from services.scan_report_service import ScanReportError
    from utils.errors import AdminInputError, internal_error_flash

    project = db.session.get(NativeProject, project_id)
    if project is None:
        abort(404)
    environment = _project_environment_or_404(project_id, request.form.get('environment_id', type=int))
    if environment is None:
        abort(404)
    environment_options = _report_environment_options(project)
    _require_offered_environment(environment_options, environment)
    data = _schedule_form(request.form, environment_id=environment.id, project_id=project_id)
    try:
        schedules.create(data, current_user)
    except (AdminInputError, ScanReportError) as exc:
        db.session.rollback()
        return _render_schedule_form(project, environment, values=_schedule_values(data),
                                     error=exc.user_message(), status=400, environment_options=environment_options)
    except Exception as exc:  # noqa: BLE001 - the text goes to the log, never to the page
        db.session.rollback()
        internal_error_flash('scan_report_schedule_create', exc, gettext('The schedule could not be saved.'))
        return _render_schedule_form(project, environment, values=_schedule_values(data), status=500,
                                     environment_options=environment_options)
    flash(gettext('The schedule is saved.'), 'success')
    return redirect(url_for('reports.scan_report_schedules'), code=303)


def _editable_schedule_or_404(schedule_id):
    """The schedule, while its environment is still the schedule's project's: an environment moved to another project
    would otherwise carry the schedule there on save (the service takes the project from the environment). Such a
    schedule can still be turned off or deleted."""
    row = _schedule_or_404(schedule_id)
    if row.environment is None or row.environment.product_id != row.project_id or row.project is None:
        abort(404)
    return row


@reports_bp.route('/scan/schedules/<int:schedule_id>/edit', methods=['GET'])
@login_required
@require_product_access(SCAN_REPORT_ACCESS_LEVEL, resource='scan_report_schedule')
def scan_report_schedule_edit(schedule_id):
    row = _editable_schedule_or_404(schedule_id)
    return _render_schedule_form(row.project, row.environment, schedule=row, values=_schedule_row_values(row))


@reports_bp.route('/scan/schedules/<int:schedule_id>/edit', methods=['POST'])
@login_required
@require_product_access(SCAN_REPORT_ACCESS_LEVEL, resource='scan_report_schedule')
def scan_report_schedule_update(schedule_id):
    """Change a schedule (the environment stays): `scan_report_schedule_updated`, 303 to the list."""
    from services import scan_report_schedule_service as schedules
    from services.scan_report_service import ScanReportError
    from utils.errors import AdminInputError, internal_error_flash

    row = _editable_schedule_or_404(schedule_id)
    project, environment = row.project, row.environment
    data = _schedule_form(request.form, environment_id=environment.id, project_id=project.id)
    try:
        schedules.update(row, data, current_user)
    except (AdminInputError, ScanReportError) as exc:
        db.session.rollback()
        return _render_schedule_form(project, environment, schedule=row, values=_schedule_values(data),
                                     error=exc.user_message(), status=400)
    except Exception as exc:  # noqa: BLE001 - the text goes to the log, never to the page
        db.session.rollback()
        internal_error_flash('scan_report_schedule_update', exc, gettext('The schedule could not be saved.'))
        return _render_schedule_form(project, environment, schedule=row, values=_schedule_values(data), status=500)
    flash(gettext('The schedule is saved.'), 'success')
    return redirect(url_for('reports.scan_report_schedules'), code=303)


def _schedule_write(schedule_id, write, done_message, log_tag):
    from utils.errors import internal_error_flash
    row = _schedule_or_404(schedule_id)
    try:
        write(row)
    except Exception as exc:  # noqa: BLE001 - the text goes to the log, never to the page
        db.session.rollback()
        internal_error_flash(log_tag, exc, gettext('The schedule could not be changed.'))
    else:
        flash(done_message, 'success')
    return redirect(url_for('reports.scan_report_schedules'), code=303)


@reports_bp.route('/scan/schedules/<int:schedule_id>/enable', methods=['POST'])
@login_required
@require_product_access(SCAN_REPORT_ACCESS_LEVEL, resource='scan_report_schedule')
def scan_report_schedule_enable(schedule_id):
    """Turn a schedule on (`scan_report_schedule_enabled`); a slot that passed while it was off moves to the next."""
    from services import scan_report_schedule_service as schedules
    return _schedule_write(schedule_id, lambda row: schedules.set_enabled(row, True, current_user),
                           gettext('The schedule is on.'), 'scan_report_schedule_enable')


@reports_bp.route('/scan/schedules/<int:schedule_id>/disable', methods=['POST'])
@login_required
@require_product_access(SCAN_REPORT_ACCESS_LEVEL, resource='scan_report_schedule')
def scan_report_schedule_disable(schedule_id):
    """Turn a schedule off (`scan_report_schedule_disabled`); nothing is queued until it is turned on again."""
    from services import scan_report_schedule_service as schedules
    return _schedule_write(schedule_id, lambda row: schedules.set_enabled(row, False, current_user),
                           gettext('The schedule is off.'), 'scan_report_schedule_disable')


@reports_bp.route('/scan/schedules/<int:schedule_id>/delete', methods=['POST'])
@login_required
@require_product_access(SCAN_REPORT_ACCESS_LEVEL, resource='scan_report_schedule')
def scan_report_schedule_delete(schedule_id):
    """Delete a schedule (`scan_report_schedule_deleted`). Its reports stay, still marked as scheduled."""
    from services import scan_report_schedule_service as schedules
    return _schedule_write(schedule_id, lambda row: schedules.delete(row, current_user),
                           gettext('The schedule is deleted. Its reports stay in the history.'),
                           'scan_report_schedule_delete')


@reports_bp.route('/scan/schedules/<int:schedule_id>/run-now', methods=['POST'])
@_scan_report_request_limit
@login_required
@require_product_access(SCAN_REPORT_ACCESS_LEVEL, resource='scan_report_schedule')
def scan_report_schedule_run_now(schedule_id):
    """Queue a report of this schedule now (plan 3.3 item 7): the person is the requester, the report is the
    schedule's (`origin='scheduled'`, `schedule_id`), so its e-mail goes to the schedule's recipients. The slot does
    not move. The request form's per-person pending limit and rate limit apply. A schedule the dispatch would refuse
    (environment gone, moved to another project or not active; its scanner deleted) is refused with the same reason.
    Every answer is a 303 to the list with a flash."""
    from services import scan_report_schedule_service as schedules
    from utils.errors import LocalizedError, internal_error_flash

    row = _schedule_or_404(schedule_id)
    back = redirect(url_for('reports.scan_report_schedules'), code=303)
    message = _pending_refusal(current_user)
    if message is not None:
        flash(message, 'warning')
        return back
    try:
        report = schedules.run_now(row, current_user)
    except LocalizedError as exc:
        db.session.rollback()
        flash(exc.user_message(), 'warning')
        return back
    except Exception as exc:  # noqa: BLE001 - the text goes to the log, never to the page
        db.session.rollback()
        internal_error_flash('scan_report_schedule_run_now', exc, gettext('The report could not be queued.'))
        return back
    flash(gettext("Report %(report_no)s is queued. When it is ready, the schedule's recipients get the e-mail.",
                  report_no=report.report_no), 'success')
    return back
