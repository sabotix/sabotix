import re
from flask import Blueprint, render_template, request, current_app, redirect, url_for, flash, jsonify, session, abort
from markupsafe import Markup, escape
from flask_babel import gettext, ngettext
from services.locale_service import enum_label, format_ldate
from flask_login import login_required, current_user, logout_user
from utils.helpers import ascii_int, get_date_range, calculate_age, calculate_sla_status, finite_float, parse_form_date
from datetime import date, datetime, timedelta, timezone
import logging
import json
from models import db, IssueLink
from utils.async_sync import trigger_finding_sync
from utils.auth import get_gitlab_token, require_product_access
from utils.audit import human_actor, log_action
from utils.content_disposition import content_disposition
from utils.errors import internal_error_flash, log_internal_error
from services.settings_service import get_dashboard_url
from utils.safe_redirect import safe_local_path, safe_referrer
from utils.safe_links import safe_href
from services.ai_review_service import trigger_ai_review, decision_is_revert_protected
from services.integrations.connections import reads_connections_once
from services.fortify_filter_service import is_fortify_tool

logger = logging.getLogger(__name__)

projects_bp = Blueprint('projects', __name__)


def _status_changed_message(status_type, value):
    """The flash after a status toggle (I18N-06). One whole sentence per case, so each can be translated."""
    messages = {
        ('active', True): gettext("Finding marked as active."),
        ('active', False): gettext("Finding marked as not active."),
        ('verified', True): gettext("Finding marked as verified."),
        ('verified', False): gettext("Finding marked as not verified."),
        ('false_p', True): gettext("Finding marked as false positive."),
        ('false_p', False): gettext("Finding marked as not a false positive."),
        ('risk_accepted', False): gettext("Finding marked as not risk accepted."),
    }
    return messages.get((status_type, bool(value)), gettext("Finding status updated."))


def _bindable_connections_exist():
    """Whether any saved connection could take a binding (INTG-05 part A): the finding page then offers the Create
    issue window to someone who may bind, with its "Bind a target" link."""
    from services.issue_binding_service import connection_choices
    return any(selectable for _connection, selectable in connection_choices())


def _finding_is_closed(finding_id):
    """True for a finding that is no longer open — fixed by a rescan, or
    already marked false positive / risk accepted.

    Triage decisions only mean something on an open finding; findings reopen
    by themselves when a later scan still reports them.
    """
    from models.native import NativeFinding
    from services.findings_service import FindingsService
    finding = db.session.get(NativeFinding, finding_id)
    return finding is not None and not FindingsService.is_robust_active(finding)


def _environment_in_project(project_id, environment_id):
    """`environment_id` when that Environment belongs to `project_id`, otherwise None (R12D-05).

    `require_product_access` checks the Project in the URL only. An Environment id taken from the query string
    must be tied to that same Project before anything reads it, or a viewer of Project A reads Project B's
    findings, imports, issue links and counts through `?environment_id=`. A foreign, unknown or malformed id
    is "no Environment": the whole Project is shown (an old bookmark keeps working) and nothing about the other
    Environment, not even its name, is revealed.
    """
    if not environment_id:
        return None
    from models.native import NativeEnvironment
    owned = (db.session.query(NativeEnvironment.id)
             .filter(NativeEnvironment.id == environment_id, NativeEnvironment.product_id == project_id)
             .first())
    return environment_id if owned else None


@projects_bp.route('/project/<int:project_id>')
@login_required
@require_product_access('viewer', resource='product_via_project_kwarg')
@reads_connections_once
def project_page(project_id):
    from routes.dashboard import get_cached_products
    dojo_service = current_app.config.get('FINDINGS_SERVICE') or current_app.config['DOJO_SERVICE']
    
    start, end, month = get_date_range(request)
    
    # Environment scope — accept both ?environment_id= (canonical) and
    # ?engagement_id= (legacy URLs, bookmarks).
    # R12D-05: kept only when it is an Environment of THIS Project; every block below reads it as given.
    environment_id = _environment_in_project(
        project_id,
        request.args.get('environment_id', type=int) or request.args.get('engagement_id', type=int))
    
    # Enrich product for templates (use cached version)
    all_p = get_cached_products()['products']
    project = next((p for p in all_p if p['info']['id'] == project_id), None)
    
    if not project:
        from models.native import NativeProject
        from services.project_policy_service import ProjectPolicyService
        from services.access_service import has_explicit_project_access

        prod_orm = db.session.get(NativeProject, project_id)
        if prod_orm:
            verdict = ProjectPolicyService.evaluate_project(prod_orm)
            if verdict.is_excluded:
                from utils.roles import reads_everything
                is_admin = reads_everything(current_user)   # KC-03: a manager reads every project
                has_access = is_admin or has_explicit_project_access(current_user, project_id, 'viewer')
                if has_access:
                    # ERR-01: the one 404 that says more, and only to someone who
                    # already has access to this project. Everyone else, and every
                    # unknown id, gets the same generic 404 body (abort below).
                    from routes.errors import not_found_page
                    portfolio_desc = (gettext("product: '%(portfolio)s'", portfolio=verdict.portfolio_name)
                                      if verdict.portfolio_name else gettext('unassigned product'))
                    note = gettext("Project '%(name)s' (ID %(id)s) is excluded from active monitoring by policy "
                                   "(%(portfolio)s). Scan intake is disabled.",
                                   name=prod_orm.name, id=project_id, portfolio=portfolio_desc)
                    if is_admin:
                        note += ' ' + gettext("To include this project, add '%(name)s' to INCLUDED_PROJECTS or remove "
                                              "'%(portfolio)s' from EXCLUDED_TYPES in Settings.",
                                              name=prod_orm.name, portfolio=verdict.portfolio_name)
                    return not_found_page(note=note)
        abort(404)

    from models.native import NativeAppUser, SLAProjectConfig, SLAProductConfig, SLAInstanceConfig, NativeProject
    available_users = db.session.query(NativeAppUser).order_by(NativeAppUser.first_name).all()
    
    # SLA Variables for Modal Compatibility
    all_slas = db.session.query(SLAProjectConfig).all()
    
    prod_orm = db.session.get(NativeProject, project_id)
    parent_id = prod_orm.prod_type_id if prod_orm else None
    parent_product = prod_orm.product if prod_orm else None
    
    product_slas = {}
    if parent_id:
        pt_slas = db.session.query(SLAProductConfig).filter_by(product_type_id=parent_id).all()
        product_slas = {s.severity: s.days for s in pt_slas}
        
    global_slas_db = db.session.query(SLAInstanceConfig).all()
    global_slas = {s.severity: s.days for s in global_slas_db}
    
    prod_slas = db.session.query(SLAProjectConfig).filter_by(product_id=project_id).all()
    sla_overrides = {s.severity: s.days for s in prod_slas}
    # What each severity inherits when the project sets no override: the
    # portfolio's SLA, else the instance's, a disabled one meaning no SLA
    # (sla_service.inherited_policy). The settings form shows and compares
    # against this (BUG-02).
    from services.sla_service import SLAService
    inherited_slas = {sev: SLAService.inherited_policy(sev, parent_id, db.session)['days']
                      for sev in ('Critical', 'High', 'Medium', 'Low', 'Info')}

    
    # Pagination & Filters
    page = request.args.get('page', 1, type=int)
    per_page = 50
    filter_severity = request.args.get('severity')
    filter_status = request.args.get('status', 'Active')
    filter_tool = request.args.get('tool')
    filter_source = request.args.get('source')
    search_query = request.args.get('q', '').strip()
    sort_by = request.args.get('sort', 'priority')

    engagements = dojo_service.get_product_engagements(project_id)
    # One per-stream active count for both panels (PERF latency 5.7); each used to compute it itself.
    active_by_stream = dojo_service.get_active_by_stream(project_id, environment_id=environment_id)
    imports = dojo_service.get_test_imports(project_id, environment_id=environment_id,
                                            active_by_stream=active_by_stream)
    coverage = dojo_service.get_stream_coverage(project_id, environment_id=environment_id,
                                                active_by_stream=active_by_stream)
    # RUNSCAN-02: a Run scan stream reads as its scanner plus a "Run scan" badge; the stored title is untouched.
    from services.run_scan_display import attach_run_scan
    attach_run_scan(db.session, imports + coverage)
    # SCANS-10: refused uploads of the last 7 days, on their stream's row or listed below the panel.
    try:
        from services.upload_rejection_service import stream_rejections
        recent_rejections = stream_rejections(db.session, project_id=project_id, environment_id=environment_id,
                                              coverage=coverage)
    except Exception:
        db.session.rollback()
        recent_rejections = []
    # ... and the streams that missed their rhythm: on their row, or listed when below the panel's cut.
    try:
        from services.stream_cadence_service import annotate_coverage, late_streams
        other_late = annotate_coverage(coverage, late_streams(db.session, project_ids=[project_id],
                                                              environment_id=environment_id))
    except Exception:
        db.session.rollback()
        other_late = []
    from services.run_scan_display import attach_run_scan_streams
    attach_run_scan_streams(other_late)
    available_tools = dojo_service.get_tools_for_product(project_id)
    raw_findings, total_count = dojo_service.get_findings_for_product(
        project_id, 
        start_date=start, 
        end_date=end, 
        engagement_id=environment_id,
        page=page,
        per_page=per_page,
        severity=filter_severity,
        status_filter=filter_status,
        tool_name=filter_tool,
        source_filter=filter_source,
        search_query=search_query,
        sort_by=sort_by,
        return_total=True
    )

    total_pages = max(1, (total_count + per_page - 1) // per_page)
    start_index = (page - 1) * per_page + 1 if total_count > 0 else 0
    end_index = min(page * per_page, total_count)
    
    from services.priority_service import bulk_lookup_vuln_intel

    # priority/risk_level are read from the stored column, not recomputed on
    # every page load — every mutation that could change them (business
    # context edits, engine create/edit/set-default, EPSS/KEV ingest) already
    # triggers a recompute (see utils/priority_recompute.py and
    # vuln_intel_service.py::_recompute_findings_for_cves), so the stored
    # value is the same one this used to compute live, just without paying
    # for it on every request. vuln_intel_map stays -- it's still the source
    # for the raw EPSS/KEV badges below, which aren't part of the score.
    from services.advisory_identity import effective_cve
    vuln_intel_map = bulk_lookup_vuln_intel((effective_cve(f) for f in raw_findings), with_authority=False)

    processed_findings = []
    sla_policy_cache = {}  # one policy lookup per severity for this project, not one per row (PERF-02)
    for f in raw_findings:
        sev = f['severity']
        age = calculate_age(f['date']) if f['date'] else None

        sla_info = calculate_sla_status(f['date'], sev, f.get('sla_expiration_date'), product_id=project_id,
                                        policy_cache=sla_policy_cache)

        processed_findings.append({
            "id": f['id'], "title": f['title'], "severity": sev, "active": f['active'],
            "date_str": format_ldate(f['date'], 'yMMMd') if f['date'] else gettext("Unknown"),
            "age": age,
            "sla_status": sla_info['label'] if sla_info else gettext("N/A"),
            "sla_class": sla_info['css_class'] if sla_info else "secondary",
            "sla_state": sla_info['status'] if sla_info else "success",
            "component_name": f['component_name'], "component_version": f['component_version'],
            "project_name": f.get('project_name'),
            "mitigated_date": format_ldate(f['mitigated'], 'yMMMd') if f.get('mitigated') else None,
            "tool": f.get('tool_name', 'Unknown'),
            "verified": f.get('verified', False), "false_p": f.get('false_p', False),
            "duplicate": f.get('duplicate', False), "out_of_scope": f.get('out_of_scope', False),
            "risk_accepted": f.get('risk_accepted', False),
            "source": f.get('source'),
            "sla_expiration": format_ldate(f['sla_expiration_date'], 'yMMMd') if f.get('sla_expiration_date') else gettext("N/A"),
            "date_iso": f['date'].isoformat() if f['date'] else "",
            "mitigated_iso": f['mitigated'].isoformat() if f.get('mitigated') else "",
            "priority": f.get('priority'),
            "risk_level": f.get('risk_level'),
            "cvssv3_score": f.get('cvssv3_score'),
            "epss_score": (vuln_intel_map.get(f['cve']).epss_score if vuln_intel_map and f.get('cve') and vuln_intel_map.get(f['cve']) else None),
            "kev_listed": bool(vuln_intel_map.get(f['cve']).kev_listed) if vuln_intel_map and f.get('cve') and vuln_intel_map.get(f['cve']) else False,
            "tags": f.get('tags', [])
        })

    # Rows from a stream no import belongs to any more: coverage reads each
    # stream's latest scan, this list reads every active finding, and without a
    # mark the two disagree silently (northwind-frontend, 2026-09-24).
    try:
        from services.scan_stream_service import orphaned_finding_ids
        env_ids = [environment_id] if environment_id else [
            getattr(e, 'id', None) for e in engagements]
        orphaned = orphaned_finding_ids(db.session, [i for i in env_ids if i],
                                        [f['id'] for f in processed_findings])
    except Exception:
        db.session.rollback()
        current_app.logger.exception('Orphaned-stream marking failed; page rendered without it.')
        orphaned = set()
    for f in processed_findings:
        f['orphan_stream'] = f['id'] in orphaned

    project['findings'] = processed_findings

    processed_engagements = []
    for e in engagements:
        processed_engagements.append({
            'id': e.id, 'name': e.name, 'status': e.status, 'target_start': e.target_start, 
            'target_end': e.target_end, 'engagement_type': e.engagement_type,
            'scm_repository_private': getattr(e, 'scm_repository_private', None)
        })

    # The bulk action's target (INTG-05 part A, K16 a): the project's bound one, else the bridge's first legacy one,
    # read only for everyone; none when there is neither. The bulk action checks it again for every finding.
    from services import issue_binding_service as issue_bindings
    _bulk_target = issue_bindings.default_target(project_id)
    gitlab_project_path = _bulk_target.ref if _bulk_target is not None else ''

    # Query linked issues — scoped to environment when one is selected
    from models.native import NativeFinding, NativeTest, NativeEnvironment
    issue_env_filter = (NativeEnvironment.id == environment_id) if environment_id \
        else (NativeEnvironment.product_id == project_id)
    from sqlalchemy import and_ as _and
    issue_env_filter = _and(issue_env_filter, NativeEnvironment.product_id == project_id)
    # A `creating` row is a claim with no issue behind it yet (INTG-02, part A), not a linked issue. An `orphaned` one
    # is listed (INTG-09 part C): its Tracker chip says the issue is gone.
    from models.dashboard import LINK_LINKED, LINK_ORPHANED
    product_issue_links = (
        db.session.query(IssueLink, NativeFinding.title, NativeFinding.severity)
        .join(NativeFinding, IssueLink.finding_id == NativeFinding.id)
        .join(NativeTest, NativeFinding.test_id == NativeTest.id)
        .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)
        .filter(issue_env_filter, IssueLink.link_state.in_((LINK_LINKED, LINK_ORPHANED)))
        .order_by(IssueLink.created_at.desc())
        .all()
    )
    project_issues = []
    # `drift` / `stale`: the header's "differ from the tracker" and "not answering" chips (the link's tracker_health).
    issue_stats = {'total': 0, 'opened': 0, 'closed': 0, 'drift': 0, 'stale': 0}
    for link, finding_title, finding_severity in product_issue_links:
        issue_stats['total'] += 1
        if link.status == 'opened':
            issue_stats['opened'] += 1
        else:
            issue_stats['closed'] += 1
        health = link.tracker_health
        if health in ('drift', 'stale'):
            issue_stats[health] += 1
        project_issues.append({
            # INTG-09 part C: the link itself, for `ui.tracker_chip` (its properties read the row's columns only).
            'link': link,
            'finding_id': link.finding_id,
            'finding_title': finding_title or 'Unknown',
            'finding_severity': finding_severity or 'Unknown',
            # Every tracker (INTG-01, H2): the GitLab-only columns are empty for a GitHub, Jira or Azure DevOps link.
            'tracker_icon': link.tracker_icon,
            'issue_number': link.display_issue_number,
            'issue_url': link.display_issue_url,
            'status': link.status,
            'created_at': format_ldate(link.created_at, 'yMMMdHm') if link.created_at else gettext('N/A'),
            'closed_at': format_ldate(link.closed_at, 'yMMMdHm') if link.closed_at else None
        })

    # INTG-12 part D: the Project's SCA groups' issues are listed with the findings' (one row per group issue; its
    # "finding" is the component and version, the severity the highest of its open members).
    from services.issue_group_reader_service import group_issue_rows
    for group_row in group_issue_rows(db.session, project_id=project_id, environment_id=environment_id):
        link = group_row.link
        issue_stats['total'] += 1
        if link.status == 'opened':
            issue_stats['opened'] += 1
        else:
            issue_stats['closed'] += 1
        health = link.tracker_health
        if health in ('drift', 'stale'):
            issue_stats[health] += 1
        project_issues.append({
            'link': link,
            'finding_id': None,
            'group_id': group_row.group.id,
            'finding_title': group_row.title,
            'group_note': ngettext('%(n)s finding (%(open)s open)', '%(n)s findings (%(open)s open)',
                                   group_row.member_count, n=group_row.member_count, open=group_row.open_count),
            'finding_severity': group_row.severity,
            'tracker_icon': link.tracker_icon,
            'issue_number': link.display_issue_number,
            'issue_url': link.display_issue_url,
            'status': link.status,
            'created_at': format_ldate(link.created_at, 'yMMMdHm') if link.created_at else gettext('N/A'),
            'closed_at': format_ldate(link.closed_at, 'yMMMdHm') if link.closed_at else None
        })

    # SLA compliance chart — project-wide historical trend (ProductSnapshot is project-level)
    product_historical = dojo_service.get_product_historical_metrics(project_id)

    # Environment-scoped KPI stats.  When no environment is selected the
    # page reads project.stats from the org-wide cached product dict (zero
    # extra cost).  When an environment IS selected we compute a lightweight
    # per-request aggregate that only touches this project's data.
    scoped_stats = None
    selected_environment_name = None
    if environment_id:
        scoped_stats = dojo_service.get_project_stats(project_id, environment_id=environment_id)
        # Resolve environment name for the scope indicator
        selected_env = next((e for e in processed_engagements if e['id'] == environment_id), None)
        selected_environment_name = selected_env['name'] if selected_env else f'Environment #{environment_id}'

    # Same reason as on the finding page: the Developer Guide modal quotes the
    # risk thresholds and the internet-exposure weight, and both are per-engine
    # configurable, so they come from this product's own engine.
    from services.priority_service import PriorityService, effective_scoring_policy
    scoring_policy = effective_scoring_policy(
        PriorityService(db.session).get_engine_for_product(project_id))

    # Clone token override status for the settings modal
    from services.settings_service import SettingsService
    # SEC-24: only whether the token is there (a stored one that cannot be read is set: the field says so and it
    # can be cleared or replaced); the value is not handed to the page.
    from services.settings_service import SECRET_UNSET
    _clone_token_state = SettingsService().secret_state(f'CLONE_TOKEN_PROJECT_{project_id}')
    _has_clone_token = _clone_token_state != SECRET_UNSET

    from services.action_capability_service import ActionCapabilityService
    project_caps = ActionCapabilityService.get_project_capabilities(
        db.session, current_user, project_id, environment_id=environment_id
    )
    can_run_scan = bool(project_caps['run_scan'])
    # SCANCFG-03: the Scan menu's "Scan definitions" count (the definitions this project can run now), one statement.
    from services.scan_definition_runs import runnable_count as scan_definition_runnable_count
    scan_definition_count = scan_definition_runnable_count(db.session, prod_orm) if prod_orm is not None else 0
    # The Project Settings window's "Issue tracker target" section (INTG-05 part A, K18 b): only where the window is.
    from routes.issue_bindings import section_context as issue_binding_section_context
    issue_binding_section = (issue_binding_section_context(project_id, current_user)
                             if project_caps['edit_settings'] else None)
    # INTG-12 part B: the "Automatic issues" section next to it (K61 a): the Project's rules, written by whoever may
    # bind the Project, read only for the others the window opens for.
    from routes.issue_rules import section_context as issue_rules_section_context
    issue_rules_section = (issue_rules_section_context(project_id, current_user)
                           if project_caps['edit_settings'] else None)
    bulk_caps = ActionCapabilityService.get_bulk_capabilities(
        db.session, current_user, [project_id]
    )
    can_bulk = any(bulk_caps.values())
    # SEC-14: repository addresses a CI upload proposed. Everyone on the page sees that a change is pending; the
    # Project's owner, an admin or a sec_admin get Accept and Dismiss.
    from services import repository_address_service as repository_addresses
    scm_proposals = repository_addresses.pending_proposals(project_id)
    may_decide_scm = bool(scm_proposals) and repository_addresses.may_change_address(current_user, project_id)

    return render_template('project.html', project=project, engagements=processed_engagements, imports=imports, coverage=coverage,
                           recent_rejections=recent_rejections, other_late=other_late,
                           show_token_names=current_user.role in ('admin', 'sec_admin'),
                           scoring_policy=scoring_policy,
                           start_date=start, end_date=end, current_month=month, gitlab_project_path=gitlab_project_path,
                           issue_binding_section=issue_binding_section, issue_rules_section=issue_rules_section,
                           project_issues=project_issues, issue_stats=issue_stats, environment_id=environment_id,
                           scoped_stats=scoped_stats, selected_environment_name=selected_environment_name,
                           available_users=available_users, sla_overrides=sla_overrides,
                           all_slas=all_slas, product_slas=product_slas, global_slas=global_slas, inherited_slas=inherited_slas,
                           product_historical=product_historical,
                           page=page, total_pages=total_pages, total_count=total_count,
                           start_index=start_index, end_index=end_index,
                           filter_severity=filter_severity, filter_status=filter_status,
                           filter_tool=filter_tool, filter_source=filter_source,
                           search_query=search_query, sort_by=sort_by,
                           available_tools=available_tools,
                           show_fortify_filter=_show_fortify_filter(project_id, available_tools),
                           can_run_scan=can_run_scan,
                           scan_definition_count=scan_definition_count,
                           project_caps=project_caps,
                           bulk_caps=bulk_caps,
                           can_bulk=can_bulk,
                           product_type_id=parent_id,
                           parent_product=parent_product,
                           has_clone_token=_has_clone_token,
                           clone_token_state=_clone_token_state,
                           scm_proposals=scm_proposals, may_decide_scm=may_decide_scm)


def _decide_repository_proposal(project_id, environment_id, accept):
    """SEC-14: accept or dismiss an Environment's proposed repository address. The Project's owner, an admin or a
    sec_admin only (`repository_address_service.may_change_address`); the change and its audit row commit together."""
    from models.native import NativeEnvironment
    from services import repository_address_service as addresses
    if not addresses.may_change_address(current_user, project_id):
        abort(403)
    # SEC-14-F1: the row is locked so a CI upload cannot replace the proposal between the check and the decision, and the
    # decision applies only to the proposal the person read (the form posts it): another one is theirs to review.
    environment = (db.session.query(NativeEnvironment)
                   .filter(NativeEnvironment.id == environment_id, NativeEnvironment.product_id == project_id)
                   .with_for_update()
                   .first())
    if environment is None:
        abort(404)
    back = redirect(url_for('projects.project_page', project_id=project_id))
    if not addresses.is_proposal_shown(environment, request.form.get('proposed_scm_uri')):
        db.session.rollback()
        flash(gettext('The proposal changed; review the new one.'), 'warning')
        return back
    try:
        if accept:
            uri = addresses.accept_proposal(db.session, environment, human_actor(current_user))
        else:
            addresses.dismiss_proposal(db.session, environment, human_actor(current_user))
        db.session.commit()
    except addresses.ProposalError:
        db.session.rollback()
        flash(gettext('There is no proposed repository address to decide for this environment.'), 'info')
        return back
    except Exception as exc:
        db.session.rollback()
        internal_error_flash('SCM_PROPOSAL', exc, gettext('The proposed repository address could not be saved.'))
        return back
    if accept:
        flash(gettext("Environment '%(name)s' now uses %(uri)s.", name=environment.name, uri=uri), 'success')
    else:
        flash(gettext("The proposed address for environment '%(name)s' was dismissed.", name=environment.name),
              'success')
    return back


@projects_bp.route('/project/<int:project_id>/environments/<int:environment_id>/repository-proposal/accept',
                   methods=['POST'])
@login_required
@require_product_access('viewer', resource='product_via_project_kwarg')
def accept_repository_proposal(project_id, environment_id):
    return _decide_repository_proposal(project_id, environment_id, accept=True)


@projects_bp.route('/project/<int:project_id>/environments/<int:environment_id>/repository-proposal/dismiss',
                   methods=['POST'])
@login_required
@require_product_access('viewer', resource='product_via_project_kwarg')
def dismiss_repository_proposal(project_id, environment_id):
    return _decide_repository_proposal(project_id, environment_id, accept=False)



#: The most findings one export.json file holds (a code constant: nobody tunes it). Above it the export is refused
#: with a 413 that names how to narrow it (owner decision Q1, 2026-10-17).
EXPORT_JSON_MAX_ROWS = 5000


def _export_requested_by_navigation():
    """Whether this export request is a browser navigation (the Export button's link) rather than a script or a fetch.

    A browser asks for `text/html` ahead of `*/*`; a script (curl, requests, a coding agent) sends no Accept header or
    `*/*`, and a fetch asks for JSON. Only a request that rates `text/html` strictly above `application/json` is a
    navigation, and an XMLHttpRequest or a JSON body never is.
    """
    if request.headers.get('X-Requested-With') == 'XMLHttpRequest' or request.is_json:
        return False
    accept = request.accept_mimetypes
    return accept['text/html'] > accept['application/json']


def _export_too_large_page_message(too_large):
    """The flash for a person: the same refusal, worded with the Export dialog's own controls."""
    return gettext(
        "This export has %(rows)d findings, more than the %(limit)d one file can hold. Choose fewer findings "
        "under \"Which findings?\", or turn off \"Include resolved/mitigated findings\".",
        rows=too_large.rows, limit=too_large.limit)


def _export_too_large_message(too_large):
    """The sentence that refuses an export above the cap in the 413 JSON body's `detail`: it names the query parameters."""
    return gettext(
        "This export has %(rows)d findings, more than the %(limit)d one file can hold. Narrow it with "
        "source_type (os, package, sast, dast, secret or license), with engagement_id (one environment), "
        "or leave include_resolved off to export only the active findings.",
        rows=too_large.rows, limit=too_large.limit)


@projects_bp.route('/products/<int:product_id>/findings/export.json')
@login_required
def export_findings_json(product_id):
    """Rich JSON export of this project's active findings, meant to be handed
    to a coding agent (Claude Code, Cursor, etc.) to triage/remediate."""
    from models.native import NativeProject
    from flask import Response

    product = db.session.get(NativeProject, product_id)
    if not product:
        return jsonify({"error": "Project not found"}), 404

    from services.project_policy_service import ProjectPolicyService
    if ProjectPolicyService.evaluate_project(product).is_excluded:
        return jsonify({"error": "Project not found"}), 404

    # The HTML catalogue intentionally has a global read-only baseline, but
    # this endpoint returns the complete machine-readable remediation corpus.
    # Require real project membership instead of the baseline viewer fallback.
    from services.access_service import has_explicit_project_access
    if not has_explicit_project_access(current_user, product_id, 'viewer'):
        return jsonify({"error": "Project not found"}), 404

    # R12D-05: an Environment of another Project is "no Environment", as on the Project page.
    engagement_id = _environment_in_project(product_id, request.args.get('engagement_id', type=int))
    include_resolved = request.args.get('include_resolved', 'false').lower() == 'true'
    source_type = request.args.get('source_type', '').strip().lower()
    if source_type not in ('os', 'package', 'sast', 'dast', 'secret', 'license'):
        source_type = None

    dojo_service = current_app.config.get('FINDINGS_SERVICE') or current_app.config['DOJO_SERVICE']
    from services.findings_service import AgentExportTooLarge
    try:
        findings = dojo_service.get_findings_for_agent_export(
            product_id, active_only=not include_resolved, engagement_id=engagement_id, source_type=source_type,
            max_rows=EXPORT_JSON_MAX_ROWS
        )
    except AgentExportTooLarge as too_large:
        # Counted before any row was loaded; nothing was exported, so no audit row (for either kind of caller).
        if _export_requested_by_navigation():
            # The project page's Export button is a link, so a person would otherwise be shown raw JSON.
            flash(_export_too_large_page_message(too_large), 'warning')
            return redirect(safe_referrer() or url_for('projects.project_page', project_id=product_id))
        return jsonify({
            "detail": _export_too_large_message(too_large),
            "rows": too_large.rows,
            "limit": too_large.limit,
        }), 413

    severity_counts = {}
    for f in findings:
        severity_counts[f['severity']] = severity_counts.get(f['severity'], 0) + 1

    payload = {
        "export_meta": {
            "exported_at": datetime.now(timezone.utc).isoformat(),
            "exported_by": current_user.email,
            "product_id": product.id,
            "product_name": product.name,
            "dashboard_url": request.url_root.rstrip('/') + url_for('projects.project_page', project_id=product_id),
            "filters": {"engagement_id": engagement_id, "include_resolved": include_resolved, "source_type": source_type or "all"},
            "finding_count": len(findings),
            "severity_counts": severity_counts,
            "instructions": (
                "Each finding lists a file_path/line where available. For each finding, "
                "review the described vulnerability, apply the fix implied by 'mitigation', "
                "and verify against 'steps_to_reproduce' where present. Findings without a "
                "file_path (e.g. dependency/container findings) are fixed by upgrading "
                "'component_name' to a version beyond 'component_version' that resolves 'cve'. "
                "'false_positive.decisions' carries the justification a person wrote when "
                "dismissing the finding, and 'ai_review' the automated assessment and its "
                "reasoning — read both before acting: a finding already dismissed with a "
                "sound justification needs no fix. 'ai_review.machine_verified' is true only "
                "when the dashboard's own advisory data backs the call as of this export; when it "
                "is false the reasoning is the model's own and should be checked, not taken as "
                "fact. 'ai_review.machine_verified_when_reviewed' is what that data said when the "
                "review ran: true there and false in 'machine_verified' means the advisory data "
                "has changed since and no longer backs the call. "
                "'ai_review.fp_blocked' is separate from 'machine_verified' and wins over it: when it is "
                "not null, do NOT treat the finding as a false positive or as safe to dismiss, whatever "
                "the review says and even when 'machine_verified' is true. 'risk_would_be_untracked' "
                "means the package the advisory names is in this test at a version that is affected or "
                "not shown to be patched, and this finding is the only record of that CVE there, so a "
                "package mismatch does not clear the risk: fix it (upgrade 'component_name') or keep it "
                "open. 'not_evaluated_yet' means the dashboard has not checked this yet; treat it as "
                "possibly blocked. 'ai_review.named_package_state' is the check's state, when stored. "
                "Only a null 'fp_blocked' says the dashboard sees no such risk. "
                "Dismissed findings are only present when this export was taken with "
                "include_resolved=true."
            ),
        },
        "findings": findings,
    }

    suffix = f"_{source_type}" if source_type else ""
    filename = f"{re.sub(r'[\s/\\]+', '_', product.name)}_findings{suffix}_{datetime.now(timezone.utc).strftime('%Y%m%d')}.json"
    resp = Response(json.dumps(payload, indent=2, default=str), mimetype='application/json')
    resp.headers['Content-Disposition'] = content_disposition(filename)
    log_action(
        "export_findings",
        target_type="product",
        target_id=product_id,
        detail=f"Exported {len(findings)} findings as JSON",
    )
    return resp


@projects_bp.route('/project/<int:project_id>/suppression.xml')
@projects_bp.route('/products/<int:project_id>/suppression.xml')
@login_required
@require_product_access('viewer', resource='product_via_project_kwarg')
def export_dependency_check_suppression(project_id):
    """Generates and downloads an OWASP Dependency-Check suppression.xml file
    containing package/CVE suppression rules for all PyPI advisory package mismatches
    in this project."""
    import re
    from flask import Response, abort, current_app
    from models.native import NativeProject
    from services.suppression_service import generate_dependency_check_suppression_xml
    from utils.audit import log_action

    product = db.session.get(NativeProject, project_id)
    if not product:
        abort(404)

    from services.project_policy_service import ProjectPolicyService
    if ProjectPolicyService.evaluate_project(product).is_excluded:
        abort(404)

    xml_content, rule_count, pkg_count, cve_count = generate_dependency_check_suppression_xml(
        project_id=project_id,
        project_name=product.name,
        session=db.session,
    )

    clean_proj_name = re.sub(r'[^a-zA-Z0-9_\-]', '_', product.name)
    today_str = datetime.now(timezone.utc).strftime('%Y%m%d')
    filename = f"{clean_proj_name}_dependency_check_suppression_{today_str}.xml"

    resp = Response(xml_content, mimetype='application/xml')
    resp.headers['Content-Disposition'] = content_disposition(filename)
    resp.headers['Cache-Control'] = 'private, no-store'
    resp.headers['X-Content-Type-Options'] = 'nosniff'

    log_action(
        "export_suppression",
        target_type="product",
        target_id=project_id,
        detail=f"Exported {rule_count} Dependency-Check PyPI mismatch suppressions ({pkg_count} packages, {cve_count} CVEs)",
    )
    return resp


def _show_fortify_filter(project_id, available_tools):
    """SAST-06: the Fortify filter button, for a project with Fortify scans and a user the export would answer."""
    if not any(is_fortify_tool(t) for t in available_tools):
        return False
    from services.access_service import has_explicit_project_access
    return has_explicit_project_access(current_user, project_id, 'viewer')


@projects_bp.route('/project/<int:project_id>/fortify-filter.txt')
@projects_bp.route('/products/<int:project_id>/fortify-filter.txt')
@login_required
@require_product_access('viewer', resource='product_via_project_kwarg')
def export_fortify_filter(project_id):
    """SAST-06: a fortify-filter.txt fragment, one InstanceID per false-positive Fortify finding. Audited; changes
    nothing. Access: an explicit project grant or admin/sec_admin, like the findings JSON export, not the baseline
    viewer the HTML catalogue gives everyone: the file is a bulk copy of who dismissed what and why."""
    import re
    from flask import Response
    from models.native import NativeProject
    from services.fortify_filter_service import generate_fortify_filter

    product = db.session.get(NativeProject, project_id)
    if not product:
        abort(404)

    from services.project_policy_service import ProjectPolicyService
    if ProjectPolicyService.evaluate_project(product).is_excluded:
        abort(404)
    from services.access_service import has_explicit_project_access
    if not has_explicit_project_access(current_user, project_id, 'viewer'):
        abort(404)

    text, counts = generate_fortify_filter(project_id, project_name=product.name, session=db.session)

    clean_proj_name = re.sub(r'[^a-zA-Z0-9_\-]', '_', product.name)
    filename = f"{clean_proj_name}_fortify_filter_{datetime.now(timezone.utc).strftime('%Y%m%d')}.txt"
    resp = Response(text, mimetype='text/plain')
    resp.headers['Content-Disposition'] = content_disposition(filename)
    resp.headers['Cache-Control'] = 'private, no-store'
    resp.headers['X-Content-Type-Options'] = 'nosniff'

    log_action(
        "export_fortify_filter",
        target_type="product",
        target_id=project_id,
        detail=(f"Exported a Fortify filter: {counts['false_positive']} false-positive instance IDs; commented out: "
                f"{counts['risk_accepted']} risk accepted, {counts['held_back']} still open elsewhere; without an "
                f"instance ID: {counts['without_instance_id_false_positive']} false positive, "
                f"{counts['without_instance_id_risk_accepted']} risk accepted"),
    )
    return resp


@projects_bp.route('/project/<int:project_id>/settings', methods=['POST'])
@login_required
@require_product_access('maintainer', resource='product_via_project_kwarg')
def update_project_settings(project_id):
    from models import db
    from models.native import NativeProject, SLAProjectConfig
    from utils.audit import forward_audit, log_action
    from utils.errors import _log_class_only, internal_error_flash_class_only

    prod = db.session.get(NativeProject, project_id)
    if not prod:
        flash(gettext("Project not found."), "danger")
        return redirect(url_for('projects.project_page', project_id=project_id))

    # SLA-DAYS-BOUNDS: check the SLA fields before anything on the form is applied; a refused form stores nothing.
    from services.sla_service import parse_sla_days, SLA_DAYS_MIN, SLA_DAYS_MAX
    if any((v or '').strip() and parse_sla_days(v) is None
           for v in (request.form.get(f) for f in ('sla_critical', 'sla_high', 'sla_medium', 'sla_low', 'sla_info'))):
        db.session.rollback()
        flash(gettext('SLA days must be a whole number from %(min)s to %(max)s.', min=SLA_DAYS_MIN, max=SLA_DAYS_MAX),
              "danger")
        return redirect(url_for('projects.project_page', project_id=project_id))

    # Deduplication settings
    dedup_scope = request.form.get('dedup_scope', 'environment')
    if dedup_scope not in ('environment', 'product'):
        db.session.rollback()
        flash(gettext('Dedup Scope must be Environment or Project.'), "danger")
        return redirect(url_for('projects.project_page', project_id=project_id))

    from services.priority_service import CRITICALITY_SCORES, DATA_CLASS_SCORES
    criticality = request.form.get('criticality', 'none')
    if criticality not in CRITICALITY_SCORES:
        db.session.rollback()
        flash(gettext('Choose a valid criticality.'), "danger")
        return redirect(url_for('projects.project_page', project_id=project_id))

    data_classification = request.form.get('data_classification', 'internal')
    if data_classification not in DATA_CLASS_SCORES:
        db.session.rollback()
        flash(gettext('Choose a valid data classification.'), "danger")
        return redirect(url_for('projects.project_page', project_id=project_id))

    # Project lifecycle. Worth tracking whether it changed: this one moves
    # org-wide numbers, so the audit line should say so by name rather than
    # disappearing into a generic "settings updated".
    was_out_of_development = bool(prod.out_of_development)
    prod.out_of_development = 'out_of_development' in request.form
    lifecycle_changed = was_out_of_development != prod.out_of_development

    prod.dedup_enabled = 'dedup_enabled' in request.form
    prod.dedup_scope = dedup_scope

    # Risk context for prioritization engine — track whether it actually
    # changed so existing findings can be re-scored (they'd otherwise stay
    # stale until next reimport/manual edit).
    from services.priority_service import normalize_compliance_scope
    new_inherit = ('inherit_risk_context' in request.form) if prod.prod_type_id else False
    inherit_changed = prod.inherit_risk_context != new_inherit

    context_fields_changed = (
        inherit_changed or
        prod.criticality != criticality or
        prod.data_classification != data_classification or
        set(prod.compliance_scope or []) != set(normalize_compliance_scope(request.form.getlist('compliance_scope'))) or
        prod.has_auth != ('has_auth' in request.form) or
        prod.external_audience != ('external_audience' in request.form) or
        prod.internet_accessible != ('internet_accessible' in request.form)
    )

    prod.inherit_risk_context = new_inherit
    prod.criticality = criticality
    prod.data_classification = data_classification
    prod.compliance_scope = normalize_compliance_scope(request.form.getlist('compliance_scope'))
    prod.has_auth = 'has_auth' in request.form
    prod.external_audience = 'external_audience' in request.form
    prod.internet_accessible = 'internet_accessible' in request.form

    # AI Review override (None = inherit global, True = force on, False = force off)
    ai_review_val = request.form.get('ai_review_enabled', '')
    if ai_review_val == '1':
        prod.ai_review_enabled = True
    elif ai_review_val == '0':
        prod.ai_review_enabled = False
    else:
        prod.ai_review_enabled = None

    sla_mapping = {
        'Critical': request.form.get('sla_critical'),
        'High': request.form.get('sla_high'),
        'Medium': request.form.get('sla_medium'),
        'Low': request.form.get('sla_low'),
        'Info': request.form.get('sla_info')
    }
    
    # BUG-02: an override is stored only where the value differs from what the
    # project inherits (its portfolio's SLA, else the instance's). The forms
    # show the inherited value in each field, so storing every field froze the
    # inherited values as overrides: a later portfolio or instance change no
    # longer reached the project, and on the portfolio page (which showed the
    # wrong table) a real override was replaced by the inherited value.
    # The inherited value, or an empty field, means "use inherited": the row
    # goes. A disabled override is not on the form and is left alone.
    from services.sla_service import SLAService
    sla_changes = []
    for sev, days_str in sla_mapping.items():
        days_str = (days_str or '').strip()
        days = parse_sla_days(days_str) if days_str else None
        inherited = SLAService.inherited_policy(sev, prod.prod_type_id, db.session)['days']
        wanted = None if days is None or days == inherited else days
        sla = db.session.query(SLAProjectConfig).filter_by(product_id=project_id, severity=sev).first()
        if sla is not None and not sla.enabled:
            continue
        old = sla.days if sla is not None else None
        if wanted == old:
            continue
        if wanted is None:
            db.session.delete(sla)
        elif sla is not None:
            sla.days = wanted
        else:
            db.session.add(SLAProjectConfig(product_id=project_id, severity=sev, days=wanted))
        inherited_text = 'no SLA' if inherited is None else inherited
        before, after = (f"inherited ({inherited_text})" if v is None else str(v) for v in (old, wanted))
        sla_changes.append(f"{sev} {before} -> {after}")

    # Clone token override for manual scan, staged in this transaction (`SettingsService.set()`/`delete()` commit, which
    # saved the pending form before the guarded commit). A credential that decides where a clone is authorised changes
    # only with a record of who changed it: the audit row is staged in this same transaction (detail names the Project,
    # never the value) and forwarded after the commit, as the Product's settings form does (SEC-0819-F1).
    from services.settings_service import SettingsService
    _ss = SettingsService()
    clone_token_key = f'CLONE_TOKEN_PROJECT_{project_id}'
    token_staged = False
    token_audit = None

    try:
        if request.form.get('clear_clone_token'):
            from models import SystemSetting
            had_token = db.session.get(SystemSetting, clone_token_key) is not None
            _ss.stage_delete(clone_token_key)
            if had_token:
                token_audit = log_action(
                    'project_clone_token_cleared', target_type='product', target_id=str(project_id),
                    detail=f"Cleared the clone token of project {prod.name} (id {project_id})",
                    session=db.session, commit=False, actor=human_actor(current_user))
        else:
            clone_token = (request.form.get('clone_token') or '').strip()
            from services.settings_service import carries_sealed_marker, sealed_marker_message
            if carries_sealed_marker(clone_token):
                # SEC-24: stored, it would be taken for an encrypted value and be unreadable at once. The token is
                # not saved (the one already stored stays) and the sentence says why; the rest of the form is.
                flash(sealed_marker_message(), 'warning')
                clone_token = ''
            if clone_token and clone_token != '********':
                token_staged = True
                _ss.stage(clone_token_key, clone_token, is_secret=True)
                token_audit = log_action(
                    'project_clone_token_set', target_type='product', target_id=str(project_id),
                    detail=f"Set the clone token of project {prod.name} (id {project_id})",
                    session=db.session, commit=False, actor=human_actor(current_user))

        detail = "Updated product settings and SLA override configurations"
        if sla_changes:
            # Old -> new days per changed severity, so an override a save
            # replaced can always be read back from the audit trail (BUG-02).
            detail += "; SLA days: " + ", ".join(sla_changes)
        if lifecycle_changed:
            state = "out of development" if prod.out_of_development else "back in development"
            detail += f"; marked {state} (metrics, scores, reports and alerts follow)"
        settings_audit = log_action(
            'product_settings_update', target_type='product', target_id=project_id, detail=detail,
            session=db.session, commit=False, actor=human_actor(current_user))
        db.session.commit()
        forward_audit(token_audit)
        forward_audit(settings_audit)
        # Invalidate product cache to reflect ownership updates
        from routes.dashboard import invalidate_products_cache
        invalidate_products_cache()
        
        if context_fields_changed:
            from utils.priority_recompute import trigger_priority_recompute
            trigger_priority_recompute(project_id)
            flash(gettext("Project settings and SLA compliance rules updated successfully. Re-scoring findings in the background."), "success")
        else:
            flash(gettext("Project settings and SLA compliance rules updated successfully."), "success")

    except Exception as e:
        try:
            db.session.rollback()
        except Exception as rollback_error:
            # A failed rollback would carry `e` (and its statement parameters) into the log.
            if not token_staged:
                raise
            _log_class_only('PROJECT_SETTINGS_UPDATE_ROLLBACK', rollback_error)
        if token_staged:
            # The token is a statement parameter now: whatever failed, its text and traceback may quote it. The log
            # gets the class and a reference only (as the Product's settings form does).
            internal_error_flash_class_only('PROJECT_SETTINGS_UPDATE', e,
                                            gettext("An error occurred while applying configuration updates."))
        else:
            logger.error(f"Failed to save product configurations: {e}")
            flash(gettext("An error occurred while applying configuration updates."), "danger")
        
    return redirect(url_for('projects.project_page', project_id=project_id))


_EPSS_THRESHOLD_CACHE_KEY = 'threat_intel:epss_threshold'


def _cached_epss_threshold():
    """`EPSS_THRESHOLD` (the findings list's exploitable cut-off) via the shared
    cache, so the finding page reads it without a SELECT on a warm cache.

    A 60-second TTL instead of write-time invalidation: settings are saved
    through a generic form, and a threshold change reaching this page a minute
    late only moves a display tier, never a decision.
    """
    from services.metrics_snapshot_service import epss_threshold
    cache = current_app.config.get('CACHE')
    if cache:
        try:
            cached = cache.get(_EPSS_THRESHOLD_CACHE_KEY)
            if cached is not None:
                return float(cached)
        except Exception:
            logger.warning("finding page: EPSS threshold cache read failed", exc_info=True)
    value = epss_threshold()
    if cache:
        try:
            cache.set(_EPSS_THRESHOLD_CACHE_KEY, value, timeout=60)
        except Exception:
            logger.warning("finding page: EPSS threshold cache write failed", exc_info=True)
    return value


def _can_check_tracker(user, project_id):
    """K36 (a): "Check now" is for administrators, the security team and the Project's owners."""
    if getattr(user, 'role', '') in ('admin', 'sec_admin'):
        return True
    if not project_id:
        return False
    from services.action_capability_service import ActionCapabilityService
    return ActionCapabilityService.get_project_access(user, project_id) == 'owner'


#: INTG-09 part C: what "Check now" says, by `tracker_poll_service.ReadNow.outcome`.
def _read_now_message(link, result):
    tracker = link.tracker_label if link is not None else ''
    if result.outcome == 'read':
        state = gettext('closed') if result.state == 'closed' else gettext('open')
        return gettext('Read %(tracker)s issue #%(num)s just now: %(state)s.', tracker=tracker,
                       num=link.display_issue_number, state=state), 'success'
    if result.outcome == 'too_soon':
        return gettext('This issue was read less than a minute ago; the band shows that answer.'), 'info'
    if result.outcome == 'budget':
        return gettext("The hourly budget of %(cap)s requests of this issue's connection is spent; nothing was read. "
                       "Polling reads it in the next hour.", cap=result.cap), 'warning'
    if result.outcome == 'paused':
        until = format_ldate(_ist(result.paused_until), 'Hm') if result.paused_until else ''
        return gettext("%(tracker)s asked to wait until %(when)s (rate limit); nothing was read.", tracker=tracker,
                       when=until), 'warning'
    if result.outcome == 'unconfigured':
        return gettext('No usable %(tracker)s connection reads this issue; nothing was read.',
                       tracker=tracker), 'warning'
    if result.outcome == 'failed':
        return gettext('%(tracker)s did not answer; the band under the issue button says why.',
                       tracker=tracker), 'warning'
    return gettext('This finding has no linked issue to read.'), 'warning'


def _ist(moment):
    from services.schedule import ZONE
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(ZONE)


@projects_bp.route('/finding/<int:finding_id>/issue/read', methods=['POST'])
@login_required
@require_product_access('viewer', resource='finding')
def read_finding_issue(finding_id):
    """"Check now" (INTG-09 part C, D14, K36 a): one read of this finding's linked issue from its tracker, counted
    against the connection's hourly budget, at most once a minute per link across every pod. The finding never
    changes (K8 a); the band shows what the tracker said. Audited as `issue_link_read` when a request was sent."""
    from utils.auth import resolve_finding_project_id
    from services.tracker_poll_service import read_link_now
    if not _can_check_tracker(current_user, resolve_finding_project_id(finding_id)):
        abort(403)
    link = db.session.query(IssueLink).filter_by(finding_id=finding_id).first()
    if link is None:
        # INTG-12 part D: a member of an SCA group reads its group's issue.
        from services.issue_group_reader_service import link_of_member
        link = link_of_member(db.session, finding_id)
    result = read_link_now(link)
    if result.outcome in ('read', 'failed'):
        log_action('issue_link_read', target_type='finding', target_id=finding_id,
                   detail=(f'{link.tracker_label} #{link.display_issue_number}: '
                           + (f'{result.state}' if result.outcome == 'read' else f'not read ({result.error_class})')
                           + f', {result.requests} request(s)'), commit=False)
        db.session.commit()
    message, category = _read_now_message(link, result)
    flash(message, category)
    return redirect(url_for('projects.finding_details', finding_id=finding_id) + '#issue-link-health')


#: The settings the finding page reads one at a time (tracker credentials, the AI review switch, the EPSS threshold, the
#: project policy, the licence/hint switches the base template asks for). One `get_many` fills the request memo, so the
#: page asks the table once instead of once per key; a key the page does not end up reading costs nothing.
#: DASHBOARD_URL is not here: its one reader is `get_dashboard_url()` (SET-05), which keeps it in the app cache (FDI-07).
FINDING_PAGE_SETTING_KEYS = (
    'GITLAB_URL', 'GITLAB_API_TOKEN', 'GITHUB_API_TOKEN', 'JIRA_URL', 'JIRA_API_TOKEN', 'AZURE_DEVOPS_TOKEN',
    'AI_REVIEW_ENABLED', 'EPSS_THRESHOLD', 'EXCLUDED_TYPES', 'INCLUDED_PROJECTS', 'INTEL_LICENCE',
    'HINTS_DEFAULT_FREQUENCY', 'HINTS_ENABLED',
)


@projects_bp.route('/finding/<int:finding_id>')
@login_required
@require_product_access('viewer', resource='finding')
@reads_connections_once
def finding_details(finding_id):
    from services.settings_service import SettingsService
    SettingsService().get_many(FINDING_PAGE_SETTING_KEYS)
    dojo_service = current_app.config.get('FINDINGS_SERVICE') or current_app.config['DOJO_SERVICE']
    from utils.helpers import format_dd_text
    
    f = dojo_service.get_finding_by_id(finding_id)
    if not f:
        abort(404)
        
    from models.native import NativeFinding
    native_finding = db.session.get(NativeFinding, finding_id)
    f['tags'] = native_finding.tags if native_finding and native_finding.tags else []
    from services.derived_finding_service import LIVE_KINDS, DERIVED_KIND_INVENTORY
    can_withdraw_derived = (getattr(current_user, 'role', None) == 'admin'
                            and native_finding is not None and native_finding.derived_kind in LIVE_KINDS)
    derived_inventory_match = native_finding is not None and native_finding.derived_kind == DERIVED_KIND_INVENTORY
        
    # An NVD text's unfilled `[FIXED_VERSION]` placeholder is filled from this finding's own fix, or its sentence is
    # dropped (display only; the stored description is untouched). The scan report does the same.
    from utils.helpers import fill_fixed_version_placeholder
    f['description'] = format_dd_text(fill_fixed_version_placeholder(f.get('description', ''), f.get('mitigation', '')))
    f['refs'] = format_dd_text(f.get('refs', ''))
    f['steps_to_reproduce'] = format_dd_text(f.get('steps_to_reproduce', ''))
    # Capture the fix version BEFORE format_dd_text turns it into markdown HTML
    # -- 56% of mitigations are a bare version string, which belongs beside the
    # installed version in Technical Context rather than alone in its own card.
    from utils.helpers import parse_fix_version, extract_fix_versions
    _raw_mitigation = f.get('mitigation', '')
    # Pure-version mitigations replace the card entirely; a fix SENTENCE keeps
    # its card (it can carry qualifications the versions lose) but still lends
    # its versions to the inline comparison.
    fix_version = parse_fix_version(_raw_mitigation)
    fix_version_inline = fix_version or extract_fix_versions(_raw_mitigation)
    f['mitigation'] = format_dd_text(f.get('mitigation', ''))

    classification = dojo_service.get_finding_classification(finding_id)
    notes = dojo_service.get_finding_notes(finding_id)
    # Priority Score computation
    from services.priority_service import PriorityService
    from models.native import NativeProject
    priority_service = PriorityService(db.session)
    
    # Resolve EPSS/KEV threat intel via single source of truth (threat_intel_service.resolve_intel)
    # The live NativeVulnIntel row is authoritative; the finding's own columns are only used
    # as fallback when no live intel row exists for the CVE, labeled as import-time snapshot.
    from services.threat_intel_service import resolve_intel, SOURCE_NONE
    resolved_intel = resolve_intel(f, session=db.session)
    f['epss_score'] = resolved_intel.epss if resolved_intel.epss_source != SOURCE_NONE else None
    f['kev_listed'] = resolved_intel.kev

    # FREV-01 part 4 (K2): the official score of the CVE, one query for a finding with a CVE. Higher than the scanner's
    # severity -> the warning on the page, and the priority breakdown takes it, as the stored score does.
    from services.effective_severity import authority_for_finding, divergence_text
    cve_authority = authority_for_finding(db.session, f)
    score_divergence = divergence_text(f, cve_authority)

    prod_id = f.get('product_id')
    f['priority'] = None
    f['risk_level'] = None
    priority_breakdown = []

    scoring_engine = None
    if prod_id:
        engine = priority_service.get_engine_for_product(prod_id)
        scoring_engine = engine
        product = db.session.get(NativeProject, prod_id)
        if engine:
            f['priority'], priority_breakdown = priority_service.compute_priority_breakdown(
                f, product, engine, authority=cve_authority)
            from services.priority_service import forces_urgent
            f['risk_level'] = priority_service.compute_risk_level(
                f['priority'], engine, kev_listed=resolved_intel.kev or forces_urgent(native_finding))

    # The "Understanding Priority & Risk Score" guide states the thresholds and
    # the internet-exposure weight as facts. They are per-engine configurable,
    # so they are read from the engine that actually scored THIS finding rather
    # than hardcoded in the template.
    from services.priority_service import effective_scoring_policy
    scoring_policy = effective_scoring_policy(scoring_engine)

    # Resolve the GitLab project path for issue creation. None for a project whose repository is not on the
    # configured GitLab host (INTG-01, H8): the form's target field starts empty, not with "None".
    gitlab_project_path = dojo_service.resolve_gitlab_path(f.get('product_name', '')) or ''

    
    # Check for linked issue. A fresh `creating` row is shown as "Creating issue…" (INTG-02, part A); a stale one
    # (a creation that crashed) is not shown at all, so the page offers "Create issue" and the form settles the
    # claim -- finds the issue by its marker, or releases the claim and creates -- the moment the person clicks.
    from services.issue_creation_service import claim_is_stale
    issue_link = db.session.query(IssueLink).filter_by(finding_id=finding_id).first()
    if claim_is_stale(issue_link):
        issue_link = None
    # INTG-12 part D: a finding in an SCA group has the group's issue (K55 a: none of its own); the card says so, with
    # what the tracker last said about that issue. A finding with an issue of its own is no member.
    issue_group = None
    if issue_link is None:
        from services.issue_group_reader_service import group_card
        issue_group = group_card(db.session, finding_id)
    # INTG-05 part E: what the linked issue's tracker can do (plan §3.6), for the issue card's notes; asked of the
    # adapter class, so no token or setting is read.
    from services.issue_tracker.registry import capabilities_of
    issue_capabilities = capabilities_of(issue_link.tracker_type) if issue_link is not None else frozenset()
    # INTG-09 part C: "Check now" under the band (K36 a: admin, sec_admin, the Project's owners) and, only while the
    # tracker does not answer, when its connection's poll is paused (one primary-key read; no query otherwise).
    can_check_tracker = (issue_link is not None and issue_link.is_linked and 'read_back' in issue_capabilities
                         and _can_check_tracker(current_user, prod_id))
    group_can_check_tracker = (issue_group is not None and issue_group.link is not None
                               and issue_group.link.is_linked
                               and 'read_back' in capabilities_of(issue_group.link.tracker_type)
                               and _can_check_tracker(current_user, prod_id))
    tracker_paused_until = None
    if issue_link is not None and issue_link.tracker_health == 'stale' and issue_link.connection_id is not None:
        from models.native import NativeIntegrationConnection
        _connection = db.session.get(NativeIntegrationConnection, issue_link.connection_id)
        _paused = getattr(_connection, 'poll_paused_until', None)
        if _paused is not None and _paused > datetime.now(timezone.utc).replace(tzinfo=None):
            tracker_paused_until = _paused

    # Get AI reviews for this finding (all of them, latest first)
    from models.dashboard import AIReview
    from services.ai_review_service import RA_PRECHECK_FLOW
    ai_reviews = (db.session.query(AIReview)
                  .filter(AIReview.finding_id == finding_id,
                          AIReview.status_type != RA_PRECHECK_FLOW)
                  .order_by(AIReview.created_at.desc()).all())
    
    from services.ai_review_service import should_trigger_ai_review, describe_ai_assessment
    ai_review_enabled = should_trigger_ai_review(finding_id)
    # PROD-05-E: the licence's AI review limit is used up and a review of this finding would otherwise be allowed: the
    # panel says so and offers no Retry that the limit would refuse. The cheap cached look (False without
    # SECOPS_LICENCE_REQUIRED before anything is read); the per-finding scope is asked only once it says reached.
    from services import licence_usage_service
    from services.ai_review_service import finding_ai_scope_allows, own_provider_usable
    # PROD-05-E-F1: the same look also carries the day a monthly count starts again, for the notice's second line.
    ai_cap = licence_usage_service.ai_review_cap()
    # The limit stops only the included AI service (INT-06 K3 a): with one of the customer's own providers usable a
    # review of this finding still goes through, so there is no notice and the Retry stays.
    ai_limit_reached = bool(ai_cap and ai_cap.reached and finding_ai_scope_allows(finding_id)
                            and not own_provider_usable())
    ai_limit_resets_on = ai_cap.resets_on if ai_limit_reached else None
    from services.ai_review_state import state as get_ai_review_state
    ai_state = get_ai_review_state()
    ai_scope_allowed = (
        finding_ai_scope_allows(finding_id)
        if ai_state.kind == 'ready' and not ai_reviews and classification != 'license'
        else True
    )

    # The verdict vocabulary is flow-dependent -- see describe_ai_assessment.
    # Reading ai_reviews[0].verdict straight into a label inverted the sidebar
    # badge on every false_p / risk_accepted review.
    ai_assessment = None
    if ai_reviews:
        latest = ai_reviews[0]
        ai_assessment = describe_ai_assessment(latest.status_type, latest.verdict, latest.reverted)

    # The newest row is often a failed retry sitting on top of a review that
    # actually completed -- the sweep keeps re-dispatching until it succeeds.
    # Keep the most recent COMPLETED review so the failure banner can say which
    # of the two it is talking about.
    completed_review = next(
        (r for r in ai_reviews if r.verdict in (
            'confirmed', 'flagged', 'needs_review', 'agree', 'disagree',
        )),
        None,
    )
    if completed_review is not None and ai_assessment is None:
        ai_assessment = describe_ai_assessment(
            completed_review.status_type, completed_review.verdict, completed_review.reverted)

    # `ai_fp_candidate` gates the "apply AI false positive" button, and FDI-06's
    # conflict notice reads the same fact. Both come from the one predicate so
    # the button and the notice can never disagree about what the AI said.
    from services.signal_conflict_service import ai_recommends_false_positive
    ai_fp_candidate = ai_recommends_false_positive(completed_review)
    # ADV-11: the evidence the AI compared, as the card shows it, with one link to our own CVE page.
    ai_advisory_card = None
    if completed_review and completed_review.evidence_json:
        try:
            persisted_evidence = json.loads(completed_review.evidence_json)
            from services.advisory_evidence_service import describe_for_card
            ai_advisory_card = describe_for_card(
                (persisted_evidence or {}).get('advisory') if isinstance(persisted_evidence, dict) else None,
                native_finding.component_version if native_finding else None)
        except (TypeError, json.JSONDecodeError):
            logger.warning(
                "Finding #%s has invalid persisted AI evidence JSON", finding_id,
            )
    # A decision the AI could not validate leaves the human's call in force —
    # the finding stays closed as False Positive / Risk Accepted. That is the
    # safety behaviour working, but with the outcome only in the notes there
    # was nothing next to the decision itself saying it is still unsettled, so
    # a closed finding looked identically settled either way.
    ai_unvalidated_decision = None
    if (f.get('false_p') or f.get('risk_accepted')) and completed_review is not None \
            and completed_review.verdict == 'needs_review' \
            and completed_review.status_type in ('false_p', 'risk_accepted'):
        from models.native import NativeReviewCase
        open_case = (db.session.query(NativeReviewCase)
                     .filter(NativeReviewCase.finding_id == finding_id,
                             NativeReviewCase.case_type == 'ai_needs_review',
                             NativeReviewCase.status == NativeReviewCase.STATUS_OPEN)
                     .order_by(NativeReviewCase.id.desc())
                     .first())
        ai_unvalidated_decision = {
            'action': 'False Positive' if completed_review.status_type == 'false_p'
                      else 'Risk Acceptance',
            'reasoning': completed_review.reasoning,
            'case_id': open_case.id if open_case else None,
        }

    can_apply_ai_fp = False
    if ai_fp_candidate and f.get('active') and not f.get('false_p'):
        if current_user.role in ('admin', 'sec_admin'):
            can_apply_ai_fp = True
        elif prod_id:
            from services.access_service import get_project_access_level, _rank
            access_level = get_project_access_level(current_user, prod_id)
            can_apply_ai_fp = _rank(access_level) >= _rank('developer')

    # assessed_by_email is all that is stored; resolve it to a display name so
    # the timeline shows a person rather than an address.
    # LOGIN-07-F1: matched ignoring case, keyed by the stored address the template looks up; if two users ever
    # differ only by the case of their e-mail, the lowest id (the row the sign-in picks) names the assessor.
    assessor_names = {}
    assessor_emails = {r.assessed_by_email for r in ai_reviews if r.assessed_by_email}
    if assessor_emails:
        from models import User
        from sqlalchemy import func
        from services.user_identity import normalize_email
        names_by_email = {}
        for u in (db.session.query(User)
                  .filter(func.lower(User.email).in_({normalize_email(e) for e in assessor_emails}))
                  .order_by(User.id).all()):
            names_by_email.setdefault(normalize_email(u.email), u.name)
        for e in assessor_emails:
            if names_by_email.get(normalize_email(e)):
                assessor_names[e] = names_by_email[normalize_email(e)]

    # Retry button visibility mirrors retry_ai_review()'s own access gate
    # (require_product_access('maintainer', resource='finding')) so the
    # button never appears for someone who'd just get redirected with an
    # "Access denied" flash on click.
    can_retry_ai_review = False
    if ai_reviews and ai_reviews[0].verdict in ('failed', 'needs_review') and not ai_limit_reached:
        if current_user.role in ('admin', 'sec_admin'):
            can_retry_ai_review = True
        elif prod_id:
            from services.access_service import get_project_access_level
            can_retry_ai_review = get_project_access_level(current_user, prod_id) in ('maintainer', 'owner')

    from models.native import NativeRiskAcceptanceFinding, NativeRiskAcceptance
    ra_mapping = db.session.query(NativeRiskAcceptanceFinding).join(
        NativeRiskAcceptance, NativeRiskAcceptanceFinding.risk_acceptance_id == NativeRiskAcceptance.id
    ).filter(
        NativeRiskAcceptanceFinding.finding_id == finding_id,
        NativeRiskAcceptance.status != 'rejected',
    ).order_by(NativeRiskAcceptance.created_at.desc()).first()
    linked_ra_id = ra_mapping.risk_acceptance_id if ra_mapping else None

    pending_ra = None
    pending_ra_precheck = None
    if linked_ra_id:
        _ra_obj = db.session.get(NativeRiskAcceptance, linked_ra_id)
        if _ra_obj and _ra_obj.status == 'pending':
            pending_ra = _ra_obj
            from services.risk_approval_service import latest_pending_revision
            _pending_revision = latest_pending_revision(db.session, _ra_obj.id)
            if _pending_revision is not None:
                pending_ra_precheck = (
                    db.session.query(AIReview)
                    .filter(
                        AIReview.finding_id == finding_id,
                        AIReview.status_type == RA_PRECHECK_FLOW,
                        AIReview.decision_ref == f'ra_precheck:{_pending_revision.id}',
                    )
                    .order_by(AIReview.created_at.desc(), AIReview.id.desc())
                    .first()
                )
                if pending_ra_precheck is not None:
                    pending_ra_precheck.display_assessment = describe_ai_assessment(
                        pending_ra_precheck.status_type,
                        pending_ra_precheck.verdict,
                        pending_ra_precheck.reverted,
                    )

    # The page never said why a closed finding was closed, and the reasons —
    # the dismissal's justification, the acceptance's terms, the AI's reading —
    # were a tooltip, a modal and a timeline entry below References. They are
    # gathered here for one "Decision" card at the top.
    from services.finding_state_service import describe_finding_state
    finding_state = describe_finding_state(f)
    fp_decisions = (dojo_service.false_positive_decisions([finding_id]).get(finding_id, [])
                    if f.get('false_p') else [])
    # ADV-25: the decision in force is the kernel header rule's when its author is the rule's system user (no query:
    # read from the decision already loaded).
    from services.kernel_header_fp_service import SYSTEM_ACTOR_EMAIL as _KERNEL_HEADER_EMAIL
    fp_by_kernel_header_rule = bool(fp_decisions) and fp_decisions[0].get('decided_by') == _KERNEL_HEADER_EMAIL
    # ADV-29: the same for the cross-ecosystem advisory rule.
    from services.cross_ecosystem_fp_service import SYSTEM_ACTOR_EMAIL as _CROSS_ECOSYSTEM_EMAIL
    fp_by_cross_ecosystem_rule = bool(fp_decisions) and fp_decisions[0].get('decided_by') == _CROSS_ECOSYSTEM_EMAIL
    accepted_ra = None
    if f.get('risk_accepted') and linked_ra_id:
        _ra = db.session.get(NativeRiskAcceptance, linked_ra_id)
        if _ra is not None and _ra.status == 'approved':
            accepted_ra = _ra
    completed_assessment = (
        describe_ai_assessment(completed_review.status_type, completed_review.verdict,
                               completed_review.reverted)
        if completed_review is not None else None
    )

    # Detect which issue trackers have credentials configured
    from services.settings_service import SettingsService
    _ss = SettingsService()
    enabled_trackers = []
    if _ss.get('GITLAB_API_TOKEN'):
        enabled_trackers.append({'type': 'gitlab', 'label': 'GitLab', 'icon': 'gitlab'})
    if _ss.get('GITHUB_API_TOKEN'):
        enabled_trackers.append({'type': 'github', 'label': 'GitHub Issues', 'icon': 'github'})
    if _ss.get('JIRA_URL') and _ss.get('JIRA_API_TOKEN'):
        enabled_trackers.append({'type': 'jira', 'label': 'Jira', 'icon': 'circle-dot'})
    if _ss.get('AZURE_DEVOPS_TOKEN'):
        enabled_trackers.append({'type': 'azure_devops', 'label': 'Azure DevOps', 'icon': 'cloud'})

    # INTG-05 part A (K16 a): the issue form offers the project's bound target and nothing else; a project without a
    # binding keeps the bridge's legacy targets (the project mapping, the environments' repository addresses) of the
    # trackers configured above. Nobody types a target.
    from services.issue_target_service import form_targets
    issue_target_form = form_targets(current_user, prod_id, [t['type'] for t in enabled_trackers])
    _tracker_labels = {t['type']: t['label'] for t in enabled_trackers}
    issue_target_choices = [
        {'tracker_type': t['type'], 'label': t['label'],
         'refs': [x.ref for x in issue_target_form['legacy'] if x.tracker_type == t['type']]}
        for t in enabled_trackers if any(x.tracker_type == t['type'] for x in issue_target_form['legacy'])]
    issue_target_form['labels'] = _tracker_labels
    # The Create issue button shows wherever an issue could be opened or a target bound.
    show_issue_form = bool(enabled_trackers) or issue_target_form['target'] is not None or (
        issue_target_form['binding'] is not None) or (
        issue_target_form['may_bind'] and bool(_bindable_connections_exist()))
    if issue_group is not None:
        show_issue_form = False        # K55 a: the group's issue tracks this finding

    observations = dojo_service.get_finding_observations(finding_id)
    # RUNSCAN-02: the Run scan badge on the observations, and on the header when the latest one came from a Run scan.
    from services.run_scan_display import attach_run_scan_observations
    attach_run_scan_observations(db.session, observations)
    latest_run_scan = observations[0] if observations and observations[0]['is_run_scan'] else None

    from services.scan_stream_service import never_closing_stream_observation, stream_staleness_for_finding
    stream_staleness = (stream_staleness_for_finding(db.session, native_finding)
                        if native_finding is not None else None)
    # DAST-17: a never-closing scanner's finding says whether the stream's latest import reported it again.
    stream_last_scan = (never_closing_stream_observation(db.session, native_finding)
                        if native_finding is not None else None)

    advisory_verdict = native_finding.advisory_verdict if native_finding else None
    # ADV-17: a finding with only a GitHub advisory id is judged too (by that id).
    if (not advisory_verdict and native_finding and (native_finding.cve or native_finding.advisory_id)
            and native_finding.component_name):
        from services.advisory_verdict_service import evaluate_single_finding
        advisory_verdict = evaluate_single_finding(native_finding, db.session)

    # ADV-09: a stored mismatch the daily sweep has not re-evaluated yet has no
    # named-package status; show the live one, keeping the stored verdict and decision.
    if (advisory_verdict is not None and not isinstance(advisory_verdict, dict)
            and advisory_verdict.verdict == 'mismatch' and advisory_verdict.named_package_status is None):
        from services.advisory_verdict_service import evaluate_single_finding
        live = evaluate_single_finding(native_finding, db.session)
        stored = advisory_verdict
        advisory_verdict = {column: getattr(stored, column) for column in (
            'finding_id', 'ecosystem', 'package_name', 'cve', 'verdict', 'advisory_ids', 'advisory_packages',
            'advisory_data_as_of', 'human_action', 'human_action_by_id', 'human_action_at', 'human_action_notes',
            'content_result', 'content_evidence', 'auto_action', 'auto_action_at')}
        advisory_verdict['relocated_to_finding_ids'] = live['relocated_to_finding_ids']
        advisory_verdict['named_package_status'] = live['named_package_status']

    # ADV-13 follow-up: when the content check found no advisory code here but the advisory's own package sits in
    # this scan, vulnerable and with no finding of this CVE, say where the risk is. Only the stored row has a
    # content result; the card reads `untracked_risk` from whichever form it gets.
    verdict_row = native_finding.advisory_verdict if native_finding else None
    # ADV-22: "Machine verified" on the card means what the automatic FP gate would accept today -- the stored
    # stamp and today's stored verdict row -- not the stamp alone. A live evaluation above is not a stored row.
    from services.ai_review_service import machine_verified_now
    ai_machine_verified = machine_verified_now(
        completed_review,
        verdict_row.verdict if verdict_row is not None else None,
        verdict_row.content_result if verdict_row is not None else None)
    if advisory_verdict is not None and verdict_row is not None and verdict_row.content_result == 'absent':
        from services.advisory_content_service import untracked_advisory_risk
        untracked = untracked_advisory_risk(db.session, native_finding, verdict_row)
        if isinstance(advisory_verdict, dict):
            advisory_verdict['untracked_risk'] = untracked
        else:
            advisory_verdict.untracked_risk = untracked   # display only, not a column

    # FEED-ENRICH-01-F1: the names the advisory enrichment added when it kept the verdict off `mismatch`. Stored in the
    # row's `named_package_status` (or in the live result); the card reads `enrichment_note` from whichever form it gets.
    if advisory_verdict is not None:
        from services.advisory_verdict_service import enrichment_note
        if isinstance(advisory_verdict, dict):
            advisory_verdict['enrichment_note'] = enrichment_note(advisory_verdict)
        else:
            advisory_verdict.enrichment_note = enrichment_note(advisory_verdict)   # display only, not a column

    # ADV-28: the file the finding scanned, when it is another artifact than the scanner named, and whether that file
    # is the advisory's own package in range (then the content check leaves the finding to a person).
    if (advisory_verdict is not None and verdict_row is not None and native_finding is not None
            and verdict_row.verdict in ('mismatch', 'undecided')):
        from services.advisory_content_service import file_is_advisory_package
        from services.artifact_identity import differing_identity
        identity = differing_identity(native_finding)
        if identity is not None:
            identity = dict(identity, advisory_package=file_is_advisory_package(native_finding, verdict_row, identity))
            if isinstance(advisory_verdict, dict):
                advisory_verdict['artifact_identity'] = identity
            else:
                advisory_verdict.artifact_identity = identity   # display only, not a column

    # FEED-ENRICH-01 part 7: the scanned file's whole name is one of the advisory's packages (the enrichment's
    # `artifact_file_name` rows): the content check leaves the finding to a person, and the card says why. Judged live
    # from the same reader the blocker uses, so it also covers a row stored before the rows arrived.
    if (advisory_verdict is not None and verdict_row is not None and native_finding is not None
            and verdict_row.verdict in ('mismatch', 'undecided')):
        from services.advisory_content_service import file_named_advisory_package
        file_name_hit = file_named_advisory_package(db.session, native_finding, verdict_row)
        if isinstance(advisory_verdict, dict):
            advisory_verdict['file_name_hit'] = file_name_hit
        else:
            advisory_verdict.file_name_hit = file_name_hit   # display only, not a column

    # ADV-27: where the ADV-09 box says the finding is the CVE's only record in its test, say which findings of the
    # project do track the risk (the rule ADV-13 closes on is project-wide). Only the stored row has the advisory's
    # packages; the box reads `tracked_by` from whichever form it gets.
    if advisory_verdict is not None and verdict_row is not None and verdict_row.verdict == 'mismatch':
        named_status = (advisory_verdict.get('named_package_status') if isinstance(advisory_verdict, dict)
                        else advisory_verdict.named_package_status) or {}
        if named_status.get('state') in ('affected_untracked', 'unknown'):
            from services.advisory_content_service import tracking_findings
            tracked_by = tracking_findings(db.session, native_finding, verdict_row)
            if isinstance(advisory_verdict, dict):
                advisory_verdict['tracked_by'] = tracked_by
            else:
                advisory_verdict.tracked_by = tracked_by   # display only, not a column

    # CPE-02 part 8: the CPE check's card (behind CPE_CHECK_ENABLED), its same-jar set and the decisions its buttons
    # need. Only a Dependency-Check finding whose name verdict is `no_local_advisory` pays for it.
    cpe_check = None
    if (verdict_row is not None and verdict_row.verdict == 'no_local_advisory' and native_finding is not None
            and 'dependency-check' in (native_finding.tags if isinstance(native_finding.tags, list) else [])):
        from services.cpe_check_service import card_view
        cpe_check = card_view(db.session, native_finding, verdict_row)
        if cpe_check is not None:
            from services.action_capability_service import ActionCapabilityService as _Caps
            cpe_check['can_feedback'] = _Caps.can_finding_cpe_feedback(db.session, current_user, native_finding,
                                                                       project_id=prod_id)
            cpe_check['can_agree_fp'] = _Caps.can_finding_agree_cpe_fp(db.session, current_user, native_finding,
                                                                       project_id=prod_id)
            cpe_check['feedback_url'] = url_for('projects.cpe_check_feedback', finding_id=finding_id)
            # CPE-02-F4: only an administrator is told where the missing product map is filled.
            cpe_check['history_admin'] = current_user.role in ('admin', 'sec_admin')
            if cpe_check['same_result']['args']:
                cpe_check['same_result']['url'] = url_for('dashboard.all_findings',
                                                          **cpe_check['same_result']['args'])

    # ADV-19 K2: a `no_local_advisory` verdict whose CVE's advisories name other ecosystems only is a mismatch
    # candidate a person confirms. Read from the stored row (judged live for a row from before ADV-19), shown
    # whatever CPE_CHECK_ENABLED says: it needs no NVD data. A live-only verdict (no stored row) shows the candidate
    # without the answer form: the answer is recorded on the row, and there is none yet.
    cross_ecosystem = None
    if advisory_verdict is not None and native_finding is not None:
        from services.advisory_verdict_service import cross_ecosystem_candidate, cross_ecosystem_candidate_for
        if verdict_row is not None:
            xe_status, xe_relocated = cross_ecosystem_candidate_for(db.session, native_finding, verdict_row)
        else:
            xe_status = cross_ecosystem_candidate(advisory_verdict)
            xe_relocated = advisory_verdict.get('relocated_to_finding_ids') or [] if xe_status else []
        if xe_status is not None:
            from services.action_capability_service import ActionCapabilityService as _Caps
            from services.findings_service import FindingsService as _FS
            relocated = []
            if xe_relocated:
                relocated = db.session.query(NativeFinding).filter(
                    NativeFinding.id.in_(xe_relocated), _FS._robust_active_filter()).order_by(NativeFinding.id).all()
            can_feedback = (_Caps.can_finding_cross_ecosystem_feedback(db.session, current_user, native_finding,
                                                                       project_id=prod_id)
                            if verdict_row is not None else None)
            can_agree_fp = (_Caps.can_finding_agree_cross_ecosystem_fp(db.session, current_user, native_finding,
                                                                       project_id=prod_id)
                            if can_feedback else None)
            from services.cross_ecosystem_fp_service import rule_enabled as _xe_rule_enabled
            from services.cross_ecosystem_fp_service import scope_note as _xe_scope_note
            cross_ecosystem = {
                'status': xe_status,
                # ADV-29: the card's closing sentence follows the rule's switch (a read of one setting).
                'rule_enabled': _xe_rule_enabled(),
                # ... and says what the rule does only for a candidate the static scope (scanner, npm named, a
                # repackaged artifact, Critical) does not keep with a person: no query, the finding and status are loaded.
                'rule_scope_note': _xe_scope_note(native_finding, xe_status),
                'relocated_findings': relocated,
                'human_action': verdict_row.human_action if verdict_row is not None else None,
                'human_action_at': verdict_row.human_action_at if verdict_row is not None else None,
                'can_feedback': bool(can_feedback),
                'can_agree_fp': bool(can_agree_fp),
                'agree_fp_reason': (can_agree_fp.reason if can_agree_fp is not None and not can_agree_fp
                                    and can_agree_fp.reason_code == 'risk_would_be_untracked' else None),
                'url': url_for('projects.cross_ecosystem_feedback', finding_id=finding_id),
            }

    # FP-DECISION-CARD-01: one decision card instead of the three "mark false positive" forms (identity, CPE, AI).
    # Built from what is loaded above; the route asks the same two capability decisions. A failure costs the card
    # (and the page falls back to the three cards' own forms), never the page.
    fp_decision = None
    if native_finding is not None:
        try:
            from services import fp_decision_service
            fp_decision = fp_decision_service.build_card(
                db.session, native_finding, user=current_user, verdict_row=verdict_row,
                completed_review=completed_review,
                xe_status=cross_ecosystem['status'] if cross_ecosystem is not None else None,
                cpe_card=cpe_check, resolved_intel=resolved_intel, project_id=prod_id)
            if fp_decision is not None:
                fp_decision['url'] = url_for('projects.finding_decision', finding_id=finding_id)
                fp_decision['cross_ecosystem_url'] = url_for('projects.cross_ecosystem_feedback',
                                                             finding_id=finding_id)
                fp_decision['triage_url'] = url_for('projects.triage_advisory_verdict', finding_id=finding_id)
                fp_decision['cpe_url'] = url_for('projects.cpe_check_feedback', finding_id=finding_id)
                fp_decision['assess_url'] = url_for('projects.assess_ai_review', finding_id=finding_id)
        except Exception as exc:
            db.session.rollback()
            fp_decision = None
            log_internal_error('FP_DECISION_CARD', exc)

    relocated_findings = []
    if advisory_verdict:
        relocated_ids = advisory_verdict.relocated_to_finding_ids if hasattr(advisory_verdict, 'relocated_to_finding_ids') else advisory_verdict.get('relocated_to_finding_ids')
        if relocated_ids:
            # ADV-09: only an open finding carrying this CVE is relocated risk. A
            # stored list can predate that rule, or the sibling's own triage.
            from sqlalchemy import func
            from services.advisory_verdict_service import same_advisory_predicate
            from services.findings_service import FindingsService
            # ADV-17: a finding judged by its advisory id has a blank `cve`; its "same CVE" is the same advisory.
            same_vulnerability = same_advisory_predicate(native_finding)
            if same_vulnerability is None:
                same_vulnerability = func.upper(func.trim(NativeFinding.cve)) == (native_finding.cve or '').strip().upper()
            relocated_findings = db.session.query(NativeFinding).filter(
                NativeFinding.id.in_(relocated_ids),
                same_vulnerability,
                FindingsService._robust_active_filter(),
            ).order_by(NativeFinding.id).all()

    # FDI-06: name the signals that contradict each other instead of leaving the
    # reader to spot it. Display only — the automatic FP gate already refuses on
    # KEV/urgent/Critical (threat_intel_service.auto_action_blocker). The helper
    # is pure and every input is already loaded, so this adds no SELECT.
    from services.signal_conflict_service import detect_signal_conflicts
    fp_decided_at = fp_decisions[0].get('decided_at') if (f.get('false_p') and fp_decisions) else None
    signal_conflicts = detect_signal_conflicts(
        classification=classification,
        finding=f,
        advisory_verdict=advisory_verdict,
        resolved_intel=resolved_intel,
        completed_review=completed_review,
        fp_decided_at=fp_decided_at,
    )

    # FDI-09: the Threat block as an assessment. Pure, from values already
    # loaded above; the EPSS cut-off and the feed timestamp come from the cache
    # so the page does not grow a SELECT for them.
    from services.threat_assessment_service import assess_threat
    from services.taxonomy_service import TaxonomyService
    from services.vuln_intel_service import feed_refreshed_at, intel_data_loaded
    threat_assessment = assess_threat(
        classification=classification,
        finding=f,
        resolved_intel=resolved_intel,
        priority_breakdown=priority_breakdown,
        priority=f.get('priority'),
        risk_level=f.get('risk_level'),
        fix_version_inline=fix_version_inline,
        epss_threshold=_cached_epss_threshold(),
        resolve_taxonomy=TaxonomyService.resolve,
        intel_data_loaded=lambda: intel_data_loaded(db.session),
    )
    intel_feed_refreshed_at = feed_refreshed_at()

    # FDI-11: the board's one approved extra query, cached per viewer.
    portfolio = None
    # ADV-12: the CVE this finding is about (the scanner's, else the one resolved from its GHSA id) and, for a
    # finding with an advisory id, where that CVE came from. One SELECT, only when there is an advisory id.
    from services import advisory_identity as _advisory_identity
    finding_cve = _advisory_identity.effective_cve(f)
    advisory_identity = _advisory_identity.describe(db.session, native_finding) if native_finding else None
    # MAL-01: a malicious package finding names its OSV record (MAL-…); the page links it to the in-app advisory page
    # through `cve_link`, which draws plain text for an id `normalize_page_id` does not accept yet. No extra query.
    malicious_record = (native_finding.advisory_id if native_finding is not None and native_finding.derived_kind in
                        ('malicious_package', 'malicious_package_withdrawn') else None)
    # SBOM-01 phase 3: the Inventory Watch card (where an Inventory Watch finding came from, which scanner runs did not
    # confirm it, or which Inventory Watch finding a scanner finding verified). An ordinary finding reads nothing; a
    # failure costs the card, never the page.
    inventory_watch = None
    if native_finding is not None:
        try:
            from services import inventory_match_view_service
            inventory_watch = inventory_match_view_service.finding_card(db.session, native_finding, notes)
        except Exception as exc:
            db.session.rollback()
            log_internal_error('INVENTORY_WATCH_CARD', exc)
    from services.derived_finding_view_service import finding_card as derived_finding_card
    derived_card = derived_finding_card(db.session, native_finding)
    if finding_cve and classification in ('package', 'os', 'dast'):
        from services.portfolio_reach_service import portfolio_reach
        portfolio = portfolio_reach(db.session, current_app.config.get('CACHE'), cve=finding_cve,
                                    current_project_id=prod_id, user=current_user)

    from services.action_capability_service import ActionCapabilityService
    finding_caps = ActionCapabilityService.get_finding_capabilities(
        db.session, current_user, f, project_id=prod_id,
        latest_review=ai_reviews[0] if ai_reviews else None,
        completed_review=completed_review,
    )
    # SAST-05 part 2: an earlier finding on the same code line whose decision the import did not carry, and
    # "not the same finding" for one it did.
    sast_suggestions = []
    sast_relocation = None
    if native_finding is not None and native_finding.sast_identity:
        from services import sast_decision_service
        for row in sast_decision_service.previous_decisions(db.session, native_finding):
            if row['kind'] == 'ra':
                row['prefill'] = sast_decision_service.risk_acceptance_prefill(row)
            sast_suggestions.append(row)
        moved = sast_decision_service.relocation(db.session, native_finding)
        if moved is not None:
            sast_relocation = {
                'observation': moved,
                'rejected': native_finding.sast_relocation_blocked == native_finding.sast_identity,
                'can_reject': (bool(finding_caps['revert_false_positive'])
                               and sast_decision_service.can_reject_relocation(db.session, native_finding)),
            }

    note_caps = {}
    for n in (notes or []):
        note_id = getattr(n, 'id', None) or (n.get('id') if isinstance(n, dict) else None)
        if note_id:
            note_caps[note_id] = {
                'can_edit': ActionCapabilityService.can_note_edit(db.session, current_user, n).allowed,
                'can_delete': ActionCapabilityService.can_note_delete(db.session, current_user, n).allowed,
            }

    # INTG-04 part D: "Open in GitHub/GitLab" next to the file, at the scanned commit; string joining, no request.
    from services import code_link_service
    code_link = code_link_service.code_link(native_finding, classification)

    # INTG-12 part B: the "Automatic issues" card (the rules' decision about this finding). Reads only; a failure here
    # costs the card, never the page.
    issue_rules_card = None
    if native_finding is not None:
        try:
            from services import issue_rule_view_service
            issue_rules_card = issue_rule_view_service.finding_card(db.session, current_user, native_finding, issue_link)
        except Exception as exc:
            db.session.rollback()
            log_internal_error('ISSUE_RULES_CARD', exc)

    # LIC-01 part 2: the organisation's verdict on a licence finding's licence (display only: status, severity and SLA
    # never change). One policy read, and only for a licence finding; None (no badge) when no policy is defined.
    licence_policy = None
    if classification == 'license':
        from services import oss_licence_policy_service as oss_licence
        policy = oss_licence.policy_map(db.session)
        name = oss_licence.licence_name_of(native_finding) if native_finding is not None else ''
        state = oss_licence.verdict_state(name, policy)
        if state:
            entry = policy.get(oss_licence.key_of(name))
            licence_policy = {'verdict': state, 'note': getattr(entry, 'note', None), 'licence': name}

    return render_template('finding.html', finding=f, notes=notes, classification=classification,
                           can_withdraw_derived=can_withdraw_derived, derived_inventory_match=derived_inventory_match,
                           derived_card=derived_card,
                           licence_policy=licence_policy,
                           code_link=code_link,
                           dashboard_url=get_dashboard_url(fallback=''),
                           stream_staleness=stream_staleness,
                           stream_last_scan=stream_last_scan,
                           score_divergence=score_divergence,
                           gitlab_project_path=gitlab_project_path,
                           issue_link=issue_link, issue_capabilities=issue_capabilities,
                           issue_group=issue_group, group_can_check_tracker=group_can_check_tracker,
                           issue_rules_card=issue_rules_card,
                           can_check_tracker=can_check_tracker, tracker_paused_until=tracker_paused_until,
                           ai_reviews=ai_reviews, ai_assessment=ai_assessment,
                           completed_review=completed_review, assessor_names=assessor_names,
                           ai_review_enabled=ai_review_enabled,
                           ai_state=ai_state,
                           ai_scope_allowed=ai_scope_allowed,
                           ai_limit_reached=ai_limit_reached,
                           ai_limit_resets_on=ai_limit_resets_on,
                           can_retry_ai_review=can_retry_ai_review,
                           ai_fp_candidate=ai_fp_candidate,
                           ai_unvalidated_decision=ai_unvalidated_decision,
                           ai_advisory_card=ai_advisory_card,
                           ai_machine_verified=ai_machine_verified,
                           can_apply_ai_fp=can_apply_ai_fp,
                           enabled_trackers=enabled_trackers, linked_ra_id=linked_ra_id,
                           issue_target_form=issue_target_form,
                           issue_target_choices=issue_target_choices,
                           show_issue_form=show_issue_form,
                           pending_ra=pending_ra,
                           pending_ra_precheck=pending_ra_precheck,
                           today=date.today(), priority_breakdown=priority_breakdown,
                           fix_version=fix_version, fix_version_inline=fix_version_inline,
                           scoring_policy=scoring_policy,
                           observations=observations,
                           latest_run_scan=latest_run_scan,
                           advisory_verdict=advisory_verdict, cpe_check=cpe_check, cross_ecosystem=cross_ecosystem,
                           fp_decision=fp_decision,
                           relocated_findings=relocated_findings,
                           finding_state=finding_state, fp_decisions=fp_decisions,
                           fp_by_kernel_header_rule=fp_by_kernel_header_rule,
                           fp_by_cross_ecosystem_rule=fp_by_cross_ecosystem_rule,
                           finding_caps=finding_caps, note_caps=note_caps,
                           accepted_ra=accepted_ra, completed_assessment=completed_assessment,
                           resolved_intel=resolved_intel,
                           signal_conflicts=signal_conflicts,
                           threat_assessment=threat_assessment,
                           intel_feed_refreshed_at=intel_feed_refreshed_at,
                           portfolio=portfolio,
                           finding_cve=finding_cve, advisory_identity=advisory_identity,
                           malicious_record=malicious_record,
                           inventory_watch=inventory_watch,
                           sast_suggestions=sast_suggestions, sast_relocation=sast_relocation)



@projects_bp.route('/finding/<int:finding_id>/ai-review/assess', methods=['POST'])
@login_required
def assess_ai_review(finding_id):
    review_id = request.form.get('review_id', type=int)
    assessment = request.form.get('human_assessment', '').strip().lower()
    # FP-DECISION-CARD-01: the card's "This check is wrong" button posts here with the card's `reason` field.
    note = (request.form.get('assessment_note') or request.form.get('reason') or '').strip()

    if not review_id or assessment not in ('correct', 'incorrect'):
        flash(gettext("Invalid assessment submission."), "danger")
        return redirect(url_for('projects.finding_details', finding_id=finding_id))

    from models.dashboard import AIReview
    from models.native import NativeFinding
    from services.action_capability_service import ActionCapabilityService
    from utils.audit import commit_audited_transaction, human_actor
    from datetime import datetime, timezone

    ai_review = db.session.get(AIReview, review_id)
    if not ai_review or ai_review.finding_id != finding_id:
        flash(gettext("AI Review record not found."), "danger")
        return redirect(url_for('projects.finding_details', finding_id=finding_id))

    finding = db.session.get(NativeFinding, finding_id)
    decision = ActionCapabilityService.can_finding_assess_ai_review(
        db.session, current_user, finding, ai_review=ai_review)
    if not decision:
        flash(gettext("You do not have permission to assess AI reviews."), "danger")
        return redirect(url_for('projects.finding_details', finding_id=finding_id))

    ai_review.human_assessment = assessment
    ai_review.assessed_by_email = current_user.email
    ai_review.assessed_at = datetime.now(timezone.utc)
    if note:
        ai_review.assessment_note = note
    commit_audited_transaction(
        'assess_ai_review', target_type='ai_review', target_id=str(ai_review.id),
        detail=f"Assessed AI review #{ai_review.id} for finding #{finding_id} as '{assessment}'",
        session=db.session, actor=human_actor(current_user))
    from services.locale_service import enum_label
    flash(gettext("AI Review verdict marked as %(verdict)s.",
                  verdict=enum_label(assessment, 'ai_verdict', default=assessment.title())), "success")

    return redirect(url_for('projects.finding_details', finding_id=finding_id))


@projects_bp.route('/finding/<int:finding_id>/ai-review/<int:review_id>/apply-false-positive', methods=['POST'])
@login_required
@require_product_access('developer', resource='finding')
def apply_ai_false_positive(finding_id, review_id):
    """Human-confirm and apply an Auto-Triage FP recommendation."""
    from models.dashboard import AIReview
    from models.native import NativeFinding
    from services.false_positive_service import mark_false_positive
    from services.findings_service import FindingsService

    review = db.session.get(AIReview, review_id)
    finding = db.session.get(NativeFinding, finding_id)
    latest_completed = (
        db.session.query(AIReview)
        .filter(
            AIReview.finding_id == finding_id,
            AIReview.verdict.in_([
                'confirmed', 'flagged', 'needs_review', 'agree', 'disagree',
            ]),
        )
        .order_by(AIReview.created_at.desc(), AIReview.id.desc())
        .first()
    )
    is_fp_candidate = bool(
        review
        and latest_completed
        and latest_completed.id == review.id
        and review.finding_id == finding_id
        and review.status_type == 'AUTO_TRIAGE'
        and review.verdict in ('flagged', 'disagree')
        and (
            review.assessment == 'false_positive'
            or (not review.assessment and review.verdict in ('flagged', 'disagree'))
        )
        and not review.reverted
    )
    if not finding or not is_fp_candidate:
        flash(gettext("This AI review is not an applicable false-positive recommendation."), "danger")
        return redirect(url_for('projects.finding_details', finding_id=finding_id))
    if finding.false_p or not FindingsService.is_robust_active(finding):
        flash(gettext("This finding is already closed."), "warning")
        return redirect(url_for('projects.finding_details', finding_id=finding_id))

    confidence_label = (
        f"{review.confidence:.1%}" if review.confidence is not None else "not supplied"
    )
    justification = (
        f"Human-approved AI recommendation (confidence: {confidence_label}; "
        f"reason: {review.reason_code or 'legacy recommendation'}).\n\n"
        f"{(review.reasoning or 'No AI reasoning supplied')[:5000]}"
    )
    fp = mark_false_positive(
        finding_id,
        dojo_service=current_app.config.get('FINDINGS_SERVICE') or current_app.config['DOJO_SERVICE'],
        actor=human_actor(current_user),
        actor_email=current_user.email,
        actor_name=current_user.name,
        justification=justification,
        fp_name=f"AI-assisted FP for Finding #{finding_id}",
        note_prefix='Human-approved AI False Positive',
        commit=False,
    )
    if not fp:
        db.session.rollback()
        flash(gettext("False-positive application failed."), "danger")
        return redirect(url_for('projects.finding_details', finding_id=finding_id))

    from services.advisory_verdict_service import record_human_fp_agreement
    record_human_fp_agreement(db.session, finding_id, actor_id=current_user.id,
                              notes=f"Applied AI review #{review.id} as false positive")
    from services.cpe_check_service import record_human_label
    record_human_label(db.session, finding_id, actor_id=current_user.id,
                       notes=f"Applied AI review #{review.id} as false positive")
    from services.advisory_verdict_service import record_cross_ecosystem_fp_agreement
    record_cross_ecosystem_fp_agreement(db.session, finding_id, actor_id=current_user.id,
                                        notes=f"Applied AI review #{review.id} as false positive")

    if current_user.role in ('admin', 'sec_admin'):
        # Only security administrators provide calibration ground truth for
        # the automatic-action precision gate. Developers may apply an FP
        # recommendation within their normal project permission, but that
        # action does not train/enable organisation-wide automation.
        review.human_assessment = 'correct'
        review.assessed_by_email = current_user.email
        review.assessed_at = datetime.now(timezone.utc)
        review.assessment_note = 'Applied and validated the AI false-positive recommendation.'
    from utils.audit import commit_audited_transaction
    commit_audited_transaction(
        'ai_false_positive_applied',
        target_type='finding',
        target_id=finding_id,
        detail=f"Applied AI review #{review.id} as false positive for finding #{finding_id}",
        session=db.session, stage=log_action, actor=human_actor(current_user),
    )
    trigger_finding_sync(finding_id)
    flash(gettext("AI recommendation applied and finding marked False Positive."), "success")
    return redirect(url_for('projects.finding_details', finding_id=finding_id))


def original_decision_context(finding_id, review):
    """The context of the decision THIS review was asked about, or None.

    Read from the durable job that carries the review's own id — not from
    "the newest job for this finding", which is a different decision whenever
    one arrived while the first was failing. Falls back to the review row's own
    actor when no job recorded the context (a review from before the durable
    queue existed), and in that case reports no exemption: an unknown exemption
    is not a granted one.
    """
    from models.dashboard import AIReviewJob

    if review is None:
        return None
    job = None
    if review.id is not None:
        job = (db.session.query(AIReviewJob)
               .filter(AIReviewJob.review_id == review.id)
               .order_by(AIReviewJob.id.desc()).first())
    if job is not None:
        return {
            'user_email': job.user_email or review.user_email,
            'user_name': job.user_name or review.user_name or job.user_email,
            'user_note': job.user_note or '',
            'is_sec_admin': bool(job.is_sec_admin),
            'decision_ref': job.decision_ref or review.decision_ref or None,
        }
    if not review.user_email:
        return None
    return {
        'user_email': review.user_email,
        'user_name': review.user_name or review.user_email,
        'user_note': '',
        # Legacy row: nothing recorded whether the decider was exempt. Not
        # exempt is the fail-closed reading — it can only make a reversal more
        # likely to be *withheld*, never more likely to be applied.
        'is_sec_admin': False,
        'decision_ref': review.decision_ref or None,
    }


@projects_bp.route('/finding/<int:finding_id>/ai-review/retry', methods=['POST'])
@login_required
@require_product_access('maintainer', resource='finding')
def retry_ai_review(finding_id):
    """Manually re-trigger a failed AI review. The catch-up sweep
    (services/ai_review_service.py::run_ai_review_catchup_sweep) is the
    automatic safety net for coverage gaps in general -- this is a
    deliberate, scoped action for one finding someone is actively looking
    at, gated one level above the finding-status routes (maintainer/owner,
    not developer) since it can trigger real LLM API spend on demand."""
    from models.native import NativeFinding
    from models.dashboard import AIReview
    from services.ai_review_service import trigger_ai_review, trigger_batch_ai_review, should_trigger_ai_review

    finding = db.session.get(NativeFinding, finding_id)
    if not finding:
        flash(gettext("Finding not found."), "danger")
        return redirect(url_for('dashboard.index'))

    if not should_trigger_ai_review(finding_id):
        flash(gettext("AI Review is currently disabled for this finding."), "warning")
        return redirect(url_for('projects.finding_details', finding_id=finding_id))

    from services.ai_review_service import RA_PRECHECK_FLOW
    latest_review = (db.session.query(AIReview)
                     .filter(AIReview.finding_id == finding_id,
                             AIReview.status_type != RA_PRECHECK_FLOW)
                     .order_by(AIReview.created_at.desc()).first())
    # A review that came back `needs_review` because the model was truncated or
    # could not read the evidence is also retryable: it produced no conclusion,
    # and previously the only way to re-ask was to wait for a sweep that never
    # covered it.
    RETRYABLE_VERDICTS = ('failed', 'needs_review')
    if not latest_review or latest_review.verdict not in RETRYABLE_VERDICTS:
        flash(gettext("No failed or undecided AI review to retry for this finding."), "warning")
        return redirect(url_for('projects.finding_details', finding_id=finding_id))

    app = current_app._get_current_object()
    if latest_review.status_type == 'AUTO_TRIAGE':
        # Batch/auto-triage path (new-scan or catch-up-sweep origin) --
        # no human decision to replay, just re-dispatch through the same
        # pipeline a fresh import would use.
        product_name = None
        if finding.test and finding.test.environment and finding.test.environment.product:
            product_name = finding.test.environment.product.name
        if not product_name:
            flash(gettext("Could not resolve the project for this finding."), "danger")
            return redirect(url_for('projects.finding_details', finding_id=finding_id))

        # Flip the failed row to 'pending' synchronously, before dispatch --
        # trigger_batch_ai_review()'s pipeline (unlike trigger_ai_review())
        # never pre-creates a placeholder row, it only writes a result once
        # the background thread finishes. Without this, the page the user
        # gets redirected back to still shows the stale 'failed' verdict
        # (and the Retry button right along with it) until that thread
        # completes, letting someone click Retry repeatedly and queue up
        # multiple redundant/concurrent calls for the same finding.
        # _mark_review_failed() already knows to reuse a 'pending' row if
        # the retry fails again, so this doesn't create a duplicate.
        latest_review.verdict = 'pending'
        latest_review.reasoning = 'AI Review is evaluating context...'
        db.session.commit()

        trigger_batch_ai_review(app, [{'id': finding_id}], product_name)
    else:
        # Interactive path (false_p/risk_accepted) -- replay the ORIGINAL
        # decision, not a new one. A retry re-asks a question somebody else
        # already asked; it is not a fresh human judgement.
        #
        # Previously this passed `user_note=''` and
        # `is_sec_admin=(current_user.role == 'sec_admin')`, so the note the
        # analyst wrote was dropped and the RETRYING user's exemption replaced
        # theirs. A sec_admin clicking retry on a developer's decision made the
        # replay unrevertable; a developer clicking retry on a sec_admin's
        # decision made it revertable. Either way the model was asked to judge a
        # decision that nobody had actually made.
        context = original_decision_context(finding_id, latest_review)
        if context is None:
            flash(gettext("The original decision's context could not be recovered, so this review "
                          "cannot be replayed automatically. It has been left for manual review."),
                  "warning")
            return redirect(url_for('projects.finding_details', finding_id=finding_id))

        trigger_ai_review(
            app, finding_id, latest_review.status_type,
            context['user_email'], context['user_name'],
            user_note=context['user_note'], is_sec_admin=context['is_sec_admin'],
            decision_ref=context['decision_ref'],
        )

    log_action('retry_ai_review', target_type='finding', target_id=finding_id,
               detail=f"Retried AI review for finding #{finding_id}")
    flash(gettext("AI review retry triggered."), "success")
    return redirect(url_for('projects.finding_details', finding_id=finding_id))


@projects_bp.route('/finding/<int:finding_id>/status', methods=['POST'])
@login_required
@require_product_access('developer', resource='finding')
def toggle_finding_status(finding_id):
    dojo_service = current_app.config.get('FINDINGS_SERVICE') or current_app.config['DOJO_SERVICE']
    data = request.form

    status_type = data.get('type')
    value = data.get('value') == 'true'
    note = data.get('note')

    if status_type not in ['active', 'verified', 'false_p', 'risk_accepted']:
         return jsonify({'success': False, 'error': gettext('Invalid status type')}), 400

    # Enforce Note for False Positive / Risk Accepted (only when setting to True)
    if value and status_type in ['false_p', 'risk_accepted']:
        if not note or not note.strip():
            flash(gettext("A note is required when marking as False Positive.") if status_type == 'false_p'
                  else gettext("A note is required when marking as Risk Accepted."), "warning")
            return redirect(url_for('projects.finding_details', finding_id=finding_id))

    # Requesting risk acceptance now goes through the approval workflow — it
    # never flips the finding directly, so it's handled separately from the
    # other status_type/value combinations below.
    if status_type == 'risk_accepted' and value:
        from services.risk_approval_service import create_pending_request, RequesterUnresolved
        if _finding_is_closed(finding_id):
            msg = gettext("This finding is already closed — risk acceptance applies to active findings only.")
            if request.headers.get('X-Requested-With') == 'XMLHttpRequest':
                return jsonify({'success': False, 'error': msg}), 400
            flash(msg, "warning")
            return redirect(url_for('projects.finding_details', finding_id=finding_id))
        try:
            ra, skipped = create_pending_request(
                db.session, current_user, dojo_service, [finding_id],
                name=f"RA for Finding #{finding_id}", proof=note,
            )
        except RequesterUnresolved as exc:
            if request.headers.get('X-Requested-With') == 'XMLHttpRequest':
                return jsonify({'success': False, 'error': exc.user_message()}), 500
            flash(exc.user_message(), "danger")
            return redirect(url_for('projects.finding_details', finding_id=finding_id))
        success = ra is not None
        if success:
            author_id = dojo_service.resolve_auth_user_id(current_user.email, display_name=current_user.name)
            dojo_service.add_finding_note(finding_id, f"Risk Acceptance requested: {note}", author_id)
        if request.headers.get('X-Requested-With') == 'XMLHttpRequest':
            return jsonify({'success': success})
        if success:
            flash(gettext("Risk acceptance requested — pending approval."), "success")
        else:
            flash(gettext("You do not have access to accept risk on this finding."), "danger")
        return redirect(url_for('projects.finding_details', finding_id=finding_id))

    from services.finding_state_service import transition_finding_status
    success, err = transition_finding_status(
        db.session,
        finding_id,
        status_type,
        value,
        actor=human_actor(current_user),
        actor_email=current_user.email,
        actor_name=current_user.name,
        reason=note,
        dojo_service=dojo_service,
        commit=not (value and status_type == 'false_p'),
    )

    if value and status_type == 'false_p':
        # The FP and the advisory agreement it implies commit together.
        if success:
            from services.advisory_verdict_service import record_human_fp_agreement
            record_human_fp_agreement(db.session, finding_id, actor_id=current_user.id,
                                      notes=note or 'Marked false positive')
            from services.cpe_check_service import record_human_label
            record_human_label(db.session, finding_id, actor_id=current_user.id, notes=note or 'Marked false positive')
            from services.advisory_verdict_service import record_cross_ecosystem_fp_agreement
            record_cross_ecosystem_fp_agreement(db.session, finding_id, actor_id=current_user.id,
                                                notes=note or 'Marked false positive')
            try:
                db.session.commit()
            except Exception:
                db.session.rollback()
                current_app.logger.exception("False-positive commit failed for finding #%s", finding_id)
                success = False
        else:
            db.session.rollback()

    if success and value and status_type == 'false_p':
        trigger_finding_sync(finding_id)
        from services.ai_review_service import should_trigger_ai_review
        if should_trigger_ai_review(finding_id):
            app = current_app._get_current_object()
            is_sec_admin = decision_is_revert_protected(current_user.role)
            trigger_ai_review(app, finding_id, status_type, current_user.email, current_user.name, note or '', is_sec_admin=is_sec_admin)
    elif success and not value and status_type == 'active':
        trigger_finding_sync(finding_id)

    if request.headers.get('X-Requested-With') == 'XMLHttpRequest':
        return jsonify({'success': success})

    if success:
        flash(_status_changed_message(status_type, value), "success")
    else:
        flash(gettext("Failed to update finding status."), "danger")
        
    return redirect(url_for('projects.finding_details', finding_id=finding_id))

@projects_bp.route('/finding/<int:finding_id>/tags', methods=['POST'])
@login_required
@require_product_access('developer', resource='finding')
def update_finding_tags(finding_id):
    from models.native import NativeFinding
    from models import db
    from sqlalchemy.orm.attributes import flag_modified
    from flask import jsonify, request, url_for, redirect, flash
    from utils.audit import log_action

    finding = db.session.get(NativeFinding, finding_id)
    if not finding:
         if request.headers.get('X-Requested-With') == 'XMLHttpRequest':
             return jsonify({'success': False, 'error': gettext('Finding not found')}), 404
         flash(gettext("Finding not found."), "danger")
         return redirect(url_for('dashboard.index'))
         
    action = request.form.get('action')
    tag = request.form.get('tag')
    
    if not tag or not tag.strip():
         if request.headers.get('X-Requested-With') == 'XMLHttpRequest':
             return jsonify({'success': False, 'error': gettext('Tag cannot be empty')}), 400
         flash(gettext("Tag cannot be empty."), "warning")
         return redirect(url_for('projects.finding_details', finding_id=finding_id))
         
    tag = tag.strip()
    
    if not isinstance(finding.tags, list):
        finding.tags = []
        
    if action == 'add':
        if tag not in finding.tags:
            finding.tags.append(tag)
            flag_modified(finding, 'tags')
            db.session.commit()
            log_action('tag_add', target_type='finding', target_id=finding_id, detail=f"Added tag '{tag}' to finding #{finding_id}")
            success_msg = gettext("Added tag '%(tag)s'.", tag=tag)
        else:
            success_msg = gettext("Tag already exists.")
    elif action == 'remove':
        if tag in finding.tags:
            finding.tags.remove(tag)
            flag_modified(finding, 'tags')
            db.session.commit()
            log_action('tag_remove', target_type='finding', target_id=finding_id, detail=f"Removed tag '{tag}' from finding #{finding_id}")
            success_msg = gettext("Removed tag '%(tag)s'.", tag=tag)
        else:
            success_msg = gettext("Tag not found on finding.")
    else:
         if request.headers.get('X-Requested-With') == 'XMLHttpRequest':
             return jsonify({'success': False, 'error': gettext('Invalid action')}), 400
         flash(gettext("Invalid action."), "danger")
         return redirect(url_for('projects.finding_details', finding_id=finding_id))
         
    if request.headers.get('X-Requested-With') == 'XMLHttpRequest':
        return jsonify({'success': True, 'message': success_msg, 'tags': finding.tags})
        
    flash(success_msg, "success")
    return redirect(url_for('projects.finding_details', finding_id=finding_id))

def _read_ra_expiry(raw):
    """A Risk Acceptance request's expiry from a form field: ``(date_or_None, refusal_or_None)``.

    An empty field is "no expiry" (permanent, where the form allows it). An unreadable date is refused, never read
    as empty: that made the acceptance permanent without anyone asking. A date before today is refused too, with
    the text the approval uses, because ``approve_request`` can never approve such a request.
    """
    try:
        value = parse_form_date(raw)
    except ValueError:
        return None, gettext("Invalid expiration date.")
    if value is not None and value < date.today():
        return None, gettext("This request's expiration date has already passed. Update the expiration "
                             "and resubmit rather than approving an acceptance that expires on arrival.")
    return value, None


def _read_fp_review_date(raw):
    """A false-positive review date from a form field: ``(date_or_None, refusal_or_None)``; unreadable is refused."""
    try:
        return parse_form_date(raw), None
    except ValueError:
        return None, gettext("Invalid review date.")


@projects_bp.route('/finding/<int:finding_id>/risk-acceptance', methods=['POST'])
@login_required
@require_product_access('developer', resource='finding')
def accept_finding_risk(finding_id):
    from services.risk_approval_service import create_pending_request, RequesterUnresolved

    justification = request.form.get('justification', '').strip()
    security_recommendation = request.form.get('security_recommendation', '').strip()
    expiration_str = request.form.get('expiration_date')

    ra_reactivate = request.form.get('reactivate_expired') == '1'
    ra_restart_sla = request.form.get('restart_sla_expired') == '1'

    if not justification:
        flash(gettext("Justification is required to accept risk."), "danger")
        return redirect(url_for('projects.finding_details', finding_id=finding_id))

    expiration_date, date_refusal = _read_ra_expiry(expiration_str)
    if date_refusal:
        flash(date_refusal, "danger")
        return redirect(url_for('projects.finding_details', finding_id=finding_id))

    if _finding_is_closed(finding_id):
        flash(gettext("This finding is already closed — risk acceptance applies to active findings only."), "warning")
        return redirect(url_for('projects.finding_details', finding_id=finding_id))

    dojo_service = current_app.config.get('FINDINGS_SERVICE') or current_app.config['DOJO_SERVICE']
    try:
        ra, skipped = create_pending_request(
            db.session, current_user, dojo_service, [finding_id],
            name=f"RA for Finding #{finding_id}", proof=justification,
            security_recommendation=security_recommendation,
            expiration_date=expiration_date,
            reactivate_expired=ra_reactivate, restart_sla_expired=ra_restart_sla,
        )
    except RequesterUnresolved as exc:
        flash(exc.user_message(), "danger")
        return redirect(url_for('projects.finding_details', finding_id=finding_id))

    if not ra:
        flash(gettext("You do not have access to accept risk on this finding."), "danger")
        return redirect(url_for('projects.finding_details', finding_id=finding_id))

    author_id = dojo_service.resolve_auth_user_id(current_user.email, display_name=current_user.name)
    dojo_service.add_finding_note(finding_id, f"Risk Acceptance requested: {justification}", author_id)

    flash(gettext("Risk acceptance requested — pending approval."), "success")
    return redirect(url_for('projects.finding_details', finding_id=finding_id))


def _classified_message(source_type):
    """The classification flash, naming the kind by its label rather than its stored code (I18N-09)."""
    return gettext("Finding classified as %(kind)s.", kind=enum_label(source_type, 'source_type'))


@projects_bp.route('/finding/<int:finding_id>/classify', methods=['POST'])
@login_required
@require_product_access('developer', resource='finding')
def classify_finding(finding_id):
    dojo_service = current_app.config.get('FINDINGS_SERVICE') or current_app.config['DOJO_SERVICE']
    source_type = request.form.get('source_type')
    
    success = dojo_service.set_finding_classification(finding_id, source_type)
    
    if success:
        log_action('classify_finding', target_type='finding', target_id=finding_id,
                   detail=f"Classified finding #{finding_id} as {source_type}")
    
    if request.headers.get('X-Requested-With') == 'XMLHttpRequest':
        return jsonify({'success': success})
        
    if success:
        flash(_classified_message(source_type), "success")
    else:
        flash(gettext("Failed to update classification."), "danger")
        
    return redirect(url_for('projects.finding_details', finding_id=finding_id))

@projects_bp.route('/finding/<int:finding_id>/issue', methods=['POST'])
@login_required
@require_product_access('developer', resource='finding')
def create_issue(finding_id):
    """The single "Create issue" form. The work is `issue_creation_service.create_issue_for_finding`, the same
    function as the bulk action (INTG-02, part A): claim the finding, call the tracker, complete the link. A
    second request for the same finding reads the claim and is told so; it used to open a second issue and then
    fail on the unique index with a 500 (H9)."""
    from services import issue_creation_service as creation
    from services.issue_target_service import check_target, project_id_of_finding

    tracker_type = request.form.get('tracker_type', 'gitlab')
    project_ref = request.form.get('project_path', '').strip()
    # The bound-target picker sends one value, `<tracker type>::<target>` (K11, INTG-02 part C).
    chosen = request.form.get('issue_target', '').strip()
    if chosen and '::' in chosen:
        tracker_type, project_ref = (part.strip() for part in chosen.split('::', 1))
    if not project_ref:
        flash(gettext("Project reference is required."), "danger")
        return redirect(url_for('projects.finding_details', finding_id=finding_id))

    decision = check_target(current_user, project_id_of_finding(finding_id), tracker_type, project_ref)
    if not decision.allowed:
        logger.warning("Issue target refused for finding #%s: %s %r is not bound to the finding's project (%s).",
                       finding_id, tracker_type, project_ref, decision.reason)
        flash(gettext("Issues for this finding can be opened only in the target bound to its project. An "
                      "administrator, the security team or the project owner can bind it in the project's "
                      "settings."), "danger")
        return redirect(url_for('projects.finding_details', finding_id=finding_id))

    try:
        outcome = creation.create_issue_for_finding(
            finding_id, project_ref, tracker_type,
            actor=human_actor(current_user),
            dashboard_url=get_dashboard_url(fallback=''),
            title=request.form.get('title', '').strip() or None,
            description=request.form.get('description', '').strip() or None,
        )
    except Exception as e:
        db.session.rollback()
        internal_error_flash('ISSUE_TRACKER_CREATE', e, gettext("Issue tracker error."))
        return redirect(url_for('projects.finding_details', finding_id=finding_id))

    def _issue_anchor(url, number):
        # The tracker's own answer: only http(s) (or a same-site path) may become an href. Markup's % escapes both.
        return Markup("<a href='%s' target='_blank' class='fw-bold'>#%s</a>") % (safe_href(url), str(number or ''))

    if outcome.status == creation.FINDING_NOT_FOUND:
        flash(gettext("Finding not found."), "danger")
        return redirect(url_for('dashboard.index'))
    if outcome.status == creation.FINDING_CLOSED:
        flash(gettext("This finding is already closed — there is nothing left to fix in a ticket."), "warning")
    elif outcome.status == creation.CREATED:
        safe_url = escape(safe_href(outcome.issue_url))
        flash(Markup(gettext("Issue created! <a href='%(url)s' target='_blank' class='fw-bold'>View #%(number)s </a>",
                             url=safe_url, number=escape(str(outcome.issue_number or '')))), "success")
    elif outcome.status == creation.RECOVERED:
        flash(Markup(gettext("The issue had already been created by an earlier attempt; it is linked now: %(link)s",
                             link=_issue_anchor(outcome.issue_url, outcome.issue_number))), "info")
    elif outcome.status == creation.ALREADY_LINKED:
        safe_url = escape(safe_href(outcome.issue_url))
        flash(Markup(gettext("Issue already linked: <a href='%(url)s' target='_blank' class='fw-bold'>#%(number)s</a>",
                             url=safe_url, number=escape(str(outcome.issue_number or '')))), "info")
    elif outcome.status == creation.IN_PROGRESS:
        flash(gettext("An issue is already being created for this finding — refresh in a moment to see the link."),
              "info")
    elif outcome.status == creation.UNVERIFIED:
        flash(gettext("An earlier attempt to create an issue for this finding could not be checked with the "
                      "tracker — try again in a few minutes."), "warning")
    elif outcome.status == creation.ORPHANED:
        flash(Markup(gettext("The issue was created, %(link)s, but this finding was linked to another issue "
                             "meanwhile; close the one you do not need.",
                             link=_issue_anchor(outcome.issue_url, outcome.issue_number))), "warning")
    elif outcome.status == creation.COVERED_BY_GROUP:
        # INTG-12 part C, K55 a: the finding is in a group of its component and version, whose issue tracks it.
        if outcome.link is not None and outcome.link.is_linked:
            flash(Markup(gettext("This finding is tracked by the issue of its component and version: %(link)s",
                                 link=_issue_anchor(outcome.issue_url, outcome.issue_number))), "info")
        else:
            flash(gettext("This finding is tracked by the issue of its component and version, which is being "
                          "created."), "info")
    elif outcome.reference:
        flash(gettext("%(message)s (correlation ID: %(id)s)", message=gettext("Issue tracker error."),
                      id=outcome.reference), "danger")
    else:
        flash(gettext("Failed to create issue: %(error)s", error=outcome.error or gettext('Unknown error')), "danger")

    return redirect(url_for('projects.finding_details', finding_id=finding_id))

# Upper bound for "select all matching". A bulk risk-acceptance or
# false-positive marking is hard to undo, so an over-large set is refused
# outright rather than silently truncated.
BULK_SELECT_ALL_CAP = 500


def _bulk_note_required_message(action):
    """One sentence per bulk action: a translation cannot inflect around the form's code (I18N-09)."""
    if action == 'false_p':
        return gettext("A note is required to mark findings as false positives.")
    return gettext("A note is required to request risk acceptance.")


def _bulk_applied_message(action, count):
    """The bulk result, one sentence per action (`create_issue` answers on its own before this)."""
    if action == 'mitigated':
        return ngettext("Marked %(num)s finding as mitigated.", "Marked %(num)s findings as mitigated.", count)
    if action == 'false_p':
        return ngettext("Marked %(num)s finding as a false positive.", "Marked %(num)s findings as false positives.",
                        count)
    return ngettext("Requested risk acceptance for %(num)s finding.", "Requested risk acceptance for %(num)s findings.",
                    count)


@projects_bp.route('/projects/bulk', methods=['POST'])
@login_required
def bulk_action():  # Access checked inside — finding_ids come from form, not URL kwargs
    dojo_service = current_app.config.get('FINDINGS_SERVICE') or current_app.config['DOJO_SERVICE']
    gitlab_service = current_app.config['GITLAB_SERVICE']
    
    project_id = request.form.get('project_id') # Context for redirect
    # Same rule as the login `next`: `/\evil.com` passed the old
    # startswith('/') check and sent the browser to another host (SEC-01).
    return_url = safe_local_path(request.form.get('return_url'))

    def _fail_redirect():
        if return_url:
            return redirect(return_url)
        if project_id:
            return redirect(url_for('projects.project_page', project_id=project_id))
        return redirect(url_for('dashboard.index'))

    action = request.form.get('action')
    explicit_project_path = request.form.get('project_path')

    if not action or action not in ('mitigated', 'false_p', 'risk_accepted', 'create_issue'):
        flash(gettext("Invalid action specified."), "danger")
        return _fail_redirect()

    # "Select all matching": the page only ever holds 50 rows, so acting on a
    # filtered set of hundreds meant repeating the action page by page. The
    # client sends the filter it was showing rather than a list of ids, and
    # the server re-runs it through read_finding_filters() — the same reader
    # /findings uses, so "matching" cannot mean two different things.
    if request.form.get('select_all_matching') == '1':
        from urllib.parse import parse_qsl
        from werkzeug.datastructures import MultiDict
        from routes.dashboard import read_finding_filters

        filter_args = MultiDict(parse_qsl(request.form.get('filter_qs', '')))
        resolved, total = dojo_service.get_all_findings(
            page=1, per_page=BULK_SELECT_ALL_CAP,
            **read_finding_filters(filter_args, current_user)
        )
        if total > BULK_SELECT_ALL_CAP:
            flash(
                gettext("%(total)s findings match this filter — more than the %(cap)s a single bulk action may "
                        "change. Narrow the filter and try again.", total=total, cap=BULK_SELECT_ALL_CAP),
                "warning",
            )
            return redirect(return_url or url_for('dashboard.all_findings'))
        finding_ids = [f['id'] for f in resolved]
    else:
        # Explicit ID list: parse JSON, enforce the strict positive-integer
        # contract, deduplicate, and enforce the cap. The conversion used to be
        # a bare int(), which truncates: a body naming finding 1.9 mutated
        # finding 1 instead of being rejected. parse_object_ids() rejects the
        # whole batch on the first unusable element, so a malformed request
        # never partially applies to a set the caller did not name.
        from utils.helpers import parse_object_ids, InvalidObjectId
        raw_ids = request.form.get('finding_ids')
        try:
            parsed_ids = json.loads(raw_ids or '[]')
            if not isinstance(parsed_ids, list):
                raise ValueError("finding_ids must be a JSON array")
            finding_ids = parse_object_ids(parsed_ids)
        except (InvalidObjectId, ValueError, TypeError, json.JSONDecodeError):
            flash(gettext("Invalid finding selection."), "danger")
            return _fail_redirect()

    # 0. Check for Token (moved after action is parsed)
    token = get_gitlab_token()

    if not finding_ids:
        flash(gettext("No findings selected or action specified."), "warning")
        return _fail_redirect()

    if len(finding_ids) > BULK_SELECT_ALL_CAP:
        flash(gettext("A single bulk action may not exceed %(cap)s findings. Narrow your selection.", cap=BULK_SELECT_ALL_CAP), "warning")
        return _fail_redirect()

    # Note validation for false_p and risk_accepted
    if action in ('false_p', 'risk_accepted'):
        note = request.form.get('note', '').strip()
        if not note:
            flash(_bulk_note_required_message(action), "warning")
            return _fail_redirect()

    # Server-side finding resolution & atomic capability check
    from utils.auth import resolve_findings_project_ids
    from services.action_capability_service import ActionCapabilityService

    findings_map = resolve_findings_project_ids(finding_ids)
    if len(findings_map) != len(finding_ids):
        flash(gettext("Access denied: one or more selected findings could not be found or verified."), "danger")
        return _fail_redirect()

    distinct_pids = set(findings_map.values())
    bulk_decision = ActionCapabilityService.can_bulk_action(
        db.session, current_user, distinct_pids, action
    )
    if not bulk_decision.allowed:
        flash(gettext("Access denied: %(reason)s", reason=bulk_decision.reason), "danger")
        return _fail_redirect()

    # Result Counters
    success_count = 0
    fail_count = 0
    skip_count = 0
    # The findings whose issue sync is queued once the action's transaction has committed (INTG-02 part B).
    synced_fids = []

    ra_name = request.form.get('ra_name', '').strip()
    ra_expiry_str = request.form.get('ra_expiry', '')
    ra_reactivate = request.form.get('ra_reactivate_expired') == '1'
    ra_restart_sla = request.form.get('ra_restart_sla') == '1'
    
    # Only the date the chosen action uses is read: another action's stray field must not refuse the request.
    ra_expiration_date = None
    if action == 'risk_accepted':
        ra_expiration_date, date_refusal = _read_ra_expiry(ra_expiry_str)
        if date_refusal:
            flash(date_refusal, "danger")
            return _fail_redirect()

    fp_name = request.form.get('fp_name', '').strip()
    fp_review_str = request.form.get('fp_review_date', '')
    fp_review_date = None
    if action == 'false_p':
        fp_review_date, date_refusal = _read_fp_review_date(fp_review_str)
        if date_refusal:
            flash(date_refusal, "danger")
            return _fail_redirect()

    accepted_fids = []
    accepted_fp_fids = []
    fp_marked = {}     # finding id -> the justification recorded for it (AI-BULK-01: reviewed after the commit)
    ai_queued = 0      # how many of them went to AI review
    ra_note = ""
    fp_note = ""

    # Context for Issue Creation
    project_path = explicit_project_path
    
    if action == 'create_issue':
        bulk_tracker_type = request.form.get('tracker_type', 'gitlab')
        # The project's target when the form names none, or names that one (INTG-05 part A): its binding, else the
        # bridge's first legacy target, with the binding's tracker type. Every finding is checked below anyway.
        if project_id:
            from services.issue_binding_service import default_target
            try:
                _target = default_target(int(project_id))
            except (TypeError, ValueError):
                _target = None
            if _target is not None and (not project_path or
                                        project_path.strip().strip('/').casefold() == _target.ref.casefold()):
                project_path, bulk_tracker_type = _target.ref, _target.tracker_type

        if not project_path:
            flash(gettext("Project reference is required."), "danger")
            return _fail_redirect()

        # Duplicate check runs synchronously so the user gets an accurate
        # "already linked" count immediately. The tracker calls (one HTTP
        # round-trip per finding) are owed to the delivery queue (INTG-02 part
        # B): one obligation per finding, delivered by the minute job at the
        # tracker's pace and retried when refused, through the same
        # create_issue_for_finding as the single form. A daemon thread did
        # this before, and a restart lost whatever it had not reached.
        from models.dashboard import LINK_ORPHANED
        already_linked = {
            row[0] for row in db.session.query(IssueLink.finding_id)
                .filter(IssueLink.finding_id.in_(finding_ids), IssueLink.link_state != LINK_ORPHANED).all()
        }
        # A closed finding needs no ticket — it is already fixed, or ruled out
        # as a false positive. Filtered alongside the duplicate check so the
        # counts are accurate before anything is queued.
        from models.native import NativeFinding
        from services.findings_service import FindingsService
        closed = {
            fid for fid, is_open in db.session.query(NativeFinding.id, FindingsService._robust_active_filter())
                .filter(NativeFinding.id.in_(finding_ids)).all()
            if not is_open
        }
        # INTG-12 part C, K55 a: a finding in a group of its component and version is tracked by the group's issue.
        from models.native import NativeIssueGroupMember
        grouped = {
            row[0] for row in db.session.query(NativeIssueGroupMember.finding_id)
                .filter(NativeIssueGroupMember.finding_id.in_(finding_ids),
                        NativeIssueGroupMember.removed_at.is_(None)).all()
        } - already_linked
        to_create = [fid for fid in finding_ids
                     if fid not in already_linked and fid not in closed and fid not in grouped]
        skip_count = len(already_linked)
        closed_count = len(closed - already_linked - grouped)
        grouped_count = len(grouped)

        # K11 (INTG-02 part C), K16 (INTG-05 part A): every finding's project must have the target bound; nobody
        # may type another. A selection can span projects, so it is decided per project.
        from services.issue_target_service import check_target, projects_of_findings
        finding_projects = projects_of_findings(to_create)
        decisions = {}
        unbound = []
        for fid in to_create:
            pid = finding_projects.get(fid)
            if pid not in decisions:
                decisions[pid] = check_target(current_user, pid, bulk_tracker_type, project_path).allowed
            if not decisions[pid]:
                unbound.append(fid)
        if unbound:
            logger.warning("Bulk issue creation: %s finding(s) skipped, %s %r is not bound to their project.",
                           len(unbound), bulk_tracker_type, project_path)
            unbound_set = set(unbound)
            to_create = [fid for fid in to_create if fid not in unbound_set]
            flash(ngettext("Skipped %(num)s finding: %(target)s is not an issue target bound to its project.",
                           "Skipped %(num)s findings: %(target)s is not an issue target bound to their projects.",
                           len(unbound), target=project_path), "warning")

        if to_create:
            from services.issue_delivery_service import stage_issue_creations
            from utils.audit import forward_audit

            dashboard_url = get_dashboard_url(fallback='')
            # AUDIT-09: the person who asked, snapshotted now; the delivery job has no current_user.
            requester = human_actor(current_user)

            # The obligations and the audit row become durable together, or not at all.
            stage_issue_creations(db.session, to_create, project_path, bulk_tracker_type, dashboard_url,
                                  actor=requester)
            entry = log_action('issue_create_bulk_queued', target_type='product', target_id=project_id,
                               detail=f"Queued issue creation for {len(to_create)} finding(s) in {project_path} "
                                      f"(skip={skip_count})",
                               session=db.session, commit=False)
            db.session.commit()
            forward_audit(entry)
            flash(ngettext("Queued an issue for %(num)s finding — it is created in the background within minutes; "
                           "refresh to see the link.",
                           "Queued issues for %(num)s findings — they are created in the background over the next "
                           "minutes; refresh to see the links.",
                           len(to_create)), "success")

        if skip_count > 0:
            flash(ngettext("Skipped %(num)s finding that already has a linked issue.",
                           "Skipped %(num)s findings that already have linked issues.", skip_count), "info")

        if closed_count > 0:
            flash(ngettext("Skipped %(num)s closed finding — an issue is only worth opening on an active one.",
                           "Skipped %(num)s closed findings — an issue is only worth opening on an active one.",
                           closed_count), "info")

        if grouped_count > 0:
            flash(ngettext("Skipped %(num)s finding tracked by the issue of its component and version.",
                           "Skipped %(num)s findings tracked by the issue of their component and version.",
                           grouped_count), "info")

        return _fail_redirect()

    for fid in finding_ids:
        try:
            if action == 'mitigated':
                from services.finding_state_service import transition_finding_status
                ok, err = transition_finding_status(
                    db.session,
                    fid,
                    'active',
                    False,
                    actor=human_actor(current_user),
                    actor_email=current_user.email,
                    actor_name=current_user.name,
                    commit=False,
                )
                if ok:
                    success_count += 1
                    synced_fids.append(fid)     # queued after the commit below (INTG-02 part B)
                else:
                    fail_count += 1

            elif action == 'false_p':
                # Mark False Positive (Enforce Note)
                note = request.form.get('note')
                if not note or not note.strip():
                    # Should be caught by frontend, but fail here
                    fail_count += 1
                    continue

                fp_note = note
                accepted_fp_fids.append(fid)

            elif action == 'risk_accepted':
                # Collected here, then submitted as ONE pending Risk Acceptance
                # request after the loop (services/risk_approval_service.py) —
                # access is validated there, per finding, not here (this is
                # the entry point that used to have no access check at all
                # despite the "Access checked inside" comment).
                note = request.form.get('note')
                if not note or not note.strip():
                    fail_count += 1
                    continue

                ra_note = note
                accepted_fids.append(fid)

        except Exception as e:
            logger.error(f"Bulk Action Error on finding {fid}: {e}", exc_info=True)
            fail_count += 1

    if action == 'mitigated' and success_count > 0:
        db.session.commit()
        # The issue syncs are queued once the changes are durable: the delivery re-reads each finding's state, so
        # a sync queued inside the transaction could have read the state from before it (INTG-02 part B).
        for fid in synced_fids:
            trigger_finding_sync(fid)

    if accepted_fids:
        from services.risk_approval_service import create_pending_request, RequesterUnresolved
        try:
            ra, skipped = create_pending_request(
                db.session, current_user, dojo_service, accepted_fids,
                name=ra_name or f"Bulk RA – {date.today().strftime('%Y-%m-%d')}",
                proof=ra_note,
                expiration_date=ra_expiration_date,
                reactivate_expired=ra_reactivate,
                restart_sla_expired=ra_restart_sla,
            )
        except RequesterUnresolved as exc:
            # LOGIN-07-F3: nothing was requested; the findings count as failed and the reason is shown once.
            flash(exc.user_message(), "danger")
            ra, skipped = None, list(accepted_fids)
        if ra:
            author_id = dojo_service.resolve_auth_user_id(current_user.email, display_name=current_user.name)
            for fid in accepted_fids:
                if fid in skipped:
                    continue
                try:
                    dojo_service.add_finding_note(fid, f"Risk Acceptance requested: {ra_note}", author_id)
                except Exception:
                    pass
            success_count += len(accepted_fids) - len(skipped)
            fail_count += len(skipped)
        else:
            fail_count += len(accepted_fids)

    if accepted_fp_fids:
        from services.false_positive_service import mark_false_positive
        from models.native import NativeFindingAdvisoryVerdict
        from datetime import timezone

        try:
            # Query advisory verdicts for all selected findings
            adv_verdicts = {
                v.finding_id: v
                for v in db.session.query(NativeFindingAdvisoryVerdict)
                .filter(NativeFindingAdvisoryVerdict.finding_id.in_(accepted_fp_fids))
                .all()
            }

            # Check if caller explicitly flagged advisory triage or if any findings have mismatch verdict
            is_advisory_triage = (
                request.form.get('advisory_triage') == '1'
                or request.form.get('advisory_verdict') == 'mismatch'
                or any(v.verdict == 'mismatch' for v in adv_verdicts.values())
            )

            if is_advisory_triage:
                # Enforce PyPI only: Maven and npm are not permitted in bulk advisory FP (board decision)
                non_pypi = [
                    v for v in adv_verdicts.values()
                    if v.verdict == 'mismatch' and v.ecosystem != 'pypi'
                ]
                if non_pypi:
                    flash(
                        ngettext("Bulk advisory mismatch false-positive is restricted to PyPI ecosystem only. Found "
                                 "%(num)s finding in other ecosystems (e.g. Maven/npm) which cannot be triaged in bulk.",
                                 "Bulk advisory mismatch false-positive is restricted to PyPI ecosystem only. Found "
                                 "%(num)s findings in other ecosystems (e.g. Maven/npm) which cannot be triaged in bulk.",
                                 len(non_pypi)),
                        "danger",
                    )
                    return _fail_redirect()

            # ADV-09: a mismatch whose finding is its CVE's only record in the test,
            # while the package the advisory names is there unpatched, is never
            # closed in bulk; the finding page offers "agree, keep open" instead.
            from services.advisory_verdict_service import evaluate_single_finding, fp_agreement_blocker
            kept_open, sibling_cache = set(), {}
            for fid, v in adv_verdicts.items():
                if v.verdict != 'mismatch':
                    continue
                status = v.named_package_status
                if status is None and v.finding is not None:
                    status = evaluate_single_finding(v.finding, db.session, sibling_cache=sibling_cache)['named_package_status']
                if fp_agreement_blocker(status):
                    kept_open.add(fid)

            fp_audits = []
            for fid in accepted_fp_fids:
                if fid in kept_open:
                    continue
                adv = adv_verdicts.get(fid)
                justification = fp_note
                if adv and adv.verdict == 'mismatch':
                    adv_ids_str = ", ".join(adv.advisory_ids) if adv.advisory_ids else ""
                    justification = f"{fp_note} (Advisory: {adv_ids_str})" if adv_ids_str else fp_note

                fp = mark_false_positive(
                    fid,
                    dojo_service=dojo_service,
                    actor=human_actor(current_user),
                    actor_email=current_user.email,
                    actor_name=current_user.name,
                    justification=justification,
                    fp_name=fp_name,
                    review_date=fp_review_date,
                    commit=False,
                )
                if fp:
                    success_count += 1
                    synced_fids.append(fid)     # queued after the commit below (INTG-02 part B)
                    fp_marked[fid] = justification
                    if adv and adv.verdict == 'mismatch':
                        # Record human triage decision on NativeFindingAdvisoryVerdict
                        adv.human_action = 'dismiss_fp'
                        adv.human_action_by_id = str(current_user.id)
                        adv.human_action_at = datetime.now(timezone.utc)
                        adv.human_action_notes = fp_note
                    elif adv and adv.verdict == 'no_local_advisory':
                        # CPE-02 part 8: a person's FP on a refuted CPE check result is their agreement (a label).
                        from services.cpe_check_service import record_human_label
                        record_human_label(db.session, fid, actor_id=current_user.id, notes=fp_note)
                        # ADV-19: so is a person's FP on a cross-ecosystem candidate.
                        from services.advisory_verdict_service import record_cross_ecosystem_fp_agreement
                        record_cross_ecosystem_fp_agreement(db.session, fid, actor_id=current_user.id, notes=fp_note)

                    fp_audits.append(log_action(
                        'mark_false_positive',
                        target_type='finding',
                        target_id=fid,
                        detail=f"Marked finding #{fid} as FP: {justification}",
                        actor=human_actor(current_user), session=db.session, commit=False,
                    ))
                else:
                    fail_count += 1
                    logger.warning(f"Bulk FP mark failed for finding #{fid}")

            db.session.commit()
        except Exception:
            db.session.rollback()
            raise
        from utils.audit import forward_audit
        for entry in fp_audits:
            forward_audit(entry)
        for fid in synced_fids:
            trigger_finding_sync(fid)
        # AI-BULK-01: the single path reviews every false positive; the bulk path reviews the ones the AI's earlier
        # view does not back (no review, or an assessment other than false positive). Queued for the worker, not one
        # thread per finding; nothing is queued while AI review is off. The decision is already committed.
        if fp_marked:
            from services.ai_review_service import queue_reviews_for_bulk_false_positives
            try:
                ai_queued = queue_reviews_for_bulk_false_positives(
                    current_app._get_current_object(), db.session, fp_marked,
                    current_user.email, current_user.name, is_sec_admin=decision_is_revert_protected(current_user.role))
            except Exception:
                db.session.rollback()
                logger.exception("Bulk false positive: the AI reviews could not be queued")
                ai_queued = 0
        if kept_open:
            flash(ngettext("Kept %(num)s finding open: it is the only record of its CVE in its test, and the package "
                           "the advisory names is there at a version not shown to be patched. Decide it on the "
                           "finding page.",
                           "Kept %(num)s findings open: each is the only record of its CVE in its test, and the "
                           "package the advisory names is there at a version not shown to be patched. Decide them one "
                           "by one on the finding page.", len(kept_open)), "warning")
            
    # Result Flash
    if success_count > 0:
        flash(_bulk_applied_message(action, success_count), "success")
    if ai_queued > 0:
        flash(ngettext("%(num)s of these findings goes to AI review: its earlier AI view differs from your "
                       "decision or is missing.",
                       "%(num)s of these findings go to AI review: their earlier AI view differs from your "
                       "decision or is missing.", ai_queued), "info")
    if skip_count > 0:
        flash(ngettext("Skipped %(num)s finding that already has a linked issue.",
                       "Skipped %(num)s findings that already have linked issues.", skip_count), "info")
    if fail_count > 0:
        flash(ngettext("Failed to apply action to %(num)s finding.", "Failed to apply action to %(num)s findings.",
                       fail_count), "warning")

    if success_count > 0:
        # Resolve project name and finding details for richer logging
        proj_name = f"#{project_id}"
        if project_id:
            proj = dojo_service.get_product_by_id(project_id)
            if proj:
                proj_name = proj.name

        # Get names of a few affected findings for context
        affected_titles = []
        try:
            # We only want a sample of titles to avoid huge log entries
            sample_ids = finding_ids[:3]
            for fid in sample_ids:
                f = dojo_service.get_finding_by_id(fid)
                if f:
                    affected_titles.append(f['title'])
            
            titles_str = ", ".join(affected_titles)
            if len(finding_ids) > 3:
                titles_str += "..."
        except Exception:
            titles_str = "unknown findings"

        log_action('bulk_action', target_type='product', target_id=project_id,
                   detail=f"action='{action}' on project '{proj_name}': {success_count}/{len(finding_ids)} findings "
                          f"({titles_str}) (skip={skip_count}, fail={fail_count})")

    return_url = safe_local_path(request.form.get('return_url'))
    if return_url:
        return redirect(return_url)
    if project_id:
        return redirect(url_for('projects.project_page', project_id=project_id))
    return redirect(url_for('dashboard.index'))

@projects_bp.route('/project/<int:project_id>/risk-acceptance', methods=['POST'])
@login_required
@require_product_access('developer', resource='product_via_project_kwarg')
def bulk_risk_acceptance(project_id):
    from services.risk_approval_service import create_pending_request, RequesterUnresolved

    name = request.form.get('name', '').strip()
    proof = request.form.get('proof', '').strip()
    security_recommendation = request.form.get('security_recommendation', '').strip()
    expiration_str = request.form.get('expiration_date')

    finding_ids = request.form.getlist('finding_ids[]')
    if not finding_ids:
        finding_ids = request.form.getlist('finding_ids')

    if not name:
        flash(gettext("Risk Acceptance Name is required."), "danger")
        return redirect(safe_referrer() or url_for('projects.project_page', project_id=project_id))

    if not finding_ids:
        flash(gettext("No findings selected for risk acceptance."), "warning")
        return redirect(safe_referrer() or url_for('projects.project_page', project_id=project_id))

    expiration_date, date_refusal = _read_ra_expiry(expiration_str)
    if date_refusal:
        flash(date_refusal, "danger")
        return redirect(safe_referrer() or url_for('projects.project_page', project_id=project_id))

    from utils.helpers import parse_object_ids, InvalidObjectId
    try:
        # Same strict contract as the bulk route: a form field is untyped, so
        # "1.9" must be refused rather than truncated onto a real finding.
        parsed_finding_ids = parse_object_ids(finding_ids)
    except InvalidObjectId:
        flash(gettext("Invalid finding selection."), "danger")
        return redirect(safe_referrer() or url_for('projects.project_page', project_id=project_id))

    dojo_service = current_app.config.get('FINDINGS_SERVICE') or current_app.config['DOJO_SERVICE']
    try:
        ra, skipped = create_pending_request(
            db.session, current_user, dojo_service, parsed_finding_ids,
            name=name, proof=proof, security_recommendation=security_recommendation,
            expiration_date=expiration_date,
        )
    except RequesterUnresolved as exc:
        flash(exc.user_message(), "danger")
        return redirect(safe_referrer() or url_for('projects.project_page', project_id=project_id))

    if not ra:
        flash(gettext("You do not have access to accept risk on the selected findings."), "danger")
        return redirect(safe_referrer() or url_for('projects.project_page', project_id=project_id))

    log_action("bulk_risk_acceptance", target_type="risk_acceptance", detail=f"Requested risk acceptance for {len(finding_ids) - len(skipped)} findings: {name}")
    if skipped:
        flash(gettext("Risk acceptance requested for %(requested)s finding(s) — pending approval. "
                      "%(skipped)s skipped (no access).", requested=len(finding_ids) - len(skipped),
                      skipped=len(skipped)), "warning")
    else:
        flash(ngettext("Risk acceptance requested for %(num)s finding — pending approval.",
                       "Risk acceptance requested for %(num)s findings — pending approval.", len(finding_ids)), "success")

    return redirect(safe_referrer() or url_for('projects.project_page', project_id=project_id))

@projects_bp.route('/risk-acceptances/', methods=['GET'])
@login_required
def risk_acceptances_list():
    from models.native import (
        NativeRiskAcceptance, NativeRiskAcceptanceRevision,
        NativeRiskAcceptanceFinding,
    )
    from services.risk_approval_service import is_eligible_approver, scope_product_ids
    from sqlalchemy.orm import selectinload, joinedload
    from sqlalchemy import func
    from collections import defaultdict
    from models.dashboard import AIReview
    from services.ai_review_service import RA_PRECHECK_FLOW, describe_ai_assessment

    # FPRA-LIST-01: the scope and the Product/Project filters are read in one place, shared with the False Positives
    # list, so the two lists agree (services/fpra_list_scope_service.py).
    from services.fpra_list_scope_service import (
        bundle_ids_in, resolve_list_scope, restrict_to_bundles, visible_links)
    list_scope = resolve_list_scope(current_user, request.args)
    product_id = list_scope.project_id
    selected_project = list_scope.selected_project
    target_pids = list_scope.target_pids
    ra_scope_subq = bundle_ids_in(NativeRiskAcceptanceFinding.risk_acceptance_id,
                                  NativeRiskAcceptanceFinding.finding_id, target_pids)

    # DB-level counts per status (scoped)
    status_q = db.session.query(
        NativeRiskAcceptance.status,
        func.count(NativeRiskAcceptance.id)
    )
    status_q = restrict_to_bundles(status_q, NativeRiskAcceptance.id, ra_scope_subq, target_pids)

    status_counts = dict(status_q.group_by(NativeRiskAcceptance.status).all())
    counts = {
        'pending': status_counts.get('pending', 0),
        'approved': status_counts.get('approved', 0),
        'rejected': status_counts.get('rejected', 0)
    }
    # The 'all' tab's query filters nothing, so it returns expired and revoked
    # bundles too. Totalling only the three tab counts described a different
    # set from the one being paged through: the last page came out short and
    # the header undercounted. The count and the page query answer the same
    # question or they answer different ones.
    all_count = sum(status_counts.values())

    default_tab = 'pending' if counts['pending'] > 0 else 'approved'
    tab = request.args.get('status', default_tab)
    if tab not in ('pending', 'approved', 'rejected', 'all'):
        tab = default_tab

    query = db.session.query(NativeRiskAcceptance).options(
        joinedload(NativeRiskAcceptance.created_by),
        joinedload(NativeRiskAcceptance.owner),
        joinedload(NativeRiskAcceptance.approved_by),
        selectinload(NativeRiskAcceptance.findings),
    ).order_by(NativeRiskAcceptance.created_at.desc())

    query = restrict_to_bundles(query, NativeRiskAcceptance.id, ra_scope_subq, target_pids)

    if tab != 'all':
        query = query.filter(NativeRiskAcceptance.status == tab)

    # Server-side pagination. Bounds are applied to the CALLER's numbers, not
    # assumed: per_page=0 used to reach an integer division and 500 the page.
    from utils.helpers import resolve_pagination
    page, per_page = resolve_pagination(request.args.get('page'),
                                        request.args.get('per_page'))
    total_count = all_count if tab == 'all' else counts.get(tab, 0)

    ras = query.offset((page - 1) * per_page).limit(per_page).all()
    # A bundle can span Projects the person may not read: its modal lists only the findings they may (see the service).
    visible_links(list_scope.readable, ras, lambda ra: ra.findings, lambda finding: finding.id)
    total_pages = max(1, (total_count + per_page - 1) // per_page)
    start_index = ((page - 1) * per_page) + 1 if total_count > 0 else 0
    end_index = min(page * per_page, total_count)

    from services.findings_service import find_native_user_by_email
    _me = find_native_user_by_email(db.session, current_user.email)  # LOGIN-07-F1: ignores case
    requester_native_id = _me.id if _me else None

    # Eagerly fetch pending revisions only for the displayed page of RAs
    page_ra_ids = [ra.id for ra in ras]
    pending_by_ra = {}
    if page_ra_ids:
        for rev in db.session.query(NativeRiskAcceptanceRevision).filter(
                NativeRiskAcceptanceRevision.risk_acceptance_id.in_(page_ra_ids),
                NativeRiskAcceptanceRevision.status == 'pending').order_by(
                NativeRiskAcceptanceRevision.revision_no.asc()).all():
            pending_by_ra[rev.risk_acceptance_id] = rev

    # NOFIX-REV-01-F8: an awaiting-fix acceptance carries the evidence it rests on and a link to its tracking row.
    # One statement for the page, whatever the number of rows (the registry profile comes with the row). A row that
    # no longer holds the acceptance still points at it through `retired_risk_acceptance_id`.
    no_fix_by_ra = {}
    no_fix_ra_ids = [ra.id for ra in ras if ra.origin == 'no_fix']
    if no_fix_ra_ids:
        from models.native import NativeNoFixAutoRA
        from services.no_fix_evidence_view import evidence_view
        for track in db.session.query(NativeNoFixAutoRA).options(
                joinedload(NativeNoFixAutoRA.registry_profile)).filter(
                db.or_(NativeNoFixAutoRA.risk_acceptance_id.in_(no_fix_ra_ids),
                       NativeNoFixAutoRA.retired_risk_acceptance_id.in_(no_fix_ra_ids))).all():
            for linked_id in (track.risk_acceptance_id, track.retired_risk_acceptance_id):
                if linked_id in no_fix_ra_ids:
                    no_fix_by_ra[linked_id] = evidence_view(track)

    prechecks_by_ref = defaultdict(list)
    decision_refs = [f'ra_precheck:{rev.id}' for rev in pending_by_ra.values()]
    if decision_refs:
        latest_by_finding = set()
        reviews = (db.session.query(AIReview)
                   .filter(AIReview.status_type == RA_PRECHECK_FLOW,
                           AIReview.decision_ref.in_(decision_refs))
                   .order_by(AIReview.created_at.desc(), AIReview.id.desc())
                   .all())
        for review in reviews:
            key = (review.decision_ref, review.finding_id)
            if key in latest_by_finding:
                continue
            latest_by_finding.add(key)
            review.display_assessment = describe_ai_assessment(
                review.status_type, review.verdict, review.reverted)
            prechecks_by_ref[review.decision_ref].append(review)

    # FPRA-LIST-01: a pre-check names its finding and quotes the evidence it read (source code included), so a person
    # who may not read that finding's Project does not get the review. Each review's OWN finding is resolved, not the
    # bundle's visible links: a revision can propose findings that are not linked yet. One query for the page.
    readable = list_scope.readable
    finding_project = {}
    if readable is not None:
        from utils.auth import resolve_findings_project_ids
        wanted = [review.finding_id for reviews_of in prechecks_by_ref.values() for review in reviews_of]
        wanted += [fid for rev in pending_by_ra.values() for fid in (rev.finding_ids or [])]
        finding_project = resolve_findings_project_ids(wanted, session=db.session)

    def _may_read(finding_id):
        return readable is None or finding_project.get(finding_id) in readable

    for ra in ras:
        rev = pending_by_ra.get(ra.id)
        ra.pending_revision = rev
        ra.no_fix_evidence = no_fix_by_ra.get(ra.id)
        ra.precheck_reviews = (
            sorted((review for review in prechecks_by_ref.get(f'ra_precheck:{rev.id}', [])
                    if _may_read(review.finding_id)),
                   key=lambda review: review.finding_id)
            if rev is not None else []
        )
        ra.precheck_total = (sum(1 for fid in (rev.finding_ids or []) if _may_read(fid))
                             if rev is not None else 0)
        if rev is not None:
            rev_product_ids, unresolved = scope_product_ids(db.session, rev.finding_ids or [f.id for f in ra.findings])
            rev_author_id = rev.requested_by_id if rev.requested_by_id is not None else ra.created_by_id
            ra.is_own_request = (requester_native_id == rev_author_id)
            ra.can_act = (not unresolved) and is_eligible_approver(
                current_user, ra, session=db.session,
                product_ids=rev_product_ids, requested_by_id=rev_author_id,
            )[0]
        else:
            ra.can_act = False
            ra.is_own_request = (requester_native_id == ra.created_by_id)

    from services.ai_review_state import state as get_ai_review_state
    ai_state = get_ai_review_state()

    return render_template(
        'risk_acceptance/list.html',
        risk_acceptances=ras,
        tab=tab,
        counts=counts,
        product_id=product_id,
        selected_project=selected_project,
        list_scope=list_scope,
        page=page,
        per_page=per_page,
        total_pages=total_pages,
        total_count=total_count,
        start_index=start_index,
        end_index=end_index,
        ai_state=ai_state,
    )


@projects_bp.route('/risk-acceptances/new', methods=['GET', 'POST'])
@login_required
def new_risk_acceptance():
    from models.native import NativeAppUser
    from services.risk_approval_service import create_pending_request, RequesterUnresolved

    users = db.session.query(NativeAppUser).order_by(NativeAppUser.first_name, NativeAppUser.last_name).all()

    if request.method == 'POST':
        name = request.form.get('name', '').strip()
        proof = request.form.get('proof', '').strip()
        security_recommendation = request.form.get('security_recommendation', '').strip()
        expiration_str = request.form.get('expiration_date')

        # We need to capture form checkboxes. Checkboxes only exist in POST if checked.
        reactivate_expired = True if request.form.get('reactivate_expired') else False
        restart_sla_expired = True if request.form.get('restart_sla_expired') else False

        if not name:
            flash(gettext("Bundle name is required."), "danger")
            return render_template('risk_acceptance/new.html', users=users)

        # str.isdigit() silently accepted superscripts and other numeric-looking
        # codepoints, and dropping the entries that failed it meant a typo
        # produced a bundle over a set the requester never actually typed.
        from utils.helpers import parse_object_ids, InvalidObjectId
        finding_ids_str = request.form.get('finding_ids', '').strip()
        try:
            finding_ids = parse_object_ids(
                [fid.strip() for fid in finding_ids_str.split(',') if fid.strip()])
        except InvalidObjectId:
            finding_ids = []
        if not finding_ids:
            flash(gettext("At least one valid finding ID is required."), "danger")
            return render_template('risk_acceptance/new.html', users=users)

        expiration_date, date_refusal = _read_ra_expiry(expiration_str)
        if date_refusal:
            flash(date_refusal, "danger")
            return render_template('risk_acceptance/new.html', users=users)

        dojo_service = current_app.config.get('FINDINGS_SERVICE') or current_app.config['DOJO_SERVICE']
        # Note: create_pending_request validates the requester's access to
        # every finding_id — this is the real access control for this route
        # (there's no single product/project in the URL for a decorator to
        # resolve against, since finding IDs are free-text here).
        try:
            ra, skipped = create_pending_request(
                db.session, current_user, dojo_service, finding_ids,
                name=name, proof=proof, security_recommendation=security_recommendation,
                expiration_date=expiration_date,
                reactivate_expired=reactivate_expired, restart_sla_expired=restart_sla_expired,
            )
        except RequesterUnresolved as exc:
            flash(exc.user_message(), "danger")
            return render_template('risk_acceptance/new.html', users=users)

        if not ra:
            flash(gettext("You do not have access to any of the findings listed."), "danger")
            return render_template('risk_acceptance/new.html', users=users)

        log_action("create_ra_bundle", target_type="risk_acceptance", detail=f"Requested new Risk Acceptance bundle {ra.id}: {name}")
        if skipped:
            flash(gettext("Risk Acceptance '%(name)s' requested — pending approval. Skipped %(num)s finding(s) you "
                          "don't have access to: %(ids)s", name=name, num=len(skipped),
                          ids=', '.join(str(s) for s in skipped)), "warning")
        else:
            flash(gettext("Risk Acceptance '%(name)s' requested — pending approval.", name=name), "success")
        return redirect(url_for('projects.risk_acceptances_list'))

    return render_template('risk_acceptance/new.html', users=users)

@projects_bp.route('/risk-acceptances/<int:ra_id>/edit', methods=['GET', 'POST'])
@login_required
@require_product_access('developer', resource='risk_acceptance')
def edit_risk_acceptance(ra_id):
    from models.native import NativeRiskAcceptance, NativeRiskAcceptanceFinding, NativeAppUser
    from services.risk_approval_service import (
        propose_revision, latest_pending_revision, effective_revision,
        authorize_scope, REVISION_TERM_FIELDS,
    )

    ra = db.session.get(NativeRiskAcceptance, ra_id)
    if not ra:
        flash(gettext("Risk Acceptance not found."), "danger")
        return redirect(url_for('projects.risk_acceptances_list'))

    users = db.session.query(NativeAppUser).order_by(NativeAppUser.first_name, NativeAppUser.last_name).all()
    pending_revision = latest_pending_revision(db.session, ra.id)
    current_revision = effective_revision(db.session, ra.id)

    if request.method == 'POST':
        expiration_date, date_refusal = _read_ra_expiry(request.form.get('expiration_date'))
        if date_refusal:
            flash(date_refusal, "danger")
            return redirect(url_for('projects.edit_risk_acceptance', ra_id=ra.id))

        terms = {
            'name': (request.form.get('name', ra.name) or '').strip(),
            'proof': (request.form.get('proof', ra.proof) or '').strip(),
            'security_recommendation': (request.form.get('security_recommendation',
                                                         ra.security_recommendation) or '').strip(),
            'expiration_date': expiration_date,
            'reactivate_expired': bool(request.form.get('reactivate_expired')),
            'restart_sla_expired': bool(request.form.get('restart_sla_expired')),
        }

        from utils.helpers import parse_object_ids, InvalidObjectId
        raw_new_finding_ids = request.form.getlist('add_finding_ids')
        if not raw_new_finding_ids:
            # Support comma separated string input as well
            finding_ids_str = request.form.get('finding_ids_csv', '').strip()
            if finding_ids_str:
                raw_new_finding_ids = [fid.strip() for fid in finding_ids_str.split(',') if fid.strip()]
        try:
            # Adding findings to a bundle is a mutation on each of them, so an
            # unusable entry rejects the request rather than being dropped —
            # otherwise the bundle silently ends up covering a different set
            # than the one submitted.
            new_finding_ids = parse_object_ids(raw_new_finding_ids)
        except InvalidObjectId:
            flash(gettext("Invalid finding selection."), "danger")
            return redirect(url_for('projects.edit_risk_acceptance', ra_id=ra_id))

        # An approved bundle's terms are the decision somebody signed off on.
        # Editing them in place — extending the expiry, widening the scope,
        # rewriting the justification — would let anyone with edit rights
        # reissue a decision they were never authorized to make. So a change to
        # an approved bundle becomes a new PENDING revision instead, and the
        # approval already in force keeps applying, unchanged, until the new
        # revision is itself approved by an eligible (non-self) approver.
        # Bundle owner is tracking metadata, not one of the terms an approver
        # signed off on, so it applies immediately in either branch.
        owner_id = request.form.get('owner_id')
        owner_number = ascii_int(owner_id)       # ISDIGIT-INT: '²' and a 5000-digit run are not an owner
        if owner_number is not None and db.session.get(NativeAppUser, owner_number) is not None:
            ra.owner_id = owner_number
            db.session.commit()

        if ra.status == 'approved':
            rev, skipped, message = propose_revision(
                db.session, ra, current_user,
                current_app.config.get('FINDINGS_SERVICE') or current_app.config['DOJO_SERVICE'],
                terms=terms, add_finding_ids=new_finding_ids,
            )
            if rev is None:
                flash(message, "warning")
            else:
                if skipped:
                    flash(ngettext("%(message)s Skipped %(num)s finding you don't have access to.",
                                   "%(message)s Skipped %(num)s findings you don't have access to.",
                                   len(skipped), message=message), "warning")
                else:
                    flash(message, "success")
            return redirect(url_for('projects.risk_acceptances_list'))

        # Still pending (or rejected): nothing has been authorized yet, so the
        # request can be edited in place — but the open revision has to move
        # with it, since that is what an approver will actually be deciding on.
        for field in REVISION_TERM_FIELDS:
            setattr(ra, field, terms[field])

        allowed_new, skipped = ([], [])
        if new_finding_ids:
            allowed_new, skipped = authorize_scope(current_user, db.session, new_finding_ids,
                                                   min_level='developer')
        linked = {row.finding_id for row in db.session.query(NativeRiskAcceptanceFinding)
                  .filter(NativeRiskAcceptanceFinding.risk_acceptance_id == ra.id).all()}
        for fid in allowed_new:
            if fid not in linked:
                db.session.add(NativeRiskAcceptanceFinding(risk_acceptance_id=ra.id, finding_id=fid))
                linked.add(fid)

        if pending_revision is not None:
            for field in REVISION_TERM_FIELDS:
                setattr(pending_revision, field, terms[field])
            pending_revision.set_finding_ids(linked)

        db.session.commit()
        log_action("edit_ra_bundle", target_type="risk_acceptance", target_id=str(ra.id),
                   detail=f"Updated pending Risk Acceptance request {ra.id}")
        if skipped:
            flash(ngettext("Risk Acceptance request updated. Skipped %(num)s finding you don't have access to.",
                           "Risk Acceptance request updated. Skipped %(num)s findings you don't have access to.",
                           len(skipped)), "warning")
        else:
            flash(gettext("Risk Acceptance request updated."), "success")
        return redirect(url_for('projects.risk_acceptances_list'))

    return render_template('risk_acceptance/edit.html', ra=ra, users=users,
                           pending_revision=pending_revision,
                           current_revision=current_revision,
                           revisions=list(ra.revisions))

@projects_bp.route('/risk-acceptances/<int:ra_id>/expire', methods=['POST'])
@login_required
@require_product_access('maintainer', resource='risk_acceptance')
def manual_expire_ra(ra_id):
    from services.finding_state_service import manual_expire_risk_acceptance
    ok, msg, _ = manual_expire_risk_acceptance(
        db.session,
        ra_id,
        actor=human_actor(current_user),
        actor_email=current_user.email,
        actor_name=current_user.name,
    )
    if not ok:
        flash(msg, "danger")
    else:
        flash(msg, "success")
    return redirect(safe_referrer() or url_for('projects.risk_acceptances_list'))

@projects_bp.route('/risk-acceptances/<int:ra_id>/delete', methods=['POST', 'DELETE'])
@login_required
@require_product_access('maintainer', resource='risk_acceptance')
def delete_risk_acceptance(ra_id):
    from services.finding_state_service import delete_risk_acceptance_bundle
    ok, msg = delete_risk_acceptance_bundle(
        db.session,
        ra_id,
        actor=human_actor(current_user),
        actor_email=current_user.email,
        actor_name=current_user.name,
    )
    if not ok:
        flash(msg, "danger")
    else:
        flash(msg, "success")
    return redirect(safe_referrer() or url_for('projects.risk_acceptances_list'))

@projects_bp.route('/risk-acceptances/<int:ra_id>/remove-finding/<int:finding_id>', methods=['POST'])
@login_required
@require_product_access('maintainer', resource='risk_acceptance')
def remove_finding_from_ra(ra_id, finding_id):
    from services.finding_state_service import remove_finding_from_risk_acceptance
    ok, msg = remove_finding_from_risk_acceptance(
        db.session,
        ra_id,
        finding_id,
        actor=human_actor(current_user),
        actor_email=current_user.email,
        actor_name=current_user.name,
    )
    if not ok:
        flash(msg, "danger" if getattr(msg, 'code', None) == 'not_found' else "warning")
    else:
        flash(msg, "success")
    return redirect(url_for('projects.edit_risk_acceptance', ra_id=ra_id))


@projects_bp.route('/risk-acceptances/<int:ra_id>/approve', methods=['POST'])
@login_required
def approve_risk_acceptance(ra_id):
    # Eligibility is richer than a flat product-access level (self-approval
    # block, cross-product fail-closed, per-product config) — checked inside
    # the service, not via @require_product_access.
    from services.risk_approval_service import approve_request
    dojo_service = current_app.config.get('FINDINGS_SERVICE') or current_app.config['DOJO_SERVICE']
    app = current_app._get_current_object()
    ok, message = approve_request(db.session, ra_id, current_user, dojo_service, app=app)
    if ok:
        # `message` is non-empty only when some findings were closed or
        # re-triaged between the request and the decision — those are reported,
        # never quietly accepted.
        flash(message or gettext("Risk Acceptance approved."), "warning" if message else "success")
    else:
        flash(gettext("Could not approve: %(reason)s", reason=message), "danger")
    return redirect(safe_referrer() or url_for('projects.risk_acceptances_list'))


@projects_bp.route('/risk-acceptances/<int:ra_id>/reject', methods=['POST'])
@login_required
def reject_risk_acceptance(ra_id):
    from services.risk_approval_service import reject_request
    reason = request.form.get('reason', '').strip()
    if not reason:
        flash(gettext("A reason is required to reject a Risk Acceptance request."), "warning")
        return redirect(safe_referrer() or url_for('projects.risk_acceptances_list'))
    dojo_service = current_app.config.get('FINDINGS_SERVICE') or current_app.config['DOJO_SERVICE']
    ok, msg = reject_request(db.session, ra_id, current_user, reason, dojo_service=dojo_service)
    if ok:
        flash(gettext("Risk Acceptance request rejected. %(detail)s", detail=msg) if msg
              else gettext("Risk Acceptance request rejected."), "success")
    else:
        flash(gettext("Could not reject: %(reason)s", reason=msg), "danger")
    return redirect(safe_referrer() or url_for('projects.risk_acceptances_list'))


@projects_bp.route('/false-positives/', methods=['GET'])
@login_required
def false_positives_list():
    """FPRA-LIST-01: scoped like the Risk Acceptance list (services/fpra_list_scope_service.py). It used to list and
    count every bundle of every Project for any signed-in user, with each bundle's findings in the detail modal."""
    from models.native import NativeFalsePositive, NativeFalsePositiveFinding
    from services.fpra_list_scope_service import (
        bundle_ids_in, resolve_list_scope, restrict_to_bundles, visible_links)
    from sqlalchemy.orm import selectinload, joinedload
    from sqlalchemy import func

    list_scope = resolve_list_scope(current_user, request.args)
    target_pids = list_scope.target_pids
    scope_subq = bundle_ids_in(NativeFalsePositiveFinding.false_positive_id,
                               NativeFalsePositiveFinding.finding_id, target_pids)

    # The total, the pages and the rows answer one question: the bundles of the scope and the filters.
    total_count = restrict_to_bundles(
        db.session.query(func.count(NativeFalsePositive.id)), NativeFalsePositive.id, scope_subq, target_pids
    ).scalar() or 0
    from utils.helpers import resolve_pagination
    page, per_page = resolve_pagination(request.args.get('page'),
                                        request.args.get('per_page'))

    fps = restrict_to_bundles(
        db.session.query(NativeFalsePositive)
        .options(
            joinedload(NativeFalsePositive.created_by),
            joinedload(NativeFalsePositive.owner),
            joinedload(NativeFalsePositive.retired_by),
            # `findings` is the JUNCTION (NativeFalsePositiveFinding), so the
            # detail modal dereferences each junction's `.finding`. Without the
            # chained selectinload that is one query per finding on the page.
            selectinload(NativeFalsePositive.findings)
            .selectinload(NativeFalsePositiveFinding.finding),
        ),
        NativeFalsePositive.id, scope_subq, target_pids,
    ).order_by(NativeFalsePositive.created_at.desc(), NativeFalsePositive.id.desc()
               ).offset((page - 1) * per_page).limit(per_page).all()
    # A bundle can span Projects the person may not read: its modal lists only the findings they may.
    visible_links(list_scope.readable, fps, lambda fp: fp.findings, lambda junction: junction.finding_id)

    total_pages = max(1, (total_count + per_page - 1) // per_page)
    start_index = ((page - 1) * per_page) + 1 if total_count > 0 else 0
    end_index = min(page * per_page, total_count)

    return render_template(
        'false_positive/list.html',
        false_positives=fps,
        list_scope=list_scope,
        page=page,
        per_page=per_page,
        total_pages=total_pages,
        total_count=total_count,
        start_index=start_index,
        end_index=end_index
    )



@projects_bp.route('/finding/<int:finding_id>/false-positive', methods=['POST'])
@login_required
@require_product_access('developer', resource='finding')
def mark_finding_false_positive(finding_id):
    from models.native import NativeFinding
    from services.ai_review_service import should_trigger_ai_review
    from services.ai_review_service import trigger_ai_review
    from services.false_positive_service import mark_false_positive
    from flask import current_app

    justification = request.form.get('justification', '').strip()
    fp_name = request.form.get('fp_name', '').strip()
    review_str = request.form.get('review_date', '')

    if not justification:
        flash(gettext("Justification is required to mark as False Positive."), "danger")
        return redirect(url_for('projects.finding_details', finding_id=finding_id))

    review_date, date_refusal = _read_fp_review_date(review_str)
    if date_refusal:
        flash(date_refusal, "danger")
        return redirect(url_for('projects.finding_details', finding_id=finding_id))

    dojo_service = current_app.config.get('FINDINGS_SERVICE') or current_app.config['DOJO_SERVICE']
    finding = db.session.get(NativeFinding, finding_id)
    if not finding:
        # BUG-03: this redirected to a "projects.projects_list" endpoint that does
        # not exist (a BuildError 500). The neighbouring finding routes go home.
        flash(gettext("Finding not found."), "danger")
        return redirect(url_for('dashboard.index'))

    fp = mark_false_positive(
        finding_id,
        dojo_service=dojo_service,
        actor=human_actor(current_user),
        actor_email=current_user.email,
        actor_name=current_user.name,
        justification=justification,
        fp_name=fp_name,
        review_date=review_date,
        commit=False,
    )
    if not fp:
        db.session.rollback()
        flash(gettext("Finding is already a False Positive or could not be updated."), "warning")
        return redirect(url_for('projects.finding_details', finding_id=finding_id))

    # A person marking an advisory mismatch FP agrees with it; ADV-06 counts
    # that, and it commits with the FP so neither exists without the other.
    from services.advisory_verdict_service import record_human_fp_agreement
    record_human_fp_agreement(db.session, finding_id, actor_id=current_user.id, notes=justification)
    from services.cpe_check_service import record_human_label
    record_human_label(db.session, finding_id, actor_id=current_user.id, notes=justification)
    from services.advisory_verdict_service import record_cross_ecosystem_fp_agreement
    record_cross_ecosystem_fp_agreement(db.session, finding_id, actor_id=current_user.id, notes=justification)
    db.session.commit()

    log_action("mark_false_positive", target_type="finding", target_id=finding_id,
               detail=f"Marked finding {finding_id} as FP")
    trigger_finding_sync(finding_id)

    if should_trigger_ai_review(finding_id):
        is_sec_admin = decision_is_revert_protected(current_user.role)
        trigger_ai_review(current_app._get_current_object(), finding_id, 'false_p', current_user.email, current_user.name, justification, is_sec_admin=is_sec_admin)

    flash(gettext("Finding marked as False Positive."), "success")
    return redirect(url_for('projects.finding_details', finding_id=finding_id))


@projects_bp.route('/finding/<int:finding_id>/sast-previous-decision/fp', methods=['POST'])
@login_required
@require_product_access('developer', resource='finding')
def apply_sast_previous_false_positive(finding_id):
    """SAST-05: mark the finding false positive as an earlier finding on the same code line was."""
    from models.native import NativeFinding
    from services import sast_decision_service
    from services.action_capability_service import ActionCapabilityService
    finding = db.session.get(NativeFinding, finding_id) or abort(404)
    if not ActionCapabilityService.can_finding_mark_false_positive(db.session, current_user, finding).allowed:
        abort(403)
    source_id = request.form.get('source_id', type=int)
    dojo_service = current_app.config.get('FINDINGS_SERVICE') or current_app.config['DOJO_SERVICE']
    try:
        sast_decision_service.apply_previous_false_positive(
            db.session, finding, source_id, actor=human_actor(current_user), actor_email=current_user.email,
            actor_name=current_user.name, dojo_service=dojo_service)
    except sast_decision_service.RelocationError as exc:
        db.session.rollback()
        flash(str(exc), 'warning')
        return redirect(url_for('projects.finding_details', finding_id=finding_id))
    db.session.commit()
    trigger_finding_sync(finding_id)
    flash(gettext("Marked false positive as finding #%(id)s was.", id=source_id), 'success')
    return redirect(url_for('projects.finding_details', finding_id=finding_id))


@projects_bp.route('/finding/<int:finding_id>/sast-relocation/reject', methods=['POST'])
@login_required
@require_product_access('developer', resource='finding')
def reject_sast_relocation(finding_id):
    """SAST-05: "not the same finding" for a false positive an import moved here. Same right as withdrawing a false
    positive, because that is what it does."""
    from models.native import NativeFinding
    from services import sast_decision_service
    from services.action_capability_service import ActionCapabilityService
    finding = db.session.get(NativeFinding, finding_id) or abort(404)
    decision = ActionCapabilityService.can_finding_revert_false_positive(db.session, current_user, finding)
    if not decision.permitted:
        abort(403)
    dojo_service = current_app.config.get('FINDINGS_SERVICE') or current_app.config['DOJO_SERVICE']
    try:
        sast_decision_service.reject_relocation(
            db.session, finding, actor=human_actor(current_user), actor_email=current_user.email,
            actor_name=current_user.name, dojo_service=dojo_service)
    except sast_decision_service.RelocationError as exc:
        db.session.rollback()
        flash(str(exc), 'warning')
        return redirect(url_for('projects.finding_details', finding_id=finding_id))
    db.session.commit()
    trigger_finding_sync(finding_id)
    flash(gettext("The move was rejected: the finding is open again and this code line will not be carried to it again."),
          'success')
    return redirect(url_for('projects.finding_details', finding_id=finding_id))


@projects_bp.route('/false-positives/<int:fp_id>/delete', methods=['POST', 'DELETE'])
@login_required
@require_product_access('maintainer', resource='false_positive')
def delete_false_positive(fp_id):
    from services.finding_state_service import delete_false_positive_bundle
    # The reason is the only record of WHY a decision was reversed. The service
    # already accepted one; this route simply never read the form field, so every
    # withdrawal was recorded as the generic default.
    reason = (request.form.get('reason') or '').strip() or None
    ok, msg = delete_false_positive_bundle(
        db.session,
        fp_id,
        actor=human_actor(current_user),
        actor_email=current_user.email,
        actor_name=current_user.name,
        reason=reason,
    )
    if not ok:
        flash(msg, "danger")
    else:
        flash(msg, "success")
    return redirect(safe_referrer() or url_for('projects.false_positives_list'))


@projects_bp.route('/false-positives/<int:fp_id>/remove-finding/<int:finding_id>', methods=['POST'])
@login_required
@require_product_access('maintainer', resource='false_positive')
def remove_finding_from_fp(fp_id, finding_id):
    from services.finding_state_service import remove_finding_from_false_positive
    ok, msg = remove_finding_from_false_positive(
        db.session,
        fp_id,
        finding_id,
        actor=human_actor(current_user),
        actor_email=current_user.email,
        actor_name=current_user.name,
    )
    if not ok:
        flash(msg, "danger" if getattr(msg, 'code', None) == 'not_found' else "warning")
    else:
        flash(msg, "success")
    return redirect(safe_referrer() or url_for('projects.false_positives_list'))


# ---------------------------------------------------------------------------
# Phase 6f — Manual Finding Creation & Editing
# ---------------------------------------------------------------------------

_INT4_MAX = 2147483647


def _parse_finding_line(raw):
    """A manual finding's line number: None when blank, else 0..INT4 max.

    Raises ValueError for anything else (`int()` alone raised on "abc" and the
    database raised DataError above INT4)."""
    text = (raw or '').strip()
    if not text:
        return None
    number = int(text)
    if not 0 <= number <= _INT4_MAX:
        raise ValueError('line out of range')
    return number


def _manual_finding_form_error(form, *, text_fields):
    """The first refusal for a manual finding form's severity, line and text
    widths, as a translated message, or None when the form is acceptable.

    The browser's `<select>` and `maxlength` are not a check: a crafted POST
    stored a severity of "Banana" (SLA and priority then silently used 0) or
    reached the column width as a DataError. Widths are read from the model
    columns, so they cannot drift."""
    from models.native import NativeFinding
    from services.priority_service import SEVERITY_SCORES

    if (form.get('severity') or '').strip() not in SEVERITY_SCORES:
        return gettext("Severity must be one of: Critical, High, Medium, Low, Info.")
    try:
        _parse_finding_line(form.get('line'))
    except ValueError:
        return gettext("Line must be a whole number between 0 and %(max)s.", max=_INT4_MAX)
    labels = {
        'title': gettext("Title"),
        'component_name': gettext("Component name"),
        'component_version': gettext("Component version"),
        'cve': gettext("CVE"),
        'cwe': gettext("CWE"),
    }
    for attr in text_fields:
        limit = getattr(NativeFinding, attr).type.length
        if limit and len((form.get(attr) or '').strip()) > limit:
            return gettext("%(field)s is too long (at most %(max)s characters).",
                           field=labels[attr], max=limit)
    return None


@projects_bp.route('/product/<int:product_id>/finding/new', methods=['GET', 'POST'])
@login_required
@require_product_access('developer', resource='product')
def new_finding(product_id):
    from models.native import NativeProject, NativeEnvironment, NativeFinding, NativeScanTool, NativeTest
    from services.priority_service import PriorityService
    from services.sla_service import SLAService
    from datetime import date, datetime, timedelta
    
    product = db.session.get(NativeProject, product_id)
    if not product:
        flash(gettext("Project not found"), "danger")
        return redirect(url_for('dashboard.index'))

    from services.project_policy_service import ProjectPolicyService
    if ProjectPolicyService.evaluate_project(product).is_excluded:
        flash(gettext("Project is excluded by policy and cannot intake findings."), "danger")
        return redirect(url_for('projects.project_page', project_id=product_id))

    # SELECTOR-STD-01 P10 (A19): the Environment picker is `ui.scope_select` over options_for(user, 'manage') at the
    # developer level (the level this route's decorator asks), for this Project.
    from services.scope_options_service import options_for, require_offered
    environments = options_for(current_user, 'manage', kind='environment', level='developer', project_id=product_id)
    
    if request.method == 'POST':
        title = request.form.get('title', '').strip()
        severity = request.form.get('severity', '').strip()
        description = request.form.get('description', '').strip()
        raw_env_id = (request.form.get('environment_id') or '').strip()

        # A malformed or unknown id is a 404, an Environment of another Project a 403, before anything is written.
        environment_id = require_offered(environments, 'environment', raw_env_id) if raw_env_id else None

        if not title or not severity or not description or not environment_id:
            flash(gettext("Title, Severity, Description, and Environment are required."), "danger")
            return render_template('new_finding.html', product=product, environments=environments)

        from utils.auth import _resolve_environment_project_id
        env = db.session.get(NativeEnvironment, environment_id)
        if not env or _resolve_environment_project_id(env) != product_id:
            flash(gettext("Invalid environment selected for this project."), "danger")
            return render_template('new_finding.html', product=product, environments=environments)
        try:
            new_cvss = finite_float(request.form.get('cvssv3_score'), minimum=0.0, maximum=10.0)
        except ValueError:
            flash(gettext("CVSS v3 score must be a number between 0 and 10."), "danger")
            return render_template('new_finding.html', product=product, environments=environments)
        form_error = _manual_finding_form_error(
            request.form, text_fields=('title', 'component_name', 'component_version', 'cve', 'cwe'))
        if form_error:
            flash(form_error, "danger")
            return render_template('new_finding.html', product=product, environments=environments)
            
        # Check for Manual Scan Tool
        manual_tool = db.session.query(NativeScanTool).filter_by(name="Manual").first()
        if not manual_tool:
            manual_tool = NativeScanTool(name="Manual", static_tool=False, dynamic_tool=False)
            db.session.add(manual_tool)
            db.session.flush()
            
        # Check for Manual Test
        test = db.session.query(NativeTest).filter_by(environment_id=environment_id, scan_tool_id=manual_tool.id).first()
        if not test:
            test = NativeTest(
                environment_id=environment_id,
                scan_tool_id=manual_tool.id,
                title="Manual Findings",
                scan_date=date.today()
            )
            db.session.add(test)
            db.session.flush()
            
        finding = NativeFinding(
            test_id=test.id,
            title=title,
            severity=severity,
            description=description,
            mitigation=request.form.get('mitigation', ''),
            steps_to_reproduce=request.form.get('steps_to_reproduce', ''),
            refs=request.form.get('refs', ''),
            active=True,
            date=date.today(),
            component_name=request.form.get('component_name', '').strip(),
            component_version=request.form.get('component_version', '').strip(),
            file_path=request.form.get('file_path', ''),
            line=_parse_finding_line(request.form.get('line')),
            cve=request.form.get('cve', '').strip(),
            cwe=request.form.get('cwe', '').strip(),
            cvssv3_score=new_cvss,
            is_manual=True,
            verified='verified' in request.form
        )
        
        # Compute SLA
        sla_days = SLAService.get_sla_days(severity, product_id)
        if sla_days is not None:
            finding.sla_expiration_date = date.today() + timedelta(days=sla_days)
            
        # Compute hash_code
        import hashlib
        parts = [finding.title, finding.severity, finding.file_path or "__null__", finding.cwe or "__null__"]
        finding.hash_code = hashlib.sha256("|".join(parts).encode()).hexdigest()
        
        # Use the import/intel scoring path, including priority-adjusted SLA.
        from services.priority_service import recompute_finding_priority
        recompute_finding_priority(finding, product, session=db.session)
            
        db.session.add(finding)
        db.session.commit()
        
        from utils.audit import log_action
        log_action('create_manual_finding', target_type='finding', detail=f"Created manual finding '{title}'")
        
        flash(gettext("Finding created successfully."), "success")
        return redirect(url_for('projects.project_page', project_id=product_id))
        
    return render_template('new_finding.html', product=product, environments=environments)


@projects_bp.route('/finding/<int:finding_id>/edit', methods=['GET', 'POST'])
@login_required
@require_product_access('developer', resource='finding')
def edit_finding(finding_id):
    from models.native import NativeFinding, NativeProject, NativeEnvironment, NativeTest
    from services.priority_service import PriorityService
    from services.sla_service import SLAService
    
    finding = db.session.get(NativeFinding, finding_id)
    if not finding:
        flash(gettext("Finding not found"), "danger")
        return redirect(url_for('dashboard.index'))
        
    from utils.auth import resolve_finding_project_id
    proj_id = resolve_finding_project_id(finding)
    product = db.session.get(NativeProject, proj_id) if proj_id else None
    if not product:
        flash(gettext("Project not found"), "danger")
        return redirect(url_for('dashboard.index'))

    findings_service = current_app.config.get('FINDINGS_SERVICE') or current_app.config['DOJO_SERVICE']
    classification = findings_service.get_finding_classification(finding_id)

    if request.method == 'POST':
        title = request.form.get('title', '').strip()
        severity = request.form.get('severity', '').strip()
        description = request.form.get('description', '').strip()
        
        if not title or not severity or not description:
            flash(gettext("Title, Severity, and Description are required."), "danger")
            return render_template('edit_finding.html', finding=finding, product=product, classification=classification)
        new_source_type = request.form.get('source_type', '').strip()
        if new_source_type and new_source_type not in findings_service.SOURCE_TYPES:
            flash(gettext("Unknown source classification."), "danger")
            return render_template('edit_finding.html', finding=finding, product=product, classification=classification)
        try:
            new_cvss = finite_float(request.form.get('cvssv3_score'), minimum=0.0, maximum=10.0)
        except ValueError:
            flash(gettext("CVSS v3 score must be a number between 0 and 10."), "danger")
            return render_template('edit_finding.html', finding=finding, product=product, classification=classification)
        form_error = _manual_finding_form_error(
            request.form, text_fields=('title', 'component_name', 'component_version', 'cve', 'cwe'))
        if form_error:
            flash(form_error, "danger")
            return render_template('edit_finding.html', finding=finding, product=product, classification=classification)
            
        changed_fields = []
        
        if finding.title != title:
            changed_fields.append("title")
            finding.title = title
            
        if finding.severity != severity:
            changed_fields.append("severity")
            finding.severity = severity
            # Recalculate SLA
            sla_days = SLAService.get_sla_days(severity, product.id)
            if sla_days is not None:
                finding.sla_expiration_date = (finding.sla_start_date or finding.date or date.today()) + timedelta(days=sla_days)
            else:
                finding.sla_expiration_date = None
                
        if finding.description != description:
            changed_fields.append("description")
            finding.description = description
            
        # Check evidence identity fields: file_path, line, component_name, component_version, cve, cwe
        evidence_fields_changed = []
        for attr in ['mitigation', 'steps_to_reproduce', 'refs', 'component_name', 'component_version', 'file_path', 'cve', 'cwe']:
            new_val = request.form.get(attr, '').strip()
            old_val = getattr(finding, attr) or ''
            if old_val != new_val:
                changed_fields.append(attr)
                if attr in {'file_path', 'component_name', 'component_version', 'cve', 'cwe'}:
                    evidence_fields_changed.append(attr)
                setattr(finding, attr, new_val)

        new_line = _parse_finding_line(request.form.get('line'))
        if finding.line != new_line:
            changed_fields.append("line")
            evidence_fields_changed.append("line")
            finding.line = new_line

        if finding.cvssv3_score != new_cvss:
            changed_fields.append("cvssv3_score")
            finding.cvssv3_score = new_cvss

        was_verified = bool(finding.verified)
        new_verified = 'verified' in request.form
        if finding.verified != new_verified:
            changed_fields.append("verified")
            finding.verified = new_verified

        # Source classification (moved here from the finding page). Written in
        # this transaction so it commits with the note and audit row below.
        if new_source_type and new_source_type != classification:
            findings_service.set_finding_classification(finding.id, new_source_type, commit=False)
            changed_fields.append("source_classification")

        # If evidence changed and finding was verified, clear verification provenance and emit stale event/case
        if evidence_fields_changed and was_verified:
            from services.verification_service import clear_verification
            clear_verification(db.session, finding)
            from services.finding_state_service import record_lifecycle_event
            record_lifecycle_event(
                db.session,
                finding.id,
                event_type="verification_stale",
                old_state="verified",
                new_state="unverified",
                actor_email=current_user.email,
                actor_name=current_user.name,
                reason=f"Evidence/identity fields changed: {', '.join(evidence_fields_changed)}",
                payload={"changed_evidence_fields": evidence_fields_changed},
            )
            try:
                from services.review_case_service import open_case, TYPE_STALE_VERIFICATION
                open_case(
                    db.session,
                    finding.id,
                    TYPE_STALE_VERIFICATION,
                    f"Verification stale: evidence changed ({', '.join(evidence_fields_changed)})",
                    source_ref=f"edit:{','.join(evidence_fields_changed)}",
                    commit=False,
                )
            except Exception as ex:
                logger.warning(f"Could not open stale verification review case: {ex}")

        if changed_fields:
            # Recalculate Priority
            from services.priority_service import recompute_finding_priority
            recompute_finding_priority(finding, product, session=db.session)

            # Add Note safely in the same transaction
            from models import NativeNote
            from services.findings_service import find_native_user_by_email
            user = find_native_user_by_email(db.session, current_user.email)  # LOGIN-07-F1: ignores case
            author_id = user.id if user else None
            note_text = f"Fields updated manually by {current_user.email} on {date.today().isoformat()}: {', '.join(changed_fields)}"
            note = NativeNote(
                entry=note_text,
                date=datetime.now(timezone.utc),
                author_id=author_id,
                private=False,
                finding_id=finding.id,
            )
            db.session.add(note)

            from services.finding_state_service import record_lifecycle_event
            record_lifecycle_event(
                db.session,
                finding.id,
                event_type="finding_edited",
                actor_email=current_user.email,
                actor_name=current_user.name,
                reason=f"Edited fields: {', '.join(changed_fields)}",
                payload={"changed_fields": changed_fields},
            )

            from utils.audit import log_action
            log_action('edit_finding', target_type='finding', target_id=finding.id, detail=f"Updated fields: {', '.join(changed_fields)}")
            if "source_classification" in changed_fields:
                # The same row POST /classify writes: migration 127 and anything
                # else that must leave a person's classification alone looks for
                # action 'classify_finding', not for an edit.
                log_action('classify_finding', target_type='finding', target_id=finding.id,
                           detail=f"Classified finding #{finding.id} as {new_source_type}")

            db.session.commit()
            flash(gettext("Finding updated successfully."), "success")
            
        return redirect(url_for('projects.finding_details', finding_id=finding.id))
        
    return render_template('edit_finding.html', finding=finding, product=product, classification=classification)


@projects_bp.route('/finding/<int:finding_id>/delete', methods=['POST', 'DELETE'])
@login_required
@require_product_access('maintainer', resource='finding')
def delete_manual_finding(finding_id):
    from models.native import NativeFinding, NativeProject, NativeEnvironment, NativeTest
    
    finding = db.session.get(NativeFinding, finding_id)
    if not finding:
        flash(gettext("Finding not found"), "danger")
        return redirect(url_for('dashboard.index'))
        
    if not finding.is_manual:
        flash(gettext("Only manual findings can be deleted."), "danger")
        return redirect(url_for('projects.finding_details', finding_id=finding_id))
        
    product = (
        db.session.query(NativeProject)
        .join(NativeEnvironment, NativeEnvironment.product_id == NativeProject.id)
        .join(NativeTest, NativeTest.environment_id == NativeEnvironment.id)
        .filter(NativeTest.id == finding.test_id)
        .first()
    )
    
    db.session.delete(finding)
    db.session.commit()
    
    from utils.audit import log_action
    log_action('delete_finding', target_type='finding', target_id=finding_id, detail=f"Deleted manual finding #{finding_id}")
    flash(gettext("Finding deleted successfully."), "success")
    
    if product:
        return redirect(url_for('projects.project_page', project_id=product.id))
    return redirect(url_for('dashboard.index'))


@projects_bp.route('/finding/<int:finding_id>/advisory-verdict/triage', methods=['POST'])
@login_required
@require_product_access('developer', resource='finding')
def triage_advisory_verdict(finding_id):
    """Record human triage agreement/disagreement on deterministic advisory verdict."""
    from models.native import NativeFinding, NativeFindingAdvisoryVerdict
    from services.false_positive_service import mark_false_positive
    from datetime import datetime, timezone

    finding = db.session.get(NativeFinding, finding_id)
    if not finding:
        flash(gettext("Finding not found."), "danger")
        return redirect(url_for('dashboard.index'))

    adv = db.session.query(NativeFindingAdvisoryVerdict).filter_by(finding_id=finding_id).first()
    if not adv:
        flash(gettext("No advisory verdict record for this finding."), "warning")
        return redirect(url_for('projects.finding_details', finding_id=finding_id))

    # The same decision that shows the form. Without it an "agree" on a match
    # verdict closed the finding as an "Advisory Mismatch FP", and a second
    # decision silently replaced the first one ADV-06 measures.
    from services.action_capability_service import ActionCapabilityService
    decision = ActionCapabilityService.can_finding_triage_advisory_verdict(db.session, current_user, finding)
    if not decision:
        flash(decision.reason, "warning")
        return redirect(url_for('projects.finding_details', finding_id=finding_id))

    action = request.form.get('action', '').strip().lower()
    # FP-DECISION-CARD-01: the card's "This check is wrong" button posts here with the card's `reason` field.
    notes = (request.form.get('notes') or request.form.get('reason') or '').strip()

    if action not in ('agree', 'agree_keep_open', 'disagree'):
        flash(gettext("Invalid action specified."), "danger")
        return redirect(url_for('projects.finding_details', finding_id=finding_id))

    # ADV-09: the same decision that decides which agree button the page shows.
    if action == 'agree':
        agree_fp = ActionCapabilityService.can_finding_agree_advisory_fp(db.session, current_user, finding)
        if not agree_fp:
            flash(agree_fp.reason, "warning")
            return redirect(url_for('projects.finding_details', finding_id=finding_id))

    if not notes:
        flash(gettext("A note/justification is required."), "warning")
        return redirect(url_for('projects.finding_details', finding_id=finding_id))

    from utils.audit import commit_audited_transaction, human_actor

    def _record_decision(human_action):
        adv.human_action = human_action
        adv.human_action_by_id = str(current_user.id)
        adv.human_action_at = datetime.now(timezone.utc)
        adv.human_action_notes = notes

    # The finding's FP state, the recorded decision and its audit row commit
    # together. They used to be two commits and a best-effort audit, so a
    # failure after the first left the finding FP with no decision recorded --
    # and ADV-06 measures precision from exactly that record.
    try:
        if action == 'agree':
            adv_ids_str = ", ".join(adv.advisory_ids) if adv.advisory_ids else ""
            justification = f"{notes} (Advisory: {adv_ids_str})" if adv_ids_str else notes
            dojo_service = current_app.config.get('FINDINGS_SERVICE') or current_app.config['DOJO_SERVICE']
            fp = mark_false_positive(
                finding_id,
                dojo_service=dojo_service,
                actor=human_actor(current_user),
                actor_email=current_user.email,
                actor_name=current_user.name,
                justification=justification,
                fp_name=f"Advisory Mismatch FP: {finding.component_name}",
                commit=False,
            )
            if not fp:
                db.session.rollback()
                flash(gettext("Could not mark finding as false positive."), "danger")
                return redirect(url_for('projects.finding_details', finding_id=finding_id))
            _record_decision('dismiss_fp')
            commit_audited_transaction(
                'mark_false_positive', target_type='finding', target_id=finding_id,
                detail=f"Advisory mismatch FP agreed: {justification}",
                session=db.session, actor=human_actor(current_user))
            trigger_finding_sync(finding_id)
            flash(gettext("Advisory mismatch confirmed and finding marked as False Positive."), "success")
        elif action == 'agree_keep_open':
            # The mismatch is right, but this row is the CVE's only record in the
            # test; ADV-06 counts it as agreement, the finding stays as it is.
            _record_decision('agree_kept_open')
            commit_audited_transaction(
                'advisory_verdict_agree_keep_open', target_type='finding', target_id=finding_id,
                detail=f"Advisory mismatch agreed, finding kept open as the CVE's only record: {notes}",
                session=db.session, actor=human_actor(current_user))
            flash(gettext("Advisory mismatch agreed; the finding stays open as the CVE's record in this test."), "info")
        else:  # disagree
            _record_decision('disagree')
            commit_audited_transaction(
                'advisory_verdict_disagree', target_type='finding', target_id=finding_id,
                detail=f"Advisory mismatch disagreed (retained as valid finding): {notes}",
                session=db.session, actor=human_actor(current_user))
            flash(gettext("Advisory mismatch disagreed: finding retained as active."), "info")
    except Exception:
        db.session.rollback()
        current_app.logger.exception("Advisory verdict triage failed for finding #%s", finding_id)
        flash(gettext("The decision could not be saved; nothing was changed."), "danger")

    return redirect(url_for('projects.finding_details', finding_id=finding_id))


@projects_bp.route('/finding/<int:finding_id>/advisory-verdict/cross-ecosystem', methods=['POST'])
@login_required
@require_product_access('developer', resource='finding')
def cross_ecosystem_feedback(finding_id):
    """ADV-19 K2: a person's answer to a cross-ecosystem advisory candidate (user, 2026-10-05: "show it; a person
    closes").

    "Agree — mark false positive" closes the finding through the shared `mark_false_positive` path; "Agree — keep
    open" (offered instead when ADV-09 says this finding is the CVE's only record here) and "Disagree" (a note is
    required) only record the answer. The answer, the false positive and the audit row commit together. Nothing here
    is reachable by automation.
    """
    from models.native import NativeFinding, NativeFindingAdvisoryVerdict
    from services import advisory_verdict_service as avs
    from services.action_capability_service import ActionCapabilityService
    from services.false_positive_service import mark_false_positive
    from utils.audit import commit_audited_transaction

    target = url_for('projects.finding_details', finding_id=finding_id) + '#crossEcosystemCard'
    finding = db.session.get(NativeFinding, finding_id)
    if not finding:
        flash(gettext("Finding not found."), "danger")
        return redirect(url_for('dashboard.index'))

    action = request.form.get('action', '').strip().lower()
    # FP-DECISION-CARD-01: the card's "This check is wrong" button posts here with the card's `reason` field.
    notes = (request.form.get('notes') or request.form.get('reason') or '').strip()[:2000]
    if action not in avs.CROSS_ECOSYSTEM_ANSWERS:
        flash(gettext("Invalid action specified."), "danger")
        return redirect(target)
    decision = (ActionCapabilityService.can_finding_agree_cross_ecosystem_fp if action == 'agree'
                else ActionCapabilityService.can_finding_cross_ecosystem_feedback)(db.session, current_user, finding)
    if not decision:
        flash(decision.reason, "warning")
        return redirect(target)
    if action == 'disagree' and not notes:
        flash(gettext("A note is required to disagree with the candidate."), "warning")
        return redirect(target)

    row = db.session.query(NativeFindingAdvisoryVerdict).filter_by(finding_id=finding_id).first()
    named = ', '.join(f"{p.get('ecosystem')}:{p.get('name')}" for p in (row.advisory_packages or [])
                      if isinstance(p, dict) and p.get('name')) or 'other ecosystems'
    own = f"{row.ecosystem}:{finding.component_name}" if row.ecosystem else (finding.component_name or '')
    key = (finding.cve or '').strip() or (row.cve or '') or 'this CVE'
    summary = f"{key}'s advisories name {named}; this finding is on {own}"
    try:
        if action == 'agree':
            justification = f"Cross-ecosystem advisory candidate: {summary}" + (f". {notes}" if notes else '')
            dojo_service = current_app.config.get('FINDINGS_SERVICE') or current_app.config.get('DOJO_SERVICE')
            fp = mark_false_positive(
                finding_id, dojo_service=dojo_service, actor=human_actor(current_user),
                actor_email=current_user.email, actor_name=current_user.name, justification=justification,
                fp_name=f"Cross-ecosystem advisory FP: {finding.component_name}",
                note_prefix='Cross-ecosystem advisory candidate, agreed by a person', commit=False)
            if not fp or not avs.record_cross_ecosystem_answer(db.session, finding_id, action,
                                                                actor_id=current_user.id, notes=notes):
                db.session.rollback()
                flash(gettext("Could not mark finding as false positive."), "danger")
                return redirect(target)
            commit_audited_transaction(
                'mark_false_positive', target_type='finding', target_id=finding_id,
                detail=f"Cross-ecosystem advisory candidate agreed: {justification}",
                session=db.session, actor=human_actor(current_user))
            trigger_finding_sync(finding_id)
            flash(gettext("Candidate confirmed; the finding was marked false positive."), "success")
        else:
            if not avs.record_cross_ecosystem_answer(db.session, finding_id, action, actor_id=current_user.id,
                                                     notes=notes):
                db.session.rollback()
                flash(gettext("The decision could not be saved; nothing was changed."), "danger")
                return redirect(target)
            if action == 'agree_keep_open':
                commit_audited_transaction(
                    'advisory_cross_ecosystem_agree_keep_open', target_type='finding', target_id=finding_id,
                    detail=f"Cross-ecosystem advisory candidate agreed, finding kept open as the CVE's only record: "
                           f"{summary}. {notes}".rstrip(),
                    session=db.session, actor=human_actor(current_user))
                flash(gettext("Candidate agreed; the finding stays open as the CVE's record in this test."), "info")
            else:
                commit_audited_transaction(
                    'advisory_cross_ecosystem_disagree', target_type='finding', target_id=finding_id,
                    detail=f"Cross-ecosystem advisory candidate disagreed (retained as valid finding): {summary}. "
                           f"{notes}",
                    session=db.session, actor=human_actor(current_user))
                flash(gettext("You disagreed with the candidate; the finding stays valid."), "info")
    except Exception as exc:
        db.session.rollback()
        internal_error_flash('CROSS_ECOSYSTEM_FEEDBACK', exc,
                             gettext("The decision could not be saved; nothing was changed."))
    return redirect(target)


@projects_bp.route('/finding/<int:finding_id>/cpe-check/feedback', methods=['POST'])
@login_required
@require_product_access('developer', resource='finding')
def cpe_check_feedback(finding_id):
    """CPE-02 part 8: a person's answer on the CPE check's card, for the finding's same-jar set (one decision).

    "Agree — mark false positive" (K1 = a) closes each included finding through the shared `mark_false_positive`
    path; "Agree — keep open" and "Disagree" (a note is required) only record the answer. A sibling whose own result
    is anything but refuted or likely refuted, or that something at package level confirms, is never included.
    The answer, any false positives and the audit rows commit together.
    """
    from models.native import NativeFinding
    from services import cpe_check_service as ccs
    from services.action_capability_service import ActionCapabilityService
    from utils.audit import commit_audited_transaction

    target = url_for('projects.finding_details', finding_id=finding_id) + '#cpeCheckCard'
    finding = db.session.get(NativeFinding, finding_id)
    if not finding:
        flash(gettext("Finding not found."), "danger")
        return redirect(url_for('dashboard.index'))

    action = request.form.get('action', '').strip().lower()
    # FP-DECISION-CARD-01: the card's "This check is wrong" button posts here with the card's `reason` field.
    notes = (request.form.get('notes') or request.form.get('reason') or '').strip()[:ccs.MAX_NOTE_CHARS]
    if action not in ccs.HUMAN_ACTIONS:
        flash(gettext("Invalid action specified."), "danger")
        return redirect(target)
    decision = (ActionCapabilityService.can_finding_agree_cpe_fp if action == ccs.AGREE_FP
                else ActionCapabilityService.can_finding_cpe_feedback)(db.session, current_user, finding)
    if not decision:
        flash(decision.reason, "warning")
        return redirect(target)
    if action == ccs.DISAGREE and not notes:
        flash(gettext("A note is required to disagree with the CPE check."), "warning")
        return redirect(target)

    try:
        dojo_service = current_app.config.get('FINDINGS_SERVICE') or current_app.config.get('DOJO_SERVICE')
        outcome = ccs.apply_feedback(db.session, finding, action, user=current_user, notes=notes,
                                     dojo_service=dojo_service)
        if finding_id not in outcome['applied']:
            db.session.rollback()
            flash(gettext("The decision could not be saved; nothing was changed."), "danger")
            return redirect(target)
        commit_audited_transaction(ccs.FEEDBACK_AUDIT_ACTION, target_type='finding', target_id=finding_id,
                                   detail=ccs.feedback_audit_detail(outcome, notes), session=db.session,
                                   actor=human_actor(current_user))
    except Exception as exc:
        db.session.rollback()
        internal_error_flash('CPE_CHECK_FEEDBACK', exc, gettext("The decision could not be saved; nothing was changed."))
        return redirect(target)

    for closed_id in outcome['closed']:
        trigger_finding_sync(closed_id)
    if action == ccs.AGREE_FP:
        flash(ngettext("CPE check agreed: %(num)s finding marked false positive.",
                       "CPE check agreed: %(num)s findings marked false positive.", len(outcome['closed'])),
              "success")
    elif action == ccs.AGREE_KEEP_OPEN:
        flash(gettext("CPE check agreed; the finding stays open."), "info")
    else:
        flash(gettext("You disagreed with the CPE check; the finding stays open."), "info")
    return redirect(target)


@projects_bp.route('/finding/<int:finding_id>/decision', methods=['POST'])
@login_required
@require_product_access('viewer', resource='finding')
def finding_decision(finding_id):
    """FP-DECISION-CARD-01: the finding page's decision card. "Mark false positive" or "Valid — keep open", for this
    finding or for its artifact (the CPE check's same-jar set, resolved here from the stored rows, never from the
    form), with one reason. The same two capability decisions the card was drawn with; one transaction per click
    (`fp_decision_service.apply_decision` stages every record, the primary's audit row commits it). A user without
    access to the project is turned away by `require_product_access`; one with less than developer access gets 403."""
    from models.native import NativeFinding
    from services import fp_decision_service as fps
    from services.action_capability_service import ActionCapabilityService
    from utils.audit import commit_audited_transaction

    target = safe_local_path(url_for('projects.finding_details', finding_id=finding_id) + '#fpDecisionCard') or '/'
    finding = db.session.get(NativeFinding, finding_id)
    if not finding:
        flash(gettext("Finding not found."), "danger")
        return redirect(safe_local_path(url_for('dashboard.index')) or '/')

    choice = request.form.get('decision', '').strip().lower()
    scope = (request.form.get('scope') or fps.SCOPE_FINDING).strip().lower()
    reason = request.form.get('reason', '').strip()[:fps.MAX_REASON_CHARS]
    if choice not in fps.DECISIONS or scope not in fps.SCOPES:
        flash(gettext("Invalid action specified."), "danger")
        return redirect(target)
    checks = fps.checks_for(db.session, finding)
    decision = (ActionCapabilityService.can_finding_decide_fp if choice == fps.DECISION_FP
                else ActionCapabilityService.can_finding_decide)(db.session, current_user, finding, checks=checks)
    if not decision:
        if not decision.permitted:
            # A viewer (or reporter) on the project sees the card without its form; a POST anyway is refused outright.
            abort(403)
        flash(decision.reason, "warning")
        return redirect(target)
    if not reason:
        flash(gettext("A reason is required to decide."), "warning")
        return redirect(target)

    try:
        dojo_service = current_app.config.get('FINDINGS_SERVICE') or current_app.config.get('DOJO_SERVICE')
        outcome = fps.apply_decision(db.session, finding, decision=choice, scope=scope, reason=reason,
                                     user=current_user, dojo_service=dojo_service, checks=checks)
        commit_audited_transaction(outcome['audit_action'], target_type='finding', target_id=finding_id,
                                   detail=outcome['audit_detail'], session=db.session,
                                   actor=human_actor(current_user))
    except fps.DecisionRefused as exc:
        db.session.rollback()
        flash(str(exc), "warning")
        return redirect(target)
    except Exception as exc:
        db.session.rollback()
        internal_error_flash('FP_DECISION', exc, gettext("The decision could not be saved; nothing was changed."))
        return redirect(target)

    for closed_id in outcome['closed']:
        trigger_finding_sync(closed_id)
    if outcome['closed']:
        # AI-BULK-01's helper, once: a review of the person's decision is queued only where the AI's latest view does
        # not already back it, for the worker (no thread per finding, no trigger_ai_review in a loop).
        from services.ai_review_service import queue_reviews_for_bulk_false_positives
        try:
            queue_reviews_for_bulk_false_positives(
                current_app._get_current_object(), db.session, {fid: reason for fid in outcome['closed']},
                current_user.email, current_user.name, is_sec_admin=decision_is_revert_protected(current_user.role))
        except Exception:
            db.session.rollback()
            logger.exception("Decision card: the AI reviews of finding #%s's decision could not be queued", finding_id)
    if choice == fps.DECISION_FP:
        if len(outcome['closed']) > 1:
            flash(gettext("%(n)s findings marked false positive.", n=len(outcome['closed'])), "success")
        else:
            flash(gettext("Finding marked false positive."), "success")
    else:
        flash(gettext("Recorded: the finding stays open and valid."), "info")
    return redirect(target)
