"""ADV-14: the Relocated risk page -- where the CVEs a scanner put on the wrong package actually are.

Phase 2: read-only rows from the stored advisory verdicts (`services/derived_finding_service.relocated_risk_groups`).
Every signed-in user may open it; what it lists is narrowed to the projects they may see: admin and sec_admin
everything, everyone else the projects they hold an explicit grant on, and nothing at all without one
(`access_service.granted_project_scope`, the same rule as /reports/issues). A `product_id` filter only narrows that:
a project outside the scope lists nothing, like one without rows.

Phase 5: a second table lists the derived findings that exist (same scope), and an admin may withdraw one or all of
them (`withdraw`, POST, CSRF, audited). Withdrawing is how derived findings are taken back; switching
ADV_DERIVED_FINDINGS_ENABLED off only stops new ones.
"""
from flask import Blueprint, abort, flash, redirect, render_template, request, url_for
from flask_babel import gettext
from flask_login import current_user, login_required

from models import db

relocated_risk_bp = Blueprint('relocated_risk', __name__)


@relocated_risk_bp.route('/advisory/relocated-risk')
@login_required
def index():
    from services.access_service import granted_project_scope
    from services.derived_finding_service import (
        derived_enabled, derived_findings_rows, not_in_scan_rows, reason_label, relocated_risk_groups, view_totals,
    )

    scope = granted_project_scope(current_user)
    # The Project is `product_id`; the old `project_id` is no longer read (ALIAS-CLEANUP-01).
    project_id = request.args.get('product_id', type=int)
    in_scope = relocated_risk_groups(db.session, scope)
    rows = [row for row in in_scope if project_id is None or row['project_id'] == project_id]
    finding_id = request.args.get('finding_id', type=int)
    if request.args.get('finding_id') and finding_id is None:
        abort(400)
    all_derived_rows = derived_findings_rows(db.session, scope)
    derived_rows = [row for row in all_derived_rows
                    if (project_id is None or row['project_id'] == project_id)
                    and (finding_id is None or row['id'] == finding_id)]
    # ADV-28 part 7: packages the advisory names that no scan of the project reports and whose version is unknown.
    absent_rows = not_in_scan_rows(db.session, scope)
    # The dropdown names only projects that have a row in the viewer's scope.
    projects = sorted({(row['project_id'], row['project_name']) for row in in_scope}
                      | {(row['project_id'], row['project_name'])
                         for row in all_derived_rows}
                      | {(row['project_id'], row['project_name']) for row in absent_rows},
                      key=lambda p: (p[1] or '', p[0]))
    role = getattr(current_user, 'role', None)
    from services.derived_finding_service import relocation_withdrawal_count
    withdraw_all_count = relocation_withdrawal_count(db.session) if role == 'admin' else 0
    # SELECTOR-STD-01 P9: the same Projects as a `ui.scope_select` set, from the rows above (no statement of its own).
    from services.scope_options_service import options_from_rows
    return render_template('advisory/relocated_risk.html', rows=rows, totals=view_totals(rows), projects=projects,
                           project_options=options_from_rows('view', 'project', projects=projects),
                           current_project_id=project_id, current_finding_id=finding_id,
                           withdraw_all_count=withdraw_all_count, reason_label=reason_label, derived_rows=derived_rows,
                           not_in_scan=[row for row in absent_rows
                                        if project_id is None or row['project_id'] == project_id],
                           derived_on=derived_enabled(), is_privileged=role in ('admin', 'sec_admin'),
                           can_withdraw=role == 'admin')


@relocated_risk_bp.route('/advisory/relocated-risk/withdraw', methods=['POST'])
@login_required
def withdraw():
    """Withdraw selected derived findings, or all relocation findings. Admin only."""
    if current_user.role != 'admin':
        abort(403)
    from services.derived_finding_service import withdraw_derived_findings, withdraw_selected_findings
    from utils.safe_redirect import safe_local_path
    destination = safe_local_path(request.form.get('next')) or url_for('relocated_risk.index')
    finding_ids = request.form.getlist('finding_id')
    if finding_ids:
        result = withdraw_selected_findings(db.session, current_user, finding_ids)
    elif request.form.get('scope') == 'all':
        result = withdraw_derived_findings(db.session, current_user)
    else:
        flash(gettext('Choose a derived finding to withdraw.'), 'warning')
        return redirect(destination)
    if result['failed']:
        flash(gettext('Withdrew %(num)s derived finding(s); %(failed)s could not be withdrawn.',
                      num=result['withdrawn'], failed=result['failed']), 'warning')
    else:
        flash(gettext('Withdrew %(num)s derived finding(s).', num=result['withdrawn']), 'success')
    return redirect(destination)
