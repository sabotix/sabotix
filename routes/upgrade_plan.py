"""UPG-01 part 2: the upgrade plan of one project (internal plan UPG-01).

`/project/<id>/upgrade-plan`: per package (its installed versions as chips), the version to move to and what that closes (by
severity, with the KEV count), what the plan cannot say, and the open INTG-12 group issue of that component when there
is one (K5 a: shown, never opened from here). `/project/<id>/upgrade-plan.csv` is the same rows as a file. Read only
except for the export's audit row. The rows are `services/upgrade_plan_service.build`.

Access is the project page's (CVP-10): a viewer of the project (`require_product_access`), the exclusion policy's 404
(`routes.components._visible_project`), and an `?environment_id=` kept only when it belongs to the project
(`routes.projects._environment_in_project`). There is no installation-wide list.
"""
import csv
import io
import re
from datetime import datetime, timezone

from flask import Blueprint, Response, jsonify, render_template, request
from flask_babel import gettext
from flask_login import current_user, login_required

from models import db
from utils.auth import require_product_access
from utils.content_disposition import content_disposition

upgrade_plan_bp = Blueprint('upgrade_plan', __name__)

#: Rows per page of the screen (the CSV carries every row).
PAGE_SIZE = 100
#: The severities the CSV counts, in order.
SEVERITIES = ('Critical', 'High', 'Medium', 'Low', 'Info')
#: The CSV's header row. English and fixed: a file is read by other tools.
CSV_COLUMNS = ('Project', 'Environments', 'Ecosystem', 'Package', 'Installed', 'Target', 'Closes', 'Critical', 'High',
               'Medium', 'Low', 'Info', 'KEV', 'Unknown fix', 'Unorderable', 'Note', 'Issue', 'Fix at or below installed')

NOTE_NO_FIX = 'no_fix'
NOTE_UNORDERABLE = 'unorderable'
NOTE_PARTIAL = 'partial'
NOTE_AT_OR_BELOW = 'at_or_below'
#: The CSV's notes. English and fixed.
CSV_NOTES = {NOTE_NO_FIX: 'No known fix', NOTE_UNORDERABLE: 'Version order could not be read',
             NOTE_PARTIAL: 'Some findings have no known fix',
             NOTE_AT_OR_BELOW: 'Fix at or below the installed version (likely false positive)'}


def row_note(row):
    """The one note a row carries: why it has no target (`no_fix`, `unorderable`), or that its target leaves some
    findings open (`partial`); None for a row the target fully accounts for. A row whose only open findings name a fix
    at or below the installed version (UPG-01-F2) is `at_or_below`, never `no_fix`: its fix is not unknown."""
    return _note(row.target, row.unorderable, row.unknown_fix, row.at_or_below)


def _note(target, unorderable, unknown_fix, at_or_below):
    if target is None:
        if unorderable:
            return NOTE_UNORDERABLE
        return NOTE_AT_OR_BELOW if at_or_below and not unknown_fix else NOTE_NO_FIX
    if unknown_fix:
        return NOTE_PARTIAL
    return NOTE_AT_OR_BELOW if at_or_below else None


def package_note(package):
    """The note of a package row (the page folds the rows of its versions): why it has no target (`no_fix`,
    `unorderable`), else `unorderable` when one of its versions has no readable order, else `partial` when findings
    have no known fix; None when the targets account for everything. The CSV keeps `row_note` per version."""
    if package.target is not None and any(entry.target is None and entry.row.unorderable
                                          for entry in package.versions):
        return NOTE_UNORDERABLE
    return _note(package.target, package.unorderable, package.unknown_fix, package.at_or_below)


def _plan(project_id):
    """(project, environment id, environments [(id, name)], plan): the checks and the read both endpoints share."""
    from routes.components import _visible_project
    from routes.projects import _environment_in_project
    from services.component_inventory_service import project_environments
    from services.upgrade_plan_service import build
    project = _visible_project(project_id)
    environment_id = _environment_in_project(project_id, request.args.get('environment_id', type=int))
    environments = project_environments(db.session, project_id)
    return project, environment_id, environments, build(db.session, project_id, environment_id)


@upgrade_plan_bp.route('/project/<int:project_id>/upgrade-plan')
@login_required
@require_product_access('viewer', resource='product_via_project_kwarg')
def project_upgrade_plan(project_id):
    from services.upgrade_plan_service import CSV_MAX_ROWS, MAX_FINDINGS, group_packages, issue_links, summary
    project, environment_id, environments, plan = _plan(project_id)
    names = dict(environments)
    packages = group_packages(plan.rows)
    total = len(packages)
    pages = max(1, -(-total // PAGE_SIZE))
    page = min(max(request.args.get('page', 1, type=int) or 1, 1), pages)
    shown = packages[(page - 1) * PAGE_SIZE: page * PAGE_SIZE]
    links = issue_links(db.session, project_id, [entry.row for package in shown for entry in package.versions])
    rows = []
    for package in shown:
        issues = [link for link in (links.get((e.row.name, e.row.installed)) for e in package.versions) if link]
        rows.append({'package': package, 'note': package_note(package), 'issues': issues,
                     'environments': {e.row.installed: [names[i] for i in e.row.environment_ids if i in names]
                                      for e in package.versions}})
    from services.scope_options_service import options_from_rows
    return render_template('upgrade_plan/project.html', project=project, portfolio=project.product, plan=plan,
                           rows=rows, environments=environments, environment_id=environment_id,
                           environment_options=options_from_rows('read', 'environment', environments=environments,
                                                                 project_id=project_id),
                           selected_environment=names.get(environment_id), total=total, page=page, pages=pages,
                           page_size=PAGE_SIZE, max_findings=MAX_FINDINGS, csv_max_rows=CSV_MAX_ROWS,
                           can_export=0 < len(plan.rows) <= CSV_MAX_ROWS, summary=summary(plan.rows),
                           show_issues=any(item['issues'] for item in rows))


@upgrade_plan_bp.route('/project/<int:project_id>/upgrade-plan.csv')
@login_required
@require_product_access('viewer', resource='product_via_project_kwarg')
def project_upgrade_plan_csv(project_id):
    """The page's rows as a CSV, for the same scope. Refused whole (413, a fixed reason) above `CSV_MAX_ROWS` or when
    the scope was too large to build: a cut-off plan would pass for a complete one. Audited as `upgrade_plan_export`,
    committed before a byte is sent."""
    from services.upgrade_plan_service import CSV_MAX_ROWS, MAX_FINDINGS, issue_links
    from utils.audit import human_actor, log_action
    from utils.csv_safe import safe_cell
    project, environment_id, environments, plan = _plan(project_id)
    if plan.truncated:
        return jsonify({'error': 'too_large', 'limit': MAX_FINDINGS,
                        'detail': gettext('This scope has more than %(limit)s open package findings. Choose one environment and export again.', limit=MAX_FINDINGS)}), 413
    if len(plan.rows) > CSV_MAX_ROWS:
        return jsonify({'error': 'too_large', 'limit': CSV_MAX_ROWS,
                        'detail': gettext('This plan has more than %(limit)s rows. Choose one environment and export again.', limit=CSV_MAX_ROWS)}), 413
    names = dict(environments)
    links = issue_links(db.session, project_id, plan.rows)

    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator='\r\n')
    writer.writerow(CSV_COLUMNS)
    for row in plan.rows:
        link = links.get((row.name, row.installed))
        writer.writerow([
            safe_cell(project.name), safe_cell('; '.join(names[i] for i in row.environment_ids if i in names)),
            safe_cell(row.ecosystem), safe_cell(row.name), safe_cell(row.installed), safe_cell(row.target),
            row.closed_total, *(row.closes.get(severity, 0) for severity in SEVERITIES), row.kev, row.unknown_fix,
            row.unorderable, CSV_NOTES.get(row_note(row), ''),
            safe_cell(link.display_issue_url if link else None), row.at_or_below])
    payload = buffer.getvalue().encode('utf-8')

    scope = f'environment {environment_id}' if environment_id else 'all environments'
    log_action('upgrade_plan_export', 'project', project_id, detail=f'{len(plan.rows)} rows; scope: {scope}',
               session=db.session, commit=False, actor=human_actor(current_user))
    db.session.commit()
    filename = f'upgrade-plan-{_slug(project.name)}-{datetime.now(timezone.utc).strftime("%Y%m%d")}.csv'
    return Response(payload, content_type='text/csv; charset=utf-8', headers={
        'Content-Disposition': content_disposition(filename),
        'Content-Length': str(len(payload)),
        'Cache-Control': 'private, no-store',
        'X-Content-Type-Options': 'nosniff',
    })


def _slug(name):
    """A project name as a file-name part: letters, digits, dot, dash and underscore; anything else is a dash."""
    return re.sub(r'[^A-Za-z0-9._-]+', '-', str(name or '')).strip('-')[:60] or 'project'
