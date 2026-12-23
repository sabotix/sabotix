"""Issue targets preview (ISSUE-AUTOBIND-01 part B): `/config/issue-targets`, for administrators and the security team.

Every Project with its Product, repository address, the target the resolution gives, the layer and the problem, with
counts per layer and filters, before `ISSUE_AUTO_TARGET_ENABLED` is turned on. **Check targets** (a POST that changes
nothing) reads each distinct (connection, target) pair of the rows shown from its tracker, now, and shows the answer
in the page it returns. The page writes nothing: no setting, no binding, no audit row (plan §8, Q4 a). Anyone else,
signed in or not, gets the 404 of a page that does not exist; the logic is in `services/issue_target_preview_service.py`.
"""
import time

from flask import Blueprint, abort, render_template, request
from flask_login import current_user, login_required

from services import issue_target_preview_service as preview

issue_target_preview_bp = Blueprint('issue_target_preview', __name__)

ROLES = ('admin', 'sec_admin')


def _staff_only():
    if getattr(current_user, 'role', None) not in ROLES:
        abort(404)


def _render(data, layer, problem, q, checks=None, summary=None):
    return render_template('config/issue_targets.html', data=data, layer=layer, problem=problem, q=q, checks=checks,
                           summary=summary, preview=preview, limit=preview.CHECK_LIMIT)


@issue_target_preview_bp.route('/config/issue-targets')
@login_required
def page():
    _staff_only()
    layer, problem, q = preview.clean_filters(request.args.get('layer'), request.args.get('problem'),
                                              request.args.get('q'))
    return _render(preview.build(layer, problem, q), layer, problem, q)


@issue_target_preview_bp.route('/config/issue-targets/check', methods=['POST'])
@login_required
def check():
    """Check targets: the pairs of the rows the form's filters keep, read live and in order (at most
    `CHECK_LIMIT`). The page that comes back holds the result; nothing is stored."""
    _staff_only()
    layer, problem, q = preview.clean_filters(request.form.get('layer'), request.form.get('problem'),
                                              request.form.get('q'))
    data = preview.build(layer, problem, q)
    started = time.monotonic()
    checks = preview.run_checks(data.shown)
    summary = preview.check_summary(checks, time.monotonic() - started)
    return _render(data, layer, problem, q, checks=checks, summary=summary)
