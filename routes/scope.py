"""SELECTOR-STD-01 P1: the search behind `ui.scope_select` when a picker has more options than a page embeds.

`GET /scope/options?action=&kind=&product_id=&project_id=&level=&q=` answers with the signed-in person's own
`services.scope_options_service.options_for(...)` set for that action, filtered by `q` and cut to
`SCOPE_SEARCH_LIMIT` rows. It reads only the set `options_for` built, so it discloses no id and no name the picker's
own page would not have embedded; a person who may not act gets `[]`, never everything. Read-only; no state changes.
"""
from flask import Blueprint, abort, jsonify, request
from flask_login import current_user

from services import scope_options_service as scope
from utils.cache_headers import no_store

scope_bp = Blueprint('scope', __name__, url_prefix='/scope')


@scope_bp.app_template_global('scope_embed_limit')
def _scope_embed_limit():
    """The most options a picker embeds in its page (a constant; above it the control calls this endpoint)."""
    return scope.SCOPE_EMBED_LIMIT


scope_bp.add_app_template_global(scope.scope_groups, 'scope_groups')   # ui.scope_select groups Projects by Product
scope_bp.add_app_template_global(scope.scope_environments, 'scope_environments')   # scope mode: Environments under a Project


def _id_arg(name):
    raw = request.args.get(name, '').strip()
    if not raw:
        return None
    if not (raw.isascii() and raw.isdigit()):
        abort(400)
    value = int(raw)
    if not 0 < value <= scope.MAX_ID:
        abort(400)
    return value


@scope_bp.route('/options')
def options():
    if not getattr(current_user, 'is_authenticated', False):
        abort(401)
    action = request.args.get('action', '')
    kind = request.args.get('kind', '')
    # A name outside the whitelist is an unknown picker, not a malformed one.
    if action not in scope.ACTIONS or kind not in scope.KINDS:
        abort(404)
    product_id = _id_arg('product_id')
    project_id = _id_arg('project_id')
    level = request.args.get('level') or None
    try:
        picked = scope.options_for(current_user, action, product_id=product_id, project_id=project_id, kind=kind,
                                   level=level)
    except ValueError:
        # The service refuses an unknown level, a level on a class that takes none, an Environment kind without its
        # Project: all a malformed request.
        abort(400)
    rows, matched = scope.search_rows(picked, kind, request.args.get('q', ''))
    response = jsonify({
        'action': action,
        'kind': kind,
        'total': picked.total,
        'matched': matched,
        'rows': [scope.row_payload(kind, row) for row in rows],
    })
    return no_store(response)
