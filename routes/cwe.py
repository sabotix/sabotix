"""CVP-09 part 2 -- `/cwe/<n>`: the in-app CWE page, drawn without network access.

The view model is `services.cwe_page_service.build_cwe_page` (the catalogue entry, which is the same for every viewer,
and the open code findings in the projects this viewer may see). This module only reads the address, resolves the
viewer's scope (failing closed), and maps the service's three answers to a response:

* a page (200),
* `None` -- a number the bundled catalogue does not know and the viewer sees no open finding for (K1 b): 404, drawn
  as a CWE-specific not-found page (the catalogue's version and date, a link to MITRE's definition); every other 404
  (a malformed number, the alias route's refusal) stays the generic page,
* `CatalogueUnavailable` -- the bundled catalogue cannot be read (K4 a): a 500 page with a reference, never a page
  that passes a missing definition off as data. The exception's text goes to the log under that reference only.

`/cwe/89` is the canonical address. `CWE-89`, `cwe-89` and `0089` redirect to it (301); zero, a sign, a decimal point
or more than six digits is a 404.
"""
from datetime import date

from flask import Blueprint, abort, jsonify, redirect, render_template, request, url_for
from flask_login import current_user, login_required

from models import db

cwe_bp = Blueprint('cwe', __name__, url_prefix='/cwe')


def _released(value):
    """The catalogue's release date as a date (the template localizes it), or None when it is not an ISO date."""
    try:
        return date.fromisoformat(value) if value else None
    except ValueError:
        return None


def _catalogue_unavailable(exc):
    """The 500 for an unreadable bundled catalogue (K4 a): a reference, never the exception's text."""
    from routes.errors import error_page, wants_json
    from utils.errors import log_internal_error
    db.session.rollback()
    reference = log_internal_error('CWE_PAGE', exc)
    if wants_json():
        return jsonify({'error': 'internal_error', 'reference': reference}), 500
    return error_page(500, reference=reference)


@cwe_bp.route('/<int:n>')
@login_required
def cwe_detail(n):
    from services.cwe_page_service import (CatalogueUnavailable, build_cwe_page, normalize_cwe_id,
                                           resolve_viewer_scope, unknown_cwe)

    number = normalize_cwe_id(str(n))
    if number is None:
        abort(404)
    # `/cwe/0089` reaches here as the integer 89: send it to the canonical address.
    if request.path.rstrip('/').rsplit('/', 1)[-1] != str(number):
        return redirect(url_for('cwe.cwe_detail', n=number), code=301)

    scope = resolve_viewer_scope(db.session, current_user)
    try:
        page = build_cwe_page(db.session, number, product_ids=scope.product_ids, scope_failed=scope.failed,
                              scoped=scope.narrowed)
        unknown = unknown_cwe(number) if page is None else None
    except CatalogueUnavailable as exc:
        return _catalogue_unavailable(exc)
    if page is None:
        return render_template('cwe/not_found.html', page=unknown, released=_released(unknown.catalogue_date)), 404
    from services.issue_rule_view_service import identifier_rules
    rules = identifier_rules(db.session, current_user, page.cwe_id)
    return render_template('cwe/detail.html', page=page, released=_released(page.catalogue_date), identifier_rules=rules)


@cwe_bp.route('/<raw>')
@login_required
def cwe_alias(raw):
    """`CWE-89`, `cwe-89` and the like: the canonical page, or a 404 for anything that is not a CWE number."""
    from services.cwe_page_service import normalize_cwe_id

    number = normalize_cwe_id(raw)
    if number is None:
        abort(404)
    return redirect(url_for('cwe.cwe_detail', n=number), code=301)
