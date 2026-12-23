"""CVP-01 — `/cve/<CVE-ID>`: the in-app CVE page, drawn without network access.

ADV-12: the same path takes a GitHub advisory id. A GHSA our advisory table maps to exactly one CVE goes to that CVE's
page (`#packages`); any other GHSA gets its own page, drawn from the table.
CVP-12: one of OSV's own ids (MAL-, PYSEC-, GO-, RUSTSEC-, DRUPAL-, OSV-, EEF-, GSD-) is treated the same way, and an
advisory id this install holds nothing about (not in the table, on no open finding the viewer sees) answers 404 with
an empty state and the upstream link.

CVP-11 D: `POST /cve/<CVE-ID>/fetch-nvd`, the page's Fetch from NVD button (admin and sec_admin), fetches that one CVE
from NVD now (`nvd_content_service.fetch_one`). Drawing the page itself still never goes to the network.
"""
from flask import Blueprint, abort, current_app, flash, redirect, render_template, url_for
from flask_babel import gettext
from flask_login import current_user, login_required

from models import db

cve_bp = Blueprint('cve', __name__, url_prefix='/cve')

#: Who sees and may press Fetch from NVD (CVP-11 D): the roles that own the threat intel settings.
NVD_FETCH_ROLES = ('admin', 'sec_admin')


def may_fetch_from_nvd(user):
    return bool(getattr(user, 'is_authenticated', False)) and getattr(user, 'role', None) in NVD_FETCH_ROLES


def _viewer_scope():
    from services.portfolio_reach_service import viewer_scope
    try:
        return viewer_scope(current_user)
    except Exception:
        # Fail closed: an unresolvable scope shows no project, never every project.
        current_app.logger.warning("cve_detail: could not resolve the viewer's scope", exc_info=True)
        db.session.rollback()
        return []


@cve_bp.route('/<cve_id>')
@login_required
def cve_detail(cve_id):
    from services.cve_page_service import build_cve_page, normalize_cve_id, normalize_page_id

    page_id = normalize_page_id(cve_id)
    if page_id is None:
        abort(404)
    if page_id != cve_id:
        return redirect(url_for('cve.cve_detail', cve_id=page_id), code=301)
    from services.cve_page_service import internal_advisory_number
    internal = internal_advisory_number(page_id)
    if internal is not None:
        # INV-03 K6: an internal advisory has its own page, which checks who may read it.
        return redirect(url_for('internal_advisories.detail', internal_id=internal))
    if normalize_cve_id(page_id) is None:
        return _advisory_detail(page_id)
    page = build_cve_page(db.session, page_id, product_ids=_viewer_scope())
    # The button is drawn from the role alone, so the page reads no setting for it (its SELECT count stays the same);
    # a press while the switch is off is refused with a message that says so.
    # Nothing here mentions the CVE: the page renders its empty state, with status 404 (it may be new, or not exist).
    from services.issue_rule_view_service import identifier_rules
    rules = identifier_rules(db.session, current_user, page.cve)
    from services.finding_ledger_service import state_labels
    return (render_template('cve/detail.html', page=page, can_fetch_nvd=may_fetch_from_nvd(current_user),
                            identifier_rules=rules, state_labels=state_labels()),
            404 if page.unknown else 200)


@cve_bp.route('/<cve_id>/fetch-nvd', methods=['POST'])
@login_required
def fetch_from_nvd(cve_id):
    """CVP-11 D: fetch one CVE from NVD now and store it as its `nvd` source record. A POST with the CSRF token
    (CSRFProtect covers this blueprint), admin and sec_admin only, only for an id `normalize_cve_id` accepts as written.
    Refusals and failures come back as a message on the page, never as exception text."""
    from services import nvd_content_service as content
    from services.cve_page_service import normalize_cve_id
    from utils.audit import human_actor
    from utils.errors import internal_error_flash_class_only

    if not may_fetch_from_nvd(current_user):
        abort(403)
    cve = normalize_cve_id(cve_id)
    if cve is None or cve != cve_id:
        abort(404)
    back = redirect(url_for('cve.cve_detail', cve_id=cve))
    try:
        outcome = content.fetch_one(db.session, cve, settings=current_app.config.get('SETTINGS_SERVICE'),
                                    actor=human_actor(current_user))
    except Exception as exc:
        db.session.rollback()
        # The NVD client holds the API key in its headers: the log gets the class and the reference only.
        internal_error_flash_class_only('cve_fetch_nvd', exc, gettext('The NVD record could not be fetched.'))
        return back
    messages = {
        content.STORED: (gettext("NVD's record of %(cve)s is stored and shown below.", cve=cve), 'success'),
        content.NOT_FOUND: (gettext('NVD has no record of %(cve)s yet.', cve=cve), 'info'),
        content.UNREACHABLE: (gettext('NVD could not be reached. Try again later.'), 'warning'),
        content.COOLDOWN: (gettext('%(cve)s was fetched from NVD a few minutes ago. Try again later.', cve=cve),
                           'info'),
        content.SWITCHED_OFF: (gettext('Fetching from NVD is off. An admin or security admin turns on "Keep NVD '
                                       'descriptions, CVSS and CWE for the CVE pages" under Settings, Advisory.'),
                               'warning'),
        content.FEED_ON: (gettext('The intel feed is on, so this installation does not contact NVD.'), 'warning'),
        content.SETTINGS_UNREADABLE: (gettext('The settings could not be read, so nothing was sent to NVD. Try again '
                                              'later.'), 'warning'),
    }
    message, category = messages[outcome.code]
    flash(message, category)
    return back


def _advisory_detail(advisory_id):
    from services.advisory_identity import resolve_advisory_cves
    from services.cve_page_service import build_advisory_page

    try:
        with db.session.begin_nested():
            cve = resolve_advisory_cves(db.session, [advisory_id]).get(advisory_id)
    except Exception:
        current_app.logger.warning("cve_detail: advisory lookup failed for %s", advisory_id, exc_info=True)
        cve = None
    if cve:
        return redirect(url_for('cve.cve_detail', cve_id=cve, _anchor='packages'))
    page = build_advisory_page(db.session, advisory_id, product_ids=_viewer_scope())
    from services.finding_ledger_service import state_labels
    return render_template('cve/advisory.html', page=page, state_labels=state_labels()), 404 if page.unknown else 200
