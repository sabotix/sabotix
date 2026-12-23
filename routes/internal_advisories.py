"""INV-03 part 2: the internal advisory pages (the security team's own zero-day record).

Plan: internal plan INV-03. Thin: the reads are `internal_advisory_view_service`'s, the writes
`internal_advisory_service`'s (which checks the role again and writes the audit rows).

- `/advisories/internal/` the list; `/advisories/internal/<id>` the page (K6 a; `/cve/INT-<id>` redirects here).
- `/advisories/internal/<id>/pending.json` (INV-10, staff) how many matches Inventory Watch has not opened, read after the
  page is drawn because it runs the matcher.
- `/advisories/internal/new`, `/<id>/edit` the form; `/<id>/preview` what publishing would do (Inventory Watch's
  `evaluate` for this advisory only, nothing written); `/<id>/publish`, `/<id>/withdraw`, `/<id>/link-cve` (part 3:
  the CVE given later to an advisory published without one) (POST, CSRF).

Who: staff (admin, sec_admin) write and see everything; a manager reads everything; anyone else reads a published
advisory that affects a project they hold a grant on (otherwise 404, the advisory's existence is not confirmed).
A refusal written for the person is an `AdminInputError` shown as it is; any other failure is a fixed message with a
reference (`utils.errors.internal_error_flash`).
"""
from flask import Blueprint, abort, current_app, flash, jsonify, redirect, render_template, request, url_for
from flask_babel import gettext, ngettext
from flask_login import current_user, login_required

from models import db
from services import internal_advisory_view_service as view
from utils.errors import AdminInputError

internal_advisories_bp = Blueprint('internal_advisories', __name__, url_prefix='/advisories/internal')


def _require_writer():
    if not view.may_write(current_user):
        abort(403)


def _settings():
    return current_app.config.get('SETTINGS_SERVICE')


def _submitted():
    """The form's fields, as the service takes them, and its affected rows as typed (for a re-drawn form)."""
    form = request.form
    columns = [form.getlist(name) for name in ('affected_ecosystem', 'affected_package', 'affected_range',
                                               'affected_fixed')]
    width = max((len(c) for c in columns), default=0)
    rows = []
    for index in range(width):
        eco, package, rng, fixed = (c[index] if index < len(c) else '' for c in columns)
        if not (package.strip() or rng.strip() or fixed.strip()):
            continue
        rows.append({'ecosystem': eco, 'package': package, 'vulnerable_version_range': rng,
                     'first_patched_version': fixed})
    fields = {'title': form.get('title', ''), 'description': form.get('description', ''), 'cve': form.get('cve', ''),
              'severity': form.get('severity', ''), 'cvss_score': form.get('cvss_score', ''),
              'cvss_vector': form.get('cvss_vector', ''), 'references': form.get('references', '')}
    return fields, rows


def _form_page(advisory, fields, rows, status=200, error=None):
    from services.internal_advisory_service import SEVERITIES, references_of
    if fields is None:
        fields = {'title': '', 'description': '', 'cve': '', 'severity': '', 'cvss_score': '', 'cvss_vector': '',
                  'references': ''}
        if advisory is not None:
            fields = {'title': advisory.title or '', 'description': advisory.description or '',
                      'cve': advisory.cve or '', 'severity': advisory.severity or '',
                      'cvss_score': '' if advisory.cvss_score is None else str(advisory.cvss_score),
                      'cvss_vector': advisory.cvss_vector or '', 'references': '\n'.join(references_of(advisory))}
    shown = view.form_rows(advisory, rows)
    return render_template('internal_advisories/form.html', advisory=advisory, fields=fields, rows=shown,
                           ecosystems=view.ecosystems(db.session, extra=[r.get('ecosystem') for r in shown]),
                           severities=SEVERITIES, error=error), status


def _load(internal_id):
    from models.native import NativeInternalAdvisory
    advisory = db.session.get(NativeInternalAdvisory, internal_id)
    if advisory is None:
        abort(404)
    return advisory


@internal_advisories_bp.route('/')
@login_required
def index():
    rows = view.list_advisories(db.session, current_user)
    return render_template('internal_advisories/list.html', rows=rows, can_write=view.may_write(current_user),
                           reads_all=view.reads_all(current_user))


@internal_advisories_bp.route('/<int:internal_id>')
@login_required
def detail(internal_id):
    data = view.detail(db.session, internal_id, current_user)
    if data is None:
        abort(404)
    return render_template('internal_advisories/detail.html', page=data)


@internal_advisories_bp.route('/<int:internal_id>/pending.json')
@login_required
def pending(internal_id):
    """INV-10: {'pending', 'switch_on', 'message'} for the detail page's band. Staff only (403 otherwise); `message`
    is set only while the switch is off and something is pending. Reads only: the transaction is rolled back."""
    _require_writer()
    advisory = _load(internal_id)
    try:
        result = view.pending_matches(db.session, advisory, settings=_settings())
    except Exception as exc:  # noqa: BLE001 -- the text of an unexpected error never reaches the page (SEC-07)
        db.session.rollback()
        from utils.errors import internal_error_response
        return internal_error_response('internal_advisory_pending', exc, 'the pending matches')
    db.session.rollback()
    message = None
    if not result['switch_on'] and result['pending'] > 0:
        message = ngettext('The switch is off: %(num)d match was not opened.',
                           'The switch is off: %(num)d matches were not opened.', result['pending'])
    resp = jsonify({'pending': result['pending'], 'switch_on': result['switch_on'], 'message': message})
    resp.headers['Cache-Control'] = 'no-store'
    return resp


@internal_advisories_bp.route('/new', methods=['GET', 'POST'])
@login_required
def new():
    from services import internal_advisory_service as ias
    _require_writer()
    if request.method == 'GET':
        return _form_page(None, None, None)
    fields, rows = _submitted()
    try:
        advisory = ias.create_draft(db.session, current_user, affected=rows, **fields)
    except AdminInputError as exc:
        db.session.rollback()
        return _form_page(None, fields, rows, status=400, error=exc.user_message())
    except Exception as exc:  # noqa: BLE001 -- the text of an unexpected error never reaches the page (SEC-07)
        db.session.rollback()
        from utils.errors import internal_error_flash
        internal_error_flash('internal_advisory_create', exc, gettext('The draft could not be saved.'))
        return _form_page(None, fields, rows, status=500)
    flash(gettext('Draft %(id)s saved. It affects nothing until it is published.', id=advisory.advisory_id),
          'success')
    return redirect(url_for('internal_advisories.detail', internal_id=advisory.id))


@internal_advisories_bp.route('/<int:internal_id>/edit', methods=['GET', 'POST'])
@login_required
def edit(internal_id):
    from services import internal_advisory_service as ias
    _require_writer()
    advisory = _load(internal_id)
    if advisory.status == ias.STATUS_WITHDRAWN:
        flash(gettext('A withdrawn advisory cannot be changed.'), 'warning')
        return redirect(url_for('internal_advisories.detail', internal_id=internal_id))
    if request.method == 'GET':
        return _form_page(advisory, None, None)
    fields, rows = _submitted()
    try:
        advisory = ias.update(db.session, internal_id, current_user, affected=rows, settings=_settings(), **fields)
    except AdminInputError as exc:
        db.session.rollback()
        return _form_page(_load(internal_id), fields, rows, status=400, error=exc.user_message())
    except Exception as exc:  # noqa: BLE001
        db.session.rollback()
        from utils.errors import internal_error_flash
        internal_error_flash('internal_advisory_update', exc, gettext('The advisory could not be saved.'))
        return _form_page(_load(internal_id), fields, rows, status=500)
    saved = gettext('Advisory %(id)s saved.', id=advisory.advisory_id)
    if advisory.status == ias.STATUS_PUBLISHED:
        _flash_opened(getattr(advisory, 'opened_now', None), saved)
    else:
        flash(saved, 'success')
    return redirect(url_for('internal_advisories.detail', internal_id=internal_id))


@internal_advisories_bp.route('/<int:internal_id>/preview')
@login_required
def preview(internal_id):
    from services import internal_advisory_service as ias
    _require_writer()
    advisory = _load(internal_id)
    if advisory.status == ias.STATUS_WITHDRAWN:
        flash(gettext('A withdrawn advisory has nothing to preview.'), 'warning')
        return redirect(url_for('internal_advisories.detail', internal_id=internal_id))
    try:
        result = view.preview(db.session, advisory, settings=_settings())
    except Exception as exc:  # noqa: BLE001
        db.session.rollback()
        from utils.errors import internal_error_flash
        internal_error_flash('internal_advisory_preview', exc, gettext('The preview could not be computed.'))
        return redirect(url_for('internal_advisories.detail', internal_id=internal_id))
    html = render_template('internal_advisories/preview.html', advisory=advisory, preview=result)
    db.session.rollback()   # the preview only read; its savepoint is gone, end the transaction too
    return html


@internal_advisories_bp.route('/<int:internal_id>/publish', methods=['POST'])
@login_required
def publish(internal_id):
    from services import internal_advisory_service as ias
    _require_writer()
    _load(internal_id)
    try:
        advisory = ias.publish(db.session, internal_id, current_user, settings=_settings())
    except AdminInputError as exc:
        db.session.rollback()
        flash(exc.user_message(), 'warning')
        return redirect(url_for('internal_advisories.detail', internal_id=internal_id))
    except Exception as exc:  # noqa: BLE001
        db.session.rollback()
        from utils.errors import internal_error_flash
        internal_error_flash('internal_advisory_publish', exc, gettext('The advisory could not be published.'))
        return redirect(url_for('internal_advisories.detail', internal_id=internal_id))
    _flash_opened(getattr(advisory, 'opened_now', None),
                  gettext('Advisory %(id)s published.', id=advisory.advisory_id))
    return redirect(url_for('internal_advisories.detail', internal_id=internal_id))


@internal_advisories_bp.route('/<int:internal_id>/withdraw', methods=['POST'])
@login_required
def withdraw(internal_id):
    from services import internal_advisory_service as ias
    _require_writer()
    _load(internal_id)
    try:
        advisory = ias.withdraw(db.session, internal_id, current_user, reason=request.form.get('reason', ''))
    except AdminInputError as exc:
        db.session.rollback()
        flash(exc.user_message(), 'warning')
        return redirect(url_for('internal_advisories.detail', internal_id=internal_id))
    except Exception as exc:  # noqa: BLE001
        db.session.rollback()
        from utils.errors import internal_error_flash
        internal_error_flash('internal_advisory_withdraw', exc, gettext('The advisory could not be withdrawn.'))
        return redirect(url_for('internal_advisories.detail', internal_id=internal_id))
    flash(gettext('Advisory %(id)s withdrawn. Its Inventory Watch findings close as out of scope.',
                  id=advisory.advisory_id), 'success')
    return redirect(url_for('internal_advisories.detail', internal_id=internal_id))


@internal_advisories_bp.route('/<int:internal_id>/link-cve', methods=['POST'])
@login_required
def link_cve(internal_id):
    """INV-03 part 3: link the CVE a published advisory was given later (`internal_advisory_service.relink_cve`)."""
    from services import internal_advisory_service as ias
    _require_writer()
    _load(internal_id)
    try:
        advisory = ias.relink_cve(db.session, internal_id, current_user, cve=request.form.get('cve', ''))
    except AdminInputError as exc:
        db.session.rollback()
        flash(exc.user_message(), 'warning')
        return redirect(url_for('internal_advisories.detail', internal_id=internal_id))
    except Exception as exc:  # noqa: BLE001
        db.session.rollback()
        from utils.errors import internal_error_flash
        internal_error_flash('internal_advisory_cve_link', exc, gettext('The CVE could not be linked.'))
        return redirect(url_for('internal_advisories.detail', internal_id=internal_id))
    outcome = getattr(advisory, 'relinked', None) or {}
    flash(gettext('%(cve)s linked to advisory %(id)s.', cve=advisory.cve, id=advisory.advisory_id) + ' '
          + gettext('Inventory Watch findings: %(rekeyed)d now carry the CVE, %(merged)d closed as duplicates of the '
                    'finding already held for it.', rekeyed=len(outcome.get('rekeyed') or []),
                    merged=len(outcome.get('merged') or [])), 'success')
    return redirect(url_for('internal_advisories.detail', internal_id=internal_id))


def _flash_opened(result, saved):
    """The saved message, and what Inventory Watch did with it (K2 a)."""
    if result is None:
        flash(saved + ' ' + gettext('Inventory Watch could not open its findings now; the nightly run opens them.'),
              'warning')
    elif not result.get('enabled'):
        flash(saved + ' ' + gettext('Inventory Watch is switched off: no finding was opened.'), 'success')
    else:
        created = int(result.get('created') or 0)
        flash(saved + ' ' + ngettext('Inventory Watch opened %(num)d finding.',
                                     'Inventory Watch opened %(num)d findings.', created), 'success')
