"""PROD-05 (K18 b): the licence page, the one page an installation without a valid licence opens.

`GET /licence/` shows what the installed licence is, what it allows and how much of it is used. An administrator or
security administrator also gets the two ways to install a licence, both through `licence_service.install_licence`,
which verifies it, keeps the "newer `issued_at` wins" rule and writes the audit row: a file upload (`POST
/licence/upload`) and, since PROD-05-F, fetching it from the feed service with the licence key (`POST /licence/fetch`,
`services/licence_fetch_service.py`). Everyone else gets a plain information page with no form. `licence_gate` lets this
blueprint through while the installation is locked and sends everything else here.

Standalone pages (no application shell, no menu): `templates/licence/page.html`. Only a signed-in person sees them: the
sign-in stays Keycloak's and the page asks for no identity of its own.
"""
import logging

from flask import Blueprint, abort, flash, redirect, render_template, request, url_for
from flask_babel import gettext
from flask_login import current_user, login_required

from models import db
from services import intel_feed_client, licence_fetch_service, licence_gate, licence_service, licence_usage_service
from services.integrations import netcheck
from utils.audit import human_actor
from utils.errors import internal_error_flash
from utils.safe_redirect import safe_local_path

logger = logging.getLogger(__name__)

licence_bp = Blueprint('licence', __name__, url_prefix='/licence')

#: Roles that see the whole page and may install a licence.
MANAGER_ROLES = ('admin', 'sec_admin')
#: The room the form around the file takes beside the licence file's 64 KiB.
FORM_ALLOWANCE = 8 * 1024


def setting_key_max():
    from services.setting_registry import LICENCE_KEY_MAX_LENGTH
    return LICENCE_KEY_MAX_LENGTH


def _date(moment):
    return licence_service._date_text(moment)


def headline(state):
    """(title, detail) for the licence state: fixed sentences in the reader's language, nothing from the licence file
    except its dates and its kind."""
    status = state['status']
    licence = state.get('licence') or {}
    trial = licence.get('kind') == licence_service.KIND_TRIAL
    if status == licence_service.ACTIVE:
        if trial:
            return (gettext('Trial licence'),
                    gettext('The trial runs until %(date)s.', date=_date(licence['not_after'])))
        return (gettext('Licence valid'),
                gettext('The licence runs until %(date)s.', date=_date(licence['not_after'])))
    if status == licence_service.NOT_INSTALLED:
        if not state['required']:
            # Open edition (no `SECOPS_LICENCE_REQUIRED`): nothing needs a licence, and the page must not say so. The
            # sentence is the Vuln Intelligence card's own (`intel_feed_card_service.licence_sentence`).
            return gettext('No licence is installed'), gettext(
                'No licence is installed, and this installation does not require one.')
        return gettext('No licence is installed'), gettext('This installation needs a licence to run.')
    if status == licence_service.EXPIRED:
        if trial:
            return gettext('The trial has ended'), gettext('The trial ended on %(date)s.', date=_date(state['since']))
        return gettext('The licence has expired'), gettext('The licence expired on %(date)s.',
                                                          date=_date(state['since']))
    if status == licence_service.NOT_YET_VALID:
        return gettext('The licence is not valid yet'), gettext('The licence is valid from %(date)s.',
                                                               date=_date(state['since']))
    if status == licence_service.INVALID:
        if state['reason'] == licence_service.CLOCK_ROLLBACK:
            return gettext("The server's clock is wrong"), licence_service.clock_rollback_text(state)
        return (gettext('The installed licence is not valid'),
                licence_service.refusal_text(state['reason'] or 'not_a_licence'))
    return (gettext('The licence is not active'),
            str(licence_service.SERVICE_REASON_TEXTS.get(state['reason'], licence_service._SERVICE_REASON_OTHER)))


def _saved_feed_settings():
    """(the saved feed address, whether a licence key is saved) for the fetch form; the key itself never leaves the
    settings. Settings that cannot be read are shown as empty: the form still works with what is typed."""
    try:
        from services.settings_service import SettingsService
        settings = SettingsService()
        address = str(settings.get(intel_feed_client.ADDRESS_SETTING) or '').strip()
        return address, bool(str(settings.get(intel_feed_client.KEY_SETTING) or '').strip())
    except Exception:
        db.session.rollback()
        logger.warning('[LICENCE] the saved feed settings could not be read for the licence page', exc_info=True)
        return '', False


def _read_state():
    try:
        return licence_service.licence_status(db.session)
    except Exception as exc:
        db.session.rollback()
        logger.error('[LICENCE] the licence page could not read the licence (%s)', type(exc).__name__, exc_info=True)
        return None


@licence_bp.route('/', methods=['GET'])
@login_required
def page():
    """The licence page. Full for an administrator or security administrator; for anyone else a short note while the
    installation is locked (and a 403 while it is not: they have nothing to do here)."""
    state = _read_state()
    if state is None:
        return render_template('licence/unavailable.html'), 503
    locked = licence_gate.locked_state(state)
    manager = getattr(current_user, 'role', None) in MANAGER_ROLES
    if not manager:
        if not locked:
            abort(403)
        return render_template('licence/info.html', locked=True), 403
    title, detail = headline(state)
    usage = None
    if state['status'] == licence_service.ACTIVE and licence_service.licence_required():
        try:
            usage = licence_usage_service.usage_summary(db.session)
        except Exception as exc:
            db.session.rollback()
            logger.error('[LICENCE] the licence page could not read the usage (%s)', type(exc).__name__,
                         exc_info=True)
    feed_address, key_saved = _saved_feed_settings()
    return render_template('licence/page.html', state=state, locked=locked, title=title, detail=detail, usage=usage,
                           licence=state.get('licence'), required=state['required'],
                           next_path=safe_local_path(request.args.get('next')),
                           max_bytes=licence_service.MAX_FILE_BYTES, feed_address=feed_address, key_saved=key_saved,
                           key_max=setting_key_max(),
                           labels={'rights': {licence_service.RIGHT_INTEL_FEED: gettext('Intel feed'),
                                              licence_service.RIGHT_AI_REVIEW: gettext('AI review')}})


@licence_bp.route('/upload', methods=['POST'])
@login_required
def upload():
    """Install the licence file an administrator or security administrator uploads. A refusal is flashed as its
    reason's fixed sentence; a success goes on to `next` (already passed through `safe_local_path`)."""
    if getattr(current_user, 'role', None) not in MANAGER_ROLES:
        abort(403)
    back = url_for('licence.page')
    next_path = safe_local_path(request.form.get('next'))
    if next_path:
        back = url_for('licence.page', next=next_path)
    declared = request.content_length
    if declared is not None and declared > licence_service.MAX_FILE_BYTES + FORM_ALLOWANCE:
        flash(licence_service.refusal_text('too_large'), 'danger')
        return redirect(back), 303
    file = request.files.get('licence_file')
    if not file or file.filename == '':
        flash(gettext('No licence file selected.'), 'danger')
        return redirect(back)
    data = file.stream.read(licence_service.MAX_FILE_BYTES + 1)
    try:
        result = licence_service.install_licence(data, source=licence_service.SOURCE_UPLOAD,
                                                 actor=human_actor(current_user))
    except licence_service.LicenceRejected as exc:
        logger.info('[LICENCE] upload by %s refused (%s): %s', current_user.id, exc.reason, exc)
        flash(licence_service.refusal_text(exc.reason), 'danger')
        return redirect(back)
    except Exception as exc:
        db.session.rollback()
        internal_error_flash('LICENCE_PAGE_UPLOAD', exc, gettext('The licence file could not be installed.'))
        return redirect(back)
    if result.status == licence_service.UNCHANGED:
        flash(gettext('This licence is already installed; nothing changed.'), 'info')
        return redirect(back)
    flash(gettext('The licence was installed.'), 'success')
    return redirect(next_path or url_for('dashboard.index'))


def _fetch_messages(outcome):
    """[(category, text)] for a fetch outcome: fixed sentences in the reader's language, nothing from the service's answer
    (a 402's reason is one of the known codes)."""
    status = outcome.status
    if status == licence_fetch_service.INSTALLED:
        messages = [('success', gettext('The licence was installed.'))]
    elif status == licence_fetch_service.UNCHANGED:
        messages = [('info', gettext('This licence is already installed; nothing changed.'))]
    elif status == licence_fetch_service.NOT_NEWER:
        messages = [('warning', licence_service.refusal_text('older_licence'))]
    elif status == licence_fetch_service.REJECTED:
        messages = [('danger', licence_service.refusal_text(outcome.reason))]
    elif status == licence_fetch_service.NOT_CONFIGURED:
        messages = [('danger', gettext('Enter the address of the feed service and your licence key.'))]
    elif status == licence_fetch_service.KEY_REJECTED:
        messages = [('danger', gettext('The feed service did not accept the licence key.'))]
    elif status == licence_fetch_service.INACTIVE:
        messages = [('danger', str(licence_service.SERVICE_REASON_TEXTS.get(outcome.reason,
                                                                           licence_service._SERVICE_REASON_OTHER)))]
    elif status == licence_fetch_service.NOT_FOUND:
        messages = [('danger', gettext('The feed service has no licence for this key.'))]
    elif status == licence_fetch_service.REFUSED:
        messages = [('danger', gettext('The feed service refused the request.'))]
    else:
        messages = [('danger', gettext('The feed service could not be reached. Try again in a moment.'))]
    if outcome.saved:
        messages.append(('info', gettext('The address and the key were saved for the daily renewal.')))
    return messages


@licence_bp.route('/fetch', methods=['POST'])
@login_required
def fetch():
    """Fetch the licence from the feed service with the licence key (PROD-05-F) and install it when it is newer. What is
    typed here is used for this request; it is saved only after a verified licence came back. An address typed here is
    https to a public or private-network host (`netcheck`); the saved address is the administrator's earlier choice."""
    if getattr(current_user, 'role', None) not in MANAGER_ROLES:
        abort(403)
    back = url_for('licence.page')
    next_path = safe_local_path(request.form.get('next'))
    if next_path:
        back = url_for('licence.page', next=next_path)
    address = (request.form.get('feed_url') or '').strip()
    key = (request.form.get('licence_key') or '').strip()
    if address:
        check = netcheck.check_admin_address(address)
        if not check.ok or not intel_feed_client.is_usable_address(address):
            flash(str(check.message) if not check.ok else gettext('Enter an https address for the feed service.'), 'danger')
            return redirect(back)
    if key and not intel_feed_client.is_licence_key(key):
        flash(gettext('The licence key has letters, digits and - . _ ~ + / only, with = only at the end.'), 'danger')
        return redirect(back)
    try:
        outcome = licence_fetch_service.fetch_licence(actor=human_actor(current_user), role=current_user.role,
                                                      address=address, key=key)
    except Exception as exc:
        db.session.rollback()
        internal_error_flash('LICENCE_PAGE_FETCH', exc, gettext('The licence could not be fetched.'))
        return redirect(back)
    for category, message in _fetch_messages(outcome):
        flash(message, category)
    if outcome.status == licence_fetch_service.INSTALLED:
        return redirect(next_path or url_for('dashboard.index'))
    return redirect(back)
