"""A stored English message shown in the viewer's language (I18N-09 A2).

A scan error is written in English (`error`, `last_error`, a scope snapshot's `warning`): the API, the log and an
older page read that. Next to it the writer keeps the message as `{msgid, params}` (`LocalizedError.i18n`), and the
page translates it here. A row without it, or with one that no longer formats, shows the English text as before.
"""
import logging

from flask_babel import gettext

logger = logging.getLogger(__name__)


def _one(item):
    if not isinstance(item, dict) or not isinstance(item.get('msgid'), str):
        return None
    params = item.get('params') or {}
    if not isinstance(params, dict):
        return None
    # A value may itself be a stored message ("%(environment)s: %(reason)s", the reason a LocalizedError's i18n).
    params = dict(params)
    for key, value in params.items():
        if isinstance(value, dict) and 'msgid' in value:
            params[key] = _one(value)
            if params[key] is None:
                return None
    msgid = item['msgid']
    try:
        # Formatted here rather than by gettext(msgid, **params): with no values gettext would not format, and a row
        # that lost its values would show "%(name)s".
        translated = gettext(msgid)
        return translated % params if (params or '%(' in msgid) else translated
    except (KeyError, ValueError, TypeError):
        # A msgid whose placeholders no longer match the stored values (the text changed since the row was
        # written): the English text is still right.
        logger.warning('[I18N] stored message does not format: %r', item.get('msgid'))
        return None


def i18n_text(text, i18n=None) -> str:
    """`text` in the request's language when `i18n` carries it, else `text`; the `i18n_text` template filter.

    `i18n` is one `{msgid, params}` or a list of them (a schedule's run keeps one per failed target, joined with
    "; " like its English text). A plain `str`, escaped by Jinja: the values can come from a scanner or GitLab.
    """
    if text is None:
        text = ''
    if not i18n:
        return str(text)
    items = i18n if isinstance(i18n, list) else [i18n]
    shown = [_one(item) for item in items]
    if any(s is None for s in shown):
        return str(text)
    return '; '.join(shown)


def scope_warning_text(snapshot) -> str:
    """A scope snapshot's `warning` in the viewer's language; the `scope_warning_text` template global.

    The snapshot is stored with the job and returned by the API as it is, so it keeps only the English sentence.
    The sentence is made again from the snapshot's own manifest lists; if that no longer gives the stored English
    (a snapshot from an older wording), the stored text is shown.
    """
    snapshot = snapshot or {}
    stored = snapshot.get('warning') or ''
    if not stored:
        return ''
    from services.manual_scan_scm_service import _scope_warning_message
    message = _scope_warning_message(snapshot)
    if message is None:
        return stored
    msgid, params = message
    if (msgid % params if params else msgid) != stored:
        return stored
    return i18n_text(stored, {'msgid': msgid, 'params': params})
