"""What a client sees when a request fails unexpectedly (SEC-01).

An unexpected exception's text is for the log, not for the client: a
SQLAlchemy error carries the SQL and its parameters, others carry file paths
and internal hosts. The client gets a generic message and a correlation ID;
the log gets the traceback under the same ID, so a report can be matched.

Same shape as the v2/v3 import endpoints (`detail` + `correlation_id`, 12 hex
characters). These helpers do not roll back the database session: a caller
that used one rolls it back first, as the v2 import does, so the rollback stays
visible where the session is.
"""
import logging
import uuid

from flask import flash, jsonify
from flask_babel import gettext

logger = logging.getLogger(__name__)


def N_(msgid):
    """Marks `msgid` for the catalog without translating it (Babel extracts `N_` by default). The text is
    translated where it is shown: `LocalizedError.user_message()`."""
    return msgid


class LocalizedError(Exception):
    """An error whose text reaches both a page and an API response, a log or a database column (I18N-09).

    Raised with an English msgid marked by `N_` and its values: ``raise ScopeError(N_('Ref is longer than
    %(max)s characters.'), max=MAX)``. ``str(exc)`` is the English sentence, so API responses, logs and stored
    columns keep it byte for byte. ``user_message()`` is the same sentence in the request's language for a flash
    or a page: a plain ``str``, which Jinja escapes (never a lazy string, see docs/i18n.md). ``i18n`` is what a
    stored error keeps so a page can translate it later.
    """

    def __init__(self, msgid, **params):
        self.msgid = msgid
        self.params = params
        super().__init__(msgid % params if params else msgid)

    def user_message(self) -> str:
        return gettext(self.msgid, **self.params)

    @property
    def i18n(self) -> dict:
        return {'msgid': self.msgid, 'params': self.params}


class AdminInputError(LocalizedError, ValueError):
    """A message written for the person who submitted the form (SEC-07).

    Raise it for a route's own validation inside a ``try`` that also catches
    unexpected errors, and flash ``exc.user_message()`` for this class only.
    Catching ``ValueError`` for that purpose also caught every library and
    database ``ValueError`` in the block and showed its text. It stays a
    ``ValueError`` so callers that already handle one keep working.
    """


def _log(log_tag, exc):
    correlation_id = uuid.uuid4().hex[:12]
    logger.error("[%s] [correlation_id=%s] %s: %s", log_tag, correlation_id,
                 type(exc).__name__, exc, exc_info=exc)
    return correlation_id


def log_internal_error(log_tag, exc):
    """Log an unexpected exception with a correlation ID and return the ID, for an answer the helpers below do not
    build (an HTML fragment, a stored status text)."""
    return _log(log_tag, exc)


def internal_error_response(log_tag, exc, what='the request', legacy_error_key=False):
    """A JSON 500 for an unexpected exception, logged with a correlation ID.

    `legacy_error_key` repeats the message under `error` for the v1 API, whose
    clients read that key.
    """
    correlation_id = _log(log_tag, exc)
    detail = f"An unexpected internal error occurred while processing {what} (correlation ID: {correlation_id})."
    body = {'detail': detail, 'correlation_id': correlation_id}
    if legacy_error_key:
        body['error'] = detail
    return jsonify(body), 500


def internal_error_flash(log_tag, exc, message):
    """Flash `message` with a correlation ID for an unexpected exception, logged with it."""
    correlation_id = _log(log_tag, exc)
    flash(gettext("%(message)s (correlation ID: %(id)s)", message=message, id=correlation_id), 'danger')
    return correlation_id


def internal_error_flash_class_only(log_tag, exc, message):
    """`internal_error_flash` for a request that holds a credential in its session (FORMS-F1: a staged clone token).

    A database error's text carries the statement's parameters and its traceback repeats the text, so the log gets the
    tag, the exception's class and the reference, nothing else; the page gets `message` and the same reference.
    """
    correlation_id = _log_class_only(log_tag, exc)
    flash(gettext("%(message)s (correlation ID: %(id)s)", message=message, id=correlation_id), 'danger')
    return correlation_id


def internal_error_response_class_only(log_tag, exc, what='the request'):
    """`internal_error_response` for a request that carries a credential (a connection's test before save): the log
    gets the tag, the exception's class and the reference only; the client the same generic body and reference."""
    correlation_id = _log_class_only(log_tag, exc)
    detail = f"An unexpected internal error occurred while processing {what} (correlation ID: {correlation_id})."
    return jsonify({'detail': detail, 'correlation_id': correlation_id}), 500


def _log_class_only(log_tag, exc):
    """`_log` without the exception's text or traceback, for an exception whose text may carry a credential."""
    correlation_id = uuid.uuid4().hex[:12]
    logger.error("[%s] [correlation_id=%s] %s (text not logged: it may carry a credential)", log_tag,
                 correlation_id, type(exc).__name__)
    return correlation_id


def describe_connection_failure(log_tag, exc, label, *, log_text=True):
    """What a connection test shows when `exc` ends it: the kind of problem and a reference, never the text (SEC-11).

    A connection test's answer is a diagnostic, so it names the problem the way the package registry test does
    (timeout, TLS, DNS, refused, rejected credentials). The exception's own text stays in the log under the reference:
    a `requests` error carries the full URL.

    `log_text=False` logs the exception's class only, with no text and no traceback (whose last line repeats the
    text), for a request whose URL may carry a credential (GOOGLE-KEY-LOG: Google AI Studio's key once travelled as
    `?key=`, and an administrator's custom endpoint may hold a token in its query).
    """
    import smtplib
    import socket
    import ssl
    try:
        import requests
    except ImportError:          # pragma: no cover - requests is a dependency
        requests = None
    reference = _log(log_tag, exc) if log_text else _log_class_only(log_tag, exc)
    req = requests.exceptions if requests is not None else None
    who = label[:1].upper() + label[1:]
    # Most specific first: requests' and smtplib's exceptions are OSError subclasses too.
    if isinstance(exc, smtplib.SMTPAuthenticationError):
        problem = f'{who} rejected the user name or password.'
    elif isinstance(exc, (smtplib.SMTPSenderRefused, smtplib.SMTPRecipientsRefused)):
        problem = f'{who} refused the sender or recipient address.'
    elif isinstance(exc, smtplib.SMTPException):
        problem = f'{who} answered with an SMTP error.'
    elif (req and isinstance(exc, req.Timeout)) or isinstance(exc, socket.timeout):
        problem = f'{who} did not answer in time (timeout).'
    elif (req and isinstance(exc, req.SSLError)) or isinstance(exc, ssl.SSLError):
        problem = f'{who}: TLS failed (certificate or protocol).'
    elif isinstance(exc, socket.gaierror) or _name_resolution_failed(exc):
        problem = f'{who}: the host name could not be resolved (DNS).'
    elif (req and isinstance(exc, req.ConnectionError)) or (
            not (req and isinstance(exc, req.RequestException)) and isinstance(exc, OSError)):
        problem = f'{who}: connection refused or host unreachable.'
    elif req and isinstance(exc, req.RequestException):
        problem = f'{who}: the request failed.'
    elif isinstance(exc, (ValueError, KeyError, TypeError)):
        problem = f'{who} returned an answer that could not be read.'
    else:
        problem = f'{who}: unexpected error during the test.'
    return f'{problem} (reference {reference})'


def _name_resolution_failed(exc):
    """A DNS failure anywhere in the exception's chain (requests wraps socket.gaierror several levels down)."""
    import socket
    seen, pending = set(), [exc]
    while pending:
        current = pending.pop()
        if current is None or id(current) in seen:
            continue
        seen.add(id(current))
        if isinstance(current, socket.gaierror) or type(current).__name__ == 'NameResolutionError':
            return True
        pending.extend([getattr(current, 'reason', None), current.__cause__, current.__context__])
        pending.extend(arg for arg in getattr(current, 'args', ()) if isinstance(arg, BaseException))
    return False
