"""Our own 403, 404, 429 and 500 pages (ERR-01): each a "finding card" in the app's language.

- `register_error_pages(app)` answers `abort(403)`, `abort(404)`, a rate limit
  (Flask-Limiter's 429, SEC-13) and every uncaught exception (Flask turns those
  into a 500). A route's own error
  response is its own and is not touched.
- API paths (`/api/...`, which includes the manual scan callback), `.json`
  endpoints, XHR requests, JSON bodies and clients that prefer JSON get a JSON
  body, not a page.
- The pages are rendered from the Jinja environment directly, without the app's
  context processors: those read the database and `current_user`, which a 500
  must not depend on, and whose per-request values would make one 404 differ
  from another. The 404 body depends on nothing in the request (MT-08 compares
  a 404 for another organization's resource with one for an unknown address).
- The 500 page shows a reference logged with the exception (`utils.errors.log_internal_error`),
  never the exception's text (SEC-07/10). If the page itself cannot render, the
  answer is plain text with the reference.
"""
import logging

from flask import Response, current_app, jsonify, request
from flask_babel import force_locale

logger = logging.getLogger(__name__)

JSON_PATH_PREFIXES = ('/api/',)


def wants_json():
    """Whether this request is answered with JSON rather than a page."""
    path = request.path or ''
    if path.startswith(JSON_PATH_PREFIXES) or path.endswith('.json'):
        return True
    if request.headers.get('X-Requested-With') == 'XMLHttpRequest' or request.is_json:
        return True
    accept = request.accept_mimetypes
    best = accept.best_match(['text/html', 'application/json'])
    return best == 'application/json' and accept[best] > accept['text/html']


def _site_name():
    from services.branding_service import DEFAULT_SITE_NAME, BrandingService
    try:
        return BrandingService.get_site_name() or DEFAULT_SITE_NAME
    except Exception:
        logger.warning('Error page: the site name could not be read; using the default', exc_info=True)
        return DEFAULT_SITE_NAME


def _locale():
    try:
        from flask_babel import get_locale
        return str(get_locale() or 'en')
    except Exception:
        return 'en'


def _render_card(code, **context):
    """The page for `code` (templates/errors/<code>.html), without context processors."""
    template = current_app.jinja_env.get_template(f'errors/{code}.html')
    return template.render(code=code, site_name=_site_name(), current_locale=_locale(), **context)


def error_page(code, **context):
    return Response(_render_card(code, **context), status=code, mimetype='text/html')


def not_found_page(note=None):
    """The 404 page. `note` is only for the excluded project's policy note, shown
    to someone who already has access to that project; every other 404 is the
    same body."""
    return error_page(404, note=note)


def _not_found(_error):
    if wants_json():
        return jsonify({'error': 'not_found'}), 404
    return not_found_page()


def _forbidden(_error):
    if wants_json():
        return jsonify({'error': 'forbidden'}), 403
    return error_page(403)


def _too_many_requests(error):
    """A route limit was hit (SEC-13). Flask-Limiter adds Retry-After to whichever response this returns."""
    if wants_json():
        # `detail`, as every other v2/v3 import error; the upload-rejection record reads it from there.
        return jsonify({'error': 'rate_limited', 'detail': f'Rate limit exceeded: {error.description}'}), 429
    return error_page(429)


def _server_error(error):
    original = getattr(error, 'original_exception', None) or error
    try:
        from models import db
        db.session.rollback()   # a failed statement aborts the transaction (PostgreSQL)
    except Exception:
        logger.warning('Error page: rollback failed', exc_info=True)
    from utils.errors import log_internal_error
    reference = log_internal_error('UNHANDLED', original)
    if wants_json():
        return jsonify({'error': 'internal_error', 'reference': reference}), 500
    try:
        return error_page(500, reference=reference)
    except Exception:
        logger.warning('Error page: the 500 page did not render; trying English', exc_info=True)
    try:
        with force_locale('en'):
            return error_page(500, reference=reference)
    except Exception:
        logger.error('Error page: the 500 page did not render; answering plain text', exc_info=True)
    return Response(f'Internal Server Error\nReference: {reference}\n', status=500, mimetype='text/plain')


def register_error_pages(app):
    app.register_error_handler(403, _forbidden)
    app.register_error_handler(404, _not_found)
    app.register_error_handler(429, _too_many_requests)
    app.register_error_handler(500, _server_error)
