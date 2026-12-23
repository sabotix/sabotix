import logging
from flask import Blueprint, Response, request, redirect, url_for, flash
from flask_babel import gettext
from flask_login import login_required, current_user

from services.branding_service import (
    BrandingService, BrandingValidationError, MAX_LOGO_SIZE, MAX_FAVICON_SIZE,
)
from utils.audit import log_action
from utils.errors import internal_error_flash

logger = logging.getLogger(__name__)

branding_bp = Blueprint('branding', __name__)

# Browsers re-request an icon they were never given, so the "no custom favicon"
# answer needs a cache lifetime too — otherwise every page view costs a request.
_EMPTY_CACHE_HEADERS = {'Cache-Control': 'public, max-age=3600'}


def _require_admin():
    if not current_user or getattr(current_user, 'role', '') != 'admin':
        from flask import abort
        abort(403)


def _reject_oversized(max_size: int, label: str):
    """
    Rejects on the declared Content-Length before the body is read into memory.
    A global MAX_CONTENT_LENGTH can't do this job: scan imports legitimately
    reach SCAN_IMPORT_MAX_BYTES (256 MB by default), so the cap has to be
    per-route rather than app-wide.
    """
    declared = request.content_length
    if declared is not None and declared > max_size:
        raise BrandingValidationError(
            gettext("%(label)s exceeds maximum allowed size (%(kb)s KB).", label=label, kb=max_size // 1024)
        )


@branding_bp.route('/branding/logo', methods=['GET'])
def get_logo():
    """Public endpoint serving custom instance logo with browser caching."""
    data, mime = BrandingService.get_logo_data()
    if not data or not mime:
        return Response('', status=204, headers=_EMPTY_CACHE_HEADERS)

    return Response(
        data,
        mimetype=mime,
        headers={
            'Cache-Control': 'public, max-age=3600',
            'X-Content-Type-Options': 'nosniff',
        }
    )


@branding_bp.route('/branding/favicon', methods=['GET'])
def get_favicon():
    """Public endpoint serving custom instance favicon with browser caching."""
    data, mime = BrandingService.get_favicon_data()
    if not data or not mime:
        return Response('', status=204, headers=_EMPTY_CACHE_HEADERS)

    return Response(
        data,
        mimetype=mime,
        headers={
            'Cache-Control': 'public, max-age=3600',
            'X-Content-Type-Options': 'nosniff',
        }
    )


@branding_bp.route('/config/branding/upload-logo', methods=['POST'])
@login_required
def upload_logo():
    _require_admin()
    try:
        _reject_oversized(MAX_LOGO_SIZE, gettext("Logo image"))
        file_obj = request.files.get('logo_file')
        mime = BrandingService.save_logo(file_obj)
        flash(gettext("Logo uploaded successfully."), "success")
        log_action('branding_logo_updated', target_type='instance_branding',
                   detail=f"Uploaded custom logo (type: {mime})")
    except BrandingValidationError as e:
        flash(str(e), "danger")
    except Exception as e:
        internal_error_flash('BRANDING_LOGO_UPLOAD', e, gettext("Failed to upload logo."))

    return redirect(url_for('config.settings', category='branding'))


@branding_bp.route('/config/branding/upload-favicon', methods=['POST'])
@login_required
def upload_favicon():
    _require_admin()
    try:
        _reject_oversized(MAX_FAVICON_SIZE, gettext("Favicon"))
        file_obj = request.files.get('favicon_file')
        mime = BrandingService.save_favicon(file_obj)
        flash(gettext("Favicon uploaded successfully."), "success")
        log_action('branding_favicon_updated', target_type='instance_branding',
                   detail=f"Uploaded custom favicon (type: {mime})")
    except BrandingValidationError as e:
        flash(str(e), "danger")
    except Exception as e:
        internal_error_flash('BRANDING_FAVICON_UPLOAD', e, gettext("Failed to upload favicon."))

    return redirect(url_for('config.settings', category='branding'))


@branding_bp.route('/config/branding/favicon-from-logo', methods=['POST'])
@login_required
def favicon_from_logo():
    _require_admin()
    try:
        BrandingService.generate_favicon_from_logo()
        flash(gettext("Favicon generated from the current logo."), "success")
        log_action('branding_favicon_generated', target_type='instance_branding',
                   detail="Generated favicon from uploaded logo")
    except BrandingValidationError as e:
        flash(str(e), "danger")
    except Exception as e:
        internal_error_flash('BRANDING_FAVICON_GENERATE', e, gettext("Failed to generate favicon."))

    return redirect(url_for('config.settings', category='branding'))


@branding_bp.route('/config/branding/reset-logo', methods=['POST'])
@login_required
def reset_logo():
    _require_admin()
    BrandingService.reset_logo()
    flash(gettext("Logo reset to default."), "info")
    log_action('branding_logo_reset', target_type='instance_branding', detail="Reset custom logo to default")
    return redirect(url_for('config.settings', category='branding'))


@branding_bp.route('/config/branding/reset-favicon', methods=['POST'])
@login_required
def reset_favicon():
    _require_admin()
    BrandingService.reset_favicon()
    flash(gettext("Favicon reset to default."), "info")
    log_action('branding_favicon_reset', target_type='instance_branding', detail="Reset custom favicon to default")
    return redirect(url_for('config.settings', category='branding'))
