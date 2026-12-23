import base64
import io
import logging
from flask_babel import gettext
from markupsafe import Markup
import markdown
from PIL import Image

from services.product_identity import source_code_url, website_url
from services.locale_service import FALLBACK_LOCALE, normalize_locale
from services.settings_service import DASHBOARD_URL_CACHE_KEY, SettingsService
from utils.sanitizer import sanitize_html

from utils.errors import log_internal_error

logger = logging.getLogger(__name__)

MAX_LOGO_SIZE = 300 * 1024       # 300 KB
MAX_FAVICON_SIZE = 100 * 1024    # 100 KB
ALLOWED_IMAGE_FORMATS = {'PNG', 'JPEG', 'ICO', 'WEBP', 'GIF'}
DEFAULT_SITE_NAME = 'Sabotix'
FAVICON_SIZES = [(16, 16), (32, 32), (48, 48)]

CACHE_TTL = 300
_CTX_KEY = 'branding:context'
_LOGO_KEY = 'branding:logo'
_FAVICON_KEY = 'branding:favicon'


def _cache():
    """Flask-Caching instance (Redis/Valkey in production, so shared across pods)."""
    try:
        from flask import current_app, has_app_context
        if has_app_context():
            return current_app.config.get('CACHE')
    except Exception:
        pass
    return None


class BrandingValidationError(Exception):
    pass


class BrandingService:
    @classmethod
    def get_branding_context(cls) -> dict:
        """
        All branding values needed to render a page, in one cached lookup.

        Read on every request by the template context processor, so it must not
        touch the stored image blobs — presence is derived from the MIME keys,
        which save/reset always write alongside the base64 payload.
        """
        cache = _cache()
        if cache:
            cached = cache.get(_CTX_KEY)
            if cached is not None:
                return cls._hydrate(cached)

        # One query for all seven keys (get_many fills the same per-request memo get() uses, and falls back to the
        # environment per key exactly as get() does). Named one by one: the SET-04 scan reads the keys off the source.
        # NAV-DEPUPD-01: RENOVATE_REFRESH_ENABLED rides the same query for the sidebar (services/navigation.py), whose
        # read of it is then a memo hit; the value is not part of the branding context.
        values = SettingsService().get_many(['SITE_NAME', 'HEADER_TEXT', 'FOOTER_TEXT', 'SITE_LOGO_MIME',
                                             'FAVICON_MIME', 'DEFAULT_LOCALE', 'SOURCE_CODE_URL', 'WEBSITE_URL',
                                             'RENOVATE_REFRESH_ENABLED'])
        raw = {
            'site_name': (values['SITE_NAME'] or '').strip() or DEFAULT_SITE_NAME,
            'header_html': cls._render_markdown(values['HEADER_TEXT']),
            'footer_html': cls._render_markdown(values['FOOTER_TEXT']),
            'has_custom_logo': bool((values['SITE_LOGO_MIME'] or '').strip()),
            'has_custom_favicon': bool((values['FAVICON_MIME'] or '').strip()),
            # Read with .get() by locale_service: a cache entry from before this key
            # existed has none. The settings save already invalidates this cache.
            'default_locale': normalize_locale(values['DEFAULT_LOCALE']) or FALLBACK_LOCALE,
            # OSS-01 R-02: where the footer's "Source code" link points ('' = no link); the operator's setting, else
            # the upstream repository. Same cache-entry caveat as default_locale (read with .get()).
            'source_url': source_code_url(values['SOURCE_CODE_URL']),
            # Where the website link of the header, the footer and the sign-in page points ('' = no link).
            'website_url': website_url(values['WEBSITE_URL']),
        }
        if cache:
            cache.set(_CTX_KEY, raw, timeout=CACHE_TTL)
        return cls._hydrate(raw)

    @staticmethod
    def _hydrate(raw: dict) -> dict:
        """Markup is rebuilt on read so the cache only ever holds plain strings."""
        return {
            **raw,
            'header_html': Markup(raw['header_html']) if raw['header_html'] else None,
            'footer_html': Markup(raw['footer_html']) if raw['footer_html'] else None,
            # An entry cached before the key existed (a rolling deploy) has none: the upstream address till it ends.
            'source_url': raw.get('source_url', source_code_url(None)),
            'website_url': raw.get('website_url', website_url(None)),
        }

    @staticmethod
    def _render_markdown(raw_text: str | None) -> str | None:
        if not raw_text or not raw_text.strip():
            return None
        rendered = markdown.markdown(raw_text.strip(), extensions=['extra', 'sane_lists', 'nl2br'])
        return sanitize_html(rendered)

    @classmethod
    def get_site_name(cls) -> str:
        return cls.get_branding_context()['site_name']

    @classmethod
    def get_header_html(cls) -> Markup | None:
        return cls.get_branding_context()['header_html']

    @classmethod
    def get_footer_html(cls) -> Markup | None:
        return cls.get_branding_context()['footer_html']

    @classmethod
    def has_custom_logo(cls) -> bool:
        return cls.get_branding_context()['has_custom_logo']

    @classmethod
    def has_custom_favicon(cls) -> bool:
        return cls.get_branding_context()['has_custom_favicon']

    @classmethod
    def get_logo_data(cls) -> tuple[bytes | None, str | None]:
        return cls._get_image_data(_LOGO_KEY, 'SITE_LOGO_BASE64', 'SITE_LOGO_MIME', 'image/png')

    @classmethod
    def get_favicon_data(cls) -> tuple[bytes | None, str | None]:
        return cls._get_image_data(_FAVICON_KEY, 'FAVICON_BASE64', 'FAVICON_MIME', 'image/x-icon')

    @classmethod
    def _get_image_data(cls, cache_key: str, b64_key: str, mime_key: str,
                        default_mime: str) -> tuple[bytes | None, str | None]:
        cache = _cache()
        if cache:
            cached = cache.get(cache_key)
            if cached is not None:
                return cached['bytes'], cached['mime']

        settings_service = SettingsService()
        raw_b64 = settings_service.get(b64_key)
        if not raw_b64:
            if cache:
                cache.set(cache_key, {'bytes': None, 'mime': None}, timeout=CACHE_TTL)
            return None, None

        mime = settings_service.get(mime_key) or default_mime
        try:
            raw_bytes = base64.b64decode(raw_b64)
        except Exception as e:
            logger.warning(f"Failed to decode stored image for {b64_key}: {e}")
            return None, None

        if cache:
            cache.set(cache_key, {'bytes': raw_bytes, 'mime': mime}, timeout=CACHE_TTL)
        return raw_bytes, mime

    @classmethod
    def save_logo(cls, file_obj) -> str:
        """
        Validates and saves logo image in base64 format.

        Also derives the favicon when none is set yet, so the common case is a
        single upload; an explicitly uploaded favicon is never overwritten.
        """
        mime_type = cls._save_image(file_obj, MAX_LOGO_SIZE, 'SITE_LOGO_BASE64', 'SITE_LOGO_MIME',
                                    gettext("Logo image"), is_favicon=False)
        if not (SettingsService().get('FAVICON_MIME') or '').strip():
            try:
                cls.generate_favicon_from_logo()
            except BrandingValidationError as e:
                logger.info(f"Logo saved, but favicon could not be derived from it: {e}")
        return mime_type

    @classmethod
    def generate_favicon_from_logo(cls) -> str:
        """Renders the stored logo down to a multi-resolution ICO."""
        logo_bytes, _ = cls.get_logo_data()
        if not logo_bytes:
            raise BrandingValidationError(gettext("Upload a logo first — there is nothing to build a favicon from."))

        try:
            with Image.open(io.BytesIO(logo_bytes)) as img:
                # Flatten onto transparency: a JPEG logo has no alpha channel,
                # and ICO needs one to avoid a black box behind the artwork.
                icon = img.convert('RGBA')
                buffer = io.BytesIO()
                icon.save(buffer, format='ICO', sizes=FAVICON_SIZES)
                data = buffer.getvalue()
        except Exception as e:
            # SEC-10: flashed; Pillow's text stays in the log under the reference.
            reference = log_internal_error('BRANDING_FAVICON', e)
            raise BrandingValidationError(gettext("Could not build a favicon from the logo (reference %(ref)s).", ref=reference))

        if len(data) > MAX_FAVICON_SIZE:
            raise BrandingValidationError(
                gettext("Generated favicon exceeds maximum allowed size (%(kb)s KB).", kb=MAX_FAVICON_SIZE // 1024)
            )

        settings_service = SettingsService()
        settings_service.set('FAVICON_BASE64', base64.b64encode(data).decode('ascii'), is_secret=False)
        settings_service.set('FAVICON_MIME', 'image/x-icon', is_secret=False)
        cls.invalidate_cache()
        return 'image/x-icon'

    @classmethod
    def save_favicon(cls, file_obj) -> str:
        """Validates and saves favicon image in base64 format."""
        return cls._save_image(file_obj, MAX_FAVICON_SIZE, 'FAVICON_BASE64', 'FAVICON_MIME',
                               gettext("Favicon"), is_favicon=True)

    @classmethod
    def _save_image(cls, file_obj, max_size: int, b64_key: str, mime_key: str,
                    label: str, is_favicon: bool) -> str:
        if not file_obj or not getattr(file_obj, 'filename', ''):
            raise BrandingValidationError(gettext("No image file uploaded."))

        data = file_obj.read()
        if len(data) > max_size:
            raise BrandingValidationError(gettext("%(label)s exceeds maximum allowed size (%(kb)s KB).", label=label, kb=max_size // 1024))

        mime_type = cls._validate_image(data, is_favicon=is_favicon)
        b64_str = base64.b64encode(data).decode('ascii')

        settings_service = SettingsService()
        settings_service.set(b64_key, b64_str, is_secret=False)
        settings_service.set(mime_key, mime_type, is_secret=False)
        cls.invalidate_cache()
        return mime_type

    @classmethod
    def reset_logo(cls):
        cls._reset_image('SITE_LOGO_BASE64', 'SITE_LOGO_MIME')

    @classmethod
    def reset_favicon(cls):
        cls._reset_image('FAVICON_BASE64', 'FAVICON_MIME')

    @classmethod
    def _reset_image(cls, b64_key: str, mime_key: str):
        settings_service = SettingsService()
        settings_service.set(b64_key, '', is_secret=False)
        settings_service.set(mime_key, '', is_secret=False)
        cls.invalidate_cache()

    @classmethod
    def invalidate_cache(cls):
        cache = _cache()
        if cache:
            # The dashboard URL rides on the same invalidation: every settings-page save calls this (FDI-07 B3).
            for key in (_CTX_KEY, _LOGO_KEY, _FAVICON_KEY, DASHBOARD_URL_CACHE_KEY):
                try:
                    cache.delete(key)
                except Exception as e:
                    logger.warning(f"Failed to invalidate branding cache key {key}: {e}")

    @staticmethod
    def _validate_image(data: bytes, is_favicon: bool = False) -> str:
        if not data:
            raise BrandingValidationError(gettext("Uploaded image file is empty."))

        try:
            image_stream = io.BytesIO(data)
            with Image.open(image_stream) as img:
                img_format = (img.format or '').upper()
                if img_format not in ALLOWED_IMAGE_FORMATS:
                    raise BrandingValidationError(
                        gettext("Unsupported image format: %(format)s. Allowed formats: %(allowed)s.",
                                format=img_format, allowed=', '.join(sorted(ALLOWED_IMAGE_FORMATS)))
                    )
                img.verify()

            mime_map = {
                'PNG': 'image/png',
                'JPEG': 'image/jpeg',
                'ICO': 'image/x-icon',
                'WEBP': 'image/webp',
                'GIF': 'image/gif',
            }
            return mime_map.get(img_format, 'image/png')
        except Exception as e:
            if isinstance(e, BrandingValidationError):
                raise
            # SEC-10: flashed; Pillow's text stays in the log under the reference.
            reference = log_internal_error('BRANDING_IMAGE', e)
            raise BrandingValidationError(gettext("Invalid or corrupted image file (reference %(ref)s).", ref=reference))
