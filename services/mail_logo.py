"""The installation's logo and name at the top of every HTML mail, linked to the dashboard.

`email_service.send_with_timeout` calls `add_logo` for every message, so a mail template needs nothing of its own. The
picture travels inside the message (Content-ID): a mail program shows it without fetching anything, and an installation
that cannot be reached from the reader's network still has its logo.
"""
import io
import logging
import re
from pathlib import Path

from flask import current_app, has_app_context
from markupsafe import escape
from PIL import Image

from services.branding_service import BrandingService
from services.settings_service import get_dashboard_url

logger = logging.getLogger(__name__)

CONTENT_ID = 'site-logo'
#: Shown at half this size, so that it stays sharp on a high-density screen.
PIXELS = (320, 80)
_BODY = re.compile(r'<body\b[^>]*>', re.IGNORECASE)
#: The width of the mail's own card; the header is as wide, so that their edges are in one line.
_CARD_WIDTH = re.compile(r'max-width:\s*(\d{3})px')
_DEFAULT_WIDTH = 600


def _picture():
    """(PNG bytes, width, height): the uploaded logo made small, else the product's mark. PNG because mail programs do
    not show every format that can be uploaded (WebP, ICO)."""
    data, _mime = BrandingService.get_logo_data()
    if not data:
        data = (Path(current_app.static_folder) / 'brand' / 'mark.png').read_bytes()
    with Image.open(io.BytesIO(data)) as image:
        image = image.convert('RGBA')
        image.thumbnail(PIXELS)
        out = io.BytesIO()
        image.save(out, 'PNG')
        return out.getvalue(), max(1, image.width // 2), max(1, image.height // 2)


def prepare():
    """(header HTML, PNG bytes), or None when it cannot be made. Needs the application's own context: a sender that
    works in the context of a bare Flask app (the weekly reports) calls this before it enters that one."""
    if not has_app_context():
        return None
    try:
        png, width, height = _picture()
        name = escape(BrandingService.get_site_name())
        url = get_dashboard_url(fallback='')
        inner = (f'<img src="cid:{CONTENT_ID}" alt="" width="{width}" height="{height}" '
                 f'style="vertical-align:middle;border:0;margin-right:10px;">'
                 f'<span style="vertical-align:middle;font:bold 18px Arial,sans-serif;color:#333333;">{name}</span>')
        if url:
            inner = f'<a href="{escape(url)}" style="text-decoration:none;color:#333333;">{inner}</a>'
        # Its own background: some mails are dark.
        return (f'<div style="max-width:{_DEFAULT_WIDTH}px;margin:0 auto 12px;padding:12px 20px;box-sizing:border-box;'
                f'background:#ffffff;border-radius:8px;">{inner}</div>'), png
    except Exception:
        logger.warning('The logo of a mail could not be made; the mail is sent without one.', exc_info=True)
        return None


def add_logo(message, prepared=None):
    """Put the header into an HTML mail that has none yet. A mail without its logo is still sent."""
    html = message.html
    if not isinstance(html, str) or not html or f'cid:{CONTENT_ID}' in html:
        return
    prepared = prepared or prepare()
    if not prepared:
        return
    header, png = prepared
    card = _CARD_WIDTH.search(html)
    if card:
        header = header.replace(f'max-width:{_DEFAULT_WIDTH}px', f'max-width:{card[1]}px', 1)
    body = _BODY.search(html)
    at = body.end() if body else 0
    message.html = html[:at] + header + html[at:]
    message.attach('logo.png', 'image/png', png, disposition='inline', headers={'Content-ID': f'<{CONTENT_ID}>'})
