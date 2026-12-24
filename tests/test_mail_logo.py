"""Every HTML mail starts with the installation's logo and name, linked to the dashboard (services/mail_logo.py)."""
import io
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from flask import Flask
from flask_mail import Mail, Message
from PIL import Image

from services import mail_logo
from services.email_service import send_with_timeout

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def app():
    app = Flask(__name__, static_folder=str(ROOT / 'static'))
    app.config.update(MAIL_SERVER='mail.test', MAIL_DEFAULT_SENDER='a@example.com')
    app.mail = Mail(app)
    return app


@contextmanager
def branding(logo=(None, None), name='Acme <Sec>', url='https://sec.example.com'):
    with patch.object(mail_logo.BrandingService, 'get_logo_data', return_value=logo), \
            patch.object(mail_logo.BrandingService, 'get_site_name', return_value=name), \
            patch.object(mail_logo, 'get_dashboard_url', return_value=url):
        yield


def message(html='<html><body class="x"><p>Hi</p></body></html>'):
    return Message(subject='s', recipients=['b@example.com'], body='plain', html=html)


def picture(fmt, size):
    out = io.BytesIO()
    Image.new('RGB', size, 'red').save(out, fmt)
    return out.getvalue()


def test_the_header_is_the_first_thing_in_the_body(app):
    with app.app_context(), branding():
        mail = message()
        mail_logo.add_logo(mail)
        raw = mail.as_string()
    assert '<body class="x"><div' in mail.html and mail.html.index('cid:site-logo') < mail.html.index('<p>Hi</p>')
    assert 'href="https://sec.example.com"' in mail.html
    assert 'Acme &lt;Sec&gt;' in mail.html and 'Acme <Sec>' not in mail.html
    assert 'Content-ID: <site-logo>' in raw and 'inline; filename="logo.png"' in raw
    assert mail.attachments[0].data.startswith(b'\x89PNG')


def test_an_uploaded_logo_becomes_a_small_png(app):
    with app.app_context(), branding(logo=(picture('WEBP', (2000, 500)), 'image/webp')):
        mail = message()
        mail_logo.add_logo(mail)
    with Image.open(io.BytesIO(mail.attachments[0].data)) as image:
        assert image.format == 'PNG' and image.size == (320, 80)
    assert 'width="160" height="40"' in mail.html


def test_the_header_is_as_wide_as_the_card_of_the_mail(app):
    with app.app_context(), branding():
        for html, width in (('<html><style>.container { max-width: 650px; }</style><body><p>Hi</p></body></html>', 650),
                            ('<html><body><p>Hi</p></body></html>', 600)):
            mail = message(html=html)
            mail_logo.add_logo(mail)
            assert f'max-width:{width}px;margin:0 auto 12px' in mail.html


def test_no_address_no_link(app):
    with app.app_context(), branding(url=''):
        mail = message()
        mail_logo.add_logo(mail)
    assert 'cid:site-logo' in mail.html and '<a ' not in mail.html


def test_a_second_send_adds_nothing_and_a_text_mail_stays_text(app):
    with app.app_context(), branding():
        mail, text = message(), message(html=None)
        for _ in range(2):
            mail_logo.add_logo(mail)
        mail_logo.add_logo(text)
    assert len(mail.attachments) == 1 and mail.html.count('cid:site-logo') == 1
    assert text.html is None and text.attachments == []


def test_a_broken_logo_never_stops_the_mail(app):
    with app.app_context(), branding(logo=(b'not a picture', 'image/png')):
        mail = message()
        mail_logo.add_logo(mail)
    assert 'cid:' not in mail.html and mail.attachments == []


def test_every_send_goes_through_it(app):
    connection = MagicMock()
    connection.return_value.__enter__.return_value = MagicMock()
    with app.app_context(), branding(), patch('services.email_service._TimedConnection', connection):
        mail = message()
        send_with_timeout(app.mail, mail)
    assert 'cid:site-logo' in mail.html


def test_the_weekly_reports_make_the_header_before_the_bare_app(app):
    with app.app_context(), branding():
        prepared = mail_logo.prepare()
    with Flask('bare').app_context():
        mail = Message(subject='s', recipients=['b@example.com'], html='<body>x</body>', sender='a@example.com')
        mail.attach('r.pdf', 'application/pdf', b'%PDF')
        mail_logo.add_logo(mail, prepared)
    assert [a.filename for a in mail.attachments] == ['r.pdf', 'logo.png'] and 'cid:site-logo' in mail.html
