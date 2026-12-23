"""Notifications lead to the page they are about: every chat message has a link, and the scan mail links its findings."""
import re
from pathlib import Path
from unittest.mock import patch

import pytest
from flask import Flask, render_template
from flask_babel import Babel

from services.chat_notification_service import page_link

ROOT = Path(__file__).resolve().parent.parent
SENDERS = ('analytics.py', 'notification_service.py', 'no_fix_auto_ra_service.py', 'malicious_package_service.py')


@pytest.mark.parametrize('base, expected', [('https://sec.example.com', 'https://sec.example.com/finding/7'),
                                            ('https://sec.example.com/', 'https://sec.example.com/finding/7'),
                                            ('', None)])
def test_the_link_of_a_page(base, expected):
    with patch('services.settings_service.get_dashboard_url', return_value=base):
        assert page_link('finding', 7) == expected


@pytest.mark.parametrize('name', SENDERS)
def test_every_chat_message_is_sent_with_a_link(name):
    source = (ROOT / 'services' / name).read_text(encoding='utf-8')
    calls = re.findall(r'(?:send_(?:slack|teams)_notification|\bf)\((?:cfg|config|u\b)[^)]*\)', source)
    assert calls and all('link=link' in call for call in calls), calls


def test_the_scan_mail_links_the_project_and_each_finding():
    app = Flask('mail', template_folder=str(ROOT / 'templates'))
    Babel(app)
    for name in ('utc_to_ist', 'ldate', 'enum_label', 'upper_locale'):
        app.jinja_env.filters[name] = lambda value, *_args: value
    scan = {'scan_info': {'tool': 'Trivy'}, 'stats': {},
            'findings': [{'id': 11, 'title': 'New one', 'severity': 'High'}, {'title': 'No id', 'severity': 'High'}],
            'closed_findings': [{'id': 12, 'title': 'Closed one', 'severity': 'High'}]}
    with app.test_request_context():
        html = render_template('email/scan_notification.html', product_id=3, product_name='contoso', users=[],
                               scans=[scan], dashboard_url='https://sec.example.com',
                               no_fix_accepted=[{'finding_id': 13, 'title': 'Accepted one', 'severity': 'High'}])
    links = dict(re.findall(r'<a href="https://sec\.example\.com(/[^"]+)"[^>]*>([^<]*)', html))
    assert links['/finding/11'] == 'New one' and links['/finding/12'] == 'Closed one'
    assert links['/finding/13'] == 'Accepted one' and '/project/3' in links
    assert 'No id' in html and '/finding/"' not in html
