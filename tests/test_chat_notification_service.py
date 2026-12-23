import os
from unittest.mock import patch, MagicMock
import socket

import pytest

from services.chat_notification_service import send_slack_notification, send_teams_notification


@pytest.fixture(autouse=True)
def public_dns(monkeypatch):
    """The post checks the webhook's host first (CHAT-WEBHOOK-SSRF); answer it without asking real DNS."""
    from services.integrations import netcheck

    def resolve(host, port, *args, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, '', ('52.0.0.10', port))]
    monkeypatch.setattr(netcheck.socket, 'getaddrinfo', resolve)

def test_slack_notification_suppressed_in_dev(monkeypatch):
    monkeypatch.setenv("APP_MODE", "development")
    with patch("requests.post") as mock_post:
        res = send_slack_notification("https://hooks.slack.com/services/test", "Title", "Message")
        assert res is True
        mock_post.assert_not_called()

def test_teams_notification_suppressed_in_dev(monkeypatch):
    monkeypatch.setenv("APP_MODE", "development")
    with patch("requests.post") as mock_post:
        res = send_teams_notification("https://outlook.office.com/webhook/test", "Title", "Message")
        assert res is True
        mock_post.assert_not_called()

def test_slack_notification_sent_in_production(monkeypatch):
    monkeypatch.setenv("APP_MODE", "production")
    with patch("requests.post") as mock_post:
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_post.return_value = mock_response

        res = send_slack_notification("https://hooks.slack.com/services/test", "Alert Title", "Alert Body")
        assert res is True
        mock_post.assert_called_once()
        args, kwargs = mock_post.call_args
        assert "Alert Title" in kwargs["json"]["text"]

def test_teams_notification_sent_in_production(monkeypatch):
    monkeypatch.setenv("APP_MODE", "production")
    with patch("requests.post") as mock_post:
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_post.return_value = mock_response

        res = send_teams_notification("https://outlook.office.com/webhook/test", "Alert Title", "Alert Body")
        assert res is True
        mock_post.assert_called_once()
        args, kwargs = mock_post.call_args
        assert kwargs["json"]["summary"] == "Alert Title"
