"""
Unit & integration tests for RBAC-based notification routing:
- services/analytics.py::_get_product_contacts
- services/ai_review_service.py::_send_result_email
- services/report_service.py::send_all_developer_reports
- routes/config.py::test_email
"""
import os
import socket
import sys
import unittest
from datetime import date, datetime, timezone, timedelta
from unittest.mock import patch, MagicMock

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests import pg_support


@pytest.fixture(autouse=True)
def public_dns(monkeypatch):
    """The chat post checks the webhook's host first (CHAT-WEBHOOK-SSRF); answer it without asking real DNS."""
    from services.integrations import netcheck

    def resolve(host, port, *args, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, '', ('52.0.0.10', port))]
    monkeypatch.setattr(netcheck.socket, 'getaddrinfo', resolve)


class RbacNotificationRoutingTestCase(unittest.TestCase):

    def setUp(self):

        pg_support.reset_schema()

        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.app.config["WTF_CSRF_ENABLED"] = False
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()

        from services.migration_service import run_migrations
        run_migrations(self.app)

        from models import db as _db
        self.db = _db

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _create_user(self, user_id, email, name="User", role="user"):
        from models.dashboard import User
        u = User(id=user_id, name=name, email=email)
        u.role = role
        self.db.session.add(u)
        self.db.session.flush()
        return u

    def _login(self, user):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(user.id)
            sess['_fresh'] = True

    def _create_product_type(self, name="DefaultType"):
        from models.native import NativeProduct
        pt = NativeProduct(name=name)
        self.db.session.add(pt)
        self.db.session.flush()
        return pt

    def _create_product(self, name, prod_type_id=None):
        from models.native import NativeProject
        if not prod_type_id:
            pt = self._create_product_type(f"Type-{name}")
            prod_type_id = pt.id
        prod = NativeProject(name=name, prod_type_id=prod_type_id)
        self.db.session.add(prod)
        self.db.session.flush()
        return prod

    def _add_product_member(self, product_id, user_id, access_level):
        from models.native import NativeProjectMember
        m = NativeProjectMember(product_id=product_id, user_id=user_id, access_level=access_level)
        self.db.session.add(m)
        self.db.session.flush()
        return m

    def test_notification_config_rejects_non_member_without_creating_row(self):
        from models.native import NativeNotificationConfig

        product = self._create_product("Foreign Notifications")
        outsider = self._create_user("notification-outsider", "outside@example.com")
        self.db.session.commit()
        self._login(outsider)

        get_response = self.client.get(f'/config/products/{product.id}/notifications')
        post_response = self.client.post(
            f'/config/products/{product.id}/notifications',
            data={'slack_webhook_url': 'https://hooks.slack.com/services/attacker'},
        )

        self.assertEqual(get_response.status_code, 403)
        self.assertEqual(post_response.status_code, 403)
        self.assertIsNone(
            self.db.session.query(NativeNotificationConfig).filter_by(product_id=product.id).first()
        )

    def test_notification_config_validates_before_atomic_update(self):
        from models.native import NativeNotificationConfig

        product = self._create_product("Owned Notifications")
        maintainer = self._create_user("notification-owner", "owner@example.com")
        self._add_product_member(product.id, maintainer.id, 'maintainer')
        config = NativeNotificationConfig(
            product_id=product.id,
            slack_webhook_url='https://hooks.slack.com/services/original',
            extra_recipients=['original@example.com'],
        )
        self.db.session.add(config)
        self.db.session.commit()
        self._login(maintainer)

        response = self.client.post(
            f'/config/products/{product.id}/notifications',
            data={
                'threshold_severity': 'not-a-severity',
                'extra_recipients': 'changed@example.com',
                'slack_webhook_url': 'https://hooks.slack.com/services/changed',
            },
        )

        self.assertEqual(response.status_code, 302)
        self.db.session.refresh(config)
        self.assertEqual(config.slack_webhook_url, 'https://hooks.slack.com/services/original')
        self.assertEqual(config.extra_recipients, ['original@example.com'])

    def test_notification_config_allows_project_maintainer(self):
        from models.native import NativeNotificationConfig

        product = self._create_product("Maintainer Notifications")
        maintainer = self._create_user("notification-maint", "maint@example.com")
        self._add_product_member(product.id, maintainer.id, 'maintainer')
        self.db.session.commit()
        self._login(maintainer)

        response = self.client.post(
            f'/config/products/{product.id}/notifications',
            data={
                'scan_notifications_enabled': '1',
                'stale_scan_notifications_enabled': '1',
                'threshold_severity': 'high',
                'extra_recipients': 'alerts@example.com',
                'slack_webhook_url': 'https://hooks.slack.com/services/valid',
                'channels_enabled': '1',
            },
        )

        self.assertEqual(response.status_code, 302)
        config = self.db.session.query(NativeNotificationConfig).filter_by(product_id=product.id).one()
        self.assertEqual(config.threshold_severity, 'high')
        self.assertTrue(config.stale_alerts_enabled)
        self.assertEqual(config.extra_recipients, ['alerts@example.com'])

    def test_get_product_contacts_resolves_rbac_developer_plus(self):
        from services.analytics import _get_product_contacts
        from services.findings_service import FindingsService

        prod = self._create_product("Prod-RBAC")
        u_dev = self._create_user("u-dev", "dev@example.com", "Dev User")
        u_maint = self._create_user("u-maint", "maint@example.com", "Maint User")
        u_view = self._create_user("u-view", "view@example.com", "View User")

        self._add_product_member(prod.id, u_dev.id, "developer")
        self._add_product_member(prod.id, u_maint.id, "maintainer")
        self._add_product_member(prod.id, u_view.id, "viewer")
        self.db.session.commit()

        dojo_svc = FindingsService(self.db.session)
        contacts = _get_product_contacts(dojo_svc, prod.id)
        contact_emails = [c['email'] for c in contacts]

        self.assertIn("dev@example.com", contact_emails)
        self.assertIn("maint@example.com", contact_emails)
        self.assertNotIn("view@example.com", contact_emails)

    def test_get_product_contacts_respects_opt_out_pref(self):
        from services.analytics import _get_product_contacts
        from services.findings_service import FindingsService
        from models.native import NativeUserNotificationPref

        prod = self._create_product("Prod-Pref")
        u1 = self._create_user("u-optout", "optout@example.com", "Opt Out User")
        self._add_product_member(prod.id, u1.id, "developer")

        pref = NativeUserNotificationPref(user_id=u1.id, product_id=prod.id, level="disabled")
        self.db.session.add(pref)
        self.db.session.commit()

        dojo_svc = FindingsService(self.db.session)
        contacts = _get_product_contacts(dojo_svc, prod.id)
        contact_emails = [c['email'] for c in contacts]

        self.assertNotIn("optout@example.com", contact_emails)

    @patch("services.email_service.get_mail_client")
    def test_check_stale_scans_sends_to_rbac_contacts(self, mock_get_mail):
        from services.analytics import check_stale_scans
        from services.findings_service import FindingsService
        from models.native import NativeEngagement, NativeEnvironment, NativeScanTool, NativeTest, NativeTestImport

        mock_mail = MagicMock()
        mock_get_mail.return_value = mock_mail

        # Set APP_MODE to production so email_service doesn't suppress
        from services.settings_service import SettingsService
        settings = SettingsService()
        settings.set("APP_MODE", "production")
        self.app.config["SETTINGS_SERVICE"] = settings

        prod = self._create_product("Prod-Stale")
        u_dev = self._create_user("u-stale-dev", "staledev@example.com", "Stale Dev")
        self._add_product_member(prod.id, u_dev.id, "developer")

        # Create test with import created > 14 days ago
        proj = NativeEngagement(name="Proj", product_id=prod.id); self.db.session.add(proj); self.db.session.flush()
        env = NativeEnvironment(name="dev", project_id=proj.id, product_id=prod.id); self.db.session.add(env); self.db.session.flush()
        tool = NativeScanTool(name="Trivy Scan"); self.db.session.add(tool); self.db.session.flush()
        old_date = datetime.now(timezone.utc) - timedelta(days=20)
        test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=old_date.date())
        self.db.session.add(test); self.db.session.flush()
        t_import = NativeTestImport(test_id=test.id, created=old_date)
        self.db.session.add(t_import)
        self.db.session.commit()

        dojo_svc = FindingsService(self.db.session)
        check_stale_scans(dojo_svc, [])

        self.assertTrue(mock_mail.send.called)
        sent_msg = mock_mail.send.call_args[0][0]
        self.assertIn("staledev@example.com", sent_msg.recipients)

    @patch("services.email_service.get_mail_client")
    def test_check_sla_breaches_sends_to_rbac_contacts(self, mock_get_mail):
        from services.analytics import check_sla_breaches
        from services.findings_service import FindingsService
        from models.native import NativeEngagement, NativeEnvironment, NativeScanTool, NativeTest, NativeFinding

        mock_mail = MagicMock()
        mock_get_mail.return_value = mock_mail

        from services.settings_service import SettingsService
        settings = SettingsService()
        settings.set("APP_MODE", "production")
        self.app.config["SETTINGS_SERVICE"] = settings

        prod = self._create_product("Prod-SLA")
        u_dev = self._create_user("u-sla-dev", "sladev@example.com", "SLA Dev")
        self._add_product_member(prod.id, u_dev.id, "developer")

        proj = NativeEngagement(name="Proj", product_id=prod.id); self.db.session.add(proj); self.db.session.flush()
        env = NativeEnvironment(name="dev", project_id=proj.id, product_id=prod.id); self.db.session.add(env); self.db.session.flush()
        tool = NativeScanTool(name="Trivy Scan"); self.db.session.add(tool); self.db.session.flush()
        test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
        self.db.session.add(test); self.db.session.flush()
        # Active critical finding created 60 days ago -> breached SLA
        f = NativeFinding(
            test_id=test.id, title="Breached Crit", severity="Critical",
            date=date.today() - timedelta(days=60), active=True,
            sla_expiration_date=date.today() - timedelta(days=30)
        )
        self.db.session.add(f); self.db.session.commit()

        dojo_svc = FindingsService(self.db.session)
        check_sla_breaches(dojo_svc)

        self.assertTrue(mock_mail.send.called)
        sent_msg = mock_mail.send.call_args[0][0]
        self.assertIn("sladev@example.com", sent_msg.recipients)

    @patch("services.email_service.get_mail_client")
    def test_ai_review_send_result_email_includes_rbac_grantees(self, mock_get_mail):
        from services.ai_review_service import _send_result_email
        from models.native import NativeEngagement, NativeEnvironment, NativeScanTool, NativeTest, NativeFinding

        mock_mail = MagicMock()
        mock_get_mail.return_value = mock_mail

        from services.settings_service import SettingsService
        settings = SettingsService()
        settings.set("APP_MODE", "production")
        self.app.config["SETTINGS_SERVICE"] = settings

        prod = self._create_product("Prod-AI")
        u_dev = self._create_user("u-ai-dev", "aidev@example.com", "AI Dev")
        self._add_product_member(prod.id, u_dev.id, "developer")

        proj = NativeEngagement(name="Proj", product_id=prod.id); self.db.session.add(proj); self.db.session.flush()
        env = NativeEnvironment(name="dev", project_id=proj.id, product_id=prod.id); self.db.session.add(env); self.db.session.flush()
        tool = NativeScanTool(name="Trivy Scan"); self.db.session.add(tool); self.db.session.flush()
        test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
        self.db.session.add(test); self.db.session.flush()
        f = NativeFinding(test_id=test.id, title="Crit", severity="Critical", date=date.today())
        self.db.session.add(f); self.db.session.commit()

        _send_result_email(
            self.app, f, "false_p", "flagged", "Reasoning",
            "decider@example.com", "Decider", prod.name, True
        )

        self.assertTrue(mock_mail.send.called)
        sent_msg = mock_mail.send.call_args[0][0]
        self.assertIn("aidev@example.com", sent_msg.recipients)
        self.assertIn("decider@example.com", sent_msg.recipients)

    def test_send_all_developer_reports_rbac_grouping(self):
        from services.report_service import ReportService
        from services.findings_service import FindingsService
        from models.native import NativeEngagement, NativeEnvironment, NativeScanTool, NativeTest, NativeFinding

        prod1 = self._create_product("Prod-Dev1")
        prod2 = self._create_product("Prod-Dev2")

        u1 = self._create_user("u1-multi", "u1multi@example.com", "Multi User")
        u2 = self._create_user("u2-single", "u2single@example.com", "Single User")
        u_view = self._create_user("u-view-only", "viewonly@example.com", "View Only")

        # u1 has developer access to both prod1 and prod2
        self._add_product_member(prod1.id, u1.id, "developer")
        self._add_product_member(prod2.id, u1.id, "maintainer")

        # u2 has developer access to prod1
        self._add_product_member(prod1.id, u2.id, "developer")

        # u_view has only viewer access to prod2
        self._add_product_member(prod2.id, u_view.id, "viewer")

        # Add findings
        for prod in [prod1, prod2]:
            proj = NativeEngagement(name=f"Proj-{prod.name}", product_id=prod.id); self.db.session.add(proj); self.db.session.flush()
            env = NativeEnvironment(name="dev", project_id=proj.id, product_id=prod.id); self.db.session.add(env); self.db.session.flush()
            tool = NativeScanTool(name=f"Tool-{prod.name}"); self.db.session.add(tool); self.db.session.flush()
            test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
            self.db.session.add(test); self.db.session.flush()
            f = NativeFinding(test_id=test.id, title=f"F-{prod.name}", severity="High", date=date.today(), active=True)
            self.db.session.add(f)
        self.db.session.commit()

        from services.settings_service import SettingsService
        settings = SettingsService()
        settings.set("ENABLE_DEV_REPORTS", "true")
        settings.set("MAIL_SERVER", "localhost")
        settings.set("MAIL_USERNAME", "test@test.com")
        settings.set("MAIL_PASSWORD", "test")
        settings.set("APP_MODE", "development")
        self.app.config["SETTINGS_SERVICE"] = settings
        self.app.config["DOJO_SERVICE"] = FindingsService(self.db.session)

        report_svc = ReportService()
        with patch.object(report_svc, "generate_developer_report", return_value=b"fake-pdf") as mock_gen:
            report_svc.send_all_developer_reports()
            # Should have generated reports for u1 (2 products) and u2 (1 product), but NOT u_view
            self.assertEqual(mock_gen.call_count, 2)
            called_names = [call[0][0] for call in mock_gen.call_args_list]
            self.assertIn("Multi User", called_names)
            self.assertIn("Single User", called_names)
            self.assertNotIn("View Only", called_names)


if __name__ == "__main__":
    unittest.main()
