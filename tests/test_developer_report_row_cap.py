"""A weekly developer PDF prints at most DEV_REPORT_MAX_ROWS rows per table.

On 2026-09-28 the weekly developer report ran out of memory in production: the
PDF listed every active finding of every project the developer could work on,
up to 9,000 rows plus 8,500 red-zone rows, and xhtml2pdf's memory grows faster
than the row count. The pod hit its 4 GiB limit after 3 of 33 reports. The PDF
now prints the most urgent rows and the real totals.
"""
import os
import sys
import unittest
from datetime import date, timedelta
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests import pg_support


class DevReportMaxRowsTestCase(unittest.TestCase):

    def test_the_row_cap_is_a_constant_not_a_setting(self):
        # SET-02 group F: a memory guard nobody tunes. A DEV_REPORT_MAX_ROWS row in system_setting is not read.
        from pathlib import Path
        from services import report_service
        from services.setting_registry import spec_for
        self.assertEqual(report_service.DEV_REPORT_MAX_ROWS, 100)
        self.assertIsNone(spec_for("DEV_REPORT_MAX_ROWS"))
        source = Path(report_service.__file__).read_text()
        self.assertNotIn("settings.get('DEV_REPORT_MAX_ROWS'", source)
        self.assertNotIn('dev_report_max_rows', source)


class DevReportRowCapTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        from services.migration_service import run_migrations
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        run_migrations(self.app)
        from models import db
        self.db = db

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _rows(self, n, sla_class="breached"):
        today = date.today()
        return [{"severity": ["Critical", "High", "Medium", "Low"][i % 4], "title": f"Finding {i}",
                 "product_name": "proj", "age": i, "date": today - timedelta(days=i),
                 "sla_class": sla_class, "sla_label": "BREACHED"} for i in range(n)]

    def _render(self, **kwargs):
        """The HTML handed to xhtml2pdf; the PDF itself is not built."""
        from services.report_service import ReportService
        captured = {}

        class _Status:
            err = 0

        def fake_create_pdf(src, dest):
            captured["html"] = src.read().decode("utf-8")
            return _Status()

        with self.app.test_request_context(), \
                patch("services.report_service.pisa.CreatePDF", side_effect=fake_create_pdf):
            ReportService(self.app).generate_developer_report(**kwargs)
        return captured["html"]

    def test_a_cut_table_says_how_many_rows_there_are(self):
        html = self._render(developer_name="Dev", findings=self._rows(100), red_zone=self._rows(100),
                            findings_total=9049, red_zone_total=8572,
                            severity_counts={"Critical": 12, "High": 900, "Medium": 8000, "Low": 137},
                            dashboard_url="https://secops.example")
        self.assertIn("Showing the 100 most urgent of 8572", html)
        self.assertIn("Showing the 100 most severe of 9049", html)
        self.assertIn("https://secops.example", html)
        self.assertIn("Active vulnerabilities across your projects: 9049 (Critical 12, High 900, Medium 8000, Low 137).",
                      " ".join(html.split()))
        # 100 + 100 body rows, plus one header row per table.
        self.assertEqual(html.count("<tr>"), 202)

    def test_an_uncut_table_has_no_note(self):
        html = self._render(developer_name="Dev", findings=self._rows(3), red_zone=self._rows(2))
        self.assertNotIn("Showing the", html)
        self.assertIn("Active vulnerabilities across your projects: 3", html)

    def test_the_weekly_loop_prints_the_most_urgent_rows_and_the_real_totals(self):
        from models.dashboard import User
        from models.native import (NativeEnvironment, NativeFinding, NativeProduct, NativeProject,
                                   NativeProjectMember, NativeScanTool, NativeTest)
        from services.findings_service import FindingsService
        from services.report_service import ReportService
        from services.settings_service import SettingsService

        portfolio = NativeProduct(name="Portfolio")
        self.db.session.add(portfolio)
        self.db.session.flush()
        project = NativeProject(name="big-project", prod_type_id=portfolio.id)
        self.db.session.add(project)
        self.db.session.flush()
        env = NativeEnvironment(name="dev", product_id=project.id)
        tool = NativeScanTool(name="Tool-cap")
        self.db.session.add_all([env, tool])
        self.db.session.flush()
        test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
        self.db.session.add(test)
        self.db.session.flush()
        old = date.today() - timedelta(days=400)
        severities = ["Low"] * 200 + ["Medium"] * 40 + ["Critical"] * 10
        self.db.session.add_all([
            NativeFinding(test_id=test.id, title=f"F{i}", severity=sev, date=old + timedelta(days=i % 30),
                          active=True)
            for i, sev in enumerate(severities)])
        dev = User(id="cap-dev", name="Cap Dev", email="cap-dev@example.com")
        dev.role = "user"
        self.db.session.add(dev)
        self.db.session.flush()
        self.db.session.add(NativeProjectMember(product_id=project.id, user_id=dev.id, access_level="developer"))
        self.db.session.commit()

        settings = SettingsService()
        for key, value in {"ENABLE_DEV_REPORTS": "true", "MAIL_SERVER": "localhost",
                           "MAIL_USERNAME": "test@test.com", "APP_MODE": "development"}.items():
            settings.set(key, value)
        self.app.config["SETTINGS_SERVICE"] = settings
        self.app.config["DOJO_SERVICE"] = FindingsService(self.db.session)

        service = ReportService()
        with patch.object(service, "generate_developer_report", return_value=b"%PDF-fake") as gen, \
                patch("services.report_service.DEV_REPORT_MAX_ROWS", 25), \
                patch("services.email_service.send_with_timeout") as send:  # every Flask-Mail send (BUG-08)
            service.send_all_developer_reports()

        gen.assert_called_once()
        name, findings, red_zone = gen.call_args.args
        self.assertEqual(name, "Cap Dev")
        self.assertEqual(len(findings), 25)
        self.assertEqual(gen.call_args.kwargs["findings_total"], 250)
        self.assertEqual(gen.call_args.kwargs["severity_counts"], {"Low": 200, "Medium": 40, "Critical": 10})
        # The most severe rows are the ones kept.
        self.assertEqual([f["severity"] for f in findings[:10]], ["Critical"] * 10)
        self.assertEqual(findings[10]["severity"], "Medium")
        self.assertLessEqual(len(red_zone), 25)
        self.assertGreaterEqual(gen.call_args.kwargs["red_zone_total"], len(red_zone))
        send.assert_not_called()   # APP_MODE=development


if __name__ == "__main__":
    unittest.main()
