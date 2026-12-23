"""
Consolidated JavaScript Integrity & Syntax Verification TestCase.
Verifies static/js/secops.js and template integrations.
"""
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TEMPLATES_DIR = os.path.join(BASE_DIR, "templates")
STATIC_JS_DIR = os.path.join(BASE_DIR, "static", "js")


class SecOpsJavaScriptIntegrityTestCase(unittest.TestCase):
    """Static source checks for consolidated SecOps JavaScript and template script blocks."""

    def test_secops_js_exists_and_references_correct_modal_note_id(self):
        js_path = os.path.join(STATIC_JS_DIR, "secops.js")
        self.assertTrue(os.path.exists(js_path), "static/js/secops.js must exist.")
        with open(js_path) as fh:
            content = fh.read()

        self.assertIn(
            "getElementById('bulkStatusModalNote')", content,
            "static/js/secops.js must read the bulk-action note via 'bulkStatusModalNote'."
        )
        self.assertNotIn(
            "getElementById('bulkStatusNote')", content,
            "static/js/secops.js must not reference stale id 'bulkStatusNote'."
        )

    def test_base_html_loads_secops_js(self):
        base_path = os.path.join(TEMPLATES_DIR, "base.html")
        with open(base_path) as fh:
            content = fh.read()
        # Asserts the script is loaded, not how its URL is built: base.html moved
        # from url_for('static', ...) to the content-hashed asset_url() global
        # (804d7d8), and a literal match on the old form failed on a page that
        # still loaded the file.
        self.assertRegex(
            content,
            r"<script src=\"\{\{\s*(asset_url\('js/secops\.js'\)"
            r"|url_for\('static', filename='js/secops\.js'[^}]*)\s*\}\}\"",
            "templates/base.html must load static/js/secops.js."
        )

    def test_secops_js_is_valid_javascript(self):
        import shutil
        import subprocess

        node = shutil.which("node")
        if not node:
            self.skipTest("node not available in this environment")

        js_path = os.path.join(STATIC_JS_DIR, "secops.js")
        result = subprocess.run(
            [node, "--check", js_path], capture_output=True, text=True, timeout=10
        )
        self.assertEqual(
            result.returncode, 0,
            f"static/js/secops.js has a JavaScript syntax error:\n{result.stderr}"
        )

    def test_project_page_script_is_valid_javascript(self):
        import shutil
        import subprocess
        import tempfile

        node = shutil.which("node")
        if not node:
            self.skipTest("node not available in this environment")

        path = os.path.join(TEMPLATES_DIR, "project.html")
        with open(path) as fh:
            content = fh.read()

        if "<script>" not in content:
            return

        script_start = content.index("<script>") + len("<script>")
        script_end = content.index("</script>", script_start)
        script_body = content[script_start:script_end]

        # Jinja expressions ({{ ... }}, {% ... %}) aren't valid JS on their own
        script_body = re.sub(r"\{\{.*?\}\}", "0", script_body, flags=re.DOTALL)
        script_body = re.sub(r"\{%.*?%\}", "", script_body, flags=re.DOTALL)

        with tempfile.NamedTemporaryFile(mode="w", suffix=".js", delete=False) as fh:
            fh.write(script_body)
            tmp_path = fh.name

        try:
            result = subprocess.run(
                [node, "--check", tmp_path], capture_output=True, text=True, timeout=10
            )
            self.assertEqual(
                result.returncode, 0,
                f"templates/project.html's inline script has a JavaScript syntax error:\n{result.stderr}"
            )
        finally:
            os.unlink(tmp_path)


if __name__ == '__main__':
    unittest.main()
