"""The fixed version belongs beside the installed one, not in its own card.

56% of findings that carry a `mitigation` (42,134 of 75,451) have nothing in
it but a version string. Rendered as a standalone "Mitigation" card, that
number sat three sections above the "Installed" version it exists to be
compared against — and the two routinely differ by a single character
(5.38.2-3.2ubuntu0.3 vs 5.38.2-3.2ubuntu0.4).

Prose mitigations ("Update org.springframework...") keep their own card.
"""

from tests import pg_support
import os
import re
import sys
import unittest
from datetime import date, timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ["FLASK_SECRET_KEY"] = "test-secret"

from app import create_app
from models import db, User
from models.native import (
    NativeProject, NativeEngagement, NativeEnvironment, NativeTest,
    NativeScanTool, NativeFinding,
)
from utils.helpers import parse_fix_version, extract_fix_versions



class TestParseFixVersion(unittest.TestCase):

    def test_bare_os_package_version(self):
        self.assertEqual(parse_fix_version('5.38.2-3.2ubuntu0.4'), '5.38.2-3.2ubuntu0.4')

    def test_comma_separated_versions(self):
        self.assertEqual(parse_fix_version('2.18.8, 2.21.4'), '2.18.8, 2.21.4')
        self.assertEqual(parse_fix_version('3.16.3, 3.19.6, 3.20.3, 3.21.7'),
                         '3.16.3, 3.19.6, 3.20.3, 3.21.7')

    def test_v_prefixed_version(self):
        self.assertEqual(parse_fix_version('v1.83.0'), 'v1.83.0')

    def test_prose_is_left_alone(self):
        """These carry real remediation instructions and must keep their card."""
        for value in (
            'Update org.springframework.security:spring-security-oauth2-core:6.5.8',
            'Fixed in v1.83.0',
            'Upgrade to the latest release.',
        ):
            self.assertIsNone(parse_fix_version(value), value)

    def test_markup_is_never_inlined(self):
        """`mitigation` is rendered with |safe, so anything with markup stays
        in the card where the sanitiser output is expected."""
        self.assertIsNone(parse_fix_version('<b>1.2.3</b>'))
        self.assertIsNone(parse_fix_version('<p>1.2.3</p>'))

    def test_multiline_and_overlong_are_left_alone(self):
        self.assertIsNone(parse_fix_version('1.2.3\n1.2.4'))
        self.assertIsNone(parse_fix_version('1.' + '2' * 80))

    def test_empty_input(self):
        self.assertIsNone(parse_fix_version(None))
        self.assertIsNone(parse_fix_version(''))
        self.assertIsNone(parse_fix_version('   '))



class TestExtractFixVersions(unittest.TestCase):
    """Versions lifted out of a fix SENTENCE, for the inline comparison.

    Unlike parse_fix_version, a hit here must NOT suppress the Mitigation
    card: "fixed in 3.2.7; the 2.x branch was never patched" loses its whole
    caveat if reduced to "3.2.7".
    """

    def test_versions_as_the_subject(self):
        self.assertEqual(
            extract_fix_versions('Versions 4.1.135.Final and 4.2.15.Final patch the issue'),
            '4.1.135.Final, 4.2.15.Final')

    def test_oxford_comma_list_keeps_every_version(self):
        """"4.0.6, 3.0.5, and 2.5.6" -- the ", and" separator silently
        truncated the list to two versions on the first attempt."""
        self.assertEqual(
            extract_fix_versions('Fixed in **4.0.6**, **3.0.5**, and **2.5.6**'),
            '4.0.6, 3.0.5, 2.5.6')

    def test_markdown_emphasis_is_stripped(self):
        self.assertEqual(extract_fix_versions('Fixed in **1.2.3**'), '1.2.3')
        self.assertEqual(extract_fix_versions('fixed in `1.2.0`'), '1.2.0')

    def test_prior_to_and_before_forms(self):
        self.assertEqual(extract_fix_versions('Prior to version 4.2.15.Final'), '4.2.15.Final')
        self.assertEqual(extract_fix_versions('DOMPurify before 3.4.0'), '3.4.0')

    def test_upgrade_to_form(self):
        self.assertEqual(extract_fix_versions('Users are advised to upgrade to 2.0.0'), '2.0.0')

    def test_duplicate_versions_collapse_in_advisory_order(self):
        self.assertEqual(
            extract_fix_versions('Versions 2.0.0, 1.5.0 and 2.0.0 fix the issue'),
            '2.0.0, 1.5.0')

    def test_no_versions_means_no_inline_row(self):
        for value in ('Update org.springframework.security:spring-security-oauth2-core:6.5.8',
                      'Upgrade to the latest release.',
                      'No fix information here at all.'):
            self.assertIsNone(extract_fix_versions(value), value)

    def test_markup_is_never_parsed(self):
        self.assertIsNone(extract_fix_versions('<p>Fixed in 1.2.3</p>'))


class TestFindingPageFixVersion(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()

        from services.migration_service import run_migrations
        run_migrations(self.app)

        self.admin = User(id="admin-fixver", name="Admin", email="admin@fixver.test")
        self.admin.role = "admin"
        db.session.add(self.admin)

        prod = NativeProject(name="Fix Version Project")
        db.session.add(prod); db.session.commit()
        eng = NativeEngagement(product_id=prod.id, name="eng")
        db.session.add(eng); db.session.commit()
        env = NativeEnvironment(project_id=eng.id, product_id=prod.id, name="Production")
        db.session.add(env); db.session.commit()
        tool = NativeScanTool(name="Trivy Scan")
        db.session.add(tool); db.session.commit()
        self.test_obj = NativeTest(environment_id=env.id, scan_tool_id=tool.id, title="Trivy Scan")
        db.session.add(self.test_obj); db.session.commit()

        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(self.admin.id)
            sess['_fresh'] = True

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.ctx.pop()

    def _finding(self, mitigation, installed='5.38.2-3.2ubuntu0.3'):
        f = NativeFinding(
            test_id=self.test_obj.id, title="CVE-2025-15649", severity="High",
            date=date.today() - timedelta(days=1), active=True, verified=True,
            false_p=False, duplicate=False, out_of_scope=False, risk_accepted=False,
            component_name="perl-base", component_version=installed,
            mitigation=mitigation,
        )
        db.session.add(f); db.session.commit()
        return f

    def _page(self, f):
        res = self.client.get(f'/finding/{f.id}')
        self.assertEqual(res.status_code, 200)
        return res.data.decode()

    def _has_mitigation_card(self, body):
        return re.search(r'>\s*Mitigation\s*</h2>', body) is not None

    def test_version_mitigation_renders_beside_the_installed_version(self):
        f = self._finding('5.38.2-3.2ubuntu0.4')
        body = self._page(f)

        self.assertIn('Installed → Fixed in', body)
        # Both versions must sit in the same cell, in order, so they can be
        # compared without scrolling.
        cell = re.search(
            r'Installed → Fixed in</span>(.*?)</span>\s*</div>', body, re.S)
        self.assertIsNotNone(cell, "installed/fixed cell not found")
        text = re.sub(r'\s+', ' ', re.sub('<[^>]+>', '', cell.group(1)))
        self.assertIn('5.38.2-3.2ubuntu0.3', text)
        self.assertIn('5.38.2-3.2ubuntu0.4', text)
        self.assertLess(text.index('5.38.2-3.2ubuntu0.3'), text.index('5.38.2-3.2ubuntu0.4'))

    def test_version_mitigation_does_not_also_get_its_own_card(self):
        f = self._finding('5.38.2-3.2ubuntu0.4')
        self.assertFalse(self._has_mitigation_card(self._page(f)))

    def test_fix_sentence_inlines_its_versions_but_keeps_its_card(self):
        """The case reported on #164824: the patched versions sat in a card
        three sections above the installed version they exist to be compared
        against. They are now inline AND still in the card, because the
        sentence can carry qualifications the bare versions lose."""
        f = self._finding('Versions 4.1.135.Final and 4.2.15.Final patch the issue',
                          installed='4.1.132.Final')
        body = self._page(f)

        self.assertIn('Installed → Fixed in', body)
        cell = re.search(r'Installed → Fixed in</span>(.*?)</span>\s*</div>', body, re.S)
        text = re.sub(r'\s+', ' ', re.sub('<[^>]+>', '', cell.group(1)))
        self.assertIn('4.1.132.Final', text)
        self.assertIn('4.1.135.Final, 4.2.15.Final', text)
        # The sentence keeps its card -- only pure-version mitigations lose it.
        self.assertTrue(self._has_mitigation_card(body))

    def test_a_qualified_fix_sentence_never_loses_its_caveat(self):
        f = self._finding('fixed in 3.2.7; the 2.x branch was never patched')
        body = self._page(f)
        self.assertIn('Installed → Fixed in', body)
        self.assertTrue(self._has_mitigation_card(body))
        self.assertIn('the 2.x branch was never patched', body)

    def test_prose_mitigation_keeps_its_card_and_the_plain_label(self):
        f = self._finding('Update org.springframework.security:spring-security-oauth2-core:6.5.8')
        body = self._page(f)

        self.assertTrue(self._has_mitigation_card(body))
        self.assertIn('spring-security-oauth2-core', body)
        self.assertNotIn('Installed → Fixed in', body)

    def test_finding_without_a_mitigation_is_unchanged(self):
        f = self._finding(None)
        body = self._page(f)

        self.assertFalse(self._has_mitigation_card(body))
        self.assertNotIn('Installed → Fixed in', body)
        self.assertIn('5.38.2-3.2ubuntu0.3', body)


if __name__ == '__main__':
    unittest.main()
