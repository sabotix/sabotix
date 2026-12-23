"""Security review of INT-06 parts A and B (cloud/review-int06-ab): tests that FAIL on the reviewed code and pass once the
finding in cloud/review-int06-ab/REPORT.md is fixed. Nothing here changes the code under review.

Fake values are placeholders that look like no real credential; the redaction cases use plain made-up passwords because the
gap under test is in the assignment patterns, not in the token shapes.
"""
import os
import re
import unittest
from datetime import date

os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services import ai_gateway_protocol as protocol
from services import ai_review_service as ars
from tests import pg_support

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DOC = os.path.join(ROOT, 'docs', 'ai-gateway-protocol.md')
INSTALLATION = '00000000-0000-4000-8000-000000000001'


def _section(number):
    with open(DOC, encoding='utf-8') as handle:
        text = handle.read()
    match = re.search(rf'^## {number}\. .*?$(.*?)(?=^## \d+\. |\Z)', text, re.S | re.M)
    assert match, number
    return match.group(1)


class F2SubjectRule(unittest.TestCase):
    """F2: the documented subject set has no line feed, but the pattern's `$` accepts one before the end."""

    def test_a_subject_with_a_trailing_line_feed_is_refused(self):
        with self.assertRaises(ValueError):
            protocol.idempotency_key(INSTALLATION, 'review', 'finding:4242\n', 'Review this finding.')

    def test_the_key_form_does_not_accept_a_trailing_line_feed(self):
        key = protocol.idempotency_key(INSTALLATION, 'review', 'finding:4242', 'Review this finding.')
        self.assertIsNone(protocol.IDEMPOTENCY_KEY_FORM.match(key + '\n'))


class F3Redaction(unittest.TestCase):
    """F3: `_redact_secrets` is what makes `description`, `code_snippet` and `user_note` 'redacted' in the inventory and in
    the data processing agreement. These are the commonest shapes of a hard-coded credential, the very finding the review
    reads, and they pass through it unchanged."""

    CASES = {
        'upper case name with a prefix': 'DB_PASSWORD = "fakepasswordvalue1"',
        'unquoted value after a colon': 'password: fakepasswordvalue1',
        'unquoted value after an equals sign': 'PASSWORD=fakepasswordvalue1',
        'client secret, quoted': 'client_secret = "fakesecretvalue123"',
        'secret key, single quotes': "secret_key='fakesecretvalue123'",
        'credential in a connection string': 'postgres://appuser:fakepassw0rdvalue@db.internal:5432/app',
    }

    def test_each_shape_loses_its_secret(self):
        for name, text in self.CASES.items():
            with self.subTest(name):
                secret = re.search(r'fake[a-z0-9]+', text).group(0)
                self.assertNotIn(secret, ars._redact_secrets(text))

    def test_the_prompt_builders_pass_a_code_snippet_through_it(self):
        from types import SimpleNamespace
        finding = SimpleNamespace(
            id=1, title='Hard-coded password', severity='High', cwe='798', file_path='app/settings.py', line=1,
            description='d', test=SimpleNamespace(scan_tool=SimpleNamespace(name='Semgrep')), tags=[],
            unique_id_from_tool='r')
        prompt = ars._build_batch_prompt(finding, 'DB_PASSWORD = "fakepasswordvalue1"\n')
        self.assertNotIn('fakepasswordvalue1', prompt)


class F4SiblingScope(unittest.TestCase):
    """F4: `same_cve_findings` lists findings of the same CVE from the whole installation, including those of an
    Environment whose AI review is switched off. The document says such a place 'sends nothing'."""

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(self.app)
        from models import db
        self.db = db

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _hierarchy(self, ai_enabled):
        from models.native import (NativeEngagement, NativeEnvironment, NativeProduct, NativeProject, NativeScanTool,
                                   NativeTest)
        db = self.db
        portfolio = NativeProduct(name='Portfolio')
        db.session.add(portfolio)
        db.session.flush()
        project = NativeProject(name='Project', prod_type_id=portfolio.id)
        db.session.add(project)
        db.session.flush()
        legacy = NativeEngagement(name='Legacy', product_id=project.id)
        db.session.add(legacy)
        db.session.flush()
        tool = NativeScanTool(name='Trivy')
        db.session.add(tool)
        db.session.flush()
        tests = []
        for name, flag in (('on', None), ('off', ai_enabled)):
            environment = NativeEnvironment(name=name, project_id=legacy.id, product_id=project.id,
                                            ai_review_enabled=flag)
            db.session.add(environment)
            db.session.flush()
            test = NativeTest(environment_id=environment.id, scan_tool_id=tool.id, scan_date=date.today(),
                              commit_hash='0f1e2d3c4b5a')
            db.session.add(test)
            db.session.flush()
            tests.append(test)
        return tests

    def _finding(self, test, component):
        from models.native import NativeFinding
        finding = NativeFinding(test_id=test.id, title=component, severity='High', date=date.today(),
                                file_path='package-lock.json', line=0, active=True, cve='CVE-2026-3333',
                                component_name=component, component_version='1.0.0')
        self.db.session.add(finding)
        self.db.session.flush()
        return finding

    def test_a_finding_of_an_environment_with_ai_review_off_is_not_in_another_prompt(self):
        enabled, disabled = self._hierarchy(ai_enabled=False)
        mine = self._finding(enabled, 'lib-visible')
        self._finding(disabled, 'lib-of-the-disabled-environment')
        evidence = ars._dependency_identity_and_evidence(mine)
        self.assertEqual([item['component'] for item in evidence['same_cve_findings']], [])


class F8TheDocumentLeavesTwoRulesOpen(unittest.TestCase):
    def test_the_idempotency_memory_is_per_customer(self):
        """F8: section 7 does not say whose key a counted key is. A memory keyed by the key alone lets one customer's
        retry use up, or ride on, another customer's counted key."""
        self.assertRegex(_section(7), r'(?i)per customer|for each customer|of the same customer|and the customer')

    def test_the_uncounted_flow_has_a_stated_ceiling(self):
        """F9: the flow header is the client's, `parser_builder` is never counted, and the ceiling the document promises
        for it has no number. A client that labels every request `parser_builder` is never limited."""
        self.assertRegex(_section(6), r'(?is)parser_builder[^\n]*(?:ceiling|limit)[^\n]*\d')


if __name__ == '__main__':
    unittest.main()
