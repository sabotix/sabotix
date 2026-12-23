"""SECRETS-01 D5 and D6: the redaction every AI prompt and every stored finding text goes through.

D5: `_redact_secrets` (services/ai_review_service.py) missed what the secret inventory found in production: names that
are not on its list (`"Key": "..."`, `Pwd=`), connection strings, incoming webhook addresses, `curl` credentials, a
`Basic` value with base64 `+`/`/`/`=`, and key material without its header. D6: an import stores the scanner's
display text (a SAST snippet, a matched line) through the same rule, `redact_finding_display_text`, which also reads
an HTML description's escaped snippet as source; identity inputs never pass through it.

Every credential below is fake and built at run time, so no literal token-shaped string sits in the repository.
Plan: internal plan SECRETS-01 (D5, D6).
"""
import ast
import base64
import hashlib
import io
import json
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests import pg_support  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


def _fake(label, size):
    """`size` letters and digits that look random (upper case, lower case and a digit first), made from `label`."""
    pool = ''.join(ch for ch in base64.b64encode(hashlib.sha512(label.encode()).digest()
                                                 + hashlib.sha512(label[::-1].encode()).digest()).decode()
                   if ch.isalnum())
    return ('Qx7' + pool)[:size]


FAKE64 = _fake('secrets-01-a', 64)
FAKE24 = _fake('secrets-01-b', 24)
FAKE_PW = 'Fk' + '9-' + _fake('secrets-01-c', 10)
PEM_HEAD = '-----BEGIN ' + 'PRIV' + 'ATE KEY-----'
PEM_TAIL = '-----END ' + 'PRIV' + 'ATE KEY-----'


def _redact(text):
    from services.ai_review_service import _redact_secrets
    return _redact_secrets(text)


class NewShapesTestCase(unittest.TestCase):
    """Each shape the inventory found is removed, and redacting twice gives what redacting once gave."""

    CASES = (
        ('a json member named Key', lambda: '{"Key": "' + FAKE24 + '"}', lambda: FAKE24),
        ('Pwd in a connection string', lambda: '"Server=db;Database=app;User Id=sa;Pwd=' + FAKE_PW + ';"',
         lambda: FAKE_PW),
        ('a password with spaces in a connection string',
         lambda: "'Data Source=db;Password=" + 'fake pass ' + FAKE_PW + ";'", lambda: 'fake pass ' + FAKE_PW),
        ('an account key in a storage connection string',
         lambda: '"DefaultEndpointsProtocol=https;AccountName=fake;AccountKey=' + FAKE64 + '==;"', lambda: FAKE64),
        ('a Slack webhook address',
         lambda: 'url = "https://hooks.' + 'slack.com/services/T' + FAKE24[:8] + '/B' + FAKE24[8:16] + '/'
                 + FAKE64[:24] + '"', lambda: FAKE64[:24]),
        ('a Teams webhook address',
         lambda: 'https://fake.webhook.' + 'office.com/webhookb2/' + FAKE24 + '@fake/IncomingWebhook/' + FAKE64[:32],
         lambda: FAKE64[:32]),
        ('a Discord webhook address',
         lambda: 'https://discord.' + 'com/api/webhooks/123456789/' + FAKE64[:40], lambda: FAKE64[:40]),
        ('curl with a Bearer value holding + / =',
         lambda: 'curl -H "Authorization: Bearer ' + FAKE24[:10] + '+/' + FAKE24[10:] + '==" https://api.fake',
         lambda: FAKE24[10:]),
        ('curl with a Basic value holding + / =',
         lambda: "curl -H 'Authorization: Basic " + FAKE24[:12] + '+' + FAKE24[12:] + "=' https://api.fake",
         lambda: FAKE24[12:]),
        ('an Authorization header with another scheme',
         lambda: 'Authorization: Token ' + FAKE24, lambda: FAKE24),
        ('curl -u user:password', lambda: 'curl -' + 'u admin:' + FAKE_PW + ' https://api.fake', lambda: FAKE_PW),
        ('key material without its header',
         lambda: '    "' + 'MII' + 'Ev' + FAKE64 + '" +\n', lambda: FAKE64),
        ('a long high-entropy base64 run', lambda: 'blob ' + FAKE64 + ' end', lambda: FAKE64),
        ('a signature in an address query',
         lambda: 'https://fake.blob.core.windows.net/c/b?sv=2020-01-01&sig=' + FAKE24, lambda: FAKE24),
        ('a Stripe live key', lambda: 'k = ' + 'sk_' + 'live_' + FAKE24, lambda: FAKE24),
        ('a SendGrid key', lambda: 'SG' + '.' + FAKE24 + '.' + FAKE64[:30], lambda: FAKE64[:30]),
        ('an npm token', lambda: 'npm' + '_' + FAKE64[:36], lambda: FAKE64[:36]),
        ('a GitLab runner token', lambda: 'gl' + 'rt-' + FAKE24, lambda: FAKE24),
        ('a passphrase', lambda: 'passphrase: ' + FAKE_PW, lambda: FAKE_PW),
    )

    def test_each_shape_is_removed_and_redaction_is_idempotent(self):
        for name, text, secret in self.CASES:
            with self.subTest(name):
                once = _redact(text())
                self.assertNotIn(secret(), once)
                self.assertIn('[REDACTED', once)
                self.assertEqual(_redact(once), once)

    def test_a_key_cut_before_its_end_line_keeps_the_text_after_its_body(self):
        """D6: a stored description goes on after the snippet; the cut key used to take everything after it."""
        text = PEM_HEAD + '\n' + FAKE64 + '\n' + FAKE64[::-1] + '\nRecommendation: rotate the key and remove it.'
        out = _redact(text)
        self.assertNotIn(FAKE64, out)
        self.assertNotIn(FAKE64[::-1], out)
        self.assertIn('Recommendation: rotate the key and remove it.', out)

    def test_a_whole_key_block_in_a_java_string_is_removed(self):
        text = ('String key = "' + PEM_HEAD + '\\n" +\n    "' + FAKE64 + '\\n" +\n    "' + PEM_TAIL + '";\n'
                'return key;')
        out = _redact(text)
        self.assertNotIn(FAKE64, out)
        self.assertIn('return key;', out)


class OrdinaryCodeIsKeptTestCase(unittest.TestCase):
    """The redaction errs towards removing, but ordinary code and prose arrive as they were."""

    KEEP = (
        'max_tokens = 4096', 'tokenizer = "abcdefgh"', 'if (a.password == b.password) {',
        'password = os.environ["DB_PASSWORD"]', "api_key = os.environ.get('OPENAI_API_KEY')",
        'api_key = settings.OPENAI_API_KEY', 'DB_PASSWORD=${DB_PASSWORD}', 'client_secret = config[KEY]',
        'api_key = Keys.OPENAI_API_KEY', 'password = self.db_password_value',
        'String password = getPassword();',
        'cache_key = "users_by_id_and_tenant"',
        '"sortKey": "nameAndNameAndName2"',
        'primary_key = models.AutoField(primary_key=True)',
        'headers = {"Authorization": f"Bearer {token}"}',
        "headers['Authorization'] = 'Bearer ' + token",
        'printf("password=%s\\n", pw);',
        '"ConnectionString": "Server=db;Password={0};"',
        'Authorization: Bearer ${GITLAB_TOKEN}',
        'curl -u "$USER:$PASS" https://api.fake',
        'sha = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"',
        'class AbstractSingletonProxyFactoryBean2Helper extends Base {',
        'import org.springframework.boot.autoconfigure.SpringBootApplication;',
        'return render_template("finding.html", finding=finding)',
        'See https://github.com/org/repo/blob/main/src/app.py#L10 for the call.',
        'def compute(self, key="name", default=None):',
        'uuid = "123e4567-e89b-12d3-a456-426614174000"',
        'Upgrade the package to 2.17.1 or later; versions before it are affected.',
    )

    def test_ordinary_code_is_not_mangled(self):
        for text in self.KEEP:
            with self.subTest(text):
                self.assertEqual(_redact(text), text)


class StoredDisplayTextTestCase(unittest.TestCase):
    """`redact_finding_display_text`: the stored column, plain or a SAST description's HTML."""

    def _description(self, snippet):
        from services.parsers.sast_common import code_block_description
        return code_block_description('Hard-coded credential.', snippet, 'app/settings.py', 12, 12)

    def test_an_escaped_snippet_is_redacted_as_the_source_it_shows(self):
        from services.ai_review_service import redact_finding_display_text
        description = self._description('DB_PASSWORD = "' + FAKE_PW + '"\nTOKEN = \'' + FAKE24 + "'")
        self.assertIn('&quot;', description)
        out = redact_finding_display_text(description)
        self.assertNotIn(FAKE_PW, out)
        self.assertNotIn(FAKE24, out)
        self.assertIn('&quot;[REDACTED_SECRET]&quot;', out)
        self.assertIn('<pre', out)
        self.assertIn('class="language-python"', out)
        self.assertEqual(redact_finding_display_text(out), out)

    def test_html_without_a_credential_is_kept_byte_for_byte(self):
        from services.ai_review_service import redact_finding_display_text
        description = self._description('if a < b and name == "x":\n    return \'ok\' & 1')
        self.assertEqual(redact_finding_display_text(description), description)

    def test_none_and_plain_text(self):
        from services.ai_review_service import redact_finding_display_text
        self.assertIsNone(redact_finding_display_text(None))
        self.assertEqual(redact_finding_display_text(''), '')
        self.assertNotIn(FAKE24, redact_finding_display_text('api_key: ' + FAKE24))

    def test_the_prompt_boundary_uses_the_same_rule(self):
        from services import ai_review_service as ars
        description = self._description('password = "' + FAKE_PW + '"')
        with patch.object(ars, '_prompt_budget', return_value=100000):
            text, _note = ars._sanitized_evidence(description, 'AI_REVIEW_MAX_DESCRIPTION_CHARS', 100000,
                                                  'description')
        self.assertNotIn(FAKE_PW, text)


class ImportNeverRedactsIdentityTestCase(unittest.TestCase):
    """The import writes redacted text to the finding's columns and never changes the parsed finding, whose fields
    the hash, the legacy hash and the SAST relocation read (a custom parser may name any field in `dedup_fields`)."""

    def test_no_assignment_to_a_parsed_finding_text_field(self):
        tree = ast.parse((ROOT / 'services' / 'import_service.py').read_text(encoding='utf-8'))
        offenders = []
        for node in ast.walk(tree):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target] \
                if isinstance(node, (ast.AugAssign, ast.AnnAssign)) else []
            for target in targets:
                if (isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name)
                        and target.value.id == 'pf'
                        and target.attr in ('description', 'mitigation', 'steps_to_reproduce', 'impact')):
                    offenders.append(target.lineno)
        self.assertEqual(offenders, [])

    def test_both_column_writes_and_the_fingerprint_read_the_one_redacted_view(self):
        """The columns and the evidence fingerprint read `pf_display`, so a reimport compares redacted with redacted."""
        source = (ROOT / 'services' / 'import_service.py').read_text(encoding='utf-8')
        for write in ('existing_finding.description = pf_display.description',
                      'existing_finding.mitigation = pf_display.mitigation',
                      'description=pf_display.description,',
                      'mitigation=pf_display.mitigation,',
                      'steps_to_reproduce=pf_display.steps_to_reproduce,'):
            with self.subTest(write):
                self.assertIn(write, source)
        self.assertNotIn('self._evidence_fingerprint(pf)', source)
        self.assertEqual(source.count('self._evidence_fingerprint(pf_display)'), 3)

    def test_only_parsers_that_mask_their_own_value_keep_their_text(self):
        """Gitleaks, Trufflehog and GitLab Secret Detection mask the value themselves; KICS, Trivy and a custom tool in
        the `secret` category are redacted like any scanner (the redaction is idempotent)."""
        from types import SimpleNamespace
        from services.import_service import _scanner_masks_its_own_text

        def tool(name, parser_key=None, definition=None, category=None):
            return SimpleNamespace(name=name, parser_key=parser_key, parser_definition_id=definition, category=category)
        cases = (
            (tool('Gitleaks Scan', 'Gitleaks Scan', category='secret'), True),
            (tool('Trufflehog Scan', 'Trufflehog Scan', category='secret'), True),
            (tool('GitLab Secret Detection Report', None, category='secret'), True),
            (tool('KICS Scan', 'KICS Scan', category='iac'), False),
            (tool('Trivy Scan', 'Trivy Scan', category='sca'), False),
            (tool('Our Secret Finder', None, definition=7, category='secret'), False),
            (tool('Gitleaks Scan', None, definition=7, category='secret'), False),
        )
        for scan_tool, expected in cases:
            with self.subTest(scan_tool.name, definition=scan_tool.parser_definition_id):
                self.assertIs(_scanner_masks_its_own_text(scan_tool, None), expected)


class ReviewFixesTestCase(unittest.TestCase):
    """SECRETS-01 review (2026-11-21): the cases the independent review found."""

    def test_a_masked_value_keeps_its_own_quoting(self):
        self.assertEqual(_redact('curl -H "X-Api-Key: ' + FAKE24 + '" https://api.fake'),
                         'curl -H "X-Api-Key: [REDACTED_SECRET]" https://api.fake')
        self.assertEqual(_redact("{'Key': '" + FAKE24 + "'}"), "{'Key': '[REDACTED_SECRET]'}")
        self.assertEqual(_redact('password = `' + FAKE_PW + '`'), 'password = `[REDACTED_SECRET]`')

    def test_an_unquoted_value_stops_before_a_closing_tag(self):
        from services.ai_review_service import redact_finding_display_text
        text = '<pre><code>password=' + FAKE_PW + '</code></pre>'
        self.assertEqual(redact_finding_display_text(text), '<pre><code>password=[REDACTED_SECRET]</code></pre>')

    def test_a_cut_key_stops_at_a_short_line(self):
        text = PEM_HEAD + '\n' + FAKE64 + '\n' + FAKE64[::-1] + '\nTODO\nAbCdEf12\nend'
        out = _redact(text)
        self.assertNotIn(FAKE64, out)
        self.assertNotIn(FAKE64[::-1], out)
        self.assertTrue(out.endswith('\nTODO\nAbCdEf12\nend'), 'short lines after the body are the text, not the key')

    def test_a_cut_key_stops_at_the_closing_quote(self):
        text = ('String k = "' + PEM_HEAD + '\\n" +\n    "' + FAKE64 + '\\n" +\n    "' + FAKE64[::-1] + '\\n";\n'
                'String other = "AbCdEfGhIjKlMnOpQrSt";')
        out = _redact(text)
        self.assertNotIn(FAKE64, out)
        self.assertNotIn(FAKE64[::-1], out)
        self.assertIn('String other = "AbCdEfGhIjKlMnOpQrSt";', out)

    def test_a_cut_key_of_one_short_line_is_still_removed(self):
        text = 'before\n' + PEM_HEAD + '\n' + FAKE24[:15] + '\nafter'
        out = _redact(text)
        self.assertNotIn(FAKE24[:15], out)
        self.assertTrue(out.endswith('\nafter'))

    def test_a_word_that_only_ends_in_key_or_pass_is_not_a_key_like_name(self):
        for text in ('monkey = "' + FAKE24 + '"', 'bypass = "' + FAKE24 + '"', 'turnkey: ' + FAKE24):
            with self.subTest(text[:8]):
                self.assertEqual(_redact(text), text)
        for text in ('SMTP_PASS=' + FAKE24, 'sendGridKey: "' + FAKE24 + '"', 'storage.accountkey = ' + FAKE24,
                     'auth: "' + FAKE24 + '"'):
            with self.subTest(text[:12]):
                self.assertNotIn(FAKE24, _redact(text))

    def test_code_in_a_query_is_a_credential_only_on_a_function_host(self):
        kept = 'https://app.example.test/callback?code=' + FAKE24[:12] + '&state=abc'
        self.assertEqual(_redact(kept), kept)
        for text in ('https://fn-app.azurewebsites.' + 'net/api/Hook?code=' + FAKE24,
                     'https://gw.azure-api.' + 'net/orders?x=1&code=' + FAKE24):
            with self.subTest(text[:30]):
                self.assertNotIn(FAKE24, _redact(text))

    def test_a_go_sum_digest_is_left_alone(self):
        digest = base64.b64encode(hashlib.sha256(b'secrets-01-go-sum').digest()).decode()
        line = 'github.com/fake/module v1.2.3 h1:' + digest
        self.assertEqual(_redact(line), line)

    def test_cookie_mysql_and_presigned_signatures(self):
        sig = hashlib.sha256(b'secrets-01-sig').hexdigest()
        cases = (
            ('curl -H "Cookie: session=' + FAKE24 + '" https://api.fake', FAKE24),
            ('mysql -u root -p' + FAKE_PW + ' app', FAKE_PW),
            ('https://b.s3.amazonaws.com/o?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature=' + sig, sig),
            ('https://storage.googleapis.com/b/o?X-Goog-Signature=' + sig, sig),
        )
        for text, secret in cases:
            with self.subTest(text[:20]):
                once = _redact(text)
                self.assertNotIn(secret, once)
                self.assertEqual(_redact(once), once)
        for text in ('mysql -u root -P 3306 -p app', 'headers = {Cookie: cookieHeader}', 'mysql -u root -p'):
            with self.subTest(text):
                self.assertEqual(_redact(text), text)

    def test_adversarial_input_is_read_in_linear_time(self):
        """100 KB each: a run of `+` under a key header (it took 8 s at 20 KB before the body was possessive), many
        headers with no END line, and long runs for the other rules."""
        import time
        size = 100_000
        cases = (
            PEM_HEAD + '\n' + '+' * size + ':',
            PEM_HEAD + '\n' + ('+' * 99 + '\n') * (size // 100) + ':',
            'x ' + (PEM_HEAD + ' ') * (size // len(PEM_HEAD)),
            'Authorization: ' + 'a' * size,
            'password=' + '+' * size + '<',
            '_' + 'A1b' * (size // 3) + '_',
            'mysql' + ' -p' * (size // 3),
            'Cookie: ' + 'a=b;' * (size // 4),
            '"Key": "' + 'k' * size,
            'https://x.azurewebsites.net/' + 'a' * size + '?code=',
        )
        for text in cases:
            started = time.perf_counter()
            _redact(text)
            with self.subTest(text[:24]):
                self.assertLess(time.perf_counter() - started, 2.0)


class SecretRecognitionFailsClosedTestCase(unittest.TestCase):

    def test_a_classification_lookup_that_fails_answers_secret(self):
        import contextlib
        from types import SimpleNamespace
        from services.ai_review_service import is_secret_finding

        class BrokenSession:
            def begin_nested(self):
                return contextlib.nullcontext()

            def query(self, *_):
                raise RuntimeError('database unavailable')

        tool = SimpleNamespace(category='sast', name='Semgrep', parser_key='Semgrep')
        finding = SimpleNamespace(id=5, tags=[], test=SimpleNamespace(scan_tool=tool))
        self.assertTrue(is_secret_finding(finding, session=BrokenSession()))


class AuditRegistrationTestCase(unittest.TestCase):

    def test_the_redaction_audit_action_has_a_siem_id_and_is_in_the_evidence_pack(self):
        from services.audit_evidence_pack import EVIDENCE_PACK_ACTIONS
        from services.finding_text_redaction_service import AUDIT_ACTION
        from services.siem_service import AUDIT_EVENT_IDS
        self.assertEqual(AUDIT_EVENT_IDS[AUDIT_ACTION], '2004')
        self.assertEqual(len(set(AUDIT_EVENT_IDS.values())), len(AUDIT_EVENT_IDS), 'every SIEM id is unique')
        self.assertIn(AUDIT_ACTION, EVIDENCE_PACK_ACTIONS)


def _sarif(snippet, uid='secrets01fakefingerprint_0'):
    rule = 'python.lang.security.audit.hardcoded-password'
    return json.dumps({'version': '2.1.0', 'runs': [{
        'tool': {'driver': {'name': 'Semgrep Pro', 'rules': [{'id': rule, 'properties': {'tags': ['CWE-798']}}]}},
        'results': [{
            'ruleId': rule, 'level': 'error', 'message': {'text': 'Hard-coded credential.'},
            'fingerprints': {'matchBasedId/v1': uid},
            'locations': [{'physicalLocation': {'artifactLocation': {'uri': 'app/settings.py'},
                                                'region': {'startLine': 12, 'snippet': {'text': snippet}}}}],
        }]}]}).encode()


@patch("services.notification_service.NotificationService.schedule_scan_notification")
@patch("services.ai_review_service.trigger_batch_ai_review")
class ImportStoresRedactedTextTestCase(unittest.TestCase):
    """The real import path against PostgreSQL."""

    def setUp(self):
        os.environ["DISABLE_SCHEDULER"] = "1"
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(self.app)
        from models import db as _db
        from models.native import NativeProject
        self.db = _db
        self.db.session.add(NativeProject(name='secrets01-project', dedup_enabled=True))
        self.db.session.commit()
        self.build = 0

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _import(self, payload):
        from services.import_service import ImportService
        self.build += 1
        common = dict(product_name='secrets01-project', project_name='api', environment_name='main',
                      scan_type='SARIF', service='api', branch_tag='main', test_title='Semgrep Pro',
                      build_id=str(self.build))
        svc = ImportService(self.db.session)
        if self.build > 1:
            svc.reimport_scan(file_obj=io.BytesIO(payload), filename='r.sarif', close_old_findings=True, **common)
        else:
            svc.import_scan(file_obj=io.BytesIO(payload), filename='r.sarif', **common)
        self.db.session.expire_all()

    def _findings(self):
        from models.native import NativeFinding
        return self.db.session.query(NativeFinding).order_by(NativeFinding.id).all()

    def test_the_stored_description_is_redacted_and_the_identity_is_the_reports(self, *_):
        snippet = ('DB_PASSWORD = "' + FAKE_PW + '"\nKEY = """' + PEM_HEAD + '\n' + FAKE64 + '\n' + PEM_TAIL
                   + '"""')
        payload = _sarif(snippet)
        self._import(payload)
        finding, = self._findings()
        self.assertNotIn(FAKE_PW, finding.description)
        self.assertNotIn(FAKE64, finding.description)
        self.assertIn('[REDACTED', finding.description)
        # Identity is the report's, untouched by the redaction.
        self.assertEqual(finding.unique_id_from_tool, 'secrets01fakefingerprint_0')
        first_id, first_hash, first_description = finding.id, finding.hash_code, finding.description
        self.assertTrue(first_hash)

        # The same report again: the same finding (no duplicate), the same hash, the same stored text.
        self._import(payload)
        again, = self._findings()
        self.assertEqual((again.id, again.hash_code, again.unique_id_from_tool),
                         (first_id, first_hash, 'secrets01fakefingerprint_0'))
        self.assertEqual(again.description, first_description)
        self.assertTrue(again.active)

    def test_a_secret_scanners_text_is_stored_as_its_parser_masked_it(self, *_):
        """Gitleaks keeps its own mask (a person tells two secrets of one file apart by it); D6 is for the others."""
        from services.import_service import ImportService
        report = json.dumps([{
            'RuleID': 'generic-api-key', 'Description': 'Generic API Key', 'File': 'app/settings.py',
            'StartLine': 7, 'Secret': 'REDACTED', 'Match': 'api_key = "REDACTED"', 'Commit': 'a1b2c3d4e5f6a7b8',
        }]).encode()
        ImportService(self.db.session).import_scan(
            product_name='secrets01-project', project_name='api', environment_name='main',
            scan_type='Gitleaks Scan', file_obj=io.BytesIO(report), filename='gitleaks.json', service='api',
            branch_tag='main', test_title='Gitleaks', build_id='g1')
        self.db.session.expire_all()
        finding, = self._findings()
        self.assertIn('Match (redacted): api_key = "REDACTED"', finding.description)

    def test_the_hash_is_what_the_unredacted_parse_gives(self, *_):
        """The hash the import stores is the one the parser's own output hashes to (the identity lock's way of
        computing it), so the redaction moved no identity."""
        from services.dedup_service import DedupService
        from services.parsers import get_parser
        payload = _sarif('password = "' + FAKE_PW + '"')
        self._import(payload)
        finding, = self._findings()
        parsed, = get_parser('Semgrep', self.db.session).parse(io.BytesIO(payload), 'r.sarif')
        self.assertIn(FAKE_PW, parsed.description)   # the parser's text is not redacted; the stored column is
        self.assertNotIn(FAKE_PW, finding.description)
        self.assertEqual(finding.unique_id_from_tool, parsed.unique_id_from_tool)
        self.assertEqual(finding.hash_code, DedupService(self.db.session).compute_hash(parsed, 'Semgrep'))

    def _observations(self, finding):
        from models.native import NativeFindingObservation
        return [o.outcome for o in self.db.session.query(NativeFindingObservation)
                .filter_by(finding_id=finding.id).order_by(NativeFindingObservation.id)]

    def test_an_unchanged_report_with_a_redacted_field_is_not_evidence_changed(self, *_):
        """Review finding 1: the fingerprint hashed the raw text while the stored side was redacted, so every finding
        with a masked field read as `seen_updated` on every reimport (No-Fix revalidation, delta report)."""
        payload = _sarif('password = "' + FAKE_PW + '"')
        self._import(payload)
        self._import(payload)
        self._import(payload)
        finding, = self._findings()
        self.assertEqual(self._observations(finding), ['new', 'seen_unchanged', 'seen_unchanged'])

    # -- the owner script's service (services/finding_text_redaction_service.py) ---------------------------------

    def _raw_sast_finding(self):
        """A SAST finding stored before the release: its description holds the raw snippet."""
        from models.native import NativeFinding
        self._import(_sarif('password = "' + FAKE_PW + '"'))
        finding, = self._findings()
        raw = finding.description.replace('[REDACTED_SECRET]', FAKE_PW)
        self.db.session.query(NativeFinding).filter_by(id=finding.id).update({'description': raw})
        self.db.session.commit()
        self.db.session.expire_all()
        return finding.id, raw

    def _actor(self):
        from models.dashboard import User
        from utils.audit import human_actor
        user = User(id='secrets01-owner', email='owner@example.test', name='Owner')
        self.db.session.add(user)
        self.db.session.commit()
        return human_actor(user)

    def test_the_service_selects_the_raw_row_and_rewrites_it_with_one_audit_row(self, *_):
        from models.dashboard import AuditLog
        from models.native import NativeFinding
        from services import finding_text_redaction_service as redaction
        finding_id, raw = self._raw_sast_finding()
        actor = self._actor()

        rows = redaction.select_rows(self.db.session)
        self.assertEqual([(r.finding_id, sorted(r.changes)) for r in rows], [(finding_id, ['description'])])
        self.assertEqual(redaction.apply_rows(self.db.session, rows, actor, 1), 1)

        self.db.session.expire_all()
        stored = self.db.session.get(NativeFinding, finding_id).description
        self.assertNotIn(FAKE_PW, stored)
        audits = self.db.session.query(AuditLog).filter_by(action='finding_text_redacted').all()
        self.assertEqual([(a.target_type, a.target_id, a.user_email) for a in audits],
                         [('finding', str(finding_id), 'owner@example.test')])
        self.assertNotIn(FAKE_PW, audits[0].detail or '')
        self.assertEqual(redaction.select_rows(self.db.session), [], 'a second run finds nothing')

    def test_the_service_refuses_another_count_and_a_row_that_moved(self, *_):
        from models.dashboard import AuditLog
        from models.native import NativeFinding
        from services import finding_text_redaction_service as redaction
        finding_id, raw = self._raw_sast_finding()
        actor = self._actor()
        rows = redaction.select_rows(self.db.session)

        with self.assertRaises(redaction.CountMismatch):
            redaction.apply_rows(self.db.session, rows, actor, 2)
        self.db.session.rollback()

        # Compare-and-set: the row changed between the selection and the write (a reimport, a person's edit).
        self.db.session.query(NativeFinding).filter_by(id=finding_id).update({'description': raw + ' edited'})
        self.db.session.commit()
        with self.assertRaises(redaction.ConcurrentChange):
            redaction.apply_rows(self.db.session, rows, actor, 1)
        self.db.session.rollback()
        self.db.session.expire_all()
        self.assertEqual(self.db.session.get(NativeFinding, finding_id).description, raw + ' edited')
        self.assertEqual(self.db.session.query(AuditLog).filter_by(action='finding_text_redacted').count(), 0)

    def test_the_service_leaves_a_self_masking_parsers_text(self, *_):
        from services import finding_text_redaction_service as redaction
        from services.import_service import ImportService
        report = json.dumps([{
            'RuleID': 'generic-api-key', 'Description': 'Generic API Key', 'File': 'app/settings.py',
            'StartLine': 7, 'Secret': 'REDACTED', 'Match': 'api_key = "REDACTED"', 'Commit': 'a1b2c3d4e5f6a7b8',
        }]).encode()
        ImportService(self.db.session).import_scan(
            product_name='secrets01-project', project_name='api', environment_name='main',
            scan_type='Gitleaks Scan', file_obj=io.BytesIO(report), filename='gitleaks.json', service='api',
            branch_tag='main', test_title='Gitleaks', build_id='g1')
        self.assertEqual(redaction.select_rows(self.db.session), [])


if __name__ == "__main__":
    unittest.main()
