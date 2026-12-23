"""INT-06 part A: the AI gateway protocol, application side.

No database: these tests hold the document, the constants and the Idempotency-Key rule to one another. The Worker side
(`secops-feed/gateway/test/protocol.test.ts`) holds the same document to the Worker's code.
"""
import hashlib
import os
import pathlib
import re
import unittest

from services import ai_gateway_protocol as protocol
from services import ai_review_service

ROOT = pathlib.Path(__file__).resolve().parent.parent
DOC = ROOT / 'docs' / 'ai-gateway-protocol.md'
#: The secops-feed checkout, when there is one beside this repository (or where SECOPS_FEED_DIR points). The tests that
#: read it are skipped without it; the pinned digest below holds the two copies equal either way, because the gateway's
#: own test pins the same digest (`secops-feed/gateway/test/protocol.test.ts`).
#: CI and the test VM have no sibling checkout, so the two cross-repository tests are always skipped there; the pin runs.
FEED = pathlib.Path(os.environ.get('SECOPS_FEED_DIR') or ROOT.parent / 'secops-feed')
FEED_DOC = FEED / 'docs' / 'ai-gateway-protocol.md'

INSTALLATION = '00000000-0000-4000-8000-000000000001'
REVIEW_PROMPT = 'Review this finding.\n'

# The document's test vectors. They were also computed outside this code (sha256sum of the canonical text), so a change
# to the rule cannot pass by changing both sides of one implementation.
VECTORS = (
    ('review', 'finding:4242', REVIEW_PROMPT,
     'sgi1_7d15fe7b74f7a28db515cebc5412fd5b8c72132413fdf768680c75cda6343981'),
    ('triage', 'finding:4242', REVIEW_PROMPT,
     'sgi1_c7563f6c8d218cdd061ba08c950537286283a36b68f76dcba2e755fc69aaedba'),
    ('review', 'finding:4243', REVIEW_PROMPT,
     'sgi1_f342744981eb70fb2bb5aa60d6e66f2b0b756cbf7092c74b48dbc0355bce4662'),
    ('review', 'finding:4242', 'Review this finding.',
     'sgi1_ca9f707bdf2cb95aa549e5e7b2617d8e54ae5705a3a97bc542abb4c897a38629'),
    ('parser_builder', 'parser_builder:adhoc', 'Propose a definition for this skeleton çş.\n',
     'sgi1_968421797d30ed83004293a914ca5486f22c66bb5cd6023094164d1cb8f25313'),
)


def _section(text, heading):
    """The text between `## <heading>` and the next `## `."""
    match = re.search(r'^## ' + re.escape(heading) + r'.*?$(.*?)(?=^## |\Z)', text, re.S | re.M)
    assert match, heading
    return match.group(1)


class IdempotencyKeyRule(unittest.TestCase):
    def test_the_documented_vectors(self):
        for flow, subject, prompt, expected in VECTORS:
            with self.subTest(flow=flow, subject=subject):
                self.assertEqual(protocol.idempotency_key(INSTALLATION, flow, subject, prompt), expected)

    def test_the_rule_is_what_the_document_says(self):
        digest = hashlib.sha256(REVIEW_PROMPT.encode('utf-8')).hexdigest()
        canonical = f'sgi1\n{INSTALLATION}\nreview\nfinding:4242\n{digest}'
        self.assertEqual(protocol.idempotency_key(INSTALLATION, 'review', 'finding:4242', REVIEW_PROMPT),
                         'sgi1_' + hashlib.sha256(canonical.encode('utf-8')).hexdigest())

    def test_the_same_review_has_the_same_key_and_a_different_one_does_not(self):
        base = protocol.idempotency_key(INSTALLATION, 'review', 'finding:1', 'prompt')
        self.assertEqual(base, protocol.idempotency_key(INSTALLATION, 'review', 'finding:1', 'prompt'))
        others = {
            protocol.idempotency_key(INSTALLATION, 'triage', 'finding:1', 'prompt'),
            protocol.idempotency_key(INSTALLATION, 'review', 'finding:2', 'prompt'),
            protocol.idempotency_key(INSTALLATION, 'review', 'finding:1', 'prompt edited'),
            protocol.idempotency_key('00000000-0000-4000-8000-000000000002', 'review', 'finding:1', 'prompt'),
        }
        self.assertNotIn(base, others)
        self.assertEqual(len(others), 4)

    def test_the_key_is_in_the_form_the_worker_accepts_and_carries_nothing_readable(self):
        key = protocol.idempotency_key(INSTALLATION, 'review', 'finding:4242', 'a secret looking prompt')
        self.assertRegex(key, protocol.IDEMPOTENCY_KEY_FORM)
        self.assertEqual(len(key), 69)
        self.assertNotIn('4242', key)
        self.assertNotIn('prompt', key)

    def test_the_form_matches_the_workers(self):
        worker = FEED / 'gateway' / 'src' / 'request.ts'
        if not worker.is_file():
            self.skipTest(f'no secops-feed checkout at {FEED}')
        source = worker.read_text(encoding='utf-8')
        # INT-06 trunk (review F2): Python spells the strict end `\Z`, JavaScript's `$` is already strict; same set and length.
        self.assertIn(protocol.IDEMPOTENCY_KEY_FORM.pattern.replace('\\Z', '$'), source)

    def test_bad_input_is_refused(self):
        key = protocol.idempotency_key
        for args in (
            ('not-a-uuid', 'review', 'finding:1', 'p'),
            ('0A0B0C0D-0000-4000-8000-00000000000E', 'review', 'finding:1', 'p'),
            (None, 'review', 'finding:1', 'p'),
            (INSTALLATION, 'chat', 'finding:1', 'p'),
            (INSTALLATION, 'review', '', 'p'),
            (INSTALLATION, 'review', 'a' * 65, 'p'),
            (INSTALLATION, 'review', 'finding 1', 'p'),
            (INSTALLATION, 'review', 'finding:1', ''),
            (INSTALLATION, 'review', 'finding:1', None),
        ):
            with self.subTest(args=args):
                with self.assertRaises(ValueError):
                    key(*args)

    def test_a_new_installation_id_is_a_lower_case_uuid_and_unique(self):
        first, second = protocol.new_installation_id(), protocol.new_installation_id()
        self.assertNotEqual(first, second)
        protocol.idempotency_key(first, 'review', 'finding:1', 'p')


class FlowsAndStatuses(unittest.TestCase):
    def test_counted_flows_are_flows_and_the_parser_builder_is_not_counted(self):
        self.assertEqual(set(protocol.COUNTED_FLOWS), {'review', 'triage'})
        self.assertTrue(set(protocol.COUNTED_FLOWS) < set(protocol.FLOWS))
        self.assertNotIn(protocol.RAW_COMPLETION_FLOW, protocol.COUNTED_FLOWS)
        self.assertIn(protocol.RAW_COMPLETION_FLOW, protocol.FLOWS)

    def test_every_application_flow_is_placed(self):
        """A new application flow has to be given its gateway flow (which model, whether it counts) on purpose."""
        source = (ROOT / 'services' / 'ai_review_service.py').read_text(encoding='utf-8')
        literals = set(re.findall(r"status_type\s*(?:==|!=)\s*'([A-Za-z_]+)'", source))
        literals.add(ai_review_service.RA_PRECHECK_FLOW)
        self.assertEqual(literals, set(protocol.GATEWAY_FLOW_OF_APP_FLOW))
        for gateway_flow in protocol.GATEWAY_FLOW_OF_APP_FLOW.values():
            self.assertIn(gateway_flow, protocol.COUNTED_FLOWS)

    def test_paths(self):
        self.assertEqual(protocol.CHAT_PATH, '/ai/v1/chat/completions')
        self.assertEqual(protocol.USAGE_PATH, '/ai/v1/usage')


class TheDocument(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = DOC.read_text(encoding='utf-8')

    def test_the_document_is_the_pinned_text(self):
        """Both repositories pin this digest; a change to the document changes both pins in the same release."""
        self.assertEqual(hashlib.sha256(DOC.read_bytes()).hexdigest(), protocol.PROTOCOL_DOC_SHA256)

    def test_both_copies_are_the_same_bytes(self):
        if not FEED_DOC.is_file():
            self.skipTest(f'no secops-feed checkout at {FEED}')
        self.assertEqual(DOC.read_bytes(), FEED_DOC.read_bytes())

    def test_the_error_table_is_the_applications_table(self):
        rows = re.findall(r'^\| `([a-z_]+)` \| (\d{3}) \|', _section(self.text, '5. Errors'), re.M)
        self.assertEqual({code: int(status) for code, status in rows}, protocol.ERROR_STATUS)
        self.assertEqual(len(rows), len(protocol.ERROR_STATUS), 'a code listed twice')

    def test_the_vectors_are_in_the_document(self):
        section = _section(self.text, '7. The `Idempotency-Key` rule')
        for flow, subject, prompt, key in VECTORS[:4]:
            self.assertIn(key, section)
        # the three vectors that share one prompt are the ones the document names
        self.assertIn('`Review this finding.`', section)

    def test_the_flow_table_names_every_flow_and_what_counts(self):
        section = _section(self.text, '6. What counts')
        counted = dict(re.findall(r'^\| `([a-z_]+)` \| .*? \| (yes|no) \|$', section, re.M))
        self.assertEqual(set(counted), set(protocol.FLOWS))
        self.assertEqual({flow for flow, value in counted.items() if value == 'yes'}, set(protocol.COUNTED_FLOWS))

    def test_the_body_limit_is_stated_in_bytes(self):
        self.assertIn(f'{protocol.MAX_BODY_BYTES} bytes', self.text)

    def test_the_address_and_version(self):
        self.assertIn('POST ' + protocol.CHAT_PATH, self.text)
        self.assertIn('GET ' + protocol.USAGE_PATH, self.text)
        self.assertTrue(self.text.startswith(f'# AI gateway protocol, version {protocol.PROTOCOL_VERSION}\n'))


if __name__ == '__main__':
    unittest.main()
