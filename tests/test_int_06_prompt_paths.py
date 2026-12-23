"""INT-06-A: the prompt paths, read from the code (static; no database, no app).

`tests/test_int_06_prompt_fields.py` locks what each prompt builder reads against `services/ai_prompt_inventory.py` and
section 8 of `docs/ai-gateway-protocol.md` by running the builders. This file adds what only a read of the source shows:
that no other builder and no other caller of a model exists (a new prompt path is a path nobody inventoried), that the
analyst's e-mail address is read by none of them, that the code excerpt is masked before it is cut, and that the default
prompt fits the gateway's body limit. `tests/test_int_06_prompt_fields_a2.py` uses the helpers below for the evidence
and parser helper paths of sections 8.1 and 8.2.
"""
import ast
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SERVICE = ROOT / 'services' / 'ai_review_service.py'
DOC = ROOT / 'docs' / 'ai-gateway-protocol.md'

BUILDERS = ('_build_prompt', '_build_batch_prompt', '_build_dependency_prompt')
HELPERS = ('_format_code_context_with_line_numbers', '_prompt_cve_line', '_source_provenance_line',
           '_structured_output_contract', '_dependency_identity_and_evidence')
#: The functions that hand a prompt to a model: every caller of `_call_llm`, `_dispatch_llm` or a provider's request
#: function. `raw_completion` (the PARSE-14 parser helper) goes straight to the providers, so a lock on `_call_llm`
#: alone would not see it. A function missing here or new here is a prompt path nobody inventoried.
LLM_ENTRY = re.compile(r'_call_llm|_dispatch_llm|_request_openrouter|_request_google\w*|_request_custom\w*')
EXPECTED_LLM_CALLERS = {
    '_perform_review', '_review_one_batch_finding',                                  # review, triage
    'raw_completion',                                                                # parser_builder
    '_call_llm_with_budget_session',                                                 # the budgeted dispatch
    '_call_openrouter', '_call_google_ai_studio', '_call_custom_openai_compatible',  # per-provider wrappers
}
#: The gateway's request body limit (docs/ai-gateway-protocol.md section 3).
GATEWAY_BODY_LIMIT_BYTES = 512 * 1024



def _parse(text=None):
    return ast.parse(SERVICE.read_text(encoding='utf-8') if text is None else text)


def _functions(tree):
    return {node.name: node for node in ast.walk(tree) if isinstance(node, ast.FunctionDef)}


def _chain(node):
    """`a.b.c` for a chain of attribute reads on a name, else None."""
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return '.'.join(reversed(parts))
    return None


def _maximal(chains):
    """Only the longest chains: `finding.test.scan_tool.name` stands for `finding.test` and `finding.test.scan_tool`."""
    return {c for c in chains if not any(o != c and o.startswith(c + '.') for o in chains)}


def _logger_nodes(fn):
    """The ids of every node inside a `logger.x(...)` call: a log message is not prompt text."""
    skip = set()
    for node in ast.walk(fn):
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name) and node.func.value.id in ('logger', 'logging')):
            skip.update(id(sub) for sub in ast.walk(node))
    return skip


class PromptPathsTest(unittest.TestCase):

    def test_the_prompt_builders_are_the_known_ones(self):
        """A fourth builder, or a new place that sends a prompt, is a path the inventory does not describe."""
        tree = _parse()
        functions = _functions(tree)
        builders = {name for name in functions if re.fullmatch(r'_build_\w*prompt', name)}
        self.assertEqual(builders, set(BUILDERS),
                         'a prompt builder was added or renamed: inventory it in docs/ai-gateway-protocol.md '
                         'section 8 and in BUILDERS here')
        callers = {fn.name for fn in functions.values()
                   if any(isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and LLM_ENTRY.fullmatch(n.func.id)
                          for n in ast.walk(fn))}
        self.assertEqual(callers, EXPECTED_LLM_CALLERS,
                         'a new function sends a prompt to a model (or one stopped doing so): say which builder feeds it, and '
                         'inventory it in docs/ai-gateway-protocol.md section 8 and in EXPECTED_LLM_CALLERS here')
        missing = [name for name in BUILDERS + HELPERS if name not in functions]
        self.assertEqual(missing, [], 'an inventoried function was renamed or removed')

    def test_the_analyst_email_is_not_in_any_prompt_function(self):
        """The inventory says the analyst's e-mail address is not sent. Nothing in these functions reads one by name
        (`_dependency_identity_and_evidence` reaches e-mail addresses only through `_closed_by`, which reduces them to
        person, system or unknown)."""
        functions = _functions(_parse())
        offenders = []
        for name in BUILDERS + HELPERS:
            for node in ast.walk(functions[name]):
                label = (node.id if isinstance(node, ast.Name) else node.attr if isinstance(node, ast.Attribute)
                         else node.arg if isinstance(node, ast.arg) else '')
                if 'email' in label.lower():
                    offenders.append((name, label))
        self.assertEqual(offenders, [])

    def test_the_code_formatter_masks_before_it_cuts(self):
        """The code excerpt, the largest field, is masked inside its formatter, on the raw text, before any cut."""
        fn = _functions(_parse())['_format_code_context_with_line_numbers']
        first = next(n for n in fn.body if isinstance(n, ast.Assign))
        self.assertIsInstance(first.value, ast.Call)
        self.assertEqual(first.value.func.id, '_redact_secrets')
        self.assertEqual(ast.unparse(first.value.args[0]), "raw_code or ''")

    def test_the_default_prompt_fits_the_gateway_body_and_the_maximum_does_not(self):
        """The document says both: with the defaults a prompt (4 bytes a character at worst) fits the gateway's
        512 KiB body, and an administrator can raise the bound past it, which is what 413 is for."""
        from services.setting_registry import SETTINGS, default_of
        self.assertLess(default_of('AI_REVIEW_MAX_PROMPT_CHARS') * 4, GATEWAY_BODY_LIMIT_BYTES)
        self.assertGreater(SETTINGS['AI_REVIEW_MAX_PROMPT_CHARS'].maximum, GATEWAY_BODY_LIMIT_BYTES)
        self.assertIn('512 KiB', DOC.read_text(encoding='utf-8'))
