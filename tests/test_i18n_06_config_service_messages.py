"""I18N-06 part 6b: the service messages the configuration pages show are marked where they are written.

The routes show these texts as they come (`flash(error)`), so the static check of routes/config.py
(tests/test_i18n_06_config_flash_marking.py) allows them by name; this file checks the other end. A text that also
travels to logs, audit rows, stored evidence or the API stays English, and the tests below pin where that happens.
"""
import ast
import os
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ["FLASK_SECRET_KEY"] = "test-secret"

ROOT = Path(__file__).resolve().parent.parent

#: file -> functions whose messages reach a person. `failures` = only a `return False, <message>` is checked (the
#: success text is never shown).
CHECKED = {
    'services/setting_registry.py': ('parse', '_image_map', 'parse_page', '_backoff', '_agent_image_pinned',
                                     '_report_cap', '_request_at_most_limit', '_project_budget',
                                     '_single_flight_wait', 'save'),
    'services/ci_recipes.py': ('parse_overrides',),
    'services/scanner_catalog_service.py': ('validate_entry',),
    'services/priority_service.py': ('validate_risk_thresholds',),
    'services/package_registry_service.py': ('validate_registry_url', 'validate_registry_profile'),
    'services/audit_log_service.py': ('read_audit_filters',),
    'services/vuln_intel_service.py': ('trigger_async_advisory_fetch',),
    'services/keycloak_service.py': ('failures', 'set_user_role'),
    'services/scan_stream_service.py': ('from_token', 'adopt_scan_stream'),
}
#: `N_`: a LocalizedError's msgid, translated where it is shown by `exc.user_message()` (I18N-09).
MARKERS = {'gettext', 'ngettext', 'lazy_gettext', 'N_'}


def _is_text(node):
    if isinstance(node, ast.JoinedStr):
        return True
    return isinstance(node, ast.Constant) and isinstance(node.value, str) and any(c.isalpha() for c in node.value)


def _unmarked_messages(source, names, failures_only=False):
    """(function, line, text) for message literals in raise/return/append/errors[...] not inside gettext."""
    tree = ast.parse(source)
    marked = set()       # inside gettext, a comparison (`spec.type == 'k8s_quantity'`), or part of an f-string
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and getattr(node.func, 'id', None) in MARKERS or isinstance(node, ast.Compare):
            marked |= {id(sub) for sub in ast.walk(node)}
        elif isinstance(node, ast.JoinedStr):
            marked |= {id(sub) for sub in ast.walk(node) if sub is not node}
    found = []
    for fn in ast.walk(tree):
        if not isinstance(fn, ast.FunctionDef) or fn.name not in names:
            continue
        for node in ast.walk(fn):
            if failures_only and not isinstance(node, ast.Return):
                continue
            if isinstance(node, ast.Raise):
                values = [node.exc]
            elif isinstance(node, ast.Return) and node.value is not None:
                value = node.value
                if isinstance(value, ast.Tuple) and value.elts and isinstance(value.elts[0], ast.Constant):
                    if failures_only and value.elts[0].value is not False:
                        continue
                    values = value.elts[1:]
                else:
                    values = [] if failures_only else [value]
            elif isinstance(node, ast.Call) and getattr(node.func, 'attr', None) == 'append':
                values = node.args
            elif isinstance(node, ast.Assign) and any(isinstance(t, ast.Subscript) and getattr(t.value, 'attr', None)
                                                      == 'errors' for t in node.targets):
                values = [node.value]
            else:
                continue
            for value in values:
                for sub in ast.walk(value):
                    if _is_text(sub) and id(sub) not in marked:
                        found.append((fn.name, sub.lineno, ast.get_source_segment(source, sub)[:70]))
    return sorted(found, key=lambda item: item[1])


class StaticMarkingTestCase(unittest.TestCase):

    def test_every_listed_message_is_marked(self):
        for path, names in CHECKED.items():
            with self.subTest(path):
                failures_only = names[0] == 'failures'
                source = (ROOT / path).read_text(encoding='utf-8')
                self.assertEqual(_unmarked_messages(source, set(names) - {'failures'}, failures_only), [])

    def test_the_check_finds_each_way_a_message_leaves(self):
        source = ('def f(x):\n'
                  '    errors.append("Bad.")\n'
                  '    errors.append(gettext("Fine."))\n'
                  '    result.errors[k] = f"Bad {x}."\n'
                  '    if x:\n'
                  '        raise ValueError("Bad.")\n'
                  '    if x:\n'
                  '        return False, "Bad."\n'
                  '    return True, gettext("Fine.")\n')
        self.assertEqual([line for _, line, _ in _unmarked_messages(source, {'f'})], [2, 4, 6, 8])
        self.assertEqual([line for _, line, _ in _unmarked_messages(source, {'f'}, failures_only=True)], [8])

    def test_the_listed_functions_exist(self):
        for path, names in CHECKED.items():
            tree = ast.parse((ROOT / path).read_text(encoding='utf-8'))
            defined = {node.name for node in ast.walk(tree) if isinstance(node, ast.FunctionDef)}
            with self.subTest(path):
                self.assertEqual(set(names) - {'failures'} - defined, set())


def _tagged_gettext(text, **variables):
    """gettext that shows which language it ran in; the catalog has no Turkish yet (I18N-08)."""
    from flask_babel import get_locale
    return f'[{get_locale()}] ' + (text % variables if variables else text)


class LanguageBoundaryTestCase(unittest.TestCase):

    def setUp(self):
        from flask import Flask
        from flask_babel import Babel
        self.app = Flask(__name__)
        self.locale = 'tr'
        Babel(self.app, locale_selector=lambda: self.locale)

    def _profile(self, **overrides):
        values = dict(id=1, name='npm', ecosystem='npm', protocol='npm_registry', auth_type='none', auth_header='',
                      username='', timeout_seconds='0', base_url='https://registry.example/npm/',
                      secret_setting_key=None, verify_tls=True)
        values.update(overrides)
        return SimpleNamespace(**values)

    def test_the_save_form_shows_the_readers_language(self):
        from services import package_registry_service as service
        with self.app.test_request_context(), patch.object(service, 'gettext', _tagged_gettext):
            valid, error = service.validate_registry_profile(self._profile())
        self.assertFalse(valid)
        self.assertEqual(error, '[tr] Timeout must be between 1 and 60 seconds.')

    def test_a_registry_target_carries_english_to_evidence_audit_and_logs(self):
        from services import package_registry_service as service
        catalog = service.RegistryCatalog.__new__(service.RegistryCatalog)
        catalog._target_cache = {}
        catalog.settings = SimpleNamespace(get=lambda key: None)
        with self.app.test_request_context(), patch.object(service, 'gettext', _tagged_gettext):
            target = catalog._target(self._profile())
        self.assertEqual(target.config_error, '[en] Timeout must be between 1 and 60 seconds.')

    def test_the_ci_image_overrides_log_stays_english(self):
        from services import ci_recipes
        spec = SimpleNamespace()
        registry = SimpleNamespace(
            spec_for=lambda key: spec, current=lambda s: ('not json', 'database'),
            parse=lambda s, text: ci_recipes.parse_overrides(text), SettingValueError=ValueError)
        import services
        with self.app.test_request_context(), patch.object(ci_recipes, 'gettext', _tagged_gettext), \
                patch.object(services, 'setting_registry', registry, create=True), \
                self.assertLogs('services.ci_recipes', level='WARNING') as logs:
            self.assertEqual(ci_recipes.image_overrides(), {})
        self.assertIn('[en] Enter a JSON object', '\n'.join(logs.output))

    def test_a_threshold_message_names_the_level_by_its_label(self):
        from services import priority_service as service
        with self.app.test_request_context():
            self.assertEqual(service.validate_risk_thresholds({'urgent': 700, 'needs_action': 800, 'medium': 100}),
                             'Thresholds must be strictly descending: Urgent > Needs Action > Medium.')
            self.assertEqual(service.validate_risk_thresholds({'urgent': 1700, 'needs_action': 400, 'medium': 100}),
                             'Urgent threshold must be between 0 and 1000.')


if __name__ == '__main__':
    unittest.main()
