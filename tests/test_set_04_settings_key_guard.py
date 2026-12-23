"""SET-04: every key the application reads is in a settings registry, or has a reason to be somewhere else.

Two halves:

- `ScannerFormsTestCase` pins each way of reading a key that `tests/settings_key_scan.py` knows, on small fixtures, so
  the scan cannot quietly stop seeing one form (a guard that finds nothing is green for the wrong reason).
- `RepositoryGuardTestCase` runs the scan over the application and holds every key it finds to the lists in
  `services/setting_key_policy.py`: registered (`services/setting_registry.py` or `SETTINGS_META`), or listed there
  with a reason. A new key that is in neither fails, and so does a list entry that is no longer true.

The whole test reads source files and imports the two registries; it does not start the application.
"""
import os
import re
import sys
import textwrap
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from services import setting_key_policy as policy
from services import setting_registry as registry
from tests import settings_key_scan as scan


def scanned(**modules):
    """Scan fixture modules: `scanned(a='...')` is `services/a.py`."""
    return scan.scan_sources({f'services/{name}.py': textwrap.dedent(text) for name, text in modules.items()})


def kinds(analysis):
    return {key: {a.kind for a in found} for key, found in analysis.keys().items()}


class ScannerFormsTestCase(unittest.TestCase):

    def test_settings_service_reads_and_writes(self):
        a = scanned(m='''
            from services.settings_service import SettingsService
            def f():
                SettingsService().get('S_GET')
                SettingsService().get_bool('S_BOOL', False)
                SettingsService().get_list('S_LIST')
                SettingsService().get(key='S_KEYWORD')
                SettingsService().set('S_SET', 'x')
                SettingsService().delete('S_DELETE')
                SettingsService().get('lower_case_key')
            ''')
        self.assertEqual(kinds(a), {
            'S_GET': {'settings'}, 'S_BOOL': {'settings'}, 'S_LIST': {'settings'}, 'S_KEYWORD': {'settings'},
            'S_SET': {'write'}, 'S_DELETE': {'write'}, 'lower_case_key': {'settings'}})

    def test_settings_receivers(self):
        a = scanned(m='''
            from services.settings_service import SettingsService
            def assigned():
                svc = SettingsService()
                svc.get('R_ASSIGNED')
            def from_config(app):
                settings = app.config['SETTINGS_SERVICE']
                settings.get('R_CONFIG_ITEM')
                app.config.get('SETTINGS_SERVICE').get('R_CONFIG_GET')
            def either(service=None):
                svc = service or SettingsService()
                svc.get('R_OR')
                other = SettingsService() if service else None
                other.get('R_IFEXP')
            class Holder:
                def __init__(self, service=None):
                    self._svc = service or SettingsService()
                def read(self):
                    return self._svc.get('R_ATTRIBUTE')
            def _settings():
                from flask import current_app
                return current_app.config['SETTINGS_SERVICE']
            def through_factory():
                return _settings().get_bool('R_FACTORY', False)
            def by_parameter(settings):
                return settings.get('R_PARAM')
            def by_other_parameter(settings_service):
                return settings_service.get_bool('R_PARAM_SERVICE', True)
            ''')
        self.assertEqual(set(a.keys()), {
            'R_ASSIGNED', 'R_CONFIG_ITEM', 'R_CONFIG_GET', 'R_OR', 'R_IFEXP', 'R_ATTRIBUTE', 'R_FACTORY', 'R_PARAM',
            'R_PARAM_SERVICE'})

    def test_a_parameter_that_is_handed_a_settings_service_is_a_receiver(self):
        a = scanned(m='''
            from services.settings_service import SettingsService
            def reader(backing):
                return backing.get('P_PARAMETER')
            def caller():
                return reader(SettingsService())
            class Holder:
                def __init__(self, backing):
                    self.backing = backing
                def read(self):
                    return self.backing.get('P_CONSTRUCTOR')
            def make():
                return Holder(SettingsService())
            def unrelated(table):
                return table.get('P_NOT_SETTINGS')
            def use_unrelated():
                return unrelated({})
            ''')
        self.assertEqual(set(a.keys()), {'P_PARAMETER', 'P_CONSTRUCTOR'})

    def test_what_is_not_a_settings_receiver_is_not_read(self):
        a = scanned(m='''
            def dicts(data, cfg, row):
                data.get('N_DICT')
                cfg.get('N_OTHER_DICT', 1)
                row.get('N_ROW')
            def snapshot(job):
                settings = job.config_snapshot or {}
                return settings.get('N_SNAPSHOT')
            def carrier(app):
                app.config['N_CARRIER'] = 1
                return app.config.get('N_CARRIED')
            ''')
        self.assertEqual(set(a.keys()), set())
        self.assertEqual(a.unresolved, [])

    def test_the_environment(self):
        a = scanned(m='''
            import os
            from os import environ, getenv as ge
            def f():
                os.environ.get('E_GET')
                os.getenv('E_GETENV', 'x')
                os.environ['E_ITEM']
                if 'E_IN' in os.environ:
                    pass
                os.environ.pop('E_POP', None)
                environ.get('E_IMPORTED')
                ge('E_ALIAS')
                env = os.environ
                env.get('E_LOCAL')
                copy = dict(os.environ)
                copy['E_COPY']
                os.environ['E_WRITE'] = '1'
            ''')
        self.assertEqual(set(a.keys()), {'E_GET', 'E_GETENV', 'E_ITEM', 'E_IN', 'E_POP', 'E_IMPORTED', 'E_ALIAS',
                                         'E_LOCAL', 'E_COPY'})
        self.assertEqual({k for k, v in kinds(a).items() if v != {'env'}}, set())

    def test_an_environment_handed_to_a_function_is_read_there(self):
        a = scanned(pool='''
            def _int(env, key, default):
                return int(env.get(key, default))
            def engine_options(env):
                return {'size': _int(env, 'P_SIZE', 5), 'timeout': int(env.get('P_TIMEOUT', 1))}
            def not_the_environment(config):
                return config.get('P_CONFIG')
            ''', app='''
            import os
            from services.pool import engine_options, not_the_environment
            options = engine_options(os.environ)
            other = not_the_environment({})
            ''')
        self.assertEqual(set(a.keys()), {'P_SIZE', 'P_TIMEOUT'})

    def test_an_environment_handed_to_a_constructor_is_read_there(self):
        a = scanned(m='''
            import os
            class Options:
                def __init__(self, env):
                    self.size = int(env.get('C_SIZE', 5))
            OPTIONS = Options(os.environ)
            ''')
        self.assertEqual(set(a.keys()), {'C_SIZE'})

    def test_direct_database_access(self):
        a = scanned(m='''
            from models import SystemSetting
            def f(session):
                session.get(SystemSetting, 'D_GET')
                SystemSetting.query.get('D_QUERY')
                session.query(SystemSetting).filter_by(key='D_FILTER_BY')
                session.query(SystemSetting).filter(SystemSetting.key == 'D_EQUALS')
                session.query(SystemSetting).filter(SystemSetting.key.in_(('D_IN_A', 'D_IN_B')))
                session.add(SystemSetting(key='D_CREATE', value='1'))
                session.execute("SELECT value FROM system_setting WHERE key = 'D_SQL'")
                session.execute("UPDATE other_table SET x = 'D_NOT_SETTING'")
            ''')
        self.assertEqual(kinds(a), {
            'D_GET': {'db'}, 'D_QUERY': {'db'}, 'D_FILTER_BY': {'db'}, 'D_EQUALS': {'db'}, 'D_IN_A': {'db'},
            'D_IN_B': {'db'}, 'D_CREATE': {'write'}, 'D_SQL': {'db'}})

    def test_a_prefix_read_is_a_pattern(self):
        a = scanned(m='''
            from models import SystemSetting
            def f(session):
                session.query(SystemSetting).filter(SystemSetting.key.like('FAMILY_ONE_%'))
                session.query(SystemSetting).filter(SystemSetting.key.startswith('FAMILY_TWO_'))
            ''')
        self.assertEqual(set(a.patterns()), {'FAMILY_ONE_{}', 'FAMILY_TWO_{}'})

    def test_a_wrapper_function_takes_its_keys_from_its_callers(self):
        a = scanned(m='''
            from services.settings_service import SettingsService
            def _get(key, default=None):
                return SettingsService().get(key, default)
            def _on(settings, key, default=False):
                return settings.get_bool(key, default)
            def use(settings):
                _get('W_FUNCTION')
                _get(default=1, key='W_KEYWORD')
                _on(settings, 'W_SECOND_PARAMETER')
            ''', other='''
            from services.m import _get
            def elsewhere():
                return _get('W_IMPORTED')
            def unrelated():
                return _get_something('W_NOT_A_WRAPPER_CALL')
            ''')
        self.assertEqual(set(a.keys()), {'W_FUNCTION', 'W_KEYWORD', 'W_SECOND_PARAMETER', 'W_IMPORTED'})
        self.assertEqual(a.unresolved, [])

    def test_a_wrapper_can_call_a_wrapper(self):
        a = scanned(m='''
            from services.settings_service import SettingsService
            class Reader:
                def __init__(self):
                    self._svc = SettingsService()
                def _get(self, key, default):
                    return self._svc.get(key, default)
                def _get_int(self, key, default):
                    return int(self._get(key, default))
                def limit(self):
                    return self._get_int('C_LIMIT', 5)
            ''')
        self.assertEqual(set(a.keys()), {'C_LIMIT'})

    def test_a_method_is_matched_by_name_on_another_object_but_only_for_key_shaped_arguments(self):
        a = scanned(reader='''
            from services.settings_service import SettingsService
            class Reader:
                def __init__(self):
                    self._svc = SettingsService()
                def _get(self, key, default):
                    return self._svc.get(key, default)
            ''', user='''
            def f(settings, row):
                settings._get('M_BY_NAME', 1)
                row._get('not_a_key', 1)
            ''')
        self.assertEqual(set(a.keys()), {'M_BY_NAME'})
        by_name = [access for access in a.accesses if access.by_name]
        self.assertEqual([access.keys for access in by_name], [('M_BY_NAME',)])

    def test_a_module_function_is_not_mistaken_for_a_method_of_the_same_name(self):
        a = scanned(reader='''
            from services.settings_service import SettingsService
            class Reader:
                def __init__(self):
                    self._svc = SettingsService()
                def image_for(self, scanner):
                    return self._svc.get(f'IMAGE__{scanner}')
            ''', recipes='''
            def image_for(recipe, overrides=None):
                return overrides.get(recipe)
            ''', caller='''
            from services import recipes
            def f(recipe):
                return recipes.image_for(recipe)
            ''')
        self.assertEqual([access.where for access in a.accesses if access.path == 'services/caller.py'], [])

    def test_an_argument_that_is_none_reads_nothing(self):
        a = scanned(m='''
            from services.settings_service import SettingsService
            def _configured(settings, key, *, switch=None):
                settings.get(key)
                if switch:
                    settings.get_bool(switch, False)
            def f(settings):
                _configured(settings, 'O_ADDRESS')
                _configured(settings, 'O_ADDRESS_TWO', switch='O_SWITCH')
            ''')
        self.assertEqual(set(a.keys()), {'O_ADDRESS', 'O_ADDRESS_TWO', 'O_SWITCH'})
        self.assertEqual(a.unresolved, [])

    def test_constants_and_loops_name_the_keys(self):
        a = scanned(consts='''
            EXPORTED = 'K_EXPORTED'
            ''', m='''
            from services.consts import EXPORTED
            from services import consts
            from services.settings_service import SettingsService
            LOCAL = 'K_LOCAL'
            TABLE = (('K_TABLE_A', 1), ('K_TABLE_B', 2))
            class Holder:
                ATTRIBUTE = 'K_CLASS'
                def read(self, settings):
                    return settings.get(self.ATTRIBUTE)
            def f(settings):
                settings.get(LOCAL)
                settings.get(EXPORTED)
                settings.get(consts.EXPORTED)
                for key in ('K_LOOP_A', 'K_LOOP_B'):
                    settings.get(key)
                for key, default in {'K_DICT_A': 1, 'K_DICT_B': 2}.items():
                    settings.get(key, default)
                for name, default in TABLE:
                    settings.get(name, default)
                name = 'K_ASSIGNED'
                settings.get(name)
                return {key: settings.get(key) for key in ('K_COMPREHENSION',)}
            ''')
        self.assertEqual(set(a.keys()), {
            'K_EXPORTED', 'K_LOCAL', 'K_CLASS', 'K_LOOP_A', 'K_LOOP_B', 'K_DICT_A', 'K_DICT_B', 'K_TABLE_A',
            'K_TABLE_B', 'K_ASSIGNED', 'K_COMPREHENSION'})
        self.assertEqual(a.unresolved, [])

    def test_a_list_built_with_append_and_extend_names_its_keys(self):
        a = scanned(m='''
            def f(settings, project_id):
                keys = []
                if project_id:
                    keys.append(f'L_PROJECT_{project_id}')
                keys.extend(('L_ONE', 'L_TWO'))
                return any(settings.get(key) for key in keys)
            ''')
        self.assertEqual(set(a.keys()), {'L_ONE', 'L_TWO'})
        self.assertEqual(set(a.patterns()), {'L_PROJECT_{}'})

    def test_a_helper_that_makes_the_key_is_followed(self):
        a = scanned(m='''
            CURSOR = 'H_CURSOR'
            def _cursor_key(route):
                return f'{CURSOR}:{route.id}' if route else CURSOR
            def f(settings, route):
                settings.get(_cursor_key(route))
            ''')
        self.assertEqual(set(a.keys()), {'H_CURSOR'})
        self.assertEqual(set(a.patterns()), {'H_CURSOR:{}'})

    def test_dynamic_keys_with_literal_text_are_patterns(self):
        a = scanned(m='''
            def f(settings, project_id, name, scanner):
                settings.get(f'CLONE_TOKEN_PROJECT_{project_id}')
                settings.get('PREFIX_' + name)
                settings.get('%s_SUFFIX' % name)
                settings.get('FORMAT_{}_END'.format(name))
                settings.get(f'IMAGE__{scanner.upper()}')
            ''')
        self.assertEqual(set(a.patterns()), {'CLONE_TOKEN_PROJECT_{}', 'PREFIX_{}', '{}_SUFFIX', 'FORMAT_{}_END',
                                             'IMAGE__{}'})
        self.assertEqual(set(a.keys()), set())

    def test_a_wrapper_with_a_prefix_gets_the_suffixes_from_its_callers(self):
        a = scanned(m='''
            def resources(settings, scanner):
                prefix = f'RESOURCES__{scanner.upper()}__'
                def read(name):
                    return settings.get(prefix + name)
                return read('CPU'), read('MEMORY')
            ''')
        self.assertEqual(set(a.patterns()), {'RESOURCES__{}__CPU', 'RESOURCES__{}__MEMORY'})

    def test_a_key_the_scan_cannot_name_is_reported_not_dropped(self):
        a = scanned(m='''
            def by_row(settings, row):
                return settings.get(row.key)
            def by_name(settings, name):
                return settings.get(name)
            def one_of_two(settings, flag, row):
                key = 'U_KNOWN'
                if flag:
                    key = row.other
                return settings.get(key)
            ''')
        self.assertEqual({(u.function) for u in a.unresolved}, {'by_row', 'by_name', 'one_of_two'})
        self.assertEqual(set(a.keys()), {'U_KNOWN'})

    def test_declared_keys_are_read(self):
        a = scanned(m='''
            class Hint:
                pass
            HINTS = (Hint(enabled_by='X_SWITCH'), Hint(enabled_by=None), Hint())
            class Kind:
                settings_keys = ('X_ONE', 'X_TWO')
            class Quiet:
                settings_keys = ()
            ''')
        self.assertEqual(set(a.keys()), {'X_SWITCH', 'X_ONE', 'X_TWO'})
        self.assertEqual(a.unresolved, [])

    def test_the_settings_service_itself_and_a_migration_body_are_not_uses(self):
        a = scan.scan_sources({
            'services/settings_service.py': textwrap.dedent('''
                import os
                class SettingsService:
                    def get(self, key, default=None):
                        return os.environ.get(key, default)
                    def get_bool(self, key, default):
                        return self.get(key)
                '''),
            'services/migration_service.py': textwrap.dedent('''
                import os
                def _migrate_001_seed(app):
                    os.environ.get('MIGRATION_ONLY')
                def run_migrations(app):
                    os.getenv('RUNTIME_FLAG')
                '''),
        })
        self.assertEqual(set(a.keys()), {'RUNTIME_FLAG'})
        self.assertEqual(a.unresolved, [])

    def test_a_docstring_that_mentions_system_setting_is_not_sql(self):
        a = scanned(m='''
            def f():
                """Rows in system_setting ('NOT_A_QUERY') are deleted when the admin resets them."""
            ''')
        self.assertEqual(set(a.keys()), set())

    def test_python_roots_finds_a_new_package(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'app.py').write_text('')
            (root / 'jobs').mkdir()
            (root / 'jobs' / 'worker.py').write_text('')
            (root / 'docs').mkdir()
            (root / 'docs' / 'readme.md').write_text('')
            (root / '.hidden').mkdir()
            (root / '.hidden' / 'x.py').write_text('')
            (root / 'plans').mkdir()
            (root / 'plans' / 'evidence').mkdir()
            (root / 'plans' / 'evidence' / 'e.py').write_text('')
            self.assertEqual(scan.python_roots(root), {'app.py', 'jobs'})

    def test_every_settings_service_method_is_classified(self):
        """A new SettingsService method has to be told to the scan: is it a read, a write, or neither?"""
        import ast
        with open(os.path.join(scan.ROOT, 'services/settings_service.py'), encoding='utf-8') as f:
            tree = ast.parse(f.read())
        service = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == 'SettingsService')
        public = {n.name for n in service.body if isinstance(n, ast.FunctionDef) and not n.name.startswith('_')}
        known = scan.SETTINGS_READ_METHODS | scan.SETTINGS_WRITE_METHODS | scan.SETTINGS_OTHER_METHODS
        self.assertEqual(public, known,
                         'SettingsService changed its public methods. Put each new one in SETTINGS_READ_METHODS, '
                         'SETTINGS_WRITE_METHODS or SETTINGS_OTHER_METHODS in tests/settings_key_scan.py, so the '
                         'keys it takes are still seen by the SET-04 guard.')


def settings_page_keys():
    """The keys of the main settings page: SETTINGS_META."""
    from routes.config import SETTINGS_META
    return {row[0] for row in SETTINGS_META}


def registered_keys():
    """What an admin can see and change on the settings page: the SET-02 registry and SETTINGS_META."""
    return set(registry.SETTINGS) | settings_page_keys()


def registry_families():
    """Families the registry itself names, should it grow pattern entries (SET-02's plan sketched `PATTERNS`, with
    `X__{scanner}__Y` keys); today it registers concrete keys and `REGISTERED_FAMILIES` names their families."""
    return {re.sub(r'\{[^{}]*\}', '{}', spec.key) for spec in getattr(registry, 'PATTERNS', ())}


def template_regex(template):
    """`CLONE_TOKEN_PROJECT_{}` as a regular expression over concrete keys."""
    return re.compile(re.escape(template).replace(re.escape('{}'), '.+'))


def sites(accesses, limit=3):
    shown = [f'{a.where} ({a.kind}{", via " + a.via if a.via else ""})' for a in accesses[:limit]]
    return ', '.join(shown) + (f' and {len(accesses) - limit} more' if len(accesses) > limit else '')


WHAT_TO_DO = """
A key the code reads has to be somewhere an admin can see it, or have a written reason not to be. For each one above:
  * make it a setting: a SettingSpec in services/setting_registry.py (or a SETTINGS_META row in routes/config.py), so
    the settings page shows it, says where its value comes from and audits a change;
  * or, when it has to stay out of the page, add it to services/setting_key_policy.py with one line of reason:
    ENV_ONLY (bootstrap, secret, deployment wiring, process or test flag), APP_STATE (state the application keeps),
    OWN_EDITOR (edited on the page of the thing it belongs to);
  * or, for a real setting you cannot register in this change, KNOWN_GAPS there, saying what is missing.
"""


class RepositoryGuardTestCase(unittest.TestCase):
    longMessage = False         # the messages say what to do; the repr of the failing dict only gets in the way

    @classmethod
    def setUpClass(cls):
        cls.analysis = scan.scan_repo()
        cls.keys = cls.analysis.keys()
        cls.patterns = cls.analysis.patterns()
        cls.registered = registered_keys()
        cls.listed = {key: name for name, entries in policy.CATEGORIES.items() for key in entries}
        cls.listed_patterns = [template for template in cls.listed if scan.is_pattern(template)]

    def key_is_accounted_for(self, key):
        return (key in self.registered or key in self.listed
                or any(template_regex(t).fullmatch(key) for t in self.listed_patterns))

    def pattern_is_accounted_for(self, template):
        return template in self.listed or template in registry_families()

    def test_the_unused_azure_devops_org_setting_is_gone(self):
        # INTG-01-F1: the adapter reads only AZURE_DEVOPS_TOKEN (the organisation is part of each issue's target), so
        # the organisation field decided nothing. Nothing may declare or read it; a leftover system_setting row is
        # harmless and is deliberately not deleted.
        from pathlib import Path
        key = 'AZURE_DEVOPS' + '_ORG'
        root = Path(__file__).resolve().parent.parent
        self.assertNotIn(key, self.keys)
        self.assertNotIn(key, self.listed)
        self.assertNotIn(key, self.registered)
        offenders = []
        for target in ('app.py', 'routes', 'services', 'utils', 'models', 'templates'):
            path = root / target
            for file in ([path] if path.is_file() else sorted(path.rglob('*'))):
                if file.suffix in ('.py', '.html', '.js') and key in file.read_text():
                    offenders.append(file.relative_to(root).as_posix())
        self.assertEqual(offenders, [])

    def test_every_key_the_code_reads_is_registered_or_explained(self):
        missing = {key: found for key, found in self.keys.items() if not self.key_is_accounted_for(key)}
        self.assertFalse(missing, 'Keys the code reads that are in no settings registry and not in '
                                  'services/setting_key_policy.py:\n' +
                         ''.join(f'\n  {key}: read at {sites(found)}' for key, found in sorted(missing.items())) +
                         '\n' + WHAT_TO_DO)

    def test_every_family_of_keys_the_code_reads_is_registered_or_explained(self):
        missing = {t: found for t, found in self.patterns.items() if not self.pattern_is_accounted_for(t)}
        self.assertFalse(missing, 'Key families (the part in {} varies) that the code reads and that are neither '
                                  'registered nor in services/setting_key_policy.py:\n' +
                         ''.join(f'\n  {t}: read at {sites(found)}' for t, found in sorted(missing.items())) +
                         '\n' + WHAT_TO_DO)

    def test_every_key_the_scan_cannot_name_is_acknowledged(self):
        unnamed = [u for u in self.analysis.unresolved if (u.path, u.function) not in policy.DYNAMIC_READERS]
        self.assertFalse(unnamed, 'The code looks up a key that the SET-04 scan cannot read off the source, so the '
                                  'guard cannot tell which key it is:\n' +
                         ''.join(f'\n  {u.where} in {u.function}: {u.reason}' for u in unnamed) +
                         '\n\nName the key where it is used (a string literal or a constant), or, when the key comes '
                         'from a table that is checked elsewhere (a registry, `enabled_by` declarations), add the '
                         'function to DYNAMIC_READERS in services/setting_key_policy.py with the reason.')

    def test_every_list_entry_is_still_true(self):
        """An entry for a key nobody reads any more is noise that hides the next real one."""
        stale = []
        for name, entries in policy.CATEGORIES.items():
            for key in entries:
                seen = self.patterns if scan.is_pattern(key) else self.keys
                if key not in seen:
                    stale.append(f'{name}: {key}')
        self.assertFalse(stale, 'Entries in services/setting_key_policy.py for keys the code no longer reads; delete '
                                'them:\n' + ''.join(f'\n  {line}' for line in stale))
        acknowledged = {(u.path, u.function) for u in self.analysis.unresolved}
        stale = [f'{path}:{function}' for path, function in policy.DYNAMIC_READERS
                 if (path, function) not in acknowledged]
        self.assertFalse(stale, 'DYNAMIC_READERS entries that no longer match a key the scan cannot name; delete '
                                'them:\n' + ''.join(f'\n  {line}' for line in stale))

    def test_a_key_is_in_one_place_only(self):
        registered_and_listed = sorted(key for key in self.listed if key in self.registered)
        self.assertFalse(registered_and_listed, 'Keys that are registered now and still listed in '
                                                'services/setting_key_policy.py; delete the entry (a KNOWN_GAPS '
                                                'entry is done once the key is registered):\n' +
                         ''.join(f'\n  {self.listed[key]}: {key}' for key in registered_and_listed))
        twice = sorted(key for key in self.listed
                       if sum(key in entries for entries in policy.CATEGORIES.values()) > 1)
        self.assertFalse(twice, f'Keys listed in more than one category of services/setting_key_policy.py: {twice}')
        both = sorted(set(registry.SETTINGS) & settings_page_keys())
        self.assertFalse(both, f'Keys in both the SET-02 registry and SETTINGS_META: {both}')

    def test_every_entry_has_a_reason(self):
        thin = [f'{name}: {key}' for name, entries in policy.CATEGORIES.items() for key, reason in entries.items()
                if len(str(reason).strip()) < 20]
        thin += [f'DYNAMIC_READERS: {where}' for where, reason in policy.DYNAMIC_READERS.items()
                 if len(str(reason).strip()) < 20]
        self.assertFalse(thin, 'Entries in services/setting_key_policy.py without a real reason (one line that says '
                               'why, at least 20 characters):\n' + ''.join(f'\n  {line}' for line in thin))

    def test_a_family_the_registry_names_is_accounted_for(self):
        from types import SimpleNamespace
        from unittest import mock
        self.assertFalse(self.pattern_is_accounted_for('SET04_FAKE_{}_FAMILY'))
        with mock.patch.object(registry, 'PATTERNS', [SimpleNamespace(key='SET04_FAKE_{scanner}_FAMILY')], create=True):
            self.assertTrue(self.pattern_is_accounted_for('SET04_FAKE_{}_FAMILY'))

    def test_a_registered_family_has_its_members_in_the_registry(self):
        for template in policy.REGISTERED_FAMILIES:
            members = [key for key in self.registered if template_regex(template).fullmatch(key)]
            self.assertTrue(members, f'{template} is listed as registered in services/setting_key_policy.py, but '
                                     'no registered key matches it. Register the keys, or move the entry.')

    def test_every_place_with_python_is_scanned_or_excluded_on_purpose(self):
        unknown = sorted(scan.python_roots() - set(scan.APP_ROOTS) - set(scan.NOT_APPLICATION))
        self.assertFalse(unknown, f'New top-level Python: {unknown}. The SET-04 scan reads only APP_ROOTS in '
                                  'tests/settings_key_scan.py. Add the place there if it runs inside the application, '
                                  'or to NOT_APPLICATION with the reason it does not.')

    def test_the_scan_sees_the_application(self):
        """If the roots or the forms change and the scan finds next to nothing, the guard would pass for nothing."""
        self.assertGreater(len(self.keys), 150)
        self.assertGreater(len(self.patterns), 8)
        self.assertGreater(len(self.analysis.wrappers), 20)
        self.assertEqual({a.kind for a in self.analysis.accesses}, {'settings', 'env', 'db', 'write'})
        for key in ('DATABASE_URL', 'NO_FIX_AUTO_RA_ENABLED'):
            self.assertIn(key, self.keys)


class SecretNamesTestCase(unittest.TestCase):
    """SEC-24: the settings encryption key stays in the environment, and `is_secret_key` is the one list of the
    `system_setting` rows that hold a secret (the plan's section 1.2 table)."""

    def test_the_encryption_key_names_are_environment_only(self):
        for key in ('SETTINGS_ENCRYPTION_KEY', 'SETTINGS_ENCRYPTION_KEY_PREVIOUS'):
            with self.subTest(key=key):
                self.assertIn(key, policy.ENV_ONLY)
                self.assertTrue(policy.listed_in(key, policy.ENV_ONLY))
                self.assertFalse(policy.is_secret_key(key))     # never a row, so never a row to seal
        # The generic settings form refuses them even if one were added to SETTINGS_META by mistake.
        from unittest import mock
        from routes import config
        with mock.patch.dict(config.SETTINGS_KEY_CATEGORY, {'SETTINGS_ENCRYPTION_KEY': 'Security',
                                                            'SETTINGS_ENCRYPTION_KEY_PREVIOUS': 'Security'}):
            self.assertFalse(config._settings_form_owns('SETTINGS_ENCRYPTION_KEY'))
            self.assertFalse(config._settings_form_owns('SETTINGS_ENCRYPTION_KEY_PREVIOUS'))

    def test_every_name_and_family_of_the_plan_is_a_secret(self):
        names = ('API_KEY', 'AZURE_DEVOPS_TOKEN', 'CUSTOM_OPENAI_API_KEY', 'GITHUB_API_TOKEN', 'GITLAB_API_TOKEN',
                 'GOOGLE_AI_STUDIO_API_KEY', 'JIRA_API_TOKEN', 'KEYCLOAK_CLIENT_SECRET', 'MAIL_PASSWORD',
                 'OPENAI_API_KEY', 'INTEL_FEED_LICENCE_KEY', 'NVD_API_KEY', 'SCAN_REPORT_TSA_PASSWORD',
                 'SCAN_REPORT_SIGNING_PKCS12', 'SCAN_REPORT_SIGNING_PASSWORD', 'GITLAB_CLIENT_SECRET',
                 'OPENROUTER_API_KEY',
                 'INTEGRATION_CONNECTION_7_SECRET', 'INTEGRATION_CONNECTION_7_WEBHOOK_SECRET',
                 'INTEGRATION_CONNECTION_7_WEBHOOK_SIGNING_TOKEN', 'PACKAGE_REGISTRY_3_SECRET', 'DAST_LOGIN_12_SECRET',
                 'CLONE_TOKEN_PRODUCT_5', 'CLONE_TOKEN_PROJECT_41')
        self.assertEqual([key for key in names if not policy.is_secret_key(key)], [])

    def test_what_is_not_a_secret(self):
        for key in ('INTEL_LICENCE', 'SCAN_REPORT_SIGNING_CERT_INFO', 'KEYCLOAK_URL', 'GITLAB_URL', 'JIRA_EMAIL',
                    'MAIL_USERNAME', 'PACKAGE_REGISTRY_ROUTING_REVISION', 'INTEGRATION_CONNECTION__SECRET',
                    'CLONE_TOKEN_PROJECT_', 'api_key', '', None, 7):
            with self.subTest(key=key):
                self.assertFalse(policy.is_secret_key(key))

    def test_the_older_secret_sets_are_covered(self):
        from routes.config import SECRET_SETTING_KEYS
        from services.integrations.connections import LEGACY_SECRET_KEYS
        for name, keys in (('routes/config.py SECRET_SETTING_KEYS', SECRET_SETTING_KEYS),
                           ('setting_registry.SECRET_KEYS', registry.SECRET_KEYS),
                           ('connections.LEGACY_SECRET_KEYS', LEGACY_SECRET_KEYS)):
            with self.subTest(name):
                self.assertTrue(keys)
                self.assertEqual(sorted(key for key in keys if not policy.is_secret_key(key)), [],
                                 f'{name} names a secret that setting_key_policy.SECRET_NAMES does not')

    def test_every_secret_family_has_its_own_editor(self):
        self.assertEqual([t for t in policy.SECRET_FAMILIES if t not in policy.OWN_EDITOR], [])


if __name__ == '__main__':
    unittest.main()
