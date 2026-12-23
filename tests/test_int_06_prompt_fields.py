"""INT-06 part A: the lock on what an AI review prompt can contain.

`services/ai_prompt_inventory.py` and section 8 of `docs/ai-gateway-protocol.md` tell the customer (and the data processing
agreement) which values of their findings leave the installation. These tests hold that statement to the three prompt
builders: each is run with a finding that records every attribute read from it.

  * a field read that the inventory does not name fails (a new field leaves the customer: a decision, taken in this file);
  * a declared field the builder no longer reads fails (the statement would be stale in the other direction);
  * a field declared redacted must not reach the prompt as it was, and one declared not redacted must (so the statement
    about redaction is true both ways);
  * the document's tables equal the inventory;
  * the builders' signatures are locked, so an argument that could carry customer data is noticed.
"""
import inspect
import os
import re
import unittest
from datetime import date
from types import SimpleNamespace

os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services import ai_prompt_inventory as inventory
from services import ai_review_service as ars
from services.source_provenance import KIND_COMMIT, SourceRef
from tests import pg_support

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DOC = os.path.join(ROOT, 'docs', 'ai-gateway-protocol.md')

#: Matches `_SECRET_KEY_PATTERN` (a GitLab token shape, 20 or more characters after the prefix) and is obviously fake.
SECRET = 'glpat-fakeabcdefghijklmnxxxxxxxx'
SOURCE_REF = SourceRef(ref='abc1234', kind=KIND_COMMIT, immutable=True, detail='MARK_source_ref')


class Recorder:
    """A finding that remembers every attribute read from it. An attribute not in `values` raises AttributeError (and is
    recorded), the way a model without it would, so `getattr(f, name, default)` still works."""

    def __init__(self, values, reads, path=''):
        object.__setattr__(self, '_values', values)
        object.__setattr__(self, '_reads', reads)
        object.__setattr__(self, '_path', path)

    def __getattr__(self, name):
        path = f'{self._path}{name}'
        if name in self._values:
            value = self._values[name]
            if isinstance(value, dict):
                return Recorder(value, self._reads, path + '.')
            self._reads.add(path)
            return value
        self._reads.add(path)
        raise AttributeError(name)

    def __setattr__(self, name, value):
        self._values[name] = value


def _values(**override):
    values = dict(
        id=424242, title='MARK_title', severity='MARK_severity', cwe='79', file_path='MARK_file_path', line=17,
        description='MARK_description', cve='CVE-2026-0001', advisory_id='GHSA-aaaa-bbbb-cccc',
        resolved_cve='CVE-2026-0002', component_name='MARK_component_name', component_version='MARK_component_version',
        tags=['MARK_tags'], unique_id_from_tool='MARK_unique_id_from_tool',
        test=dict(scan_tool=dict(name='MARK_scanner')),
    )
    values.update(override)
    return values


#: How each builder is run: (builder key, callable taking the finding, argument markers).
CODE = 'MARK_code_snippet line one\nMARK_code_snippet line two'


def _run_decision(finding, code=CODE, note="MARK_user_note"):
    return ars._build_prompt(finding, code, 'false_p', 'MARK_user_name', note,
                             source_ref=SOURCE_REF, source_retrieved=True)


def _run_triage(finding, code=CODE, note=None):
    return ars._build_batch_prompt(finding, code, source_ref=SOURCE_REF, source_retrieved=True)


def _run_dependency_auto(finding, code=None, note=None):
    return ars._build_dependency_prompt(finding)


def _run_dependency_decision(finding, code=None, note='MARK_user_note'):
    return ars._build_dependency_prompt(finding, 'false_p', 'MARK_user_name', note)


def _read(run, **override):
    reads = set()
    prompt = run(Recorder(_values(**override), reads))
    return reads, prompt


class ReadSet(unittest.TestCase):
    """The attributes each builder reads are exactly the ones the inventory declares."""

    def test_the_decision_prompt(self):
        reads, _ = _read(_run_decision)
        self.assertEqual(reads, set(inventory.finding_attributes('sast_decision')))

    def test_the_triage_prompt(self):
        reads, _ = _read(_run_triage)
        self.assertEqual(reads, set(inventory.finding_attributes('sast_triage')))

    def test_the_dependency_prompt_with_a_cve(self):
        declared = set(inventory.finding_attributes('dependency')) - {'advisory_id', 'resolved_cve'}
        for run in (_run_dependency_auto, _run_dependency_decision):
            with self.subTest(run=run.__name__):
                reads, _ = _read(run)
                self.assertEqual(reads, declared)

    def test_the_dependency_prompt_without_a_cve_also_reads_the_advisory_identity(self):
        declared = set(inventory.finding_attributes('dependency'))
        for run in (_run_dependency_auto, _run_dependency_decision):
            with self.subTest(run=run.__name__):
                reads, _ = _read(run, cve='')
                self.assertEqual(reads, declared)

    def test_a_precheck_decision_reads_nothing_more_than_a_decision(self):
        reads = set()
        ars._build_prompt(Recorder(_values(), reads), CODE, ars.RA_PRECHECK_FLOW, 'MARK_user_name', 'MARK_user_note',
                          source_ref=SOURCE_REF, source_retrieved=True)
        self.assertEqual(reads, set(inventory.finding_attributes('sast_decision')))
        reads = set()
        ars._build_dependency_prompt(Recorder(_values(), reads), ars.RA_PRECHECK_FLOW, 'MARK_user_name', 'MARK_user_note')
        self.assertEqual(reads, set(inventory.finding_attributes('dependency')) - {'advisory_id', 'resolved_cve'})


class WhatReachesThePrompt(unittest.TestCase):
    """Every declared value is in the prompt, and a value the inventory calls redacted does not arrive as it was."""

    RUNS = {
        'sast_decision': (_run_decision, {}),
        'sast_triage': (_run_triage, {}),
        'dependency': (_run_dependency_decision, {}),
    }
    #: Declared fields that are not (or not always) in the text in the form they were read: numbers are formatted, a
    #: tag list is joined.
    NOT_AS_MARKER = {'id', 'line', 'cwe', 'cve', 'advisory_id', 'resolved_cve', 'tags'}

    def test_each_declared_value_is_in_the_prompt(self):
        for key, (run, _) in self.RUNS.items():
            builder = inventory.BUILDERS[key]
            _, prompt = _read(run)
            declared = [field.name for field in builder.finding + builder.arguments]
            for name in declared:
                if name in self.NOT_AS_MARKER:
                    continue
                marker = 'MARK_' + name.rsplit('.', 1)[-1].replace('scan_tool', 'scanner')
                if name == 'test.scan_tool.name':
                    marker = 'MARK_scanner'
                with self.subTest(builder=key, field=name):
                    self.assertIn(marker, prompt)

    def test_the_numbers_and_identifiers_that_are_not_markers_arrive_too(self):
        _, prompt = _read(_run_decision)
        self.assertIn('424242', prompt)
        self.assertIn('79', prompt)
        self.assertIn('17', prompt)
        _, prompt = _read(_run_dependency_auto)
        self.assertIn('CVE-2026-0001', prompt)
        _, prompt = _read(_run_dependency_auto, cve='')
        self.assertIn('GHSA-aaaa-bbbb-cccc', prompt)
        _, prompt = _read(_run_triage)
        self.assertIn('MARK_tags', prompt)

    def _prompt_with_secret_in(self, run, name):
        finding = Recorder(_values(), set())
        if name == 'code_snippet':
            return run(finding, code=f'x = "{SECRET}"')
        if name == 'user_note':
            return run(finding, note=f'because {SECRET}')
        return run(Recorder(_values(**{name: f'before {SECRET} after'}), set()))

    def test_a_redacted_field_never_arrives_with_a_secret_in_it(self):
        checked = set()
        for key, (run, _) in self.RUNS.items():
            builder = inventory.BUILDERS[key]
            for field in builder.finding + builder.arguments:
                if not field.redacted:
                    continue
                checked.add(field.name)
                with self.subTest(builder=key, field=field.name):
                    self.assertNotIn(SECRET, self._prompt_with_secret_in(run, field.name))
        self.assertEqual(checked, {'description', 'code_snippet', 'user_note'})

    #: INT-06 review F3: the shapes of a hard-coded credential beyond a provider token. Each is (shape, the part that must not
    #: reach the prompt). All values are made up; the private key block is built from pieces, never written as one literal.
    SHAPES = (
        ('upper case name with a prefix', 'DB_PASSWORD = "fakepasswordvalue1"', 'fakepasswordvalue1'),
        ('unquoted value after a colon', 'password: fakepasswordvalue1', 'fakepasswordvalue1'),
        ('unquoted value after an equals sign', 'PASSWORD=fakepasswordvalue1', 'fakepasswordvalue1'),
        ('client secret, quoted', 'client_secret = "fakesecretvalue123"', 'fakesecretvalue123'),
        ('secret key, single quotes', "secret_key='fakesecretvalue123'", 'fakesecretvalue123'),
        ('a json member', '{"api_key": "fakeapikeyvalue99"}', 'fakeapikeyvalue99'),
        ('a header', 'X-Api-Key: fakeapikeyvalue99', 'fakeapikeyvalue99'),
        ('the password of a connection address', 'postgres://appuser:fakepassw0rdvalue@db.internal:5432/app',
         'fakepassw0rdvalue'),
        ('a connection address with no user', 'redis://:fakepassw0rdvalue@cache:6379/0', 'fakepassw0rdvalue'),
        ('a signed token', 'jwt = eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJmYWtlIn0.fakesignaturevalue', 'eyJzdWIiOiJmYWtlIn0'),
        ('a private key block',
         '-----BEGIN ' + 'RSA PRIVATE' + ' KEY-----\nMIIfakefakefake\nfakefakefakefake\n-----END ' + 'RSA PRIVATE' + ' KEY-----',
         'MIIfakefakefake'),
        ('a private key block cut at the limit', '-----BEGIN ' + 'EC PRIVATE' + ' KEY-----\nMHcfakefakefake', 'MHcfakefakefake'),
    )

    def test_each_credential_shape_is_removed_from_every_redacted_field(self):
        checked = set()
        for key, (run, _) in self.RUNS.items():
            builder = inventory.BUILDERS[key]
            for field in builder.finding + builder.arguments:
                if not field.redacted:
                    continue
                for shape, text, secret in self.SHAPES:
                    checked.add(shape)
                    with self.subTest(builder=key, field=field.name, shape=shape):
                        finding = Recorder(_values(), set())
                        if field.name == 'code_snippet':
                            prompt = run(finding, code=f'before\n{text}\nafter')
                        elif field.name == 'user_note':
                            prompt = run(finding, note=f'because\n{text}\n')
                        else:
                            prompt = run(Recorder(_values(**{field.name: f'before\n{text}\nafter'}), set()))
                        self.assertNotIn(secret, prompt)
        self.assertEqual(checked, {shape for shape, _, _ in self.SHAPES})

    def test_a_name_that_only_contains_the_word_and_a_comparison_are_left_alone(self):
        for text in ('max_tokens = 4096', 'tokenizer = "abcdefgh"', 'if (a.password == b.password) {'):
            with self.subTest(text):
                self.assertEqual(ars._redact_secrets(text), text)

    def test_a_value_read_at_run_time_is_kept(self):
        """The reviewer needs to see where a credential comes from to tell a hard-coded one (CWE-798) from one read at
        run time, so an expression on the right is not a secret; a literal still is (SHAPES)."""
        for text in ('password = os.environ["DB_PASSWORD"]', "api_key = os.environ.get('OPENAI_API_KEY')",
                     'api_key = settings.OPENAI_API_KEY', 'secret: process.env.CLIENT_SECRET', 'DB_PASSWORD=${DB_PASSWORD}',
                     'token = getenv("GITHUB_TOKEN")', "password = ENV['DB_PASSWORD']", 'client_secret = config[KEY]',
                     'PASSWORD=$DB_PASSWORD', 'api_key = Keys.OPENAI_API_KEY', 'password = self.db_password_value',
                     'secret = current_app.secret_value'):
            with self.subTest(text):
                self.assertEqual(ars._redact_secrets(text), text)
        for text, secret in (('password = hunter2hunter2', 'hunter2hunter2'), ('api_key: sk-fakevalue-123', 'sk-fakevalue-123'),
                             ('password=fakepasswordvalue1;', 'fakepasswordvalue1'),
                             # .env style literals: a `$` inside a value is not a reference, nor is a dotted value whose
                             # parts are neither a known object nor an UPPER_CASE constant.
                             ('PASSWORD=pa$$word12', 'pa$$word12'), ('token=abc$def123', 'abc$def123'),
                             ('password=my.secret.pw', 'my.secret.pw'), ('DB_PASSWORD=${PART}tail$x', 'tail$x'),
                             ('password={literal}value', '{literal}value')):
            with self.subTest(text):
                self.assertNotIn(secret, ars._redact_secrets(text))

    def test_an_argument_not_declared_redacted_arrives_as_it_was(self):
        prompt = _run_decision(Recorder(_values(), set()), code=CODE, note='MARK_user_note')
        self.assertIn('MARK_user_name', prompt)

    def test_a_field_not_declared_redacted_arrives_as_it_was(self):
        """The statement 'not redacted' is part of what the customer is told, so it is tested the same way."""
        for key, (run, _) in self.RUNS.items():
            builder = inventory.BUILDERS[key]
            for field in builder.finding:
                if field.redacted or field.name in ('id', 'line', 'cwe', 'cve', 'advisory_id', 'resolved_cve', 'tags',
                                                    'test.scan_tool.name'):
                    continue
                with self.subTest(builder=key, field=field.name):
                    _, prompt = _read(run, **{field.name: f'before {SECRET} after'})
                    self.assertIn(SECRET, prompt)

    def test_the_scanner_name_is_sent_as_it_is(self):
        _, prompt = _read(_run_decision, test=dict(scan_tool=dict(name=f'tool {SECRET}')))
        self.assertIn(SECRET, prompt)

    def test_every_cap_setting_exists_in_the_registry(self):
        from services.setting_registry import default_of
        bounds = {field.bound for builder in inventory.BUILDERS.values() for field in builder.finding + builder.arguments}
        bounds.discard(None)
        bounds.add(inventory.TOTAL_BOUND)
        for bound in bounds:
            with self.subTest(setting=bound):
                self.assertIsNotNone(default_of(bound))


class Signatures(unittest.TestCase):
    """A new argument to a builder, or to the raw completion, could carry customer data: it has to be noticed here."""

    def test_the_builders(self):
        self.assertEqual(tuple(inspect.signature(ars._build_prompt).parameters), (
            'finding', 'code_snippet', 'status_type', 'user_name', 'user_note', 'source_ref', 'source_retrieved',
            'evidence'))
        self.assertEqual(tuple(inspect.signature(ars._build_batch_prompt).parameters), (
            'finding', 'code_snippet', 'source_ref', 'source_retrieved', 'evidence'))
        self.assertEqual(tuple(inspect.signature(ars._build_dependency_prompt).parameters), (
            'finding', 'status_type', 'user_name', 'user_note', 'advisory_evidence'))

    def test_the_raw_completion(self):
        self.assertEqual(tuple(inspect.signature(ars.raw_completion).parameters), inventory.RAW_COMPLETION_PARAMETERS)

    def test_the_inventory_names_the_functions(self):
        for builder in inventory.BUILDERS.values():
            self.assertTrue(callable(getattr(ars, builder.function)), builder.function)

    def test_every_application_flow_is_served_by_a_builder(self):
        from services.ai_gateway_protocol import GATEWAY_FLOW_OF_APP_FLOW
        served = {flow for builder in inventory.BUILDERS.values() for flow in builder.app_flows}
        self.assertEqual(served, set(GATEWAY_FLOW_OF_APP_FLOW))


class TheDocumentTables(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(DOC, encoding='utf-8') as handle:
            text = handle.read()
        # Up to its first subsection: 8.1 and 8.2 are locked by tests/test_int_06_prompt_fields_a2.py.
        match = re.search(r'^## 8\. What the prompt contains.*?$(.*?)(?=^### |^## 9\.)', text, re.S | re.M)
        assert match
        cls.section = match.group(1)

    def _rows(self):
        return re.findall(r'^\| `([a-zA-Z_.]+)` \| (.*?) \| (yes|no) \| (`[A-Z_]+`)? ?\|$', self.section, re.M)

    def test_the_tables_are_the_inventory(self):
        rows = {name: (redacted == 'yes', cap.strip('`') or None) for name, _, redacted, cap in self._rows()}
        declared = {}
        for builder in inventory.BUILDERS.values():
            for field in builder.finding + builder.arguments:
                declared[field.name] = (field.redacted, field.bound)
        self.assertEqual(rows, declared)

    def test_the_evidence_keys_are_the_inventorys(self):
        paragraph = re.search(r'Its keys are (.*?)\. The first group', self.section, re.S)
        keys = tuple(re.findall(r'`([a-z_]+)`', paragraph.group(1)))
        self.assertEqual(keys, inventory.BUILDERS['dependency'].evidence_keys)

    def test_the_sibling_keys_are_the_inventorys(self):
        paragraph = re.search(r'its items have the keys (.*?)\.\n', self.section, re.S)
        keys = tuple(re.findall(r'`([a-z_]+)`', paragraph.group(1)))
        self.assertEqual(keys, inventory.SIBLING_KEYS)

    def test_the_total_cap_is_named(self):
        self.assertIn(inventory.TOTAL_BOUND, self.section)


class EvidenceKeys(unittest.TestCase):
    """The advisory evidence the dependency prompt carries has only the keys the inventory names."""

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

    def _finding(self, title, cve, component='lib-a'):
        from models.native import (NativeEngagement, NativeEnvironment, NativeFinding, NativeProduct, NativeProject,
                                   NativeScanTool, NativeTest)
        db = self.db
        portfolio = db.session.query(NativeProduct).first() or NativeProduct(name='Portfolio')
        db.session.add(portfolio)
        db.session.flush()
        project = db.session.query(NativeProject).first() or NativeProject(name='Project', prod_type_id=portfolio.id)
        db.session.add(project)
        db.session.flush()
        legacy = db.session.query(NativeEngagement).first() or NativeEngagement(name='Legacy', product_id=project.id)
        db.session.add(legacy)
        db.session.flush()
        environment = (db.session.query(NativeEnvironment).first()
                       or NativeEnvironment(name='dev', project_id=legacy.id, product_id=project.id))
        db.session.add(environment)
        db.session.flush()
        tool = db.session.query(NativeScanTool).first() or NativeScanTool(name='Trivy')
        db.session.add(tool)
        db.session.flush()
        test = db.session.query(NativeTest).first() or NativeTest(
            environment_id=environment.id, scan_tool_id=tool.id, scan_date=date.today(), commit_hash='0f1e2d3c4b5a')
        db.session.add(test)
        db.session.flush()
        finding = NativeFinding(test_id=test.id, title=title, severity='High', date=date.today(), file_path='package-lock.json',
                                line=0, active=True, cve=cve, component_name=component, component_version='1.0.0')
        db.session.add(finding)
        db.session.flush()
        return finding

    def test_the_collected_evidence_without_an_identity(self):
        from services.advisory_evidence_service import collect_advisory_evidence
        evidence = collect_advisory_evidence(None, None, None)
        self.assertLessEqual(set(evidence), set(inventory.BUILDERS['dependency'].evidence_keys))

    def test_an_operating_system_package_evidence(self):
        from services.advisory_evidence_service import no_advisory_source_evidence
        finding = SimpleNamespace(vendor_fix_status='fixed', tags=[], component_name='libc6', component_version='1', cve='CVE-2026-0001')
        try:
            evidence = no_advisory_source_evidence('CVE-2026-0001', 'debian', 'libc6', finding)
        except AttributeError:
            evidence = no_advisory_source_evidence('CVE-2026-0001', 'debian', 'libc6')
        self.assertLessEqual(set(evidence), set(inventory.BUILDERS['dependency'].evidence_keys))
        self.assertIn('note', evidence)

    def test_the_evidence_built_for_a_finding_with_a_sibling(self):
        first = self._finding('First', 'CVE-2026-1111')
        self._finding('Second', 'CVE-2026-1111', component='lib-b')
        evidence = ars._dependency_identity_and_evidence(first)
        self.assertLessEqual(set(evidence), set(inventory.BUILDERS['dependency'].evidence_keys))
        self.assertIn('installed_version', evidence)
        self.assertEqual(len(evidence['same_cve_findings']), 1)
        self.assertLessEqual(set(evidence['same_cve_findings'][0]), set(inventory.SIBLING_KEYS))
        self.assertEqual(evidence['same_cve_findings'][0]['component'], 'lib-b')

    def test_a_sibling_names_no_user(self):
        first = self._finding('First', 'CVE-2026-2222')
        self._finding('Second', 'CVE-2026-2222', component='lib-b')
        sibling = ars._dependency_identity_and_evidence(first)['same_cve_findings'][0]
        for forbidden in ('user', 'email', 'note', 'description', 'title', 'file_path'):
            self.assertNotIn(forbidden, sibling)


if __name__ == '__main__':
    unittest.main()
