"""FORM-BOUNDS: forms that trusted the browser.

- The manual finding forms (`new_finding`, `edit_finding`) took `severity` as free text ("Banana" was stored and SLA
  and priority silently used 0), called `int()` on `line` ("abc" was a 500, a number above INT4 a DataError) and never
  checked `title`, `component_*`, `cve` and `cwe` against their column widths.
- The prioritization engine forms called `int()` on weights and thresholds before any check (a blank field was a 500)
  and tested only the weights' sum, so -50 and 150 passed.

A refusal writes nothing and answers the form again with a translated error; a valid submission still works.
"""
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests import pg_support

PORTFOLIO = 9300
PROJECT = 9301

FINDING_FORM = {
    'title': 'Manual title', 'severity': 'High', 'description': 'Described', 'cvssv3_score': '',
    'component_name': 'libx', 'component_version': '1.0', 'file_path': 'a/b.py', 'line': '12',
    'cve': 'CVE-2026-0001', 'cwe': 'CWE-79',
}

ENGINE_FORM = {
    'name': 'FB engine', 'description': '',
    'w_severity': '30', 'w_exploit': '20', 'w_criticality': '15', 'w_data_classification': '10',
    'w_compliance': '10', 'w_environment': '5', 'w_has_auth': '5', 'w_ext': '3', 'w_net': '2',
    't_urgent': '800', 't_needs_action': '500', 't_medium': '250',
}
ZERO_WEIGHTS = {f: '0' for f in ENGINE_FORM if f.startswith('w_')}


class _FormBoundsTest(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        os.environ["DISABLE_SCHEDULER"] = "1"
        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.app.config["WTF_CSRF_ENABLED"] = False
        self.app.config["CACHE"] = None
        self.ctx = self.app.app_context()
        self.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(self.app)

        from models import User, db
        from models.native import NativeAppUser, NativeEnvironment, NativeProduct, NativeProject
        self.db = db
        user = User(id='fbadmin', name='fbadmin', email='fbadmin@example.test')
        user.role = 'admin'
        db.session.add(user)
        db.session.add(NativeAppUser(email=user.email, first_name='fb', last_name='', username='fbadmin'))
        db.session.add(NativeProduct(id=PORTFOLIO, name='FB Portfolio'))
        db.session.flush()
        db.session.add(NativeProject(id=PROJECT, name='fb-project', prod_type_id=PORTFOLIO))
        db.session.flush()
        self.env = NativeEnvironment(name='dev', product_id=PROJECT)
        db.session.add(self.env)
        db.session.commit()
        self.client = self.app.test_client()
        with self.client.session_transaction() as sess:
            sess['_user_id'] = user.id
            sess['_fresh'] = True

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()


class ManualFindingFormTest(_FormBoundsTest):

    def new_url(self):
        return f'/product/{PROJECT}/finding/new'

    def post_new(self, **overrides):
        return self.client.post(self.new_url(), data={**FINDING_FORM, 'environment_id': str(self.env.id), **overrides})

    def findings(self):
        from models.native import NativeFinding
        self.db.session.expire_all()
        return self.db.session.query(NativeFinding).all()

    def counts(self):
        """Findings, tests and scan tools: a refusal must not even create the Manual test behind a finding."""
        from models.native import NativeScanTool, NativeTest
        self.db.session.expire_all()
        return (len(self.findings()), self.db.session.query(NativeTest).count(),
                self.db.session.query(NativeScanTool).count())

    def seed_finding(self):
        res = self.post_new()
        self.assertEqual(res.status_code, 302, res.get_data(as_text=True)[:500])
        return self.findings()[0]

    def assert_refused(self, res, text, before):
        self.assertEqual(res.status_code, 200)
        self.assertIn(text, res.get_data(as_text=True))
        self.assertEqual(self.counts(), before)

    def test_a_valid_new_finding_is_stored(self):
        res = self.post_new(line='')
        self.assertEqual(res.status_code, 302)
        (finding,) = self.findings()
        self.assertEqual((finding.severity, finding.line, finding.component_name), ('High', None, 'libx'))
        res = self.post_new(title='Second', line='2147483647')
        self.assertEqual(res.status_code, 302)
        self.assertEqual(sorted(f.line or 0 for f in self.findings()), [0, 2147483647])

    def test_a_crafted_severity_is_refused(self):
        before = self.counts()
        for bad in ('Banana', 'critical', 'HIGH', 'Critical; DROP'):
            with self.subTest(bad):
                self.assert_refused(self.post_new(severity=bad), 'Severity must be one of', before)

    def test_a_line_that_is_not_an_int4_is_refused(self):
        before = self.counts()
        for bad in ('abc', '99999999999', '-1', '1.5', '2147483648'):
            with self.subTest(bad):
                self.assert_refused(self.post_new(line=bad), 'Line must be a whole number between 0 and 2147483647',
                                    before)

    def test_text_wider_than_its_column_is_refused(self):
        from models.native import NativeFinding
        before = self.counts()
        for field, label in (('title', 'Title'), ('component_name', 'Component name'),
                             ('component_version', 'Component version'), ('cve', 'CVE'), ('cwe', 'CWE')):
            limit = getattr(NativeFinding, field).type.length
            with self.subTest(field):
                self.assert_refused(self.post_new(**{field: 'x' * (limit + 1)}),
                                    f'{label} is too long (at most {limit} characters).', before)
        # Exactly the width is still accepted.
        res = self.post_new(title='t' * NativeFinding.title.type.length)
        self.assertEqual(res.status_code, 302)

    def post_edit(self, finding, **overrides):
        return self.client.post(f'/finding/{finding.id}/edit', data={**FINDING_FORM, **overrides})

    def test_edit_refuses_what_new_refuses_and_changes_nothing(self):
        from models.native import NativeFinding
        finding = self.seed_finding()
        fid = finding.id
        bad_forms = (({'severity': 'Banana'}, 'Severity must be one of'),
                     ({'line': 'abc'}, 'Line must be a whole number'),
                     ({'line': '99999999999'}, 'Line must be a whole number'),
                     ({'title': 'x' * 512}, 'Title is too long (at most 511 characters).'),
                     ({'cve': 'x' * 51}, 'CVE is too long (at most 50 characters).'))
        for overrides, text in bad_forms:
            with self.subTest(overrides=list(overrides)):
                res = self.post_edit(finding, **{'description': 'Changed', **overrides})
                self.assertEqual(res.status_code, 200)
                self.assertIn(text, res.get_data(as_text=True))
                self.db.session.rollback()
                self.db.session.expire_all()
                stored = self.db.session.get(NativeFinding, fid)
                self.assertEqual((stored.title, stored.severity, stored.line, stored.description),
                                 ('Manual title', 'High', 12, 'Described'))

    def test_a_valid_edit_still_works(self):
        from models.native import NativeFinding
        finding = self.seed_finding()
        fid = finding.id
        res = self.post_edit(finding, severity='Low', line='', title='Renamed')
        self.assertEqual(res.status_code, 302, res.get_data(as_text=True)[:500])
        self.db.session.expire_all()
        stored = self.db.session.get(NativeFinding, fid)
        self.assertEqual((stored.title, stored.severity, stored.line), ('Renamed', 'Low', None))


class PrioritizationEngineFormTest(_FormBoundsTest):

    LIST_URL = '/config/prioritization-engines'

    def engine_count(self):
        from models.native import NativePrioritizationEngine
        self.db.session.expire_all()
        return self.db.session.query(NativePrioritizationEngine).count()

    def create(self, **overrides):
        return self.client.post(self.LIST_URL, data={**ENGINE_FORM, 'action': 'create', **overrides})

    def bad_weight_forms(self):
        return (
            ('a blank weight', {'w_severity': ''}),
            ('a weight that is not a number', {'w_severity': 'abc'}),
            ('a fraction', {'w_severity': '30.5'}),
            ('a negative weight whose sum is 100', {**ZERO_WEIGHTS, 'w_severity': '-50', 'w_exploit': '150'}),
            ('a weight of 150', {**ZERO_WEIGHTS, 'w_severity': '150', 'w_exploit': '-50'}),
            ('a weight of 101', {**ZERO_WEIGHTS, 'w_severity': '101', 'w_exploit': '-1'}),
        )

    def test_create_refuses_bad_weights_and_writes_nothing(self):
        before = self.engine_count()
        for label, overrides in self.bad_weight_forms():
            with self.subTest(label):
                res = self.create(**overrides)
                self.assertEqual(res.status_code, 200)
                self.assertIn('Each prioritization weight must be a whole number between 0 and 100.',
                              res.get_data(as_text=True))
                self.assertEqual(self.engine_count(), before)

    def test_create_refuses_a_bad_threshold_and_a_bad_name(self):
        before = self.engine_count()
        for overrides, text in (({'t_urgent': ''}, 'Risk thresholds must be whole numbers.'),
                                ({'t_medium': 'abc'}, 'Risk thresholds must be whole numbers.'),
                                ({'t_urgent': '1001'}, 'threshold must be between 0 and 1000.'),
                                ({'t_urgent': '100', 't_needs_action': '500'}, 'Thresholds must be strictly descending'),
                                ({'name': ''}, 'Engine name is required.'),
                                ({'name': 'n' * 256}, 'Engine name is too long (at most 255 characters).')):
            with self.subTest(overrides):
                res = self.create(**overrides)
                self.assertEqual(res.status_code, 200)
                self.assertIn(text, res.get_data(as_text=True))
                self.assertEqual(self.engine_count(), before)

    def test_a_weight_sum_other_than_100_is_still_refused(self):
        before = self.engine_count()
        res = self.create(w_severity='90')
        self.assertIn('Total sum of prioritization weights must equal 100%.', res.get_data(as_text=True))
        self.assertEqual(self.engine_count(), before)

    def test_a_valid_engine_is_created(self):
        from models.native import NativePrioritizationEngine
        res = self.create()
        self.assertEqual(res.status_code, 200)
        self.assertIn('Prioritization engine created successfully.', res.get_data(as_text=True))
        self.db.session.expire_all()
        engine = self.db.session.query(NativePrioritizationEngine).filter_by(name='FB engine').one()
        self.assertEqual((engine.name, engine.weights['severity'], engine.risk_thresholds['urgent']),
                         ('FB engine', 30, 800))

    def make_engine(self):
        from models.native import NativePrioritizationEngine
        self.create()
        return self.db.session.query(NativePrioritizationEngine).filter_by(name='FB engine').one().id

    def test_edit_refuses_bad_forms_and_changes_nothing(self):
        from models.native import NativePrioritizationEngine
        engine_id = self.make_engine()
        url = f'{self.LIST_URL}/{engine_id}/edit'
        forms = [overrides for _, overrides in self.bad_weight_forms()] + [
            {'t_urgent': ''}, {'t_urgent': 'abc'}, {'t_medium': '900'}]
        for overrides in forms:
            with self.subTest(overrides):
                res = self.client.post(url, data={**ENGINE_FORM, 'name': 'renamed', 'assignment_scope': 'product',
                                                  **overrides})
                self.assertEqual(res.status_code, 200)
                self.db.session.rollback()
                self.db.session.expire_all()
                engine = self.db.session.get(NativePrioritizationEngine, engine_id)
                self.assertEqual((engine.name, engine.weights['severity'], engine.risk_thresholds['medium']),
                                 ('FB engine', 30, 250))

    def test_a_valid_edit_still_works(self):
        from models.native import NativePrioritizationEngine
        engine_id = self.make_engine()
        url = f'{self.LIST_URL}/{engine_id}/edit'
        with patch('utils.priority_recompute.trigger_priority_recompute'), \
                patch('utils.priority_recompute.trigger_priority_recompute_all_products'):
            res = self.client.post(url, data={**ENGINE_FORM, 'name': 'renamed', 'w_severity': '32', 'w_net': '0',
                                              'assignment_scope': 'product'})
        self.assertEqual(res.status_code, 302, res.get_data(as_text=True)[:500])
        self.db.session.expire_all()
        engine = self.db.session.get(NativePrioritizationEngine, engine_id)
        self.assertEqual((engine.name, engine.weights['severity'], engine.weights['internet_accessible']),
                         ('renamed', 32, 0))


    TAKEN = 'A prioritization engine with this name already exists.'

    def names(self):
        from models.native import NativePrioritizationEngine
        self.db.session.expire_all()
        return sorted(row.name for row in self.db.session.query(NativePrioritizationEngine).all())

    def test_create_with_a_taken_name_says_so_and_writes_nothing(self):
        self.make_engine()
        before = self.names()
        res = self.create(is_default='on')
        self.assertEqual(res.status_code, 200)
        text = res.get_data(as_text=True)
        self.assertIn(self.TAKEN, text)
        self.assertNotIn('Failed to create prioritization engine.', text)
        self.assertEqual(self.names(), before)

    def test_edit_to_another_engines_name_says_so_and_changes_nothing(self):
        from models.native import NativePrioritizationEngine
        first = self.make_engine()
        self.create(name='FB other')
        url = f'{self.LIST_URL}/{first}/edit'
        with patch('utils.priority_recompute.trigger_priority_recompute'), \
                patch('utils.priority_recompute.trigger_priority_recompute_all_products'):
            res = self.client.post(url, data={**ENGINE_FORM, 'name': 'FB other', 'w_severity': '32', 'w_net': '0',
                                              'assignment_scope': 'product'})
        self.assertEqual(res.status_code, 200)
        text = res.get_data(as_text=True)
        self.assertIn(self.TAKEN, text)
        self.assertNotIn('Failed to update prioritization engine.', text)
        self.db.session.expire_all()
        engine = self.db.session.get(NativePrioritizationEngine, first)
        self.assertEqual((engine.name, engine.weights['severity']), ('FB engine', 30))
        self.assertEqual([n for n in self.names() if n.startswith('FB ')], ['FB engine', 'FB other'])

    def test_saving_an_engine_under_its_own_name_still_works(self):
        from models.native import NativePrioritizationEngine
        engine_id = self.make_engine()
        url = f'{self.LIST_URL}/{engine_id}/edit'
        with patch('utils.priority_recompute.trigger_priority_recompute'), \
                patch('utils.priority_recompute.trigger_priority_recompute_all_products'):
            res = self.client.post(url, data={**ENGINE_FORM, 'w_severity': '32', 'w_net': '0',
                                              'assignment_scope': 'product'})
        self.assertEqual(res.status_code, 302, res.get_data(as_text=True)[:500])
        self.db.session.expire_all()
        engine = self.db.session.get(NativePrioritizationEngine, engine_id)
        self.assertEqual((engine.name, engine.weights['severity']), ('FB engine', 32))

    def test_a_lost_race_on_the_name_gets_the_same_message(self):
        # The pre-check passes (as it does for two simultaneous requests) and the
        # unique constraint decides: still the specific message, nothing written.
        self.make_engine()
        before = self.names()
        with patch('routes.config._engine_name_taken', return_value=False):
            res = self.create()
        self.assertEqual(res.status_code, 200)
        text = res.get_data(as_text=True)
        self.assertIn(self.TAKEN, text)
        self.assertNotIn('Failed to create prioritization engine.', text)
        self.assertEqual(self.names(), before)

    def test_another_integrity_error_keeps_the_generic_reference_flash(self):
        from sqlalchemy.exc import IntegrityError
        before = self.names()
        error = IntegrityError('INSERT', {}, Exception('foreign key violation'))
        with patch.object(self.db.session, 'commit', side_effect=error):
            res = self.create(name='FB fresh')
        self.assertEqual(res.status_code, 200)
        text = res.get_data(as_text=True)
        self.assertIn('Failed to create prioritization engine.', text)
        self.assertNotIn(self.TAKEN, text)
        self.assertNotIn('foreign key violation', text)
        self.assertEqual(self.names(), before)


if __name__ == '__main__':
    unittest.main()
