"""SEC-04 (rest): number fields refuse nan/inf (Semgrep nan-injection).

`float()` accepts 'nan', 'inf' and '-inf'. A NaN passes every later range check
(comparisons with NaN are false) and is stored: a finding's CVSS score and a
project's revenue both took it. The forms now accept only a finite number in
range and leave the record unchanged otherwise.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests import pg_support
from tests.test_bulk_issue_creation import _make_finding, _make_hierarchy


class FiniteFloatTest(unittest.TestCase):

    def test_values(self):
        from utils.helpers import finite_float
        self.assertIsNone(finite_float(None))
        self.assertIsNone(finite_float('  '))
        self.assertEqual(finite_float('7.5', minimum=0, maximum=10), 7.5)
        self.assertEqual(finite_float(' 0 ', minimum=0), 0.0)
        for value in ('nan', 'NaN', 'inf', '-inf', 'Infinity', 'abc', '11', '-1'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                finite_float(value, minimum=0, maximum=10)


class FormsTest(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import User, db
        self.db = db
        admin = User(id='admin_sec04r', name='Admin SEC04R', email='admin_sec04r@test.com')
        admin.role = 'admin'
        db.session.add(admin)
        self.test = _make_hierarchy(db)
        self.finding = _make_finding(db, self.test.id)
        self.finding.cvssv3_score = 5.0
        db.session.commit()
        from models.native import NativeEnvironment, NativeProject
        self.env = db.session.get(NativeEnvironment, self.test.environment_id)
        self.project = db.session.get(NativeProject, self.env.product_id)
        self.project.revenue = 1000.0
        db.session.commit()
        with self.client.session_transaction() as sess:
            sess['_user_id'] = 'admin_sec04r'
            sess['_fresh'] = True

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _reload(self, obj):
        self.db.session.expire_all()
        return self.db.session.get(type(obj), obj.id)

    def _edit_finding(self, cvss):
        return self.client.post(f'/finding/{self.finding.id}/edit', data={
            'title': self.finding.title, 'severity': 'High', 'description': 'Test finding',
            'cvssv3_score': cvss})

    def test_edit_finding_refuses_non_finite_cvss(self):
        for value in ('nan', 'inf', '-inf', '10.5'):
            with self.subTest(value=value):
                res = self._edit_finding(value)
                self.assertIn('CVSS v3 score must be a number between 0 and 10.', res.get_data(as_text=True))
                self.assertEqual(self._reload(self.finding).cvssv3_score, 5.0)

    def test_edit_finding_still_saves_a_valid_cvss(self):
        self._edit_finding('7.5')
        self.assertEqual(self._reload(self.finding).cvssv3_score, 7.5)

    def test_new_finding_refuses_nan_cvss(self):
        from models.native import NativeFinding
        before = self.db.session.query(NativeFinding).count()
        res = self.client.post(f'/product/{self.project.id}/finding/new', data={
            'title': 'nan-finding', 'severity': 'High', 'description': 'd',
            'environment_id': str(self.env.id), 'cvssv3_score': 'nan'})
        self.assertIn('CVSS v3 score must be a number between 0 and 10.', res.get_data(as_text=True))
        self.assertEqual(self.db.session.query(NativeFinding).count(), before)

    def test_project_edit_refuses_nan_revenue(self):
        self.client.post('/config/products', data={
            'action': 'edit', 'id': str(self.project.id), 'name': self.project.name,
            'prod_type_id': str(self.project.prod_type_id), 'revenue': 'nan'})
        self.assertEqual(self._reload(self.project).revenue, 1000.0)
        with self.client.session_transaction() as sess:
            flashed = ' '.join(m for _c, m in sess.get('_flashes', []))
        self.assertIn('Revenue must be a non-negative number.', flashed)

    def test_project_create_refuses_inf_revenue(self):
        from models.native import NativeProject
        self.client.post('/config/products', data={
            'action': 'create', 'name': 'inf-revenue-sec04', 'prod_type_id': str(self.project.prod_type_id),
            'revenue': 'inf'})
        self.assertIsNone(self.db.session.query(NativeProject).filter_by(name='inf-revenue-sec04').first())


if __name__ == '__main__':
    unittest.main()
