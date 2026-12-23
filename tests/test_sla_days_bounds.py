"""SLA-DAYS-BOUNDS: every SLA write path takes days as an ASCII integer from 1 to 3650 and a severity from the five
names; a refused form stores nothing.

Before, seven routes took any integer. 0 or below made every new finding born breached; a value above about 2.9M
was stored and then `deadline_from_days` raised OverflowError on import for that severity; `add_risk_sla` answered
500 on an INT4 overflow; `bulk_overrides` answered 500 on a non-numeric id, took the severity from the field name
unchecked and wrote no audit row.
"""
import os
import sys
import unittest
from datetime import date, timedelta
from unittest.mock import patch
from types import SimpleNamespace

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests import pg_support

PORTFOLIO = 9300
PROJECT = 9301

BAD_DAYS = ('0', '-5', '3000000000', '3651', '1.5', 'abc', '²')


class SlaBoundsTest(unittest.TestCase):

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
        from models.native import (NativeAppUser, NativePrioritizationEngine, NativeProduct, NativeProject)
        self.db = db
        admin = User(id='slabadmin', name='slabadmin', email='slabadmin@example.test')
        admin.role = 'admin'
        db.session.add(admin)
        db.session.add(NativeAppUser(email=admin.email, first_name='sla', last_name='', username='slabadmin'))
        db.session.add(NativeProduct(id=PORTFOLIO, name='SLAB Portfolio'))
        db.session.flush()
        db.session.add(NativeProject(id=PROJECT, name='slab-project', prod_type_id=PORTFOLIO))
        self.engine = NativePrioritizationEngine(
            name='SLAB engine', is_default=False, weights={'severity': 30},
            risk_thresholds={'urgent': 800, 'needs_action': 500, 'medium': 250})
        db.session.add(self.engine)
        db.session.commit()
        self.admin = admin
        # A saved settings form may start a background re-score; this file is about the days, not about that.
        self.recompute = patch('utils.priority_recompute.trigger_priority_recompute')
        self.recompute.start()
        self.client = self.app.test_client()
        with self.client.session_transaction() as sess:
            sess['_user_id'] = admin.id
            sess['_fresh'] = True

    def tearDown(self):
        self.recompute.stop()
        self.db.session.remove()
        self.ctx.pop()

    def snapshot(self):
        """Every SLA row, so "nothing stored" is one comparison."""
        from models.native import SLAInstanceConfig, SLAProductConfig, SLAProjectConfig, SLARiskConfig
        out = []
        for model in (SLAInstanceConfig, SLAProductConfig, SLAProjectConfig, SLARiskConfig):
            self.db.session.expire_all()
            out.append(sorted(tuple(getattr(r, c.name) for c in model.__table__.columns)
                              for r in self.db.session.query(model).all()))
        return out

    def flashes(self):
        with self.client.session_transaction() as sess:
            return [message for _category, message in sess.get('_flashes', [])]

    def post(self, url, data):
        with self.client.session_transaction() as sess:
            sess.pop('_flashes', None)
        response = self.client.post(url, data=data)
        self.assertIn(response.status_code, (302, 303), f'{url} {data}: {response.status_code}')
        return response

    def assert_refused(self, url, data, snapshot, flash_part='SLA days must be'):
        self.post(url, data)
        self.assertEqual(self.snapshot(), snapshot, f'{url} {data} stored something')
        self.assertTrue(any(flash_part in m for m in self.flashes()), self.flashes())

    # -- the shared parser ------------------------------------------------------------------------------------

    def test_the_parser_bounds(self):
        from services.sla_service import parse_sla_days, valid_sla_severity
        self.assertEqual(parse_sla_days('1'), 1)
        self.assertEqual(parse_sla_days(' 3650 '), 3650)
        for bad in (*BAD_DAYS, '', None, 0, 3651, True, '١٢'):
            self.assertIsNone(parse_sla_days(bad), bad)
        self.assertTrue(all(valid_sla_severity(s) for s in ('Critical', 'High', 'Medium', 'Low', 'Info')))
        for bad in ('critical', 'Urgent', '', None, 5):
            self.assertFalse(valid_sla_severity(bad), bad)

    # -- the seven write paths ----------------------------------------------------------------------------------

    def test_instance_form(self):
        before = self.snapshot()
        for days in BAD_DAYS:
            with self.subTest(days=days):
                # One good field next to the bad one: the whole form is refused.
                self.assert_refused('/config/sla/instance', {'sla_critical': '7', 'sla_high': days}, before)
        self.post('/config/sla/instance', {'sla_critical': '7', 'sla_high': '14'})
        self.assertNotEqual(self.snapshot(), before)

    def test_instance_form_keeps_a_disabled_rows_old_days(self):
        """The migration seeds instance Info as disabled with 0 days; the form shows it and posts it back."""
        from models.native import SLAInstanceConfig
        row = self.db.session.query(SLAInstanceConfig).filter_by(severity='Info').first()
        if row is None:
            row = SLAInstanceConfig(severity='Info', days=0, enabled=False)
            self.db.session.add(row)
        row.days, row.enabled = 0, False
        self.db.session.commit()
        self.post('/config/sla/instance', {'sla_critical': '7', 'sla_info': '0'})
        self.assertIn('Global SLA defaults updated successfully.', self.flashes())
        self.db.session.expire_all()
        info = self.db.session.query(SLAInstanceConfig).filter_by(severity='Info').first()
        self.assertEqual((info.days, info.enabled), (0, False))
        self.assertEqual(self.db.session.query(SLAInstanceConfig).filter_by(severity='Critical').first().days, 7)

    def test_bulk_overrides(self):
        before = self.snapshot()
        for field in (f'override_days_product-type_{PORTFOLIO}_High', f'override_days_product_{PROJECT}_High'):
            for days in BAD_DAYS:
                with self.subTest(field=field, days=days):
                    self.assert_refused('/config/sla/overrides/bulk', {field: days}, before)

    def test_bulk_overrides_refuses_bad_ids_and_severities_without_a_500(self):
        before = self.snapshot()
        for field in ('override_days_product_abc_High', f'override_days_product_{PROJECT}_Urgent',
                      f'override_days_product_{PROJECT}_critical', 'override_days_product_99999999999_High',
                      f'override_days_team_{PROJECT}_High', 'override_days_product_²_High'):
            with self.subTest(field=field):
                self.assert_refused('/config/sla/overrides/bulk', {field: '10'}, before,
                                    flash_part='Invalid SLA override field')

    def test_bulk_overrides_is_audited(self):
        from models.dashboard import AuditLog
        self.post('/config/sla/overrides/bulk', {f'override_days_product-type_{PORTFOLIO}_High': '12',
                                                 f'override_days_product_{PROJECT}_Low': '40'})
        rows = self.db.session.query(AuditLog).filter_by(action='sla_override_bulk_update').all()
        self.assertEqual(len(rows), 1)
        self.assertIn('2 set, 0 cleared', rows[0].detail)
        # Clearing is audited too; posting the same values again changes nothing and writes nothing.
        self.post('/config/sla/overrides/bulk', {f'override_days_product-type_{PORTFOLIO}_High': '12',
                                                 f'override_days_product_{PROJECT}_Low': ''})
        rows = self.db.session.query(AuditLog).filter_by(action='sla_override_bulk_update').order_by(AuditLog.id).all()
        self.assertEqual(len(rows), 2)
        self.assertIn('0 set, 1 cleared', rows[1].detail)
        self.post('/config/sla/overrides/bulk', {f'override_days_product-type_{PORTFOLIO}_High': '12'})
        self.assertEqual(self.db.session.query(AuditLog).filter_by(action='sla_override_bulk_update').count(), 2)

    def test_portfolio_sla(self):
        before = self.snapshot()
        for days in BAD_DAYS:
            with self.subTest(days=days):
                self.assert_refused('/config/sla/product-type',
                                    {'product_type_id': str(PORTFOLIO), 'severity': 'High', 'days': days}, before)
        for severity in ('Urgent', 'high', ''):
            with self.subTest(severity=severity):
                self.post('/config/sla/product-type',
                          {'product_type_id': str(PORTFOLIO), 'severity': severity, 'days': '10'})
                self.assertEqual(self.snapshot(), before)
        self.assert_refused('/config/sla/product-type',
                            {'product_type_id': '99999999999', 'severity': 'High', 'days': '10'}, before,
                            flash_part='Invalid numeric')
        self.post('/config/sla/product-type', {'product_type_id': str(PORTFOLIO), 'severity': 'High', 'days': '10'})
        self.assertNotEqual(self.snapshot(), before)

    def test_project_sla(self):
        before = self.snapshot()
        for days in BAD_DAYS:
            with self.subTest(days=days):
                self.assert_refused('/config/sla/product',
                                    {'product_id': str(PROJECT), 'severity': 'High', 'days': days}, before)
        for severity in ('Urgent', 'high', ''):
            with self.subTest(severity=severity):
                self.post('/config/sla/product', {'product_id': str(PROJECT), 'severity': severity, 'days': '10'})
                self.assertEqual(self.snapshot(), before)
        self.post('/config/sla/product', {'product_id': str(PROJECT), 'severity': 'High', 'days': '10'})
        self.assertNotEqual(self.snapshot(), before)

    def test_risk_sla(self):
        before = self.snapshot()
        for days in BAD_DAYS:
            with self.subTest(days=days):
                self.assert_refused('/config/sla/risk',
                                    {'engine_id': str(self.engine.id), 'risk_level': 'urgent', 'days': days}, before)
        # A risk level is the other "severity" here: it was already checked, and stays so.
        self.post('/config/sla/risk', {'engine_id': str(self.engine.id), 'risk_level': 'bogus', 'days': '5'})
        self.assertEqual(self.snapshot(), before)
        # An engine id that does not fit an INT4 is a refusal, not a 500.
        response = self.client.post('/config/sla/risk',
                                    data={'engine_id': '3000000000', 'risk_level': 'urgent', 'days': '5'})
        self.assertIn(response.status_code, (302, 303))
        self.assertEqual(self.snapshot(), before)
        self.post('/config/sla/risk', {'engine_id': str(self.engine.id), 'risk_level': 'urgent', 'days': '5'})
        self.assertNotEqual(self.snapshot(), before)

    def test_portfolio_page_form(self):
        before = self.snapshot()
        for days in BAD_DAYS:
            with self.subTest(days=days):
                self.assert_refused(f'/product/{PORTFOLIO}/settings',
                                    {'name': 'Renamed by a refused form', 'sla_critical': '7', 'sla_low': days}, before)
        from models.native import NativeProduct
        self.db.session.expire_all()
        self.assertEqual(self.db.session.get(NativeProduct, PORTFOLIO).name, 'SLAB Portfolio')
        self.post(f'/product/{PORTFOLIO}/settings', {'name': 'SLAB Portfolio', 'sla_critical': '7'})
        self.assertNotEqual(self.snapshot(), before)

    def test_project_page_form(self):
        before = self.snapshot()
        for days in BAD_DAYS:
            with self.subTest(days=days):
                self.assert_refused(f'/project/{PROJECT}/settings', {'sla_critical': '9', 'sla_low': days}, before)
        # 9 differs from the seeded instance value (7): a value equal to the inherited one stores no override.
        self.post(f'/project/{PROJECT}/settings', {'sla_critical': '9'})
        self.assertNotEqual(self.snapshot(), before)

    # -- a bad value already stored ---------------------------------------------------------------------------

    def test_a_huge_stored_value_gives_no_deadline_and_does_not_raise(self):
        from services.sla_service import SLAService
        finding = SimpleNamespace(sla_start_date=None, date=date(2026, 1, 1))
        for days in (3_000_000_000, 2_900_000, 3651, 0, -5, None, 'x'):
            with self.subTest(days=days):
                with self.assertLogs('services.sla_service', level='WARNING'):
                    self.assertIsNone(SLAService.deadline_from_days(finding, days))
        self.assertEqual(SLAService.deadline_from_days(finding, 30), date(2026, 1, 31))
        self.assertEqual(SLAService.deadline_from_days(finding, 3650), date(2026, 1, 1) + timedelta(days=3650))

    def test_a_stored_policy_out_of_bounds_does_not_break_the_deadline_for_a_finding(self):
        from models.native import SLAInstanceConfig
        from services.sla_service import SLAService
        row = self.db.session.query(SLAInstanceConfig).filter_by(severity='High').first()
        if row is None:
            row = SLAInstanceConfig(severity='High', days=1)
            self.db.session.add(row)
        row.days, row.enabled = 2_000_000_000, True
        self.db.session.commit()
        finding = SimpleNamespace(severity='High', risk_level=None, sla_start_date=None, date=date(2026, 1, 1))
        self.assertIsNone(SLAService.deadline_for_finding(finding, PROJECT, session=self.db.session))


if __name__ == '__main__':
    unittest.main()
