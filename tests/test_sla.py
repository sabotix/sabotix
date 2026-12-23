import unittest
from unittest.mock import MagicMock, patch, call
from services.sla_service import SLAService
from models.native import SLAInstanceConfig, SLAProductConfig, SLAProjectConfig, NativeProject, SLARiskConfig

class TestSLAService(unittest.TestCase):
    def setUp(self):
        self.session = MagicMock()

    def test_get_sla_days_product_level(self):
        # Project override exists
        mock_prod = MagicMock(spec=SLAProjectConfig)
        mock_prod.days = 15
        mock_prod.enabled = True
        self.session.query.return_value.filter_by.return_value.first.return_value = mock_prod
        
        days = SLAService.get_sla_days("Critical", 101, session=self.session)
        self.assertEqual(days, 15)

    def test_get_sla_days_product_type_level(self):
        # Project override does NOT exist, Product DOES
        self.session.query.return_value.filter_by.return_value.first.side_effect = [None, MagicMock(days=30, enabled=True)]
        
        # Mock the project fetch
        mock_prod_entity = MagicMock(spec=NativeProject)
        mock_prod_entity.prod_type_id = 5
        self.session.get.return_value = mock_prod_entity
        
        days = SLAService.get_sla_days("High", 101, session=self.session)
        self.assertEqual(days, 30)

    def test_get_sla_days_instance_level(self):
        # Project and Product do NOT exist, Instance DOES
        self.session.query.return_value.filter_by.return_value.first.side_effect = [None, None, MagicMock(days=45, enabled=True)]
        
        mock_prod_entity = MagicMock(spec=NativeProject)
        mock_prod_entity.prod_type_id = 5
        self.session.get.return_value = mock_prod_entity
        
        days = SLAService.get_sla_days("Medium", 101, session=self.session)
        self.assertEqual(days, 45)

class TestPriorityAdjustedSLA(unittest.TestCase):
    def setUp(self):
        self.session = MagicMock()

    def _mock_severity_sla(self, days):
        """Patch get_sla_days to return a fixed number of days."""
        return patch.object(SLAService, 'get_sla_days', return_value=days)

    def test_returns_severity_sla_when_no_risk_config(self):
        self.session.query.return_value.filter_by.return_value.first.return_value = None
        with self._mock_severity_sla(30):
            days = SLAService.get_priority_adjusted_sla_days('High', 1, 'urgent', 99, session=self.session)
        self.assertEqual(days, 30)

    def test_returns_risk_sla_when_stricter(self):
        mock_cfg = MagicMock(spec=SLARiskConfig)
        mock_cfg.days = 5
        self.session.query.return_value.filter_by.return_value.first.return_value = mock_cfg
        with self._mock_severity_sla(30):
            days = SLAService.get_priority_adjusted_sla_days('High', 1, 'urgent', 99, session=self.session)
        self.assertEqual(days, 5)

    def test_returns_severity_sla_when_risk_sla_is_looser(self):
        mock_cfg = MagicMock(spec=SLARiskConfig)
        mock_cfg.days = 60
        self.session.query.return_value.filter_by.return_value.first.return_value = mock_cfg
        with self._mock_severity_sla(7):
            days = SLAService.get_priority_adjusted_sla_days('Critical', 1, 'urgent', 99, session=self.session)
        self.assertEqual(days, 7)

    def test_risk_sla_does_not_enable_missing_or_disabled_severity_policy(self):
        mock_cfg = MagicMock(spec=SLARiskConfig)
        mock_cfg.days = 14
        self.session.query.return_value.filter_by.return_value.first.return_value = mock_cfg
        with self._mock_severity_sla(None):
            days = SLAService.get_priority_adjusted_sla_days('High', 1, 'needs_action', 99, session=self.session)
        self.assertIsNone(days)

    def test_returns_severity_sla_when_risk_level_missing(self):
        with self._mock_severity_sla(30):
            days = SLAService.get_priority_adjusted_sla_days('High', 1, '', 99, session=self.session)
        self.assertEqual(days, 30)

    def test_returns_severity_sla_when_engine_id_missing(self):
        with self._mock_severity_sla(30):
            days = SLAService.get_priority_adjusted_sla_days('High', 1, 'urgent', None, session=self.session)
        self.assertEqual(days, 30)


if __name__ == '__main__':
    unittest.main()
