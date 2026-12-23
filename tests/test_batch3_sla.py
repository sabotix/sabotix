import unittest
from datetime import date, timedelta, datetime, timezone
from utils.helpers import calculate_sla_status

class TestSLAStatus(unittest.TestCase):
    def test_overdue_finding(self):
        # Finding 10 days old, Critical (SLA=7), no explicit expiration
        finding_date = (datetime.now(timezone.utc) - timedelta(days=10)).date()
        status = calculate_sla_status(finding_date, 'Critical', finding_date + timedelta(days=7))
        self.assertEqual(status['status'], 'danger')
        self.assertEqual(status['days_overdue'], 3)
        self.assertIn('3d overdue', status['label'])

    def test_expiring_today(self):
        # Finding 7 days old, Critical (SLA=7)
        finding_date = (datetime.now(timezone.utc) - timedelta(days=7)).date()
        status = calculate_sla_status(finding_date, 'Critical', finding_date + timedelta(days=7))
        self.assertEqual(status['status'], 'danger')
        self.assertEqual(status['days_remaining'], 0)
        self.assertEqual(status['label'], 'Expiring today')

    def test_warning_finding(self):
        # Finding 10 days old, High (SLA=14) -> 4 days left
        finding_date = (datetime.now(timezone.utc) - timedelta(days=10)).date()
        status = calculate_sla_status(finding_date, 'High', finding_date + timedelta(days=14))
        self.assertEqual(status['status'], 'warning')
        self.assertEqual(status['days_remaining'], 4)
        self.assertIn('4d left', status['label'])

    def test_success_finding(self):
        # Finding 2 days old, Medium (SLA=30) -> 28 days left
        finding_date = (datetime.now(timezone.utc) - timedelta(days=2)).date()
        status = calculate_sla_status(finding_date, 'Medium', finding_date + timedelta(days=30))
        self.assertEqual(status['status'], 'success')
        self.assertEqual(status['days_remaining'], 28)

    def test_explicit_expiration_overdue(self):
        # Explicit expiration 5 days ago
        exp_date = (datetime.now(timezone.utc) - timedelta(days=5)).date()
        status = calculate_sla_status(date.today(), 'Critical', sla_expiration_date=exp_date)
        self.assertEqual(status['status'], 'danger')
        self.assertEqual(status['days_overdue'], 5)

    def test_explicit_expiration_compliant(self):
        # Explicit expiration 10 days in future
        exp_date = (datetime.now(timezone.utc) + timedelta(days=10)).date()
        status = calculate_sla_status(date.today(), 'Critical', sla_expiration_date=exp_date)
        self.assertEqual(status['status'], 'success')
        self.assertEqual(status['days_remaining'], 10)

if __name__ == '__main__':
    unittest.main()
