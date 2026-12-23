import unittest
from datetime import datetime, date, timezone, timedelta
from utils.helpers import calculate_age


class MockDatetime(datetime):
    @classmethod
    def now(cls, tz=None):
        return datetime(2026, 9, 18, 12, 0, 0, tzinfo=tz or timezone.utc)


class TestCalculateAge(unittest.TestCase):
    """Regression and unit tests for calculate_age helper (R6)."""

    def setUp(self):
        import utils.helpers
        self._orig_datetime = utils.helpers.datetime
        utils.helpers.datetime = MockDatetime

    def tearDown(self):
        import utils.helpers
        utils.helpers.datetime = self._orig_datetime

    def test_date_input(self):
        age = calculate_age(date(2026, 9, 16))
        self.assertEqual(age, 2)

    def test_naive_datetime_treated_as_utc(self):
        age = calculate_age(datetime(2026, 9, 16, 23, 0, 0))
        self.assertEqual(age, 2)

    def test_aware_datetime_same_moment_different_offsets(self):
        """Verify the exact scenario in R6: 2026-09-16T23:00:00Z and 2026-09-17T02:00:00+03:00 produce identical age."""
        dt_utc = datetime(2026, 9, 16, 23, 0, 0, tzinfo=timezone.utc)
        tz_plus3 = timezone(timedelta(hours=3))
        dt_plus3 = datetime(2026, 9, 17, 2, 0, 0, tzinfo=tz_plus3)

        # Both represent the exact same absolute point in time
        age_utc = calculate_age(dt_utc)
        age_plus3 = calculate_age(dt_plus3)
        self.assertEqual(age_utc, 2)
        self.assertEqual(age_plus3, 2)
        self.assertEqual(age_utc, age_plus3)

    def test_iso_string_aware_and_naive(self):
        self.assertEqual(calculate_age("2026-09-16T23:00:00Z"), 2)
        self.assertEqual(calculate_age("2026-09-17T02:00:00+03:00"), 2)
        self.assertEqual(calculate_age("2026-09-16"), 2)

    def test_empty_or_invalid_or_future(self):
        self.assertEqual(calculate_age(None), 0)
        self.assertEqual(calculate_age(""), 0)
        self.assertEqual(calculate_age("invalid-date-format"), 0)
        self.assertEqual(calculate_age(12345), 0)
        # Future date clamped to 0
        self.assertEqual(calculate_age(date(2026, 9, 25)), 0)


if __name__ == "__main__":
    unittest.main()
