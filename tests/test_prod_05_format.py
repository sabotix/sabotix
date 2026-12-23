"""PROD-05 part A: the two additive fields of `licence.json`, `kind` and `limits` (docs/intel-licence-format.md,
section 2). Format version 1 stays: an older application ignores both, and a licence without them is a subscription
without limits, exactly as every licence before them.

Checked here: absent fields; both kinds; each limit and its bounds; an unknown limit key and an unknown field are ignored;
every wrong value is `bad_licence` naming the field; the summary the cache holds carries the fields only when they are
not the defaults (so a licence written before them summarises exactly as it did); the state hands them on; an older
reader (the verification rules of format 1) accepts a licence that carries them; the document names them.
"""
import os
import sys
import unittest
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services import licence_service as ls
from tests.intel_feed_support import FeedSigner, LicenceBuilder

UTC = timezone.utc
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class _Case(unittest.TestCase):

    def setUp(self):
        self.signer = FeedSigner()

    def verify(self, builder):
        return ls.verify_licence(builder.file(self.signer), keys=(self.signer.key,))

    def assertBad(self, builder, field):
        with self.assertRaises(ls.LicenceRejected) as caught:
            self.verify(builder)
        self.assertEqual(caught.exception.reason, 'bad_licence')
        self.assertIn(field, str(caught.exception))


class KindTestCase(_Case):

    def test_a_licence_without_kind_is_a_subscription_without_limits(self):
        licence = self.verify(LicenceBuilder())
        self.assertEqual((licence.kind, licence.limits), ('subscription', {}))

    def test_both_kinds(self):
        for kind in ('trial', 'subscription'):
            with self.subTest(kind=kind):
                self.assertEqual(self.verify(LicenceBuilder(kind=kind)).kind, kind)

    def test_an_unknown_kind_or_a_wrong_type_is_bad_licence_naming_kind(self):
        for value in ('demo', 'Trial', '', 3, True, ['trial'], {}):
            with self.subTest(value=value):
                self.assertBad(LicenceBuilder(kind=value), 'kind')


class LimitsTestCase(_Case):

    def test_limits_are_read_and_normalised(self):
        licence = self.verify(LicenceBuilder(kind='trial', limits={
            'projects': 3, 'ai_reviews': {'count': 50, 'period': 'licence'}}))
        self.assertEqual(licence.limits, {'projects': 3, 'ai_reviews': {'count': 50, 'period': 'licence'}})

    def test_each_limit_may_stand_alone_and_zero_is_a_limit(self):
        self.assertEqual(self.verify(LicenceBuilder(limits={'projects': 0})).limits, {'projects': 0})
        self.assertEqual(self.verify(LicenceBuilder(limits={'ai_reviews': {'count': 0, 'period': 'month'}})).limits,
                         {'ai_reviews': {'count': 0, 'period': 'month'}})
        self.assertEqual(self.verify(LicenceBuilder(limits={})).limits, {})

    def test_an_unknown_limit_key_and_an_unknown_field_are_ignored(self):
        builder = LicenceBuilder(limits={'projects': 5, 'scans': 9, 'ai_reviews': {
            'count': 2, 'period': 'month', 'note': 'x'}})
        builder.overrides['support_tier'] = 'gold'
        licence = self.verify(builder)
        self.assertEqual(licence.limits, {'projects': 5, 'ai_reviews': {'count': 2, 'period': 'month'}})

    def test_a_null_limits_or_null_limit_counts_as_absent(self):
        builder = LicenceBuilder()
        data = dict(builder.licence(), limits=None)            # a JSON null, which the builder cannot write
        licence = ls.verify_licence(builder.file(self.signer, data=data), keys=(self.signer.key,))
        self.assertEqual(licence.limits, {})
        self.assertEqual(self.verify(LicenceBuilder(limits={'projects': None, 'ai_reviews': None})).limits, {})

    def test_the_bounds(self):
        self.assertEqual(self.verify(LicenceBuilder(limits={'projects': 1_000_000})).limits, {'projects': 1_000_000})
        for value in (-1, 1_000_001, 2.5, '3', True, [], {}):
            with self.subTest(projects=value):
                self.assertBad(LicenceBuilder(limits={'projects': value}), 'limits.projects')

    def test_the_ai_review_limit_must_be_a_count_and_a_known_period(self):
        for spec in (5, 'x', [], {'count': 5}, {'period': 'month'}, {'count': 5, 'period': 'week'},
                     {'count': -1, 'period': 'month'}, {'count': 1.5, 'period': 'month'},
                     {'count': True, 'period': 'month'}, {'count': 2_000_000_000, 'period': 'licence'},
                     {'count': 5, 'period': 3}):
            with self.subTest(spec=spec):
                self.assertBad(LicenceBuilder(limits={'ai_reviews': spec}), 'limits.ai_reviews')

    def test_limits_must_be_an_object(self):
        for value in (3, 'x', [1], True):
            with self.subTest(value=value):
                self.assertBad(LicenceBuilder(limits=value), 'limits')


class SummaryAndStateTestCase(_Case):

    def test_the_summary_of_a_licence_written_before_the_fields_is_unchanged(self):
        summary = self.verify(LicenceBuilder()).summary()
        self.assertNotIn('kind', summary)
        self.assertNotIn('limits', summary)

    def test_the_summary_carries_a_trial_and_its_limits(self):
        summary = self.verify(LicenceBuilder(kind='trial', limits={'projects': 3})).summary()
        self.assertEqual((summary['kind'], summary['limits']), ('trial', {'projects': 3}))

    def test_the_state_hands_them_on_with_defaults_for_an_old_snapshot(self):
        for builder, expected in ((LicenceBuilder(kind='trial', limits={'projects': 3}),
                                   ('trial', {'projects': 3})),
                                  (LicenceBuilder(), ('subscription', {}))):
            licence = self.verify(builder)
            snapshot = {'version': 2, 'installed': True, 'reason': None, 'licence': licence.summary()}
            state = ls._evaluate(snapshot, now=datetime.now(UTC), required=True, service_verdict=None)
            self.assertEqual(state['status'], ls.ACTIVE)
            self.assertEqual((state['licence']['kind'], state['licence']['limits']), expected)

    def test_an_older_licence_file_verifies_with_the_same_rules(self):
        # A reader of format 1 that predates the fields ignores them (section 2: an unknown field is ignored); this
        # release reads the same bytes without them as a plain subscription.
        builder = LicenceBuilder(kind='trial', limits={'projects': 3})
        data = builder.licence()
        data.pop('kind'), data.pop('limits')
        old = ls.verify_licence(builder.file(self.signer, data=data), keys=(self.signer.key,))
        self.assertEqual((old.kind, old.limits, old.licence_id), ('subscription', {}, builder.licence_id))


class DocumentTestCase(unittest.TestCase):

    def test_the_format_document_names_the_fields(self):
        with open(os.path.join(ROOT, 'docs', 'intel-licence-format.md'), encoding='utf-8') as handle:
            text = handle.read()
        for needle in ('`kind`', '`limits`', '`limits.projects`', '`limits.ai_reviews`', 'trial', 'subscription',
                       '`month`', '`licence`', 'limits.projects', 'SECOPS_LICENCE_REQUIRED'):
            self.assertIn(needle, text, needle)


if __name__ == '__main__':
    unittest.main()
