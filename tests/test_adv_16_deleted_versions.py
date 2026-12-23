"""ADV-16 part 2 — the advisory's vulnerable versions are no longer published: compare with the nearest one that is.

Plan: internal plan ADV-16. Production case: 234 `litellm-enterprise` 0.1.x findings,
CVE-2024-6825, whose advisory names `litellm >= 1.40.3.dev2, <= 1.40.12`; PyPI lists 909 litellm versions and none
between 1.39 and 1.43. Nothing here uses the network or the database: version lists and file lists are given.
"""
import os
import sys
import unittest
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services import advisory_content_service as acs

LITELLM_RANGE = ['>= 1.40.3.dev2, <= 1.40.12']
# What PyPI still lists around the range: nothing from 1.39 to 1.43.
LITELLM_VERSIONS = ['0.1.1', '1.37.0', '1.38.10', '1.38.12', '1.44.0rc1', '1.44.0', '1.44.1', '1.45.0', '1.83.14']

LITELLM_PATHS = {f'litellm/proxy/m{i}.py' for i in range(30)} | {'litellm/__init__.py', 'litellm/main.py'}
ENTERPRISE_PATHS = {'litellm_enterprise/__init__.py', 'litellm_enterprise/proxy/hooks.py'}


def nearest(versions, ranges, first_patched=None, ecosystem='pypi'):
    return acs.pick_advisory_version(ecosystem, 'litellm-enterprise', '0.1.1', 'litellm', versions, ranges,
                                     first_patched=first_patched, nearest_published=True, with_basis=True)


class NearestPublishedTestCase(unittest.TestCase):

    def test_the_first_patched_version_when_it_is_published(self):
        self.assertEqual(nearest(LITELLM_VERSIONS + ['1.40.13'], LITELLM_RANGE, ['1.40.13']),
                         ('1.40.13', acs.NEAREST_PUBLISHED))

    def test_else_the_lowest_published_version_above_the_range(self):
        # 1.40.13 is the advisory's patched version but it is not published either; 1.44.0rc1 is a pre-release.
        self.assertEqual(nearest(LITELLM_VERSIONS, LITELLM_RANGE, ['1.40.13']), ('1.44.0', acs.NEAREST_PUBLISHED))

    def test_else_the_highest_published_version_below_it(self):
        self.assertEqual(nearest(['0.1.1', '1.37.0', '1.38.12'], LITELLM_RANGE, ['1.40.13']),
                         ('1.38.12', acs.NEAREST_PUBLISHED))

    def test_a_version_inside_the_range_changes_nothing(self):
        versions = LITELLM_VERSIONS + ['1.40.5']
        self.assertEqual(nearest(versions, LITELLM_RANGE, ['1.40.13']), ('1.40.5', None))
        self.assertEqual(acs.pick_advisory_version('pypi', 'litellm-enterprise', '0.1.1', 'litellm', versions,
                                                   LITELLM_RANGE), '1.40.5')

    def test_no_stand_in_without_versions_or_when_asked_without_it(self):
        self.assertEqual(nearest([], LITELLM_RANGE), (None, None))
        self.assertIsNone(acs.pick_advisory_version('pypi', 'litellm-enterprise', '0.1.1', 'litellm',
                                                    LITELLM_VERSIONS, LITELLM_RANGE))

    def test_a_range_that_cannot_be_compared_gets_no_stand_in(self):
        self.assertEqual(nearest(LITELLM_VERSIONS, ['>= banana']), (None, None))

    def test_a_version_that_cannot_be_compared_means_no_stand_in(self):
        # Round two, item 7: the "none is in range" check runs over the whole list. Before, a version the strict key
        # could not order was dropped first, and a vulnerable build could hide behind it.
        self.assertEqual(nearest(LITELLM_VERSIONS + ['1.40.5-custom-build'], LITELLM_RANGE, ['1.40.13']),
                         (None, None))
        self.assertEqual(acs.pick_advisory_version('maven', 'com.a:x', '1.0', 'org.b:y', ['1.0', '2.0', 'LATEST'],
                                                   ['>= 1.5, < 1.9'], nearest_published=True, with_basis=True),
                         (None, None), 'a Maven version without a digit cannot be compared either')

    def test_without_such_a_version_the_stand_in_is_chosen_as_before(self):
        self.assertEqual(acs.nearest_published_version('pypi', LITELLM_VERSIONS, LITELLM_RANGE, ['1.40.13']),
                         '1.44.0')
        self.assertEqual(acs.nearest_published_version('pypi', LITELLM_VERSIONS + [''], LITELLM_RANGE), '1.44.0',
                         'an empty entry is not a version')

    def test_maven_prefers_a_release(self):
        versions = ['1.0', '2.0-rc1', '2.0', '2.1']
        self.assertEqual(acs.pick_advisory_version('maven', 'com.a:x', '1.0', 'org.b:y', versions, ['>= 1.5, < 1.9'],
                                                   nearest_published=True, with_basis=True),
                         ('2.0', acs.NEAREST_PUBLISHED))
        self.assertEqual(acs.pick_advisory_version('maven', 'com.a:x', '1.0', 'org.b:y', versions, ['>= 1.5, < 1.9'],
                                                   first_patched=['2.0-rc1', '2.1'], nearest_published=True),
                         '2.1', 'a published release among the patched versions beats a pre-release')

    def test_two_ranges_need_a_version_above_both(self):
        versions = ['1.0', '1.5', '3.0']
        self.assertEqual(nearest(versions, ['>= 1.1, < 1.2', '>= 2.0, < 2.5']), ('3.0', acs.NEAREST_PUBLISHED))


def _ctx(listed, paths):
    """A context that reads nothing: the version list from `listed`, file lists from `paths`."""
    ctx = acs.ContentContext(session=None, catalog=None, allow_public=True)
    for key, value in paths.items():
        ctx.paths_cache[key] = value
        ctx.sources[key] = 'public'
    ctx.versions_cache[('pypi', 'litellm')] = listed
    ctx.sources[('pypi', 'litellm')] = 'public'
    return ctx


class CheckPairTestCase(unittest.TestCase):

    def test_litellm_enterprise_is_compared_with_the_stand_in_and_says_so(self):
        ctx = _ctx(LITELLM_VERSIONS, {('pypi', 'litellm-enterprise', '0.1.1'): ENTERPRISE_PATHS,
                                      ('pypi', 'litellm', '1.44.0'): LITELLM_PATHS})
        result = acs.check_pair(ctx, 'pypi', 'litellm-enterprise', '0.1.1', 'litellm', LITELLM_RANGE,
                                first_patched=['1.40.13'])
        self.assertEqual(result['outcome'], acs.DISJOINT)
        self.assertEqual(result['advisory_version'], '1.44.0')
        self.assertEqual(result['advisory_version_basis'], 'nearest_published')
        self.assertEqual(result['vulnerable_versions_published'], 0)
        self.assertEqual(acs.combine([result['outcome']]), acs.ABSENT)

    def test_carries_code_still_holds_with_a_stand_in(self):
        vendored = ENTERPRISE_PATHS | {f'litellm_enterprise/_vendor/{p}' for p in LITELLM_PATHS}
        ctx = _ctx(LITELLM_VERSIONS, {('pypi', 'litellm-enterprise', '0.1.1'): vendored,
                                      ('pypi', 'litellm', '1.44.0'): LITELLM_PATHS})
        result = acs.check_pair(ctx, 'pypi', 'litellm-enterprise', '0.1.1', 'litellm', LITELLM_RANGE)
        self.assertEqual(result['outcome'], acs.BUNDLED)
        self.assertEqual(acs.combine([result['outcome']]), acs.CARRIES_CODE)

    def test_a_published_vulnerable_version_writes_nothing_new(self):
        ctx = _ctx(LITELLM_VERSIONS + ['1.40.5'], {('pypi', 'litellm-enterprise', '0.1.1'): ENTERPRISE_PATHS,
                                                   ('pypi', 'litellm', '1.40.5'): LITELLM_PATHS})
        result = acs.check_pair(ctx, 'pypi', 'litellm-enterprise', '0.1.1', 'litellm', LITELLM_RANGE)
        self.assertEqual(result['advisory_version'], '1.40.5')
        self.assertNotIn('advisory_version_basis', result)
        self.assertNotIn('vulnerable_versions_published', result)

    def test_check_finding_reads_the_first_patched_version_from_the_advisory(self):
        ctx = _ctx(LITELLM_VERSIONS + ['1.40.13'], {('pypi', 'litellm-enterprise', '0.1.1'): ENTERPRISE_PATHS,
                                                    ('pypi', 'litellm', '1.40.13'): LITELLM_PATHS})
        finding = SimpleNamespace(id=None, test_id=None, component_name='litellm-enterprise',
                                  component_version='0.1.1')
        verdict = SimpleNamespace(advisory_packages=[
            {'ecosystem': 'pip', 'canonical_ecosystem': 'pypi', 'name': 'litellm',
             'vulnerable_version_range': LITELLM_RANGE[0], 'first_patched_version': '1.40.13'}])
        with mock.patch('services.no_fix_auto_ra_service.resolve_ecosystem_and_package',
                        return_value=('pypi', 'litellm-enterprise', None)):
            result, evidence = acs.check_finding(ctx, finding, verdict)
        self.assertEqual(result, acs.ABSENT)
        self.assertEqual((evidence[0]['advisory_version'], evidence[0]['advisory_version_basis']),
                         ('1.40.13', 'nearest_published'))


if __name__ == '__main__':
    unittest.main()
