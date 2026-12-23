"""CPE-02 part 6 — fix boundaries: ranges, predecessors, the pair comparison, independence, the positive control, D2.

Plan: internal plan CPE-02, §3 step 3a and the Parça 6 table. Pure functions.

`tests/fixtures/cpe_02/elasticsearch-rest-client.json` holds the entry tables of the published rest-client releases
(recorded with `cpe_artifact_service.digest_maven`, no artifact bytes). The backtest's near-miss pairs are built here
from what the planning backtest recorded about each (internal plan CPE-02, Parça 0 and
Riskler): which entries differed and whether the POM had a parent. Their real entry tables were not available
offline; each case keeps exactly the property that made it a near miss.
"""
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from services import cpe_fix_boundary as fb  # noqa: E402

FIXTURE = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'fixtures', 'cpe_02', 'elasticsearch-rest-client.json')
ES = {'vendor': 'elastic', 'product': 'elasticsearch'}


def _rest_client():
    with open(FIXTURE) as fh:
        return json.load(fh)


def _entries(*bounds):
    return [{**ES, 'versionStartIncluding': start, 'versionEndExcluding': end} for start, end in bounds]


def release(version, *, classes=None, other=None, manifest=None, deps=None, observable=True, reason=None):
    """A stored release view: classes {path: crc}, non-code entries {path: versioned digest}."""
    entries = [{'p': p, 'k': 'code', 'h': f'crc:{crc}', 's': 100, 'm': 0o644}
               for p, crc in (classes if classes is not None else {f'a/C{i}.class': f'{i:08x}' for i in range(4)}).items()]
    entries += [{'p': p, 'k': 'other', 'h': 'crc:0', 's': 10, 'm': 0o644, 'v': v} for p, v in (other or {}).items()]
    entries.append({'p': 'META-INF/MANIFEST.MF', 'k': 'manifest', 'h': 'crc:1', 's': 10, 'm': 0o644, 'v': 'x'})
    return {'version': version, 'status': 'ok', 'entries': entries,
            'manifest': manifest if manifest is not None else {'Implementation-Version': version},
            'deps': {'pom': list(deps if deps is not None else ['g:a:1.0:compile:::']), 'module': None},
            'deps_observable': observable, 'deps_reason': reason}


class RestClientTestCase(unittest.TestCase):
    """236207: CVE-2026-94398's three fix versions, 8.19.22, 9.4.7 and 9.5.4, against their predecessors."""

    def setUp(self):
        self.fixture = _rest_client()
        self.releases = self.fixture['releases']

    def _items(self, entries):
        items = fb.boundaries('maven', fb.ranges_of(entries), self.fixture['versions'])
        for item in items:
            item.update(fb.compare_pair(self.releases.get(item['predecessor']), self.releases.get(item['boundary'])))
        return items

    def test_the_three_boundaries_are_invariant_and_d2_holds(self):
        items = self._items(_entries(('8.12.0', '8.19.22'), ('9.0.0', '9.4.7'), ('9.5.0', '9.5.4')))
        self.assertEqual([(i['predecessor'], i['boundary'], i['state']) for i in items],
                         [('8.19.21', '8.19.22', 'invariant'), ('9.4.6', '9.4.7', 'invariant'),
                          ('9.5.3', '9.5.4', 'invariant')])
        for item in items:
            self.assertEqual((item['code_identical'], item['resources_identical'], item['deps_identical']),
                             (True, True, True))
        outcome = fb.d2_outcome('maven', items, '8.18.8')
        self.assertEqual((outcome['holds'], outcome['independent'], outcome['conflict']), (True, 3, False))

    def test_cve_2026_82294s_boundaries_differ_only_by_volatile_manifest_attributes(self):
        """8.19.20 -> 8.19.21 and the others: `Change`, the build dates and `Gradle-Version` (9.6.1 -> 9.7.1)."""
        items = self._items(_entries(('8.12.0', '8.19.21'), ('9.0.0', '9.4.6'), ('9.5.0', '9.5.3')))
        self.assertEqual([i['state'] for i in items], ['invariant'] * 3)
        manifest = self.releases['8.19.20']['manifest'], self.releases['8.19.21']['manifest']
        self.assertNotEqual(manifest[0]['Gradle-Version'], manifest[1]['Gradle-Version'])
        self.assertIn('Gradle-Version', fb.VOLATILE_MANIFEST_KEYS)

    def test_a_change_between_modules_is_changed_and_neutral(self):
        result = fb.compare_pair(self.releases['9.4.7'], self.releases['9.5.3'])
        self.assertEqual(result['state'], 'changed')
        self.assertGreater(result['code_changed'], 0)

    def test_7_13_3_to_7_13_4_is_invariant_too(self):
        """GHSA-q394-h7f5-7f44 names this package with 7.13.4 as the fix; the client did not change there."""
        self.assertEqual(fb.compare_pair(self.releases['7.13.3'], self.releases['7.13.4'])['state'], 'invariant')


class NearMissTestCase(unittest.TestCase):
    """The backtest's pairs that were invariant by classes (or by classes and resources) and must not be: each is
    `unobservable` or `changed`, never `invariant`."""

    def _state(self, before, after):
        result = fb.compare_pair(before, after)
        self.assertIn(result['state'], ('unobservable', 'changed'))
        return result

    def test_cas_server_core_web_6_4_1_to_6_4_2(self):
        """4 classes the same; `git.properties` and `META-INF/spring.components` differ beyond the version."""
        result = self._state(release('6.4.1', other={'git.properties': 'g1', 'META-INF/spring.components': 's1'}),
                             release('6.4.2', other={'git.properties': 'g2', 'META-INF/spring.components': 's2'}))
        self.assertEqual(result['reason'], 'resources_changed')

    def test_spring_security_config_5_8_6_to_5_8_7(self):
        """582 classes the same; the fix is in the XSD files."""
        result = self._state(release('5.8.6', other={'spring-security-2.0.xsd': 'x1', 'catalog.xml': 'c'}),
                             release('5.8.7', other={'spring-security-2.0.xsd': 'x2', 'catalog.xml': 'c'}))
        self.assertEqual(result['reason'], 'resources_changed')

    def test_keycloak_quarkus_server_26_0_7_to_26_0_8(self):
        """141 classes the same; INDEX.LIST and the Quarkus extension files differ; the POM has a parent."""
        result = self._state(
            release('26.0.7', other={'META-INF/quarkus-extension.yaml': 'q1'}, observable=False, reason='parent'),
            release('26.0.8', other={'META-INF/quarkus-extension.yaml': 'q2'}, observable=False, reason='parent'))
        self.assertEqual(result['reason'], 'deps_parent')

    def test_parent_poms_alone(self):
        """keycloak-ldap-federation 26.1.2 -> 26.1.3, hapi-fhir org.hl7.fhir.validation 6.9.8 -> 6.9.9,
        org.hl7.fhir.dstu2016may 6.3.22 -> 6.3.23 and apache-tomee 8.0.3 -> 8.0.4: classes and resources the same,
        and only the parent POM rule keeps the dependencies from being read as the same."""
        for name, (a, b) in {'keycloak-ldap-federation': ('26.1.2', '26.1.3'), 'validation': ('6.9.8', '6.9.9'),
                             'dstu2016may': ('6.3.22', '6.3.23'), 'apache-tomee': ('8.0.3', '8.0.4')}.items():
            with self.subTest(name):
                result = self._state(release(a, observable=False, reason='parent'),
                                     release(b, observable=False, reason='parent'))
                self.assertEqual((result['code_identical'], result['reason']), (True, 'deps_parent'))

    def test_a_co_versioned_sibling_dependency_is_a_change(self):
        result = self._state(release('1.0', deps=['org.x:x-core:1.0:compile:::']),
                             release('1.1', deps=['org.x:x-core:1.1:compile:::']))
        self.assertEqual(result['reason'], 'deps_changed')

    def test_a_manifest_attribute_outside_the_volatile_list_is_a_change(self):
        result = self._state(release('1.0', manifest={'Implementation-Version': '1.0', 'Class-Path': 'a.jar'}),
                             release('1.1', manifest={'Implementation-Version': '1.1', 'Class-Path': 'b.jar'}))
        self.assertEqual((result['reason'], result['manifest_changed']), ('manifest_changed', ['Class-Path']))
        same = fb.compare_pair(release('1.0', manifest={'Implementation-Version': '1.0', 'Build-Date': 'Mon',
                                                        'Change': 'aaa', 'Created-By': '17'}),
                               release('1.1', manifest={'Implementation-Version': '1.1', 'Build-Date': 'Tue',
                                                        'Change': 'bbb', 'Created-By': '21'}))
        self.assertEqual(same['state'], 'invariant')

    def test_a_mode_change_and_a_missing_artifact(self):
        before, after = release('1.0', other={'bin/run': 'r'}), release('1.1', other={'bin/run': 'r'})
        after['entries'][-2]['m'] = 0o755
        self.assertEqual(self._state(before, after)['reason'], 'resources_changed')
        self.assertEqual(self._state(release('1.0'), None)['reason'], 'artifact_unread')
        self.assertEqual(self._state(release('1.0'), {'status': 'not_found'})['reason'], 'artifact_not_found')
        self.assertEqual(self._state(release('1.0'), {'status': 'multiple_distributions'})['reason'],
                         'artifact_multiple_distributions')


class BoundariesTestCase(unittest.TestCase):

    PUBLISHED = ['1.0', '1.1', '1.2-rc1', '1.2', '2.0', '2.1']

    def test_only_versionEndExcluding_is_a_fix_version(self):
        items = fb.boundaries('maven', fb.ranges_of([{**ES, 'versionEndExcluding': '1.2'},
                                                     {**ES, 'versionStartIncluding': '2.0',
                                                      'versionEndIncluding': '2.0'}]), self.PUBLISHED)
        by_end = {i['range']['end']: i for i in items}
        self.assertEqual((by_end['1.2']['boundary'], by_end['1.2']['predecessor']), ('1.2', '1.1'),
                         'the predecessor skips the pre-release 1.2-rc1')
        self.assertEqual((by_end['2.0']['boundary'], by_end['2.0']['reason']), (None, 'no_fix_version'))

    def test_an_unfixed_cve_with_an_unchanged_next_release_gives_no_boundary(self):
        """Regression (plan §3): NVD closes an unfixed CVE with versionEndIncluding at the latest release. Pairing it
        with the next release, which no fix touched, would read byte-identical and `invariant`."""
        entries = [{**ES, 'versionStartIncluding': '1.0', 'versionEndIncluding': '1.1'},
                   {**ES, 'versionStartIncluding': '2.0', 'versionEndIncluding': '2.0'}]
        items = fb.boundaries('maven', fb.ranges_of(entries), self.PUBLISHED)
        self.assertEqual([(i['boundary'], i['reason']) for i in items], [(None, 'no_fix_version')] * 2)
        outcome = fb.d2_outcome('maven', [{**i, 'state': fb.UNOBSERVABLE} for i in items], '1.1')
        self.assertEqual((outcome['holds'], outcome['single'], outcome['observable']), (False, False, 0))

    def test_a_cna_fix_version_is_used_only_as_the_next_published_release(self):
        ranges = fb.ranges_of([{**ES, 'versionStartIncluding': '1.0', 'versionEndIncluding': '1.1'}])
        item = fb.boundaries('maven', ranges, self.PUBLISHED, cna_fixes=['1.2'])[0]
        self.assertEqual((item['boundary'], item['basis'], item['predecessor']), ('1.2', 'cna_fix', '1.1'))
        skipped = fb.boundaries('maven', ranges, self.PUBLISHED, cna_fixes=['2.0'])[0]
        self.assertEqual((skipped['boundary'], skipped['reason']), (None, 'no_fix_version'),
                         'a CNA fix that is not the next release after the bound is not used')

    def test_a_cna_fix_version_aligns_with_a_release_qualifier(self):
        """`lessThan` 4.3.18 is the next release `4.3.18.RELEASE` (Maven only; exact strings keep winning)."""
        published = ['4.3.16.RELEASE', '4.3.17.RELEASE', '4.3.18.RELEASE']
        ranges = fb.ranges_of([{**ES, 'versionStartIncluding': '4.3.0', 'versionEndIncluding': '4.3.17'}])
        item = fb.boundaries('maven', ranges, published, cna_fixes=['4.3.18'])[0]
        self.assertEqual((item['boundary'], item['basis'], item['predecessor']),
                         ('4.3.18.RELEASE', 'cna_fix', '4.3.17.RELEASE'))
        self.assertEqual(item['alignment'], {'nvd': '4.3.18', 'published': '4.3.18.RELEASE',
                                             'rule': 'release_qualifier'})
        exact = fb.boundaries('maven', ranges, published, cna_fixes=['4.3.18.RELEASE'])[0]
        self.assertEqual((exact['boundary'], exact['alignment']), ('4.3.18.RELEASE', None))
        pypi = fb.boundaries('pypi', ranges, ['4.3.17', '4.3.18.final'], cna_fixes=['4.3.18'])[0]
        self.assertEqual((pypi['boundary'], pypi['reason']), (None, 'no_fix_version'))
        later = fb.boundaries('maven', ranges, published + ['4.3.19.RELEASE'], cna_fixes=['4.3.19'])[0]
        self.assertEqual((later['boundary'], later['reason']), (None, 'no_fix_version'),
                         'an aligned fix that is not the next release after the bound is not used')

    def test_an_ambiguous_cna_fix_version_gives_no_boundary(self):
        ranges = fb.ranges_of([{**ES, 'versionStartIncluding': '4.3.0', 'versionEndIncluding': '4.3.17'}])
        item = fb.boundaries('maven', ranges, ['4.3.17.RELEASE', '4.3.18.RELEASE', '4.3.18-RELEASE'],
                             cna_fixes=['4.3.18'])[0]
        self.assertEqual((item['boundary'], item['reason']), (None, 'boundary_ambiguous'))
        self.assertEqual(item['alignment']['candidates'], ['4.3.18-RELEASE', '4.3.18.RELEASE'])
        unrelated = fb.boundaries('maven', ranges, ['4.3.17.RELEASE', '4.3.18.RELEASE', '4.4.0.Final', '4.4.0.GA'],
                                  cna_fixes=['4.4.0'])[0]
        self.assertEqual((unrelated['boundary'], unrelated['reason']), (None, 'no_fix_version'),
                         'an ambiguity that is not about the next release is not reported')

    def test_a_boundary_the_package_did_not_publish(self):
        item = fb.boundaries('maven', fb.ranges_of([{'vendor': 'facebook', 'product': 'thrift',
                                                     'versionEndExcluding': '2021.02.22.00'}]),
                             ['0.6.1', '0.9.3'])[0]
        self.assertEqual((item['boundary'], item['reason']), (None, 'boundary_not_published'))

    def test_independence_is_by_range_and_major_minor(self):
        items = [{'boundary': '8.19.22'}, {'boundary': '8.19.30'}, {'boundary': '9.4.7'}]
        self.assertEqual(fb.independent_boundaries(items), 2)


class D2TestCase(unittest.TestCase):

    def _item(self, start, end, state):
        return {'range': {'start': start, 'start_inclusive': True, 'end': end, 'end_kind': 'excluding',
                          'exact': None}, 'boundary': end, 'predecessor': start, 'state': state}

    def test_one_boundary_is_single_with_or_without_a_changed_control(self):
        items = [self._item('1.0', '1.2', fb.INVARIANT)]
        for control in (None, fb.CHANGED, fb.UNAVAILABLE):
            with self.subTest(control=control):
                outcome = fb.d2_outcome('maven', items, '1.1', control=control)
                self.assertEqual((outcome['holds'], outcome['single']), (False, True))

    def test_an_invariant_control_takes_d2_away(self):
        items = [self._item('1.0', '1.2', fb.INVARIANT), self._item('2.0', '2.3', fb.INVARIANT)]
        self.assertTrue(fb.d2_outcome('maven', items, '1.1')['holds'])
        outcome = fb.d2_outcome('maven', items, '1.1', control=fb.INVARIANT)
        self.assertEqual((outcome['holds'], outcome['single']), (False, False))

    def test_a_changed_and_an_invariant_boundary_conflict(self):
        items = [self._item('1.0', '1.2', fb.INVARIANT), self._item('2.0', '2.3', fb.CHANGED)]
        outcome = fb.d2_outcome('maven', items, '1.1')
        self.assertEqual((outcome['holds'], outcome['conflict']), (False, True))

    def test_the_findings_own_range_must_be_observable(self):
        items = [self._item('1.0', '1.2', fb.INVARIANT), self._item('2.0', '2.3', fb.INVARIANT),
                 self._item('3.0', '3.4', fb.UNOBSERVABLE)]
        self.assertFalse(fb.d2_outcome('maven', items, '3.1')['holds'])
        self.assertTrue(fb.d2_outcome('maven', items, '2.1')['holds'])

    def test_every_boundary_changed_only_touches(self):
        items = [self._item('1.0', '1.2', fb.CHANGED)]
        outcome = fb.d2_outcome('maven', items, '1.1')
        self.assertEqual((outcome['holds'], outcome['single'], outcome['touches']), (False, False, True))

    def test_the_control_state(self):
        before, after = release('1.0'), release('1.1')
        self.assertEqual(fb.control_state(before, after)[0], fb.INVARIANT)
        changed = release('1.1', classes={'a/C0.class': 'ffffffff'})
        self.assertEqual(fb.control_state(before, changed)[0], fb.CHANGED)
        self.assertEqual(fb.control_state(before, None)[0], fb.UNAVAILABLE)


class AlignmentTestCase(unittest.TestCase):
    """Plan §3, "Sürüm hizalaması": NVD writes `4.3.18` where Maven publishes `4.3.18.RELEASE`."""

    SPRING = ['4.3.16.RELEASE', '4.3.17.RELEASE', '4.3.18.RELEASE', '5.0.0.M5', '5.0.0.RC1', '5.0.0.RELEASE',
              '5.0.6.RELEASE', '5.0.7.RELEASE']
    SPRING_NVD = [{'vendor': 'vmware', 'product': 'spring_framework', 'versionStartIncluding': '4.3.0',
                   'versionEndExcluding': '4.3.18'},
                  {'vendor': 'vmware', 'product': 'spring_framework', 'versionStartIncluding': '5.0.0',
                   'versionEndExcluding': '5.0.7'}]

    def _one(self, end, published, *, ecosystem='maven', start=None):
        entry = {**ES, 'versionEndExcluding': end, **({'versionStartIncluding': start} if start else {})}
        return fb.boundaries(ecosystem, fb.ranges_of([entry]), published)[0]

    def test_spring_release_is_aligned_and_recorded(self):
        items = fb.boundaries('maven', fb.ranges_of(self.SPRING_NVD), self.SPRING)
        self.assertEqual([(i['predecessor'], i['boundary'], i['basis'], i['reason']) for i in items],
                         [('4.3.17.RELEASE', '4.3.18.RELEASE', 'nvd_end_excluding', None),
                          ('5.0.6.RELEASE', '5.0.7.RELEASE', 'nvd_end_excluding', None)])
        self.assertEqual(items[0]['alignment'],
                         {'nvd': '4.3.18', 'published': '4.3.18.RELEASE', 'rule': 'release_qualifier'})
        self.assertEqual(fb.independent_boundaries(items), 2)
        self.assertTrue(fb.in_range('maven', '4.3.17.RELEASE', items[0]['range']))
        self.assertFalse(fb.in_range('maven', '4.3.18.RELEASE', items[0]['range']))

    def test_hibernate_final_is_aligned(self):
        item = self._one('5.4.24', ['5.4.22.Final', '5.4.23.Final', '5.4.24.Final', '5.4.25.Final'], start='5.4.0')
        self.assertEqual((item['predecessor'], item['boundary']), ('5.4.23.Final', '5.4.24.Final'))
        self.assertEqual(item['alignment']['published'], '5.4.24.Final')
        jboss = self._one('5.1.0', ['5.0.1.GA', '5.1.0.GA'])
        self.assertEqual((jboss['predecessor'], jboss['boundary']), ('5.0.1.GA', '5.1.0.GA'))
        lower = self._one('5.4.24.final', ['5.4.23.Final', '5.4.24.Final'])
        self.assertEqual(lower['boundary'], '5.4.24.Final', "NVD's lower-case qualifier aligns too")

    def test_an_exact_match_is_never_second_guessed(self):
        published = ['4.3.17.RELEASE', '4.3.18', '4.3.18.RELEASE']
        item = self._one('4.3.18', published)
        self.assertEqual((item['boundary'], item['predecessor'], item['alignment']), ('4.3.18', '4.3.17.RELEASE', None))

    def test_an_ambiguous_alignment_is_no_boundary(self):
        for end, published in (('4.3.18.release', ['4.3.17.RELEASE', '4.3.18', '4.3.18.RELEASE']),
                               ('4.3.18', ['4.3.17.RELEASE', '4.3.18.RELEASE', '4.3.18-RELEASE']),
                               ('5.4.24', ['5.4.23.Final', '5.4.24.Final', '5.4.24.GA'])):
            with self.subTest(end=end, published=published):
                item = self._one(end, published)
                self.assertEqual((item['boundary'], item['predecessor'], item['reason']),
                                 (None, None, 'boundary_ambiguous'))
                self.assertEqual(item['alignment']['nvd'], end)
                self.assertEqual(len(item['alignment']['candidates']), 2)
                outcome = fb.d2_outcome('maven', [{**item, 'state': fb.UNOBSERVABLE}], '4.3.17.RELEASE')
                self.assertEqual((outcome['holds'], outcome['single'], outcome['observable']), (False, False, 0))

    def test_a_pre_release_never_aligns(self):
        for end, published in (('5.0.0', ['4.3.18.RELEASE', '5.0.0.M5', '5.0.0.RC1']),
                               ('5.0.0', ['4.3.18.RELEASE', '5.0.0.BUILD-SNAPSHOT', '5.0.0-alpha', '5.0.0.beta']),
                               ('5.0.0.rc1', ['4.3.18.RELEASE', '5.0.0.RC1', '5.0.0.RC1.RELEASE'])):
            with self.subTest(end=end, published=published):
                item = self._one(end, published)
                self.assertEqual((item['boundary'], item['reason'], item['alignment']),
                                 (None, 'boundary_not_published', None))
        item = self._one('5.0.0', ['4.3.18.RELEASE', '5.0.0.RC1', '5.0.0.RELEASE'])
        self.assertEqual((item['boundary'], item['predecessor']), ('5.0.0.RELEASE', '4.3.18.RELEASE'),
                         'the release next to its pre-releases aligns; the pre-releases are no candidates')

    def test_an_unknown_qualifier_stays_unaligned(self):
        for end, published in (('9.4.41', ['9.4.40.v20210413', '9.4.41.v20210516']),   # Jetty
                               ('30.0', ['29.0-jre', '30.0-jre', '30.0-android']),         # Guava
                               ('4.3.18', ['4.3.17.RELEASE', '4.3.18.SP1'])):             # a service pack
            with self.subTest(end=end):
                item = self._one(end, published)
                self.assertEqual((item['boundary'], item['reason'], item['alignment']),
                                 (None, 'boundary_not_published', None))

    def test_only_maven_aligns(self):
        item = self._one('4.3.18', ['4.3.17.RELEASE', '4.3.18.RELEASE'], ecosystem='pypi')
        self.assertEqual((item['boundary'], item['reason']), (None, 'boundary_not_published'))

    def test_alignment_only_adds_boundaries(self):
        """Every boundary the exact-string rule found is found unchanged: no `changed` boundary can disappear and
        turn a conflict into D2."""
        lists = (self.SPRING, ['1.0', '1.1', '1.2-rc1', '1.2', '2.0', '2.1'],
                 ['4.3.17.RELEASE', '4.3.18', '4.3.18.RELEASE', '4.3.18-RELEASE', '5.0.0.RC1', '5.0.0'],
                 ['5.4.23.Final', '5.4.24', '5.4.24.Final', '9.4.41.v20210516', '9.4.41'])
        ends = ('4.3.18', '4.3.18.RELEASE', '5.0.0', '5.0.7', '1.2', '2.1', '5.4.24', '5.4.24.Final', '9.4.41')
        for published in lists:
            for end in ends:
                with self.subTest(published=published, end=end):
                    item = self._one(end, published)
                    if end in published:
                        self.assertEqual((item['boundary'], item['alignment']), (end, None))
                    elif item['boundary'] is not None:
                        self.assertEqual(item['alignment']['published'], item['boundary'])


if __name__ == '__main__':
    unittest.main()
