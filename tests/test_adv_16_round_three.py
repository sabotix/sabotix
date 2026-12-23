"""ADV-16 round three — the four review items, and the organizer's answers to round two's open questions.

Plan: internal plan ADV-16, "Üçüncü tur". Nothing here uses the network: `http_get`,
`http_exists` and the version lists are mocked or preset.

1. A K3 conflict is not lost in `aggregate`: a warm and a cold context give the same `unavailable` + `conflict`.
2. An empty Maven list is "no code" only when the jar was read for resources (RESOURCES_CHECKED_NOTE) or the feed said
   `"resources": false`; a feed's empty list is no longer exempt from being read once more; without a route an old
   classless row is `unavailable`, not `no_code`.
3. The stand-in version fields reach the AI evidence only for a pair that was compared.
4. The `resources` explanation names native libraries.
"""
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services import advisory_content_service as acs
from services import advisory_evidence_service as aes
from tests.test_adv_16_round_two import _DbCase, _Scan, _jar, _package

TOMCAT = ('maven', 'org.apache.tomcat:tomcat', '10.1.53')
EMBED = ('maven', 'org.apache.tomcat.embed:tomcat-embed-core', '10.1.53')
WEBJAR = ('maven', 'org.webjars:swagger-ui', '5.0.0')
STARTER = ('maven', 'org.springframework.boot:spring-boot-starter-web', '3.3.0')
DISTRIBUTION = 'jar 404; pom packaging=pom; pom=distribution; archive=zip'
NO_DOWNLOAD = AssertionError('nothing is downloaded')


# ---------------------------------------------------------------------------
# Item 1: a K3 conflict is not lost in `aggregate`
# ---------------------------------------------------------------------------

class AggregateConflictTestCase(_DbCase):

    def setUp(self):
        super().setUp()
        self._index(EMBED[1], EMBED[2], paths={'org/apache/catalina/core/A.class'})
        self._index(TOMCAT[1], TOMCAT[2], status='aggregate', error=DISTRIBUTION)

    def _pair(self, *, warm, scan=None):
        ctx = acs.ContentContext(session=self.db.session, catalog=None, allow_public=False)
        ctx.versions_cache[('maven', TOMCAT[1])] = ['10.1.53']
        if warm:
            # The run already read the aggregate row (another finding's pair): its status and POM kind are cached.
            self.assertIsNone(acs.artifact_paths(ctx, *TOMCAT))
            self.assertEqual((ctx.statuses[TOMCAT], ctx.pom_kinds[TOMCAT]), (acs.AGGREGATE, 'distribution'))
        with mock.patch.object(acs, 'http_get', side_effect=NO_DOWNLOAD):
            return acs.check_pair(ctx, 'maven', EMBED[1], EMBED[2], TOMCAT[1], ['= 10.1.53'], scan=scan)

    def test_without_an_upload_the_distribution_pom_is_aggregate_either_way(self):
        for warm in (False, True):
            with self.subTest(warm=warm):
                self.assertEqual(self._pair(warm=warm)['outcome'], acs.AGGREGATE)

    def test_an_upload_that_lists_classes_for_the_coordinate_is_a_conflict_warm_or_cold(self):
        scan = _Scan({TOMCAT: {'org/apache/catalina/tribes/A.class'}})
        cold, warm = self._pair(warm=False, scan=scan), self._pair(warm=True, scan=scan)
        self.assertEqual(warm, cold, 'a warm and a cold context give the same evidence')
        self.assertEqual((warm['outcome'], warm['missing'], warm['reason'], warm['conflict']),
                         (acs.UNAVAILABLE, 'advisory', 'conflict', 'scan_vs_public'))
        self.assertNotIn('packaging', warm)
        self.assertNotIn('pom_kind', warm)
        # Beside tribes' disjoint it no longer closes the finding: the conflict leaves it to a person.
        self.assertEqual(acs.combine([acs.DISJOINT, warm['outcome']]), acs.UNDECIDED)

    def test_a_resources_row_on_the_finding_side_gives_the_conflict_alone_warm_or_cold(self):
        self._index(WEBJAR[1], WEBJAR[2], status='resources', error='no .class entries; web resources')
        scan = _Scan({WEBJAR: {'org/x/Y.class'}})
        results = []
        for warm in (False, True):
            ctx = acs.ContentContext(session=self.db.session, catalog=None, allow_public=False)
            if warm:
                acs.artifact_paths(ctx, *WEBJAR)
                self.assertEqual(ctx.statuses[WEBJAR], acs.RESOURCES)
            results.append(acs.check_pair(ctx, 'maven', WEBJAR[1], WEBJAR[2], 'org.example:ui', ['< 2.0'],
                                          scan=scan))
        self.assertEqual(results[0], results[1])
        self.assertEqual((results[1]['outcome'], results[1]['reason']), (acs.UNAVAILABLE, 'conflict'))
        self.assertNotIn('finding_holds', results[1])


# ---------------------------------------------------------------------------
# Item 2: an empty Maven list is "no code" only when someone checked the jar for resources
# ---------------------------------------------------------------------------

class EmptyMavenListTestCase(_DbCase):

    def _load(self, records):
        from services.content_index_package_service import ingest_content_index
        return ingest_content_index(self.db.session, _package(records))

    def _starter(self, **fields):
        return {'package': STARTER[1], 'version': STARTER[2], 'paths': [], **fields}

    def _pair(self, *, allow_public=False, http_get=None):
        ctx = acs.ContentContext(session=self.db.session, catalog=None, allow_public=allow_public)
        with mock.patch.object(acs, 'http_get', http_get or mock.Mock(side_effect=NO_DOWNLOAD)), \
                mock.patch.object(acs, 'http_exists', return_value=False):
            return acs.check_pair(ctx, 'maven', STARTER[1], STARTER[2], 'org.springframework:spring-web',
                                  ['< 6.1.14'])

    def test_a_feed_line_with_resources_false_is_no_code(self):
        stats = self._load([self._starter(resources=False)])
        self.assertEqual(stats['paths_added'], 1)
        row = self._row(STARTER[1])
        self.assertEqual((row.status, row.error, row.entry_count, row.source),
                         ('ok', acs.FEED_NO_RESOURCES_NOTE, 0, 'feed:2026-10-02'))
        result = self._pair()
        self.assertEqual((result['outcome'], result['finding_source']), (acs.NO_CODE, 'feed:2026-10-02'))

    def test_a_feed_line_with_resources_true_is_a_resources_row(self):
        self._load([self._starter(resources=True)])
        row = self._row(STARTER[1])
        self.assertEqual((row.status, row.error, row.paths_gz, row.entry_count),
                         (acs.RESOURCES, acs.FEED_RESOURCES_NOTE, None, None))
        result = self._pair()
        self.assertEqual((result['outcome'], result['missing'], result['finding_holds']),
                         (acs.UNAVAILABLE, 'finding', acs.RESOURCES))

    def test_a_feed_line_without_the_field_is_not_no_code(self):
        self._load([self._starter()])
        row = self._row(STARTER[1])
        self.assertEqual((row.status, row.error, row.entry_count), ('ok', None, 0))
        result = self._pair()
        self.assertEqual((result['outcome'], result['missing'], result['finding_holds'], result['finding_entries']),
                         (acs.UNAVAILABLE, 'finding', acs.NO_CLASS_UNCHECKED, 0))
        self.assertEqual(acs.combine([acs.DISJOINT, result['outcome']]), acs.UNDECIDED)

    def test_with_a_route_the_feed_row_is_read_once_more(self):
        self._load([self._starter()])
        calls = []

        def get(url, *, target=None, max_bytes, accept=None):
            calls.append(url)
            return 'ok', _jar(['META-INF/MANIFEST.MF', 'META-INF/maven/x/pom.xml'])
        self.assertEqual(self._pair(allow_public=True, http_get=get)['outcome'], acs.NO_CODE)
        self.assertEqual(len(calls), 1)
        row = self._row(STARTER[1])
        self.assertEqual((row.status, row.error, row.source), ('ok', acs.RESOURCES_CHECKED_NOTE, 'public'))
        self.assertEqual(self._pair(allow_public=True, http_get=get)['outcome'], acs.NO_CODE)
        self.assertEqual(len(calls), 1, 'read once more only once')

    def test_without_a_route_an_old_classless_row_is_unavailable(self):
        # Organizer, round two's open question: absence of evidence is not "no code".
        self._index(STARTER[1], STARTER[2], paths=set())
        result = self._pair()
        self.assertEqual((result['outcome'], result['finding_holds']), (acs.UNAVAILABLE, acs.NO_CLASS_UNCHECKED))
        self.db.session.expire_all()
        self.assertIsNone(self._row(STARTER[1]).error, 'nothing is written without a route')

    def test_a_row_the_application_read_is_no_code(self):
        self._index(STARTER[1], STARTER[2], paths=set(), error=acs.RESOURCES_CHECKED_NOTE)
        self.assertEqual(self._pair()['outcome'], acs.NO_CODE)

    def test_a_resources_field_that_is_not_a_boolean_rejects_the_line(self):
        stats = self._load([self._starter(resources='no')])
        self.assertEqual((stats['rejected'], stats['paths_added']), (1, 0))
        self.assertIn('resources is not a boolean', stats['rejections'][0])

    def test_the_field_is_ignored_next_to_classes_and_outside_maven(self):
        self._load([{'package': 'org.example:lib', 'version': '1.0', 'paths': ['a/B.class'], 'resources': True}])
        row = self._row('org.example:lib')
        self.assertEqual((row.status, row.error, acs.unpack_paths(row.paths_gz)), ('ok', None, {'a/B.class'}))

    def test_an_unchecked_empty_row_takes_the_field_and_a_checked_one_keeps_its_answer(self):
        self._index(STARTER[1], STARTER[2], paths=set(), source='feed:old')
        stats = self._load([self._starter()])
        self.assertEqual((stats['paths_unchanged'], stats['paths_replaced']), (1, 0), 'nothing new to say')
        stats = self._load([self._starter(resources=False)])
        self.assertEqual(stats['paths_replaced'], 1)
        self.db.session.expire_all()
        self.assertEqual((self._row(STARTER[1]).error, self._row(STARTER[1]).source),
                         (acs.FEED_NO_RESOURCES_NOTE, 'feed:2026-10-02'))
        # Read by the application itself: a feed line does not overwrite that reading.
        self._index('org.example:checked', '1.0', paths=set(), error=acs.RESOURCES_CHECKED_NOTE)
        stats = self._load([{'package': 'org.example:checked', 'version': '1.0', 'paths': [], 'resources': True}])
        self.assertEqual((stats['paths_unchanged'], stats['paths_replaced']), (1, 0))
        self.db.session.expire_all()
        self.assertEqual(self._row('org.example:checked').status, 'ok')

    def test_the_conflict_check_does_not_cache_a_row_that_is_read_once_more(self):
        self._index(STARTER[1], STARTER[2], paths=set())
        ctx = acs.ContentContext(session=self.db.session, catalog=None, allow_public=True)
        self.assertEqual(acs._stored_paths(ctx, STARTER), (set(), 'public'))
        self.assertNotIn(STARTER, ctx.paths_cache)
        get = mock.Mock(return_value=('ok', _jar(['META-INF/MANIFEST.MF'])))
        with mock.patch.object(acs, 'http_get', get):
            self.assertEqual(acs.artifact_paths(ctx, *STARTER), set())
        self.assertEqual(get.call_count, 1)
        self.assertIn(STARTER, ctx.no_code_known)

    def test_the_conflict_check_remembers_a_checked_row(self):
        self._index(STARTER[1], STARTER[2], paths=set(), error=acs.RESOURCES_CHECKED_NOTE)
        ctx = acs.ContentContext(session=self.db.session, catalog=None, allow_public=False)
        acs._stored_paths(ctx, STARTER)
        self.assertIn(STARTER, ctx.no_code_known)


class EmptyListPredicateTestCase(unittest.TestCase):

    def test_only_the_two_notes_count(self):
        self.assertTrue(acs.empty_list_is_no_code(acs.RESOURCES_CHECKED_NOTE))
        self.assertTrue(acs.empty_list_is_no_code(acs.FEED_NO_RESOURCES_NOTE))
        for error in (None, '', acs.FEED_RESOURCES_NOTE, 'no .class entries'):
            with self.subTest(error=error):
                self.assertFalse(acs.empty_list_is_no_code(error))

    def test_a_hand_made_context_without_the_flag_gives_no_answer(self):
        ctx = acs.ContentContext(session=None, catalog=None, allow_public=True)
        ctx.paths_cache[STARTER], ctx.statuses[STARTER], ctx.sources[STARTER] = set(), 'ok', 'public'
        result = acs.check_pair(ctx, 'maven', STARTER[1], STARTER[2], 'org.springframework:spring-web', ['< 6.1.14'])
        self.assertEqual((result['outcome'], result['finding_holds']), (acs.UNAVAILABLE, acs.NO_CLASS_UNCHECKED))

    def test_pypi_is_unchanged(self):
        key = ('pypi', 'some-meta-package', '1.0')
        ctx = acs.ContentContext(session=None, catalog=None, allow_public=True)
        ctx.paths_cache[key], ctx.sources[key] = set(), 'public'
        self.assertEqual(acs.check_pair(ctx, 'pypi', key[1], key[2], 'other', ['< 2.0'])['outcome'], acs.NO_CODE)


# ---------------------------------------------------------------------------
# Items 3 and 4: the AI evidence
# ---------------------------------------------------------------------------

class AiEvidenceTestCase(unittest.TestCase):

    def _stored(self, result, evidence):
        from tests.test_adv_16_evidence_view import _stored
        return _stored(result, evidence)

    def test_the_stand_in_fields_go_only_with_a_compared_pair(self):
        unread = {'advisory_package': 'litellm', 'advisory_version': '1.44.0', 'outcome': 'unavailable',
                  'missing': 'advisory', 'advisory_version_basis': 'nearest_published',
                  'vulnerable_versions_published': 0}
        package = aes.content_check_evidence(self._stored('undecided', [unread]))['packages'][0]
        self.assertNotIn('advisory_version_basis', package)
        self.assertNotIn('vulnerable_versions_published', package)
        self.assertEqual((package['advisory_version'], package['outcome']), ('1.44.0', 'unavailable'))
        for compared in (dict(unread, outcome='disjoint'), dict(unread, outcome='something_new', advisory_entries=4)):
            with self.subTest(outcome=compared['outcome']):
                package = aes.content_check_evidence(self._stored('absent', [compared]))['packages'][0]
                self.assertEqual((package['advisory_version_basis'], package['vulnerable_versions_published']),
                                 ('nearest_published', 0))

    def test_the_resources_meaning_names_native_libraries(self):
        meaning = aes.CONTENT_HOLDS_MEANINGS['resources']
        for suffix in ('.so', '.dll', '.dylib', '.jnilib'):
            self.assertIn(suffix, meaning)
        self.assertIn('native libraries', meaning)

    def test_an_unchecked_empty_list_is_explained(self):
        item = {'advisory_package': 'org.springframework:spring-web', 'outcome': 'unavailable', 'missing': 'finding',
                'finding_entries': 0, 'finding_holds': acs.NO_CLASS_UNCHECKED}
        content = aes.content_check_evidence(self._stored('undecided', [item]))
        self.assertIn(acs.NO_CLASS_UNCHECKED, content['meanings'])
        self.assertIn('not proof that it holds no code', content['meanings'][acs.NO_CLASS_UNCHECKED])


if __name__ == '__main__':
    unittest.main()
