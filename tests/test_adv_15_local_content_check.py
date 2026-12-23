"""ADV-15 step (a): the content check reads local indexes; the public download is its own switch.

`ADV_CONTENT_CHECK_ENABLED` is the check: it reads the stored index and the configured registry profiles.
`ADV_CONTENT_PUBLIC_DOWNLOAD_ENABLED` lets it download from Maven Central, PyPI and npm (user decision K1 = A,
2026-09-30). Checked here:
- without the download nothing is fetched and nothing is recorded; the finding is undecided and says why;
- a stored index and a registry profile still answer without it;
- with both switches the check runs as before and the evidence names where each index came from;
- migration 177 copies an installation's `true` to the new switch and writes nothing anywhere else (K1b);
- AIR-01: the network note moved to the download switch; the row is on only when both switches are.
"""
import unittest
from unittest import mock

from tests.test_adv_13_content_check import FIXTURE_FETCHERS, _DbCase, acs

PUBLIC = 'ADV_CONTENT_PUBLIC_DOWNLOAD_ENABLED'
CHECK = 'ADV_CONTENT_CHECK_ENABLED'
CATALINA = ('maven', 'org.apache.tomcat:tomcat-catalina', '10.1.16')


def _refuse(*_args, **_kwargs):
    raise AssertionError('downloaded without an allowed route')


class _LocalCase(_DbCase):

    def setUp(self):
        super().setUp()
        # The class shares one schema; each test starts with an empty index, so "stored" means stored by this test.
        from models.native import NativeArtifactContentIndex
        self.db.session.query(NativeArtifactContentIndex).delete()
        self.db.session.commit()

    def tearDown(self):
        from models import SystemSetting
        for key in (CHECK, PUBLIC):
            row = self.db.session.get(SystemSetting, key)
            if row is not None:
                self.db.session.delete(row)
        self.db.session.commit()
        super().tearDown()

    def _local(self, catalog=None):
        return acs.ContentContext(session=self.db.session, catalog=catalog)

    def _stored(self, *key):
        from models.native import NativeArtifactContentIndex
        ecosystem, artifact, version = key
        return (self.db.session.query(NativeArtifactContentIndex)
                .filter_by(ecosystem=ecosystem, artifact=artifact, version=version).first())


class LocalSourcesTestCase(_LocalCase):

    def test_without_the_download_nothing_is_fetched_or_recorded(self):
        ctx = self._local()
        with mock.patch.dict(acs._FETCHERS, {'maven': _refuse}), mock.patch.dict(acs._VERSION_LISTERS,
                                                                                {'maven': _refuse}):
            self.assertIsNone(acs.artifact_paths(ctx, *CATALINA))
            self.assertIsNone(acs.available_versions(ctx, 'maven', 'org.apache.tomcat:tomcat-catalina'))
        self.assertIsNone(self._stored(*CATALINA), 'a failure row would keep a later index away for 7 days')
        self.assertIn(CATALINA, ctx.unindexed)

    def test_a_stored_index_answers_without_the_download(self):
        first = acs.artifact_paths(acs.ContentContext(session=self.db.session, allow_public=True), *CATALINA)
        ctx = self._local()
        with mock.patch.dict(acs._FETCHERS, {'maven': _refuse}):
            self.assertEqual(acs.artifact_paths(ctx, *CATALINA), first)
        self.assertEqual(ctx.sources[CATALINA], 'public')
        self.assertNotIn(CATALINA, ctx.unindexed)

    def test_a_registry_profile_is_asked_without_the_download(self):
        target = mock.Mock(config_error=None)
        target.name = 'nexus'
        catalog = mock.Mock(resolve=mock.Mock(return_value=[target]))
        ctx = self._local(catalog)
        self.assertTrue(ctx.may_fetch('maven', CATALINA[1]))
        fetch = mock.Mock(side_effect=lambda c, a, v: FIXTURE_FETCHERS['maven'](c, a, v)[:2] + ('nexus', None))
        with mock.patch.dict(acs._FETCHERS, {'maven': fetch}):
            self.assertTrue(acs.artifact_paths(ctx, *CATALINA))
        fetch.assert_called_once()
        self.assertEqual(self._stored(*CATALINA).source, 'nexus')

    def test_the_finding_is_undecided_and_the_evidence_says_why(self):
        finding = self._finding('org.apache.tomcat.embed', 'tomcat-embed-core', '10.1.16')
        self._verdict(finding, [('org.apache.tomcat:tomcat-catalina', '< 10.1.34')])
        with mock.patch.dict(acs._FETCHERS, {'maven': _refuse}), mock.patch.dict(acs._VERSION_LISTERS,
                                                                                {'maven': _refuse}):
            acs.record_content_results(self.db.session, [finding.id], ctx=self._local())
        from models.native import NativeFindingAdvisoryVerdict
        row = self.db.session.get(NativeFindingAdvisoryVerdict, finding.id)
        self.assertEqual(row.content_result, acs.UNDECIDED)
        evidence = row.content_evidence[0]
        self.assertEqual((evidence['outcome'], evidence['missing'], evidence['reason']),
                         (acs.UNAVAILABLE, 'finding', 'no_index'))

    def test_the_advisory_side_without_a_version_list_says_why(self):
        # The finding's artifact is known; the advisory package's version list is not.
        acs.artifact_paths(acs.ContentContext(session=self.db.session, allow_public=True),
                           'maven', 'org.apache.tomcat.embed:tomcat-embed-core', '10.1.16')
        with mock.patch.dict(acs._VERSION_LISTERS, {'maven': _refuse}):
            evidence = acs.check_pair(self._local(), 'maven', 'org.apache.tomcat.embed:tomcat-embed-core', '10.1.16',
                                      'org.apache.tomcat:tomcat-catalina', ['< 10.1.34'])
        self.assertEqual((evidence['outcome'], evidence['missing'], evidence['reason']),
                         (acs.UNAVAILABLE, 'advisory', 'no_index'))
        self.assertEqual(evidence['finding_source'], 'public')


class BothSwitchesTestCase(_LocalCase):

    def test_build_reads_the_download_switch(self):
        settings = self.app.config['SETTINGS_SERVICE']
        self.assertFalse(acs.ContentContext.build(self.db.session, settings).allow_public)
        settings.set(PUBLIC, 'true')
        self.assertTrue(acs.ContentContext.build(self.db.session, settings).allow_public)

    def test_with_both_switches_the_check_runs_as_before_and_names_its_sources(self):
        settings = self.app.config['SETTINGS_SERVICE']
        settings.set(CHECK, 'true')
        settings.set(PUBLIC, 'true')
        finding = self._finding('org.apache.tomcat.embed', 'tomcat-embed-core', '10.1.16')
        self._verdict(finding, [('org.apache.tomcat:tomcat-catalina', '< 10.1.34')])
        ctx = acs.ContentContext.build(self.db.session, settings)
        ctx.catalog = None                    # no registry profiles in this test: the public route
        acs.record_content_results(self.db.session, [finding.id], ctx=ctx)
        from models.native import NativeFindingAdvisoryVerdict
        row = self.db.session.get(NativeFindingAdvisoryVerdict, finding.id)
        self.assertEqual(row.content_result, acs.CARRIES_CODE)
        evidence = row.content_evidence[0]
        self.assertEqual((evidence['outcome'], evidence['shared']), (acs.BUNDLED, 676))
        self.assertEqual((evidence['finding_source'], evidence['advisory_source']), ('public', 'public'))
        self.assertNotIn('reason', evidence)


class Migration177TestCase(_LocalCase):

    def _run(self):
        from services.migration_service import _migrate_177_split_adv_content_public_download
        _migrate_177_split_adv_content_public_download(self.app)
        self.db.session.expire_all()

    def _value(self, key):
        from models import SystemSetting
        row = self.db.session.get(SystemSetting, key)
        return None if row is None else row.value

    def test_an_installation_with_the_check_on_keeps_downloading(self):
        self.app.config['SETTINGS_SERVICE'].set(CHECK, 'true')
        self._run()
        self.assertEqual(self._value(PUBLIC), 'true')
        self.assertTrue(acs.public_download_enabled(self.app.config['SETTINGS_SERVICE']))
        self._run()                                               # safe to run again
        self.assertEqual(self._value(PUBLIC), 'true')

    def test_with_the_check_off_nothing_is_written(self):
        self.app.config['SETTINGS_SERVICE'].set(CHECK, 'false')
        self._run()
        self.assertIsNone(self._value(PUBLIC))
        self.assertFalse(acs.public_download_enabled(self.app.config['SETTINGS_SERVICE']))

    def test_an_existing_download_row_is_left_alone(self):
        settings = self.app.config['SETTINGS_SERVICE']
        settings.set(CHECK, 'true')
        settings.set(PUBLIC, 'false')
        self._run()
        self.assertEqual(self._value(PUBLIC), 'false')

    def test_the_new_switch_defaults_off(self):
        from services.setting_registry import default_of
        self.assertIs(default_of(PUBLIC), False)
        self.assertIs(default_of(CHECK), False)


class ConnectedFeaturesTestCase(_LocalCase):

    def test_the_network_note_is_on_the_download_switch_only(self):
        from services.outbound_registry import BY_KEY, network_notes
        self.assertEqual(BY_KEY['package_content'].enables, (PUBLIC,))
        notes = network_notes(self.app.config['SETTINGS_SERVICE'])
        self.assertIn('package_content', [n['path'] for n in notes.get(PUBLIC, [])])
        self.assertNotIn(CHECK, notes)

    def test_the_row_is_on_only_when_both_switches_are(self):
        from services.outbound_registry import evaluate
        settings = self.app.config['SETTINGS_SERVICE']
        state = lambda: {r['key']: r['state'] for r in evaluate(settings)}['package_content']
        settings.set(CHECK, 'true')
        self.assertEqual(state(), 'off')
        settings.set(PUBLIC, 'true')
        self.assertEqual(state(), 'on')
        settings.set(CHECK, 'false')
        self.assertEqual(state(), 'off')


if __name__ == '__main__':
    unittest.main()
