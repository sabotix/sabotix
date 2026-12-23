"""INT-09 part 2: every outbound path says how the intel feed relates to it, and the pages show it.

User decision 2026-10-09: an installation with the intel feed on gets every third-party data set from the feed and
contacts no other data source. `outbound_registry.OutboundPath.feed` is the register of that:

- COVERED: a feed section brings the data; the path is OFF while the feed is on (one function, `feed_mode_state`).
- PLANNED: a section is still to come, named with its task; the path is unchanged.
- OUTSIDE: not the feed's to carry, with a reason. ITSELF: the feed's own path.
- None: the installation's own services, the AI providers and the test buttons.

The drift checks: every path of the threat intel, package and scanner groups (and the registry profiles) carries a
coverage; the set of PLANNED paths below only shrinks; a covered path's sections are sections the feed format has;
with the feed on and every switch on, only the feed itself, the outside paths and the planned ones stay ON; with the
feed off nothing changes.
"""
import os
import unittest
from pathlib import Path

from tests import pg_support

os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

ROOT = Path(__file__).resolve().parent.parent

#: Path -> the tasks that will make it COVERED. A part that covers a path removes its entry here (and nothing is added
#: without the plan saying so), so this set only shrinks.
EXPECTED_PLANNED = {
    'package_content': ('content-index', 'release-digest'),         # ADV-15-F1, CPE-02-F3
    # CVP-11 (owner decision 2026-10-22, options C + D): NVD's CVE content through the API; the plan names option A
    # (the feed's nvd-cve section carrying the content) as the path that covers it.
    'nvd_cve_content': ('nvd-cve',),
}
#: Planned paths whose direct request is already closed in feed mode (INT-09 part 4: no public package download while
#: the feed is on, even before its sections exist; CVP-11: the NVD content sync steps aside like the CPE check's
#: sync). Every other planned path still runs.
EXPECTED_PLANNED_CLOSED = {'package_content', 'nvd_cve_content'}
EXPECTED_COVERED = {'epss': ('epss',), 'kev': ('kev',), 'osv_advisories': ('osv', 'ghsa'),
                    'nvd_cve_api': ('nvd-cve',),
                    'no_fix_registries': ('package-versions',),     # INT-09 part 3
                    'osv_scanner_db': ('osv-scanner',),             # INT-09 part 6
                    'nvd': ('nvd-datafeed', 'retirejs', 'dc-suppressions')}     # INT-09 part 9
#: Outside the feed: `semgrep_rules` (Semgrep Rules License), `trivy_db` (the Trivy database licence question,
#: INT-07-F2), `container_images` (the customer's images), `zap_addons` (DAST-20-B: ZAP's own add-on marketplace and the
#: customer's own DAST targets; row 34 of the INT-09 plan's table), `grype_db` (MS-GRYPE-01: the feed does not carry
#: Grype's database yet; row 35), `runner_data_cache` (RUNNER-01 part 2.4: a Compose runner's own refresh of the same
#: three databases; it sends nothing while the feed is on, and the data comes from the scanner data updater then).
EXPECTED_OUTSIDE = {'semgrep_rules', 'trivy_db', 'container_images', 'source_clone', 'registry_profiles', 'zap_addons',
                    'grype_db', 'runner_data_cache'}


class CoverageRegisterTest(unittest.TestCase):
    """Reads the register only; no database."""

    def _asked(self):
        from services.outbound_registry import FEED_QUESTION_GROUPS, PATHS
        return [p for p in PATHS if p.group in FEED_QUESTION_GROUPS or p.key == 'registry_profiles']

    def test_every_data_path_says_how_the_feed_relates_to_it(self):
        from services.outbound_registry import COVERED, ITSELF, OUTSIDE, PLANNED
        asked = self._asked()
        self.assertTrue(asked)
        for path in asked:
            with self.subTest(path=path.key):
                self.assertIsNotNone(path.feed, f'{path.key}: say COVERED, PLANNED or OUTSIDE (with the reason)')
                self.assertIn(path.feed.kind, (COVERED, PLANNED, OUTSIDE, ITSELF))
                if path.feed.kind in (OUTSIDE, ITSELF):
                    self.assertTrue(str(path.feed.reason).strip())
                if path.feed.kind == PLANNED:
                    self.assertTrue(path.feed.follow_up and all(str(task).strip() for task in path.feed.follow_up))

    def test_the_installations_own_services_and_the_ai_providers_carry_no_coverage(self):
        from services.outbound_registry import COVERED, PATHS, PLANNED
        asked = {p.key for p in self._asked()}
        for path in PATHS:
            if path.key in asked:
                continue
            with self.subTest(path=path.key):
                self.assertIn(path.group, ('ai', 'configured', 'on_demand'))
                self.assertTrue(path.feed is None or path.feed.kind not in (COVERED, PLANNED),
                                'a customer system or an AI provider is not a feed section')

    def test_the_planned_set_only_shrinks(self):
        from services.outbound_registry import PATHS, PLANNED
        planned = {p.key: p.feed.sections for p in PATHS if p.feed is not None and p.feed.kind == PLANNED}
        self.assertEqual(planned, EXPECTED_PLANNED)

    def test_only_the_listed_planned_paths_are_closed_in_feed_mode(self):
        from services.outbound_registry import PATHS, PLANNED
        closed = {p.key for p in PATHS if p.feed is not None and p.feed.kind == PLANNED and p.feed.closed_in_feed_mode}
        self.assertEqual(closed, EXPECTED_PLANNED_CLOSED)

    def test_the_covered_and_outside_sets_are_the_plans_table(self):
        from services.outbound_registry import COVERED, OUTSIDE, PATHS
        covered = {p.key: p.feed.sections for p in PATHS if p.feed is not None and p.feed.kind == COVERED}
        outside = {p.key for p in PATHS if p.feed is not None and p.feed.kind == OUTSIDE}
        self.assertEqual(covered, EXPECTED_COVERED)
        self.assertEqual(outside, EXPECTED_OUTSIDE)

    def test_a_covered_path_names_sections_the_feed_format_has(self):
        from services.intel_feed_service import SECTION_ORDER
        from services.outbound_registry import COVERED, PATHS
        for path in PATHS:
            if path.feed is not None and path.feed.kind == COVERED:
                with self.subTest(path=path.key):
                    self.assertTrue(set(path.feed.sections) <= set(SECTION_ORDER),
                                    'a section the format does not have cannot be COVERED: make it PLANNED')

    def test_a_coverage_that_the_page_could_not_print_is_refused_when_it_is_written(self):
        from services.outbound_registry import COVERED, OUTSIDE, PLANNED, FeedCoverage
        for args in ((COVERED,), (PLANNED, ('x',)), (PLANNED, (), None, ('T',)), (OUTSIDE,), ('nonsense',)):
            with self.subTest(args=args), self.assertRaises(ValueError):
                FeedCoverage(*args)

    def test_feed_mode_state_turns_only_on_off(self):
        from services.outbound_registry import NOT_CONFIGURED, OFF, ON, ON_DEMAND, UNKNOWN, feed_mode_state

        class Settings(dict):
            pass

        feed = Settings(INTEL_FEED_ENABLED='true', INTEL_FEED_URL='https://feed.example.com/intel/',
                        INTEL_FEED_LICENCE_KEY='sfk_x')
        no_feed = Settings(INTEL_FEED_ENABLED='false', INTEL_FEED_URL='https://feed.example.com/intel/',
                           INTEL_FEED_LICENCE_KEY='sfk_x')
        self.assertEqual(feed_mode_state(feed, ON), OFF)
        self.assertEqual(feed_mode_state(no_feed, ON), ON)
        for state in (OFF, NOT_CONFIGURED, ON_DEMAND, UNKNOWN):
            with self.subTest(state=state):
                self.assertEqual(feed_mode_state(feed, state), state)

    def test_the_summary_counts_the_three_kinds_and_not_the_feed_itself(self):
        from services.outbound_registry import feed_summary
        rows = [{'feed': {'kind': 'covered'}}, {'feed': {'kind': 'covered'}}, {'feed': {'kind': 'planned'}},
                {'feed': {'kind': 'outside'}}, {'feed': None}, {'feed': {'kind': 'itself'}}]
        self.assertEqual(feed_summary(rows), {'covered': 2, 'planned': 1, 'closed': 0, 'outside': 2})

    def test_a_planned_path_closed_in_feed_mode_is_counted_apart(self):
        """INT-09 review F10: a planned path whose request is closed in feed mode does not still run."""
        from services.outbound_registry import feed_summary
        rows = [{'feed': {'kind': 'planned', 'closed': False}}, {'feed': {'kind': 'planned', 'closed': True}}]
        self.assertEqual(feed_summary(rows), {'covered': 0, 'planned': 1, 'closed': 1, 'outside': 0})


class FeedModeTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False, CACHE=None)
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import User, db
        self.db = db
        self.settings = self.app.config['SETTINGS_SERVICE']
        for uid, role in (('fc-admin', 'admin'), ('fc-user', 'user')):
            user = User(id=uid, name=uid, email=f'{uid}@example.com')
            user.role = role
            db.session.add(user)
        db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _feed(self, on):
        self.settings.set('INTEL_FEED_URL', 'https://feed.example.com/intel/')
        self.settings.set('INTEL_FEED_LICENCE_KEY', 'sfk_p2-test-key', is_secret=True)
        self.settings.set('INTEL_FEED_ENABLED', 'true' if on else 'false')

    def _every_switch_on(self):
        """Every switch of every path on, so a path that stays OFF is off because of the feed and nothing else."""
        from services.outbound_registry import PATHS
        for path in PATHS:
            for key in path.enables:
                self.settings.set(key, 'true')
        self.settings.set('MANUAL_SCAN_SCANNERS', 'Trivy,Semgrep,OSV-Scanner')
        self.settings.set('AI_REVIEW_ENABLED', 'true')
        self.settings.set('CPE_CHECK_ENABLED', 'true')
        self.settings.set('ADV_CONTENT_CHECK_ENABLED', 'true')
        self.settings.set('GITLAB_URL', 'https://gitlab.example.com')

    def _rows(self):
        from services.outbound_registry import evaluate
        return {row['key']: row for row in evaluate(self.settings)}

    def _get(self, path, uid='fc-admin'):
        from flask_babel import refresh
        refresh()
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = uid
            sess['_fresh'] = True
        response = client.get(path)
        self.assertEqual(response.status_code, 200, path)
        return response.get_data(as_text=True)

    def test_with_the_feed_on_only_the_feed_the_outside_and_the_planned_paths_stay_on(self):
        from services.outbound_registry import COVERED, FEED_QUESTION_GROUPS, ON, PLANNED
        self._every_switch_on()
        self._feed(True)
        rows = self._rows()
        self.assertEqual(rows['intel_feed']['state'], 'on')
        for key, row in rows.items():
            if row['group'] not in FEED_QUESTION_GROUPS:
                continue
            with self.subTest(path=key):
                kind = row['feed']['kind']
                if kind == COVERED:
                    self.assertNotEqual(row['state'], ON, f'{key} is covered by the feed but still goes out')
                if row['state'] == ON:
                    self.assertNotEqual(kind, COVERED)
        for key in EXPECTED_COVERED:
            self.assertEqual(rows[key]['state'], 'off', key)
        for key in EXPECTED_PLANNED:
            expected = 'off' if key in EXPECTED_PLANNED_CLOSED else 'on'
            self.assertEqual(rows[key]['state'], expected, f'{key}: planned runs unless it is closed in feed mode')
        # Outside the feed, but INT-09 part 6 decides their state themselves: the Trivy database still downloads, while
        # Semgrep runs its bundled rules (nothing is fetched). Dependency-Check is covered since part 9: it reads the
        # volume's database, and is refused without the volume.
        self.assertEqual(rows['trivy_db']['state'], 'on')
        self.assertEqual(rows['semgrep_rules']['state'], 'off')
        self.assertEqual(rows['nvd']['state'], 'off')
        self.assertEqual(rows['container_images']['state'], 'on')
        # The installation's own services are not touched by the mode.
        self.assertEqual(rows['gitlab']['state'], 'on')
        self.assertEqual(rows['openrouter']['feed'], None)

    def test_with_the_feed_off_nothing_changes(self):
        self._every_switch_on()
        for on in (False,):
            self._feed(on)
        rows = self._rows()
        for key in EXPECTED_COVERED:
            self.assertEqual(rows[key]['state'], 'on', key)
        # The switch alone configures nothing: an address and a key are needed for feed mode (INT-03 K9 = 1).
        self.settings.set('INTEL_FEED_LICENCE_KEY', '')
        self.settings.set('INTEL_FEED_ENABLED', 'true')
        rows = self._rows()
        for key in EXPECTED_COVERED:
            self.assertEqual(rows[key]['state'], 'on', key)

    def test_a_covered_path_with_its_own_switch_off_stays_off_and_one_not_configured_stays_so(self):
        self._feed(True)
        rows = self._rows()
        for key in EXPECTED_COVERED:
            self.assertEqual(rows[key]['state'], 'off', key)
        self.assertEqual(rows['gitlab']['state'], 'not_configured')

    def test_the_connected_features_page_says_what_comes_from_the_feed(self):
        self._every_switch_on()
        self._feed(True)
        html = self._get('/config/connected-features')
        self.assertIn('data-feed-mode', html)
        start = html.index('data-feed-mode')
        line = html[start:html.index('</div>', start)]
        self.assertIn('7 downloads come from the feed.', line)
        self.assertNotIn('still run', line)
        # package_content and CVP-11's nvd_cve_content (closed while the feed is on, with its own reason).
        self.assertIn('2 paths are closed while the feed is on and read local data only.', line)
        self.assertIn('paths are outside the feed', line)
        for key, kind in (('epss', 'covered'), ('osv_advisories', 'covered'), ('no_fix_registries', 'covered'),
                          ('osv_scanner_db', 'covered'), ('trivy_db', 'outside'), ('nvd', 'covered'),
                          ('package_content', 'planned'),
                          ('semgrep_rules', 'outside'), ('intel_feed', 'itself')):
            with self.subTest(path=key):
                row = html[html.index(f'data-outbound="{key}"'):]
                row = row[:row.index('</tr>')]
                self.assertIn(f'data-feed="{kind}"', row)
        content = html[html.index('data-outbound="package_content"'):]
        content = content[:content.index('</tr>')]
        self.assertIn('Closed while the intel feed is on', content)     # planned and closed (INT-09 review F10)
        self.assertNotIn('Planned for the intel feed', content)
        self.assertIn('content-index', content)
        self.assertIn('ADV-15-F1', content)
        no_fix = html[html.index('data-outbound="no_fix_registries"'):]
        no_fix = no_fix[:no_fix.index('</tr>')]
        self.assertNotIn('Planned for the intel feed', no_fix)
        self.assertIn('package-versions', no_fix)
        semgrep = html[html.index('data-outbound="semgrep_rules"'):]
        semgrep = semgrep[:semgrep.index('</tr>')]
        self.assertIn('Outside the intel feed', semgrep)
        self.assertIn('does not allow redistributing', semgrep)
        # The services you configure are the installation's own: no mark.
        gitlab = html[html.index('data-outbound="gitlab"'):]
        self.assertNotIn('data-feed=', gitlab[:gitlab.index('</tr>')])

    def test_the_line_is_absent_with_the_feed_off_and_the_marks_stay(self):
        self._feed(False)
        html = self._get('/config/connected-features')
        self.assertNotIn('data-feed-mode', html)
        self.assertIn('data-feed="covered"', html)

    def test_the_data_sources_page_marks_what_the_feed_brings(self):
        self._every_switch_on()
        self._feed(False)
        html = self._get('/data-sources', uid='fc-user')
        self.assertNotIn('From the intel feed', html)
        self._feed(True)
        html = self._get('/data-sources', uid='fc-user')
        for key in ('kev', 'epss', 'osv'):
            with self.subTest(source=key):
                row = html[html.index(f'data-source="{key}"'):]
                row = row[:row.index('</tr>')]
                self.assertIn('From the intel feed', row)
        registries = html[html.index('data-source="registries"'):]
        registries = registries[:registries.index('</tr>')]
        no_fix = registries[registries.index('data-path="no_fix_registries"'):registries.index('data-path="package_content"')]
        content = registries[registries.index('data-path="package_content"'):registries.index('data-path="registry_profiles"')]
        self.assertIn('From the intel feed', no_fix)
        self.assertNotIn('From the intel feed', content, 'planned is not covered')

    def test_the_switch_notes_say_whether_the_feed_carries_the_path(self):
        from services.outbound_registry import network_notes
        notes = network_notes(self.settings)
        self.assertIn('brings this in', notes['NO_FIX_AUTO_RA_ENABLED'][0]['feed'])
        from services.outbound_registry import PATHS, _feed_note
        content = next(path for path in PATHS if path.key == 'package_content')
        self.assertIn('this download does not run', _feed_note(content.feed))
        self.assertIn('brings this in', notes['VULN_INTEL_ADVISORY_AUTO_FETCH_ENABLED'][0]['feed'])
        self.assertNotIn('AI_REVIEW_ADVISORY_LOOKUP_ENABLED', notes)
        self.assertEqual(notes['MANUAL_SCAN_ENABLED'][0]['feed'], '')
        html = self._get('/config/vuln-intel')
        start = html.index('data-network-note="NO_FIX_AUTO_RA_ENABLED"')
        self.assertIn('While the intel feed is on, it brings this in', html[start:html.index('</div>', start)])


class FeedModeTemplateTest(unittest.TestCase):

    def test_no_raw_colour_and_no_inline_script(self):
        import re
        for name in ('templates/config/connected_features.html', 'templates/config/partials/network_note.html'):
            source = (ROOT / name).read_text(encoding='utf-8')
            with self.subTest(name=name):
                self.assertIsNone(re.search(r'#[0-9a-fA-F]{3,6}\b', source))
                self.assertNotIn('<script', source)
                self.assertIsNone(re.search(r'\son[a-z]+=', source))


if __name__ == '__main__':
    unittest.main()
