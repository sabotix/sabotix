"""INT-07: the Data sources page (`/data-sources`).

- Every signed-in role sees it; an anonymous visitor goes to the sign-in page.
- Every source row renders with its licence, as published.
- The connection state of a row is `outbound_registry.evaluate()`'s: turning a switch on flips the row.
- OSV is broken down by advisory id prefix with one query over `n_advisory_intel` (and none when cached).
- The applied intel feed package's sources appear only when a package is applied.
- The page renders in Turkish, licence names unchanged.
"""
import os
import re
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from html import unescape

from tests import pg_support
from tests.test_perf_02_slow_requests import recorded_statements

os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

ROOT = Path(__file__).resolve().parent.parent
ROLES = (('int07-admin', 'admin'), ('int07-sec', 'sec_admin'), ('int07-po', 'po'), ('int07-user', 'user'))


class _DictCache:
    """The two calls the page makes on `app.config['CACHE']`."""

    def __init__(self):
        self.store = {}

    def get(self, key):
        return self.store.get(key)

    def set(self, key, value, timeout=None):
        self.store[key] = value


class DataSourcesPageTest(unittest.TestCase):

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
        for uid, role in ROLES:
            user = User(id=uid, name=uid, email=f'{uid}@example.com')
            user.role = role
            db.session.add(user)
        db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _get(self, uid, path='/data-sources', locale=None):
        from flask_babel import refresh
        from models import User
        if locale is not None:
            user = self.db.session.get(User, uid)
            user.locale = locale
            self.db.session.commit()
        refresh()
        client = self.app.test_client()
        if uid is not None:
            with client.session_transaction() as sess:
                sess['_user_id'] = uid
                sess['_fresh'] = True
        return client.get(path)

    def _html(self, uid='int07-user', **kw):
        response = self._get(uid, **kw)
        self.assertEqual(response.status_code, 200)
        return response.get_data(as_text=True)

    @staticmethod
    def _row(html, key):
        """The markup of one source row."""
        match = re.search(rf'<tr data-source="{re.escape(key)}"[\s\S]*?</tr>', html)
        assert match, key
        return match.group(0)

    def _advisories(self, *rows):
        from models.native import NativeAdvisoryIntel
        for advisory_id, ecosystem, package in rows:
            self.db.session.add(NativeAdvisoryIntel(advisory_id=advisory_id, cve=None, ecosystem=ecosystem,
                                                    package_name=package, source='osv'))
        self.db.session.commit()

    # -- access ----------------------------------------------------------------------------------------------------

    def test_every_signed_in_role_sees_it_and_the_sidebar_links_to_it(self):
        for uid, role in ROLES:
            with self.subTest(role=role):
                html = self._html(uid)
                self.assertIn('href="/data-sources"', html)
                self.assertIn('data-source="kev"', html)

    def test_an_anonymous_visitor_is_sent_to_sign_in(self):
        response = self._get(None)
        self.assertEqual(response.status_code, 302)
        self.assertIn('login', response.headers['Location'])

    def test_connected_features_links_to_it(self):
        html = self._html('int07-admin', path='/config/connected-features')
        self.assertRegex(html, r'data-data-sources-link[\s\S]*?href="/data-sources"')

    # -- rows and licences ---------------------------------------------------------------------------------------------

    def test_every_source_renders_with_its_licence(self):
        from services.data_sources_service import SOURCES, STATIC_SOURCES
        self.settings.set('MANUAL_SCAN_ENABLED', 'true')        # the scan runner databases show only with scans on
        html = self._html()
        for source in SOURCES + STATIC_SOURCES:
            with self.subTest(source=source.key):
                row = self._row(html, source.key)
                self.assertIn(str(source.licence.name), unescape(row))
                if source.attribution:
                    self.assertIn(source.attribution, unescape(row))
        self.assertIn('CC0 1.0 Universal', self._row(html, 'kev'))
        self.assertIn('EPSS data provided by FIRST', self._row(html, 'epss'))
        self.assertIn('Copyright (c) 2006-', self._row(html, 'cwe'))     # MITRE's notice, from the catalogue
        self.assertIn('data-share-alike', self._row(html, 'owasp_top10'))
        # Verified at the publishers on 2026-10-04 (plan, "Lisans doğrulaması"); only Trivy DB's data stays unverified.
        self.assertIn('data-licence-unverified', self._row(html, 'trivy_db'))
        for key in ('nvd', 'kev', 'registries'):
            self.assertNotIn('data-licence-unverified', self._row(html, key), key)
        self.assertIn('uses the NVD API', self._row(html, 'nvd'))     # the NVD API Terms of Use sentence (INT-06-F1 A4)

    def test_the_scan_runner_databases_show_only_while_scans_are_on(self):
        self.assertNotIn('data-source-group="scanner_data"', self._html())
        self.settings.set('MANUAL_SCAN_ENABLED', 'true')
        self.assertIn('data-source-group="scanner_data"', self._html())

    # -- connection state ----------------------------------------------------------------------------------------------

    def test_the_connection_state_follows_evaluate(self):
        from services.outbound_registry import evaluate
        html = self._html()
        self.assertRegex(self._row(html, 'kev'), r'data-path="kev" data-state="off"')
        self.settings.set('VULN_INTEL_AUTO_FETCH_ENABLED', 'true')
        states = {row['key']: row['state'] for row in evaluate(self.settings)}
        self.assertEqual((states['kev'], states['epss']), ('on', 'on'))
        html = self._html()
        self.assertRegex(self._row(html, 'kev'), r'data-path="kev" data-state="on"')
        self.assertRegex(self._row(html, 'epss'), r'data-path="epss" data-state="on"')
        self.assertRegex(self._row(html, 'osv'), r'data-path="osv_advisories" data-state="off"')

    def test_evaluate_with_keys_answers_as_the_whole_list_does(self):
        from services.outbound_registry import evaluate
        self.settings.set('VULN_INTEL_AUTO_FETCH_ENABLED', 'true')
        whole = {row['key']: row['state'] for row in evaluate(self.settings)}
        some = evaluate(self.settings, keys={'kev', 'nvd', 'intel_feed'})
        self.assertEqual([row['key'] for row in some], ['kev', 'intel_feed', 'nvd'])
        self.assertEqual({row['key']: row['state'] for row in some}, {k: whole[k] for k in ('kev', 'intel_feed', 'nvd')})

    # -- OSV breakdown ---------------------------------------------------------------------------------------------

    def test_osv_is_broken_down_by_prefix_in_one_query(self):
        from services import data_sources_service
        self._advisories(('GHSA-aaaa-bbbb-cccc', 'npm', 'left-pad'), ('GHSA-aaaa-bbbb-cccc', 'npm', 'right-pad'),
                         ('MAL-2026-1', 'npm', 'evil'), ('PYSEC-2026-1', 'pypi', 'requests'),
                         ('RUSTSEC-2026-0001', 'crates.io', 'hyper'), ('OSV-2020-111', 'go', 'example.com/x'),
                         ('ZZZ-1', 'pypi', 'odd'))
        with recorded_statements(self.db.engine, 'FROM n_advisory_intel') as seen:
            counts = data_sources_service._counts(self.db.session)
        self.assertEqual(len(seen), 1, seen)
        page = data_sources_service.build_page(self.db.session, self.settings)
        prefixes = {item['prefix']: item for item in page['osv']['prefixes']}
        self.assertEqual({p: item['count'] for p, item in prefixes.items()},
                         {'GHSA': 1, 'MAL': 1, 'PYSEC': 1, 'RUSTSEC': 1, 'OSV': 1, 'ZZZ': 1})
        self.assertEqual([item['prefix'] for item in page['osv']['prefixes']],
                         ['GHSA', 'PYSEC', 'MAL', 'RUSTSEC', 'OSV', 'ZZZ'])
        for prefix in ('GHSA', 'MAL', 'OSV'):       # MAL- and OSV- read in their repositories' LICENSE, 2026-10-04
            self.assertTrue(prefixes[prefix]['licence'].verified, prefix)
        self.assertIsNone(prefixes['ZZZ']['licence'])
        ecosystems = {eco['name']: eco for eco in page['osv']['ecosystems']}
        self.assertEqual(ecosystems['npm']['count'], 2)
        self.assertEqual(dict(ecosystems['npm']['prefixes']), {'GHSA': 1, 'MAL': 1})
        self.assertTrue(ecosystems['PyPI']['configured'])
        self.assertEqual(sum(n for _e, _p, n in counts['advisories']), 6)

        html = self._html()
        self.assertIn('data-osv-ecosystem="npm"', html)
        mal = re.search(r'<tr data-prefix="MAL">[\s\S]*?</tr>', html).group(0)
        self.assertNotIn('data-licence-unverified', mal)
        self.assertIn('Apache 2.0', mal)
        unknown = re.search(r'<tr data-prefix="ZZZ">[\s\S]*?</tr>', html).group(0)
        self.assertIn('data-licence-unverified', unknown)       # a prefix the map lacks is the only unverified one
        ghsa = re.search(r'<tr data-prefix="GHSA">[\s\S]*?</tr>', html).group(0)
        self.assertIn('CC BY 4.0', ghsa)
        self.assertNotIn('data-licence-unverified', ghsa)
        self.assertIn('data-share-alike-note', html)
        self.assertIn('6 advisories', self._row(html, 'osv'))

    def test_the_counts_come_from_the_cache_for_five_minutes(self):
        from services import data_sources_service
        self._advisories(('GHSA-aaaa-bbbb-cccc', 'npm', 'left-pad'))
        cache = _DictCache()
        self.app.config['CACHE'] = cache
        data_sources_service._counts(self.db.session)
        with recorded_statements(self.db.engine, 'FROM n_advisory_intel') as seen:
            counts = data_sources_service._counts(self.db.session)
        self.assertEqual(seen, [])
        self.assertEqual(counts['advisories'], [['npm', 'GHSA', 1]])
        self.assertEqual(data_sources_service.CACHE_TTL, 300)

    def test_epss_and_kev_counts_and_last_update(self):
        from models.native import NativeVulnIntel, NativeVulnIntelIngestLog
        self.db.session.add_all([
            NativeVulnIntel(cve='CVE-2026-0001', epss_score=0.5, kev_listed=True),
            NativeVulnIntel(cve='CVE-2026-0002', epss_score=0.1, kev_listed=False),
            NativeVulnIntel(cve='CVE-2026-0003', epss_score=None, kev_listed=True),
            NativeVulnIntelIngestLog(source='kev', mode='auto', record_count=2,
                                     created_at=datetime(2026, 10, 1, 5, 15)),
        ])
        self.db.session.commit()
        html = self._html()
        self.assertIn('2 CVEs listed', self._row(html, 'kev'))
        self.assertIn('2 CVEs with a score', self._row(html, 'epss'))
        self.assertIn('2026', re.search(r'data-last-update>([\s\S]*?)</td>', self._row(html, 'kev')).group(1))

    # -- the intel feed's attribution ------------------------------------------------------------------------------

    def _feed_row(self, status, sources):
        from models.native import NativeIntelFeedApply
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        self.db.session.add(NativeIntelFeedApply(
            sequence=7, kind='snapshot', source='upload', status=status, started_at=now - timedelta(minutes=5),
            finished_at=now, sections={}, attribution={'sources': sources}))
        self.db.session.commit()

    def test_feed_sources_show_only_when_a_package_is_applied(self):
        sources = [{'section': 'ghsa', 'name': 'GitHub Advisory Database', 'publisher': 'GitHub, Inc.',
                    'license': 'CC BY 4.0', 'license_url': 'https://creativecommons.org/licenses/by/4.0/',
                    'url': 'https://github.com/github/advisory-database', 'retrieved_at': '2026-10-01T05:00:00Z',
                    'modification_note': 'normalised and merged', 'record_prefixes': {'GHSA': 12}},
                   {'section': 'content-index', 'name': 'Package content index',
                    'publisher': 'Example producer', 'license': 'To be stated before release (INT-07)',
                    'url': 'javascript:alert(1)'}]
        self.assertNotIn('data-feed-attribution', self._html())
        self._feed_row('failed', sources)
        self.assertNotIn('data-feed-attribution', self._html())
        self._feed_row('success', sources)
        html = self._html()
        self.assertIn('data-feed-attribution', html)
        self.assertIn('data-feed-source="ghsa"', html)
        self.assertIn('normalised and merged', html)
        self.assertIn('To be stated before release (INT-07)', html)
        self.assertNotIn('href="javascript:', html)        # a producer's address goes through |safe_href

    # -- language and markup ----------------------------------------------------------------------------------------

    def test_turkish_rendering_keeps_licence_names(self):
        html = self._html('int07-user', locale='tr')
        self.assertIn('Veri kaynakları', html)
        self.assertIn('Lisans', html)
        self.assertIn('CC0 1.0 Universal', self._row(html, 'kev'))
        self.assertNotIn('What we take', html)

    def test_no_raw_colour_and_no_inline_script(self):
        source = (ROOT / 'templates/data_sources/index.html').read_text(encoding='utf-8')
        self.assertNotRegex(source, r'#[0-9a-fA-F]{3,6}\b')
        self.assertNotIn('<script', source)
        self.assertIsNone(re.search(r'\son[a-z]+=', source))


if __name__ == '__main__':
    unittest.main()
