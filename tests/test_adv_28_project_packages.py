"""ADV-28 part 3: the project's package index and ADV-09's siblings see the scanned files, and may only add holds.

websuite (production, 2026-10-14): 13 netty jars that Dependency-Check named `netty-transport`. ADV-13's `risk_untracked`
could not see the jar the advisory names, so it never held. Plan: internal plan ADV-28.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests.adv28_support import NETTY, Adv28Case

HTTP2 = 'io.netty:netty-codec-http2'
CVE = 'CVE-2026-42579'
OTHER_CVE = 'CVE-2026-11111'
RANGE = '< 4.1.133'


class ProjectPackagesTestCase(Adv28Case):
    PREFIX = 'adv28p'

    def _netty(self, jar, cve, **kw):
        return self.finding('netty-transport', '4.1.132', group=NETTY, jar=f'{jar}-4.1.132.jar', cve=cve, **kw)

    def test_the_jar_the_advisory_names_holds_the_closure(self):
        from services import advisory_content_service as acs
        # The project's netty-codec-http2 jar, reported (as netty-transport) for another CVE only.
        self._netty('netty-codec-http2', OTHER_CVE)
        for jar in ('netty-handler', 'netty-buffer', 'netty-common'):
            self._netty(jar, OTHER_CVE)
        candidate = self._netty('netty-codec-dns', CVE)
        verdict = self.verdict(candidate, [(HTTP2, RANGE)])
        self.assertEqual(acs.untracked_advisory_risk(self.db.session, candidate, verdict),
                         [{'package': HTTP2, 'version': '4.1.132', 'in_range': True}])
        self.assertEqual(self.blocker(candidate, verdict), acs.BLOCK_RISK_UNTRACKED)

    def test_the_index_keeps_the_scanners_row_and_adds_the_files(self):
        from services import advisory_content_service as acs
        finding = self._netty('netty-codec-http2', OTHER_CVE)
        by_name, by_artifact = acs._project_packages(self.db.session, self.project_id, {})
        self.assertEqual([r['id'] for r in by_name['io-netty:netty-codec-http2']], [finding.id])
        self.assertEqual(by_name['io-netty:netty-codec-http2'][0]['source'], 'file_path')
        self.assertEqual([r['id'] for r in by_artifact['netty-transport']], [finding.id])
        self.assertNotIn('source', by_artifact['netty-transport'][0])

    def test_a_file_row_never_releases_a_hold_the_scanners_names_made(self):
        from services import advisory_content_service as acs
        # A real netty-codec-http2 finding (the scanner's own name) without this CVE holds the closure...
        self.finding('netty-codec-http2', '4.1.132', group=NETTY, cve=OTHER_CVE)
        # ...and a jar of that name, reported as netty-transport, that carries the CVE does not release it.
        self._netty('netty-codec-http2', CVE, test_id=self.other_test_id)
        candidate = self._netty('netty-codec-dns', CVE)
        verdict = self.verdict(candidate, [(HTTP2, RANGE)])
        self.assertEqual(self.blocker(candidate, verdict), acs.BLOCK_RISK_UNTRACKED)

    def test_a_file_row_that_carries_the_cve_tracks_it(self):
        from services import advisory_content_service as acs
        tracker = self._netty('netty-codec-http2', CVE, test_id=self.other_test_id)
        candidate = self._netty('netty-codec-dns', CVE)
        verdict = self.verdict(candidate, [(HTTP2, RANGE)])
        self.assertEqual(acs.untracked_advisory_risk(self.db.session, candidate, verdict), [])
        rows = acs.tracking_findings(self.db.session, candidate, verdict)
        self.assertEqual([(r['id'], r['package'], r['same_environment']) for r in rows],
                         [(tracker.id, HTTP2, False)])


class SiblingsTestCase(Adv28Case):
    """ADV-09 computes its status for a `mismatch` only, and an advisory package of the finding's own groupId is not a
    machine-verified mismatch (`undecided`). So the judged finding here is in another group (`org.example`)."""
    PREFIX = 'adv28s'

    def _judged(self):
        return self.finding('app-server', '1.0.0', group='org.example', cve=CVE)

    def _advisory(self, *packages):
        from models.native import NativeAdvisoryIntel
        for name in packages:
            self.db.session.add(NativeAdvisoryIntel(
                advisory_id='GHSA-adv28-sibl', cve=CVE, ecosystem='Maven', package_name=name,
                first_patched_version='4.1.133', vulnerable_version_range=RANGE, source='osv'))
        self.db.session.flush()

    def _status(self, finding):
        from services.advisory_verdict_service import evaluate_single_finding
        return evaluate_single_finding(finding, self.db.session)['named_package_status']

    def test_a_sibling_jar_of_the_advisory_package_is_seen(self):
        self._advisory(HTTP2)
        jar = self.finding('netty-transport', '4.1.132', group=NETTY, jar='netty-codec-http2-4.1.132.jar',
                           cve=OTHER_CVE)
        finding = self._judged()
        status = self._status(finding)
        self.assertEqual(status['state'], 'affected_untracked')
        self.assertEqual([(p['name'], p['version'], p['finding_ids']) for p in status['packages']],
                         [(HTTP2, '4.1.132', [jar.id])])

    def test_a_file_listing_never_releases_the_hold(self):
        # The advisory names two packages. netty-codec-http2 is in the test under its own name, affected and without
        # this CVE (affected_untracked). A jar of netty-codec, reported as netty-transport, carries the CVE: alone it
        # would read `relocated`, which no gate holds. The scanners' answer stands.
        self._advisory(HTTP2, 'io.netty:netty-codec')
        self.finding('netty-codec-http2', '4.1.132', group=NETTY, cve=OTHER_CVE)
        self.finding('netty-transport', '4.1.132', group=NETTY, jar='netty-codec-4.1.132.jar', cve=CVE)
        finding = self._judged()
        self.assertEqual(self._status(finding)['state'], 'affected_untracked')

    def test_a_file_listing_that_carries_the_cve_relocates_where_nothing_held(self):
        self._advisory(HTTP2)
        carrier = self.finding('netty-transport', '4.1.132', group=NETTY, jar='netty-codec-http2-4.1.132.jar',
                               cve=CVE)
        finding = self._judged()
        from services.advisory_verdict_service import evaluate_single_finding
        result = evaluate_single_finding(finding, self.db.session)
        self.assertEqual(result['named_package_status']['state'], 'relocated')
        self.assertEqual(result['relocated_to_finding_ids'], [carrier.id])


if __name__ == '__main__':
    unittest.main()
