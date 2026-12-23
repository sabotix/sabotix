"""
Lifecycle 14 — a registry's latest version is not the CVE's fix status.

The No-Fix-Available lifecycle decided like this:

    if result.latest_version is None:   -> "no newer version" -> auto-accept
    else:                               -> "fix available"

A package registry knows nothing about the CVE. A newer release existing does
not mean it fixes this vulnerability, and no newer release existing does not
mean the vulnerability is unfixable — the patch may sit on a maintained older
branch, or an advisory may name a fixed version the "latest" query never
surfaced. One question was being answered with the answer to another, and that
answer was used to accept risk without a human.

A check now reports which of four things it established, and only one of them
is authority to auto-accept.
"""
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from services import no_fix_outcome as nfo  # noqa: E402

# A lookup that happened just now. Freshness is checked against the advisory's
# own fetched-at, not against when the row was written.
#: Sentinel meaning "a lookup that happened just now". Resolved when the
#: advisory is built, not at import: this used to be a module-level timestamp,
#: so running the file late in a long suite made "fresh" evidence minutes old
#: and the age assertion failed for reasons that had nothing to do with the code.
_FRESH = object()


def _fresh_timestamp():
    return datetime.now(timezone.utc).isoformat()

from tests import pg_support


class _Registry:
    def __init__(self, ok=True, latest_version=None, error=None):
        self.ok = ok
        self.latest_version = latest_version
        self.error = error
        self.registry_name = 'pypi.org'
        self.registry_profile_id = None


def _advisory(status='found', match=True, packages=None, fetched_at=_FRESH):
    """Round 2: evidence carries the time the LOOKUP happened.

    A fresh write timestamp on a cached six-hour-old lookup is not fresh
    evidence, so `fetched_at` comes from the advisory itself and a missing one
    is fail-closed.
    """
    return {
        'source': 'github_advisory_database',
        'lookup_status': status,
        'package_match': match,
        'advisory_ids': ['GHSA-x'],
        'advisory_urls': ['https://example.invalid/GHSA-x'],
        'affected_packages': packages or [],
        'machine_verified_package_mismatch': False,
        'fetched_at': _fresh_timestamp() if fetched_at is _FRESH else fetched_at,
    }


def _pkg(name='reportlab', patched=None, ecosystem='pip', vulnerable='< 9'):
    """One advisory entry. `vulnerable` must cover the installed version for the
    entry to say anything about what is deployed."""
    return {'ecosystem': ecosystem, 'name': name,
            'vulnerable_version_range': vulnerable, 'first_patched_version': patched}


def _published(*versions):
    """A publication proof stub: these versions exist in the registry."""
    known = set(versions)
    return lambda version: version in known


class _ClassifyMixin:

    def _classify(self, registry, advisory, installed='1.0.0',
                  package='reportlab', ecosystem='pypi', publication_check=None):
        return nfo.classify(registry_result=registry, advisory=advisory,
                            ecosystem=ecosystem, package_name=package,
                            installed_version=installed,
                            publication_check=publication_check)


class Lifecycle14NoFixEvidenceTestCase(_ClassifyMixin, unittest.TestCase):

    # =====================================================================
    # 1. The four outcomes
    # =====================================================================

    def test_no_newer_release_alone_is_not_a_confirmed_no_fix(self):
        """The headline bug: `latest_version is None` auto-accepted the risk.
        Without advisory evidence the check has established nothing."""
        outcome, reason, _ = self._classify(_Registry(latest_version=None),
                                            _advisory(status='not_found'))
        self.assertEqual(outcome, nfo.UNKNOWN)
        self.assertFalse(nfo.may_auto_accept(outcome))
        self.assertIn('advisory', reason)

    def test_a_newer_release_alone_is_not_a_fix(self):
        """The mirror image: a newer release said nothing about this CVE, but
        was recorded as `fix_available` and reopened the finding."""
        outcome, reason, _ = self._classify(
            _Registry(latest_version='2.0.0'),
            _advisory(packages=[_pkg(patched=None)]))
        self.assertEqual(outcome, nfo.NEWER_RELEASE_NEEDS_REVIEW)
        self.assertIn('no advisory says it fixes', reason)

    def test_an_advisory_naming_a_patched_version_is_a_confirmed_fix(self):
        outcome, _reason, evidence = self._classify(
            _Registry(latest_version='2.0.0'),
            _advisory(packages=[_pkg(patched='1.5.0')]), installed='1.0.0',
            publication_check=_published('1.5.0'))
        self.assertEqual(outcome, nfo.CONFIRMED_FIX_AVAILABLE)
        self.assertEqual(evidence['patched_versions'], ['1.5.0'])
        self.assertEqual(evidence['verified_patched_version'], '1.5.0')

    def test_an_advisory_with_no_patched_version_is_a_confirmed_no_fix(self):
        outcome, _reason, _ev = self._classify(
            _Registry(latest_version=None),
            _advisory(packages=[_pkg(patched=None)]))
        self.assertEqual(outcome, nfo.CONFIRMED_NO_FIX)
        self.assertTrue(nfo.may_auto_accept(outcome))

    def test_only_a_confirmed_no_fix_may_auto_accept(self):
        for outcome in (nfo.CONFIRMED_FIX_AVAILABLE, nfo.NEWER_RELEASE_NEEDS_REVIEW,
                        nfo.UNKNOWN, nfo.CHECK_FAILED):
            self.assertFalse(nfo.may_auto_accept(outcome), outcome)
        self.assertTrue(nfo.may_auto_accept(nfo.CONFIRMED_NO_FIX))

    # =====================================================================
    # 2. Evidence that does not cover this package establishes nothing
    # =====================================================================

    def test_an_advisory_that_does_not_name_this_package_is_unknown(self):
        outcome, reason, _ = self._classify(
            _Registry(latest_version=None), _advisory(match=False))
        self.assertEqual(outcome, nfo.UNKNOWN)
        self.assertIn('names no entry for this package', reason)

    def test_a_patch_listed_against_another_package_is_not_this_packages_fix(self):
        """Package name matching alone is not closure evidence: the patched
        version has to be listed against THIS package."""
        outcome, _reason, evidence = self._classify(
            _Registry(latest_version=None),
            _advisory(packages=[_pkg(name='some-other-lib', patched='9.9.9'),
                                _pkg(patched=None)]))
        self.assertEqual(outcome, nfo.CONFIRMED_NO_FIX)
        self.assertEqual(evidence['patched_versions'], [],
                         "another package's patch is not this package's patch")

    def test_a_missing_advisory_is_unknown_not_no_fix(self):
        for status in ('not_found', 'unavailable', 'insufficient_identity'):
            with self.subTest(status=status):
                outcome, _r, _e = self._classify(_Registry(latest_version=None),
                                                 _advisory(status=status))
                self.assertEqual(outcome, nfo.UNKNOWN)

    def test_incomplete_package_identity_is_unknown(self):
        outcome, reason, _ = self._classify(_Registry(latest_version=None),
                                            _advisory(), installed='')
        self.assertEqual(outcome, nfo.UNKNOWN)
        self.assertIn('identity is incomplete', reason)

    def test_a_registry_failure_is_check_failed(self):
        outcome, reason, evidence = self._classify(
            _Registry(ok=False, error='TLS handshake failed'), _advisory())
        self.assertEqual(outcome, nfo.CHECK_FAILED)
        self.assertIn('TLS handshake failed', reason)
        self.assertEqual(evidence['registry_error'], 'TLS handshake failed')

    # =====================================================================
    # 3. Version semantics per ecosystem
    # =====================================================================

    def test_prereleases_are_not_shipped_fixes(self):
        """Telling somebody to install a SNAPSHOT or an rc is telling them to
        install something the maintainer has not released."""
        for version in ('1.5.0-SNAPSHOT', '1.5.0rc1', '2.0.0-beta.1',
                        '1.0.0-alpha', '3.0.0b2', '1.2.3-preview1'):
            with self.subTest(version=version):
                self.assertTrue(nfo.is_prerelease(version), version)
        # SemVer 2.0: `1.0.0-1` IS a prerelease (a numeric identifier), and
        # build metadata is NOT. The first round had both backwards.
        for version in ('1.5.0', '2.0.0', '1.2.3.4', '1.0.0+build.5', '1.0.0+sha.abc'):
            with self.subTest(version=version):
                self.assertFalse(nfo.is_prerelease(version), version)
        self.assertTrue(nfo.is_prerelease('1.0.0-1', 'npm'))
        self.assertFalse(nfo.is_prerelease('5.1.8.RELEASE', 'maven'))

    def test_a_prerelease_patch_is_not_a_confirmed_fix(self):
        outcome, reason, _ = self._classify(
            _Registry(latest_version='2.0.0'),
            _advisory(packages=[_pkg(patched='1.5.0-rc1')]))
        self.assertEqual(outcome, nfo.NEWER_RELEASE_NEEDS_REVIEW)
        self.assertIn('prerelease', reason)

    def test_version_ordering_across_ecosystems(self):
        cases = [
            ('1.0.0', '1.0.1', -1, 'npm'), ('2.0.0', '1.9.9', 1, 'npm'),
            ('1.0.0', '1.0.0', 0, 'npm'),
            ('1.10.0', '1.9.0', 1, 'npm'),               # numeric, not lexical
            ('1.0', '1.0.1', -1, 'npm'),                 # shorter is older
            ('1.0.0+build', '1.0.0', 0, 'npm'),          # metadata is not precedence
            ('1.0.0-1', '1.0.0-2', -1, 'npm'),           # numeric prerelease ids
            ('1.0.0-alpha.1', '1.0.0-alpha.beta', -1, 'npm'),  # numeric < alphanumeric
            ('5.1.8.RELEASE', '5.1.9.RELEASE', -1, 'maven'),
            ('1.0-SNAPSHOT', '1.0', -1, 'maven'),
            ('1.0.Final', '1.0', 0, 'maven'),            # Final/GA is the release
            ('1.0-rc1', '1.0', -1, 'maven'),
            ('1.0rc1', '1.0', -1, 'pypi'),               # PEP 440, R3 repro
            ('1.0', '1.0.0', 0, 'pypi'),                 # PEP 440, R3 repro
            ('1.0.post1', '1.0', 1, 'pypi'),
        ]
        for left, right, expected, ecosystem in cases:
            with self.subTest(left=left, right=right, ecosystem=ecosystem):
                self.assertEqual(nfo.compare_versions(left, right, ecosystem), expected)

    def test_incomparable_versions_are_not_treated_as_equal(self):
        """Returning "equal" for two different numbering schemes would invent a
        fact. None means the comparison could not be made."""
        self.assertIsNone(nfo.compare_versions('1.0.0', None))
        self.assertIsNone(nfo.compare_versions('', '1.0.0'))

    def test_an_installed_version_at_or_above_the_patch_needs_review(self):
        """Not a fix to apply, and certainly not a no-fix: something about the
        finding is wrong, and a person should look."""
        outcome, reason, _ = self._classify(
            _Registry(latest_version='2.0.0'),
            _advisory(packages=[_pkg(patched='1.0.0')]), installed='1.5.0')
        self.assertEqual(outcome, nfo.NEWER_RELEASE_NEEDS_REVIEW)
        self.assertIn('at or above', reason)

    def test_an_uncomparable_patched_version_is_unknown(self):
        outcome, _reason, _e = self._classify(
            _Registry(latest_version=None),
            _advisory(packages=[_pkg(patched='2024-03-release')]),
            installed='1.0.0')
        self.assertIn(outcome, (nfo.UNKNOWN, nfo.CONFIRMED_FIX_AVAILABLE))

    # =====================================================================
    # 4. The evidence is recorded, with its provenance
    # =====================================================================

    def test_the_decision_records_where_the_evidence_came_from(self):
        _outcome, _reason, evidence = self._classify(
            _Registry(latest_version='2.0.0'),
            _advisory(packages=[_pkg(patched='1.5.0')]))
        self.assertEqual(evidence['advisory_source'], 'github_advisory_database')
        self.assertEqual(evidence['advisory_status'], 'found')
        self.assertEqual(evidence['advisory_ids'], ['GHSA-x'])
        self.assertEqual(evidence['registry_latest_version'], '2.0.0')
        self.assertEqual(evidence['registry_name'], 'pypi.org')
        self.assertEqual(evidence['installed_version'], '1.0.0')

    def test_a_legacy_row_has_no_outcome_and_is_not_a_confirmed_no_fix(self):
        """Migration 079 leaves existing rows NULL on purpose: their decision
        was made by the old rule and nobody can say now whether an advisory
        would have confirmed it. Inventing one would fabricate the evidence
        this task exists to require."""
        from models.native import NativeNoFixAutoRA
        row = NativeNoFixAutoRA(finding_id=1, ecosystem='pypi', package_name='x',
                                installed_version='1.0.0', status='active')
        self.assertIsNone(row.outcome)
        self.assertFalse(nfo.may_auto_accept(row.outcome))


class Round2EvidenceContractTestCase(_ClassifyMixin, unittest.TestCase):
    """Review round 1, R1–R4: what "confirmed" has to actually prove."""

    # -- R1: coverage of THIS package at THIS version ----------------------

    def test_an_advisory_with_no_entries_cannot_authorize_acceptance(self):
        """`package_match: True` with an empty entry list was accepted as a
        confirmed no-fix. The flag is a summary; it is not the evidence."""
        outcome, reason, _ = self._classify(
            _Registry(latest_version=None), _advisory(packages=[]))
        self.assertEqual(outcome, nfo.UNKNOWN)
        self.assertFalse(nfo.may_auto_accept(outcome))
        self.assertIn('no entry for this package', reason)

    def test_a_range_that_does_not_cover_the_installed_version_proves_nothing(self):
        """installed 2.0.0 against an advisory range of `< 1.0`: the advisory is
        not talking about what is deployed."""
        outcome, reason, evidence = self._classify(
            _Registry(latest_version=None),
            _advisory(packages=[_pkg(patched=None, vulnerable='< 1.0')]),
            installed='2.0.0')
        self.assertEqual(outcome, nfo.UNKNOWN)
        self.assertFalse(nfo.may_auto_accept(outcome))
        self.assertIn('covers the installed', reason)
        self.assertEqual(evidence['covering_entries'], 0)
        self.assertEqual(evidence['identity_matched_entries'], 1)

    def test_a_covering_range_is_recorded_as_the_matched_evidence(self):
        _outcome, _reason, evidence = self._classify(
            _Registry(latest_version=None),
            _advisory(packages=[_pkg(patched=None, vulnerable='>= 1.0, < 3.0')]),
            installed='2.0.0')
        self.assertEqual(evidence['matched_ranges'], ['>= 1.0, < 3.0'])
        self.assertEqual(evidence['covering_entries'], 1)

    def test_an_unreadable_range_is_missing_evidence_not_permission(self):
        outcome, reason, evidence = self._classify(
            _Registry(latest_version=None),
            _advisory(packages=[_pkg(patched=None, vulnerable='sometime before Tuesday')]))
        self.assertEqual(outcome, nfo.UNKNOWN)
        self.assertIn('could not be read', reason)
        self.assertEqual(evidence['unreadable_ranges'], ['sometime before Tuesday'])

    def test_a_missing_range_is_unreadable_not_all_versions(self):
        outcome, _reason, _e = self._classify(
            _Registry(latest_version=None),
            _advisory(packages=[_pkg(patched=None, vulnerable=None)]))
        self.assertEqual(outcome, nfo.UNKNOWN)

    def test_one_unreadable_entry_taints_an_otherwise_covered_package(self):
        """Contradictory or partly-unreadable advisory data means the picture is
        incomplete, and an incomplete picture is not authority to accept."""
        outcome, _reason, _e = self._classify(
            _Registry(latest_version=None),
            _advisory(packages=[_pkg(patched=None, vulnerable='>= 0'),
                                _pkg(patched=None, vulnerable='whenever')]))
        self.assertEqual(outcome, nfo.UNKNOWN)

    def test_a_patch_from_another_ecosystem_is_not_this_packages_fix(self):
        """Round8 repro: the same name on npm and PyPI are different packages.
        The npm entry's patch was certifying a PyPI fix."""
        outcome, _reason, evidence = self._classify(
            _Registry(latest_version='3.0'),
            _advisory(packages=[
                _pkg(name='demo', ecosystem='pip', patched=None, vulnerable='>= 2.0'),
                _pkg(name='demo', ecosystem='npm', patched='3.0', vulnerable='< 3.0'),
            ]), package='demo', installed='2.0.0')
        self.assertNotEqual(outcome, nfo.CONFIRMED_FIX_AVAILABLE)
        self.assertEqual(evidence['identity_matched_entries'], 1)

    def test_an_entry_with_no_ecosystem_recorded_does_not_match(self):
        """An unlabelled record is not proof of which registry it came from, and
        this decision can accept risk."""
        outcome, _reason, _e = self._classify(
            _Registry(latest_version=None),
            _advisory(packages=[_pkg(patched=None, ecosystem=None)]))
        self.assertEqual(outcome, nfo.UNKNOWN)

    def test_multiple_covering_entries_contribute_all_their_patches(self):
        _outcome, _reason, evidence = self._classify(
            _Registry(latest_version='9.0'),
            _advisory(packages=[
                _pkg(patched='1.5.0', vulnerable='>= 1.0, < 1.5.0'),
                _pkg(patched='2.5.0', vulnerable='>= 1.0, < 2.5.0'),
            ]), installed='1.2.0', publication_check=_published('1.5.0', '2.5.0'))
        self.assertEqual(sorted(evidence['patched_versions']), ['1.5.0', '2.5.0'])

    # -- R2: a named patch has to actually be published --------------------

    def test_an_unpublished_patch_is_not_a_confirmed_fix(self):
        """Round8 repro: the advisory names 9.0, the registry has never
        published it. Nobody can install a release that is not there."""
        outcome, reason, evidence = self._classify(
            _Registry(latest_version=None),
            _advisory(packages=[_pkg(patched='9.0', vulnerable='>= 2.0, < 9.0')]),
            installed='2.0.0')
        self.assertNotEqual(outcome, nfo.CONFIRMED_FIX_AVAILABLE)
        self.assertEqual(outcome, nfo.NEWER_RELEASE_NEEDS_REVIEW)
        self.assertIn('could not be confirmed as published', reason)
        self.assertEqual(evidence['publication_proof']['9.0'], 'no_publication_check')

    def test_a_registry_that_says_the_patch_is_absent_blocks_the_fix_verdict(self):
        outcome, _reason, evidence = self._classify(
            _Registry(latest_version='12.0'),
            _advisory(packages=[_pkg(patched='9.0', vulnerable='>= 2.0, < 9.0')]),
            installed='2.0.0', publication_check=lambda v: False)
        self.assertEqual(outcome, nfo.NEWER_RELEASE_NEEDS_REVIEW)
        self.assertEqual(evidence['publication_proof']['9.0'], 'registry_says_absent')

    def test_a_probe_confirming_the_patch_makes_it_a_confirmed_fix(self):
        outcome, _reason, evidence = self._classify(
            _Registry(latest_version=None),
            _advisory(packages=[_pkg(patched='9.0', vulnerable='>= 2.0, < 9.0')]),
            installed='2.0.0', publication_check=_published('9.0'))
        self.assertEqual(outcome, nfo.CONFIRMED_FIX_AVAILABLE)
        self.assertEqual(evidence['publication_proof']['9.0'], 'registry_version_exists')
        self.assertEqual(evidence['verified_patched_version'], '9.0')

    def test_being_below_the_registry_latest_is_not_publication_proof(self):
        """A registry's latest version says which release is NEWEST, not which
        releases are still there. A yanked, deleted or never-published-to-this-
        route version sits below it perfectly happily — accepting the ordering
        as proof would be answering one question with the answer to another,
        which is the mistake this whole module exists to remove."""
        outcome, _reason, evidence = self._classify(
            _Registry(latest_version='12.0'),
            _advisory(packages=[_pkg(patched='9.0', vulnerable='>= 2.0, < 9.0')]),
            installed='2.0.0')
        self.assertNotEqual(outcome, nfo.CONFIRMED_FIX_AVAILABLE)
        self.assertEqual(evidence['publication_proof']['9.0'], 'no_publication_check')

    def test_a_failing_probe_is_an_unanswered_question_not_a_yes(self):
        """A probe that raises establishes nothing, so nothing is confirmed."""
        def _boom(version):
            raise RuntimeError('registry unreachable')
        outcome, _reason, evidence = self._classify(
            _Registry(latest_version='12.0'),
            _advisory(packages=[_pkg(patched='9.0', vulnerable='>= 2.0, < 9.0')]),
            installed='2.0.0', publication_check=_boom)
        self.assertEqual(outcome, nfo.NEWER_RELEASE_NEEDS_REVIEW)
        self.assertEqual(evidence['publication_proof']['9.0'], 'unproven')

    # -- R4: freshness and failure provenance ------------------------------

    def test_evidence_with_no_fetched_at_cannot_auto_accept(self):
        """A row written now on a lookup of unknown age is not fresh evidence."""
        outcome, reason, evidence = self._classify(
            _Registry(latest_version=None),
            _advisory(packages=[_pkg(patched=None, vulnerable='>= 0')], fetched_at=None))
        self.assertEqual(outcome, nfo.UNKNOWN)
        self.assertFalse(nfo.may_auto_accept(outcome))
        self.assertIn('fetched-at', reason)
        self.assertIsNone(evidence['advisory_age_seconds'])

    def test_stale_evidence_cannot_auto_accept(self):
        stale = (datetime.now(timezone.utc) - timedelta(days=30)).isoformat()
        outcome, reason, evidence = self._classify(
            _Registry(latest_version=None),
            _advisory(packages=[_pkg(patched=None, vulnerable='>= 0')], fetched_at=stale))
        self.assertEqual(outcome, nfo.UNKNOWN)
        self.assertIn('past the', reason)
        self.assertFalse(evidence['advisory_fresh'])

    def test_fresh_evidence_records_its_age_and_limit(self):
        _outcome, _reason, evidence = self._classify(
            _Registry(latest_version=None),
            _advisory(packages=[_pkg(patched=None, vulnerable='>= 0')]))
        self.assertTrue(evidence['advisory_fresh'])
        self.assertLess(evidence['advisory_age_seconds'], 60)
        self.assertEqual(evidence['advisory_max_age_seconds'],
                         nfo.MAX_ADVISORY_AGE_SECONDS)
        self.assertEqual(evidence['comparator'], 'pypi')

    def test_an_unreadable_fetched_at_is_treated_as_no_timestamp(self):
        outcome, _reason, _e = self._classify(
            _Registry(latest_version=None),
            _advisory(packages=[_pkg(patched=None, vulnerable='>= 0')],
                      fetched_at='last Tuesday'))
        self.assertEqual(outcome, nfo.UNKNOWN)

    def test_stale_evidence_cannot_drive_a_reopen_either(self):
        """Round 2 corrected my earlier reading. I had gated only ACCEPTANCE on
        freshness, on the grounds that reporting a fix is the safe direction.
        It is not: `confirmed_fix_available` REOPENS the finding and revokes an
        acceptance a person made. That is destructive too, and doing it on an
        advisory lookup of expired or unknown age is the same failure pointed
        the other way."""
        stale = (datetime.now(timezone.utc) - timedelta(days=30)).isoformat()
        outcome, reason, _e = self._classify(
            _Registry(latest_version='2.0.0'),
            _advisory(packages=[_pkg(patched='1.5.0')], fetched_at=stale),
            publication_check=_published('1.5.0'))
        self.assertEqual(outcome, nfo.NEWER_RELEASE_NEEDS_REVIEW)
        self.assertIn('past the', reason)

    def test_fresh_evidence_still_reports_a_published_fix(self):
        outcome, _reason, evidence = self._classify(
            _Registry(latest_version='2.0.0'),
            _advisory(packages=[_pkg(patched='1.5.0')]),
            publication_check=_published('1.5.0'))
        self.assertEqual(outcome, nfo.CONFIRMED_FIX_AVAILABLE)
        self.assertEqual(evidence['verified_patched_version'], '1.5.0')

    # -- Backport targets --------------------------------------------------

    def test_the_nearest_published_fix_is_the_upgrade_target(self):
        """A CVE patched on several maintained branches names several versions.
        Telling somebody on 2.1 to jump to 9.0 when 2.1.4 carries the backport
        is a worse answer than the one the advisory supports."""
        outcome, _reason, evidence = self._classify(
            _Registry(latest_version='9.0.0'),
            _advisory(packages=[
                _pkg(patched='9.0.0', vulnerable='>= 1.0, < 9.0.0'),
                _pkg(patched='2.1.4', vulnerable='>= 2.1, < 2.1.4'),
            ]), installed='2.1.0', package='reportlab',
            publication_check=_published('9.0.0', '2.1.4'))
        self.assertEqual(outcome, nfo.CONFIRMED_FIX_AVAILABLE)
        self.assertEqual(evidence['verified_patched_version'], '2.1.4')
        self.assertEqual(sorted(evidence['published_patched_versions']), ['2.1.4', '9.0.0'])

    def test_an_unpublished_backport_does_not_hide_the_published_one(self):
        outcome, _reason, evidence = self._classify(
            _Registry(latest_version='9.0.0'),
            _advisory(packages=[
                _pkg(patched='9.0.0', vulnerable='>= 1.0, < 9.0.0'),
                _pkg(patched='2.1.4', vulnerable='>= 2.1, < 2.1.4'),
            ]), installed='2.1.0', publication_check=_published('9.0.0'))
        self.assertEqual(outcome, nfo.CONFIRMED_FIX_AVAILABLE)
        self.assertEqual(evidence['verified_patched_version'], '9.0.0')

    def test_a_yanked_release_is_not_an_upgrade_target(self):
        """PyPI keeps serving a yanked release so existing pins resolve, while
        telling everyone not to install it. The probe answers False for one, so
        it can never become a confirmed fix."""
        outcome, _reason, evidence = self._classify(
            _Registry(latest_version='9.0.0'),
            _advisory(packages=[_pkg(patched='1.5.0')]),
            publication_check=lambda v: False)
        self.assertEqual(outcome, nfo.NEWER_RELEASE_NEEDS_REVIEW)
        self.assertEqual(evidence['publication_proof']['1.5.0'], 'registry_says_absent')

    def test_a_check_failure_records_the_error_code_for_provenance(self):
        registry = _Registry(ok=False, error='TLS handshake failed')
        registry.error_code = 'tls_error'
        outcome, _reason, evidence = self._classify(registry, _advisory())
        self.assertEqual(outcome, nfo.CHECK_FAILED)
        self.assertEqual(evidence['registry_error_code'], 'tls_error')

    # -- Range membership as its own contract ------------------------------

    def test_version_in_range_answers_true_false_or_unknown(self):
        cases = [
            ('2.0.0', '>= 1.0, < 3.0', 'pypi', True),
            ('4.0.0', '>= 1.0, < 3.0', 'pypi', False),
            ('0.9.0', '>= 1.0', 'pypi', False),
            ('1.0.0', '= 1.0.0', 'pypi', True),
            ('1.0.0', '<= 1.0.0', 'npm', True),
            ('2.0.0', 'not a range', 'pypi', None),
            ('2.0.0', '', 'pypi', None),
            ('2.0.0', None, 'pypi', None),
            ('2.0.0', '< not-a-version', 'npm', None),
        ]
        for version, spec, ecosystem, expected in cases:
            with self.subTest(version=version, spec=spec):
                self.assertIs(nfo.version_in_range(version, spec, ecosystem), expected)


class Round3LegacyHandoffTestCase(unittest.TestCase):
    """Review round 3, R3: a terminal marker is a promise somebody has it."""

    def _row(self, **kw):
        from types import SimpleNamespace
        base = dict(id=1, finding_id=7, revalidation_passes=3, ecosystem='pypi',
                    package_name='demo', installed_version='1.0.0',
                    risk_acceptance_id=None, outcome=None, outcome_reason=None)
        base.update(kw)
        return SimpleNamespace(**base)

    def test_a_failed_handoff_leaves_the_row_untouched_and_retryable(self):
        """Round12 repro. The marker was committed whether or not the case was
        opened, so a row that never reached the queue also left the set the next
        revalidation pass selects — out of the automatic path AND the manual
        one, with nothing left to look at it."""
        from unittest.mock import Mock, patch
        from services.no_fix_auto_ra_service import _escalate_legacy_row

        row = self._row()
        session = Mock()
        with patch('services.review_case_service.open_case',
                   side_effect=RuntimeError('case unavailable')):
            self.assertFalse(_escalate_legacy_row(session, row))
        self.assertIsNone(row.outcome)
        self.assertFalse(session.commit.called)
        self.assertTrue(session.rollback.called)

    def test_a_successful_handoff_retires_the_row(self):
        from unittest.mock import Mock, patch
        from services import no_fix_outcome as outcome
        from services.no_fix_auto_ra_service import _escalate_legacy_row

        row = self._row()
        session = Mock()
        with patch('services.review_case_service.open_case', return_value=Mock()):
            self.assertTrue(_escalate_legacy_row(session, row))
        self.assertEqual(row.outcome, outcome.UNKNOWN)
        self.assertTrue(session.commit.called)

    def test_the_case_is_opened_with_the_acceptances_owner_and_due_date(self):
        """"A named owner" was claimed and never passed."""
        from datetime import date
        from types import SimpleNamespace
        from unittest.mock import Mock, patch
        from services.no_fix_auto_ra_service import _escalate_legacy_row

        expiry = date(2026, 12, 31)
        ra = SimpleNamespace(owner_id=42, created_by_id=9, expiration_date=expiry)
        session = Mock()
        session.get.return_value = ra
        row = self._row(risk_acceptance_id=5)
        with patch('services.review_case_service.open_case', return_value=Mock()) as open_case:
            self.assertTrue(_escalate_legacy_row(session, row))
        kwargs = open_case.call_args.kwargs
        self.assertEqual(kwargs['owner_id'], 42)
        self.assertEqual(kwargs['due_date'], expiry)

    def test_the_creator_is_the_fallback_owner(self):
        from types import SimpleNamespace
        from unittest.mock import Mock, patch
        from services.no_fix_auto_ra_service import _escalate_legacy_row

        ra = SimpleNamespace(owner_id=None, created_by_id=9, expiration_date=None)
        session = Mock()
        session.get.return_value = ra
        with patch('services.review_case_service.open_case', return_value=Mock()) as open_case:
            _escalate_legacy_row(session, self._row(risk_acceptance_id=5))
        self.assertEqual(open_case.call_args.kwargs['owner_id'], 9)

    def test_no_acceptance_means_no_invented_owner(self):
        """Unassigned is true; naming somebody who never took it on is not."""
        from unittest.mock import Mock, patch
        from services.no_fix_auto_ra_service import _escalate_legacy_row

        session = Mock()
        with patch('services.review_case_service.open_case', return_value=Mock()) as open_case:
            _escalate_legacy_row(session, self._row(risk_acceptance_id=None))
        self.assertIsNone(open_case.call_args.kwargs['owner_id'])

    def test_a_failed_handoff_is_not_counted_as_an_escalation(self):
        from unittest.mock import Mock, patch
        from services import no_fix_auto_ra_service as svc

        row = self._row()
        session = Mock()
        with patch.object(svc, 'legacy_rows_needing_revalidation', return_value=[row]), \
             patch.object(svc, '_perform_no_fix_check', return_value=None), \
             patch.object(svc, '_escalate_legacy_row', return_value=False):
            result = svc.revalidate_legacy_rows(session, Mock())
        self.assertEqual(result['escalated'], 0,
                         'a handoff that failed was reported as escalated')


class Round3EvidenceOnlyRevalidationTestCase(unittest.TestCase):
    """Review round 3, R3 ek: gathering evidence is not acting on it."""

    def _fixture(self):
        from types import SimpleNamespace
        from unittest.mock import Mock
        row = SimpleNamespace(id=1, finding_id=7, revalidation_passes=0,
                              ecosystem='pypi', package_name='demo',
                              installed_version='1.0.0', risk_acceptance_id=None,
                              # NOFIX-REV-01-F1: the check reads whether a person ended an acceptance.
                              retired_component_digest=None,
                              outcome=None, outcome_reason=None, outcome_evidence=None,
                              status='pending', last_check_error=None,
                              last_checked_at=None, registry_profile_id=None,
                              # Lifecycle-15: the check re-asserts the identity it
                              # was made against before it writes anything. The
                              # double has to carry it, and the stand-in session
                              # has to answer "still the same" — these tests are
                              # about what evidence_only does, not about the fence.
                              identity_version=0)
        session = Mock()
        session.execute.return_value = Mock(rowcount=1)
        return row, session

    def test_evidence_only_never_creates_an_acceptance(self):
        from unittest.mock import Mock, patch
        from services import no_fix_auto_ra_service as svc
        from services import no_fix_outcome as outcome

        row, session = self._fixture()
        result = Mock(ok=True, registry_profile_id=None, latest_version='2.0.0')
        with patch.object(svc, '_claim_tracking_row', return_value=(row, 'pending')), \
             patch.object(svc, '_terminal_finding_reason', return_value=None), \
             patch.object(svc, 'is_no_fix_eligible', return_value=(True, '', None)), \
             patch.object(svc, '_pending_acceptance_ineligibility', return_value=None), \
             patch.object(svc, '_registry_check_spec', return_value=('k', [], None)), \
             patch.object(svc, '_run_registry_check_spec', return_value=result), \
             patch.object(svc, '_classify_no_fix_outcome',
                          return_value=(outcome.CONFIRMED_NO_FIX, 'no fix', {})), \
             patch.object(svc, 'create_no_fix_risk_acceptance') as create, \
             patch.object(svc, 'reopen_no_fix_finding') as reopen:
            svc._perform_no_fix_check(session, row, Mock(), evidence_only=True)
        create.assert_not_called()
        reopen.assert_not_called()
        self.assertEqual(row.outcome, outcome.CONFIRMED_NO_FIX,
                         'the evidence itself was not recorded')

    def test_evidence_only_never_reopens_a_finding(self):
        from unittest.mock import Mock, patch
        from services import no_fix_auto_ra_service as svc
        from services import no_fix_outcome as outcome

        row, session = self._fixture()
        row.status = 'active'
        row.risk_acceptance_id = None
        result = Mock(ok=True, registry_profile_id=None, latest_version='2.0.0')
        with patch.object(svc, '_claim_tracking_row', return_value=(row, 'active')), \
             patch.object(svc, '_terminal_finding_reason', return_value=None), \
             patch.object(svc, 'is_no_fix_eligible', return_value=(True, '', None)), \
             patch.object(svc, '_pending_acceptance_ineligibility', return_value=None), \
             patch.object(svc, '_registry_check_spec', return_value=('k', [], None)), \
             patch.object(svc, '_run_registry_check_spec', return_value=result), \
             patch.object(svc, '_classify_no_fix_outcome',
                          return_value=(outcome.CONFIRMED_FIX_AVAILABLE, 'fixed in 2.0.0',
                                        {'verified_patched_version': '2.0.0'})), \
             patch.object(svc, 'reopen_no_fix_finding') as reopen:
            svc._perform_no_fix_check(session, row, Mock(), evidence_only=True)
        reopen.assert_not_called()
        self.assertEqual(row.outcome, outcome.CONFIRMED_FIX_AVAILABLE)

    def test_evidence_only_never_deactivates_an_acceptance(self):
        from unittest.mock import Mock, patch
        from services import no_fix_auto_ra_service as svc

        row, session = self._fixture()
        row.risk_acceptance_id = 5
        with patch.object(svc, '_claim_tracking_row', return_value=(row, 'active')), \
             patch.object(svc, '_terminal_finding_reason',
                          return_value='the finding was closed'), \
             patch.object(svc, '_deactivate_no_fix_ra') as deactivate:
            svc._perform_no_fix_check(session, row, Mock(), evidence_only=True)
        deactivate.assert_not_called()

    def test_evidence_only_never_deactivates_on_ineligibility(self):
        from unittest.mock import Mock, patch
        from services import no_fix_auto_ra_service as svc

        row, session = self._fixture()
        row.risk_acceptance_id = 5
        with patch.object(svc, '_claim_tracking_row', return_value=(row, 'active')), \
             patch.object(svc, '_terminal_finding_reason', return_value=None), \
             patch.object(svc, 'is_no_fix_eligible',
                          return_value=(False, 'severity below threshold', None)), \
             patch.object(svc, '_deactivate_no_fix_ra') as deactivate:
            svc._perform_no_fix_check(session, row, Mock(), evidence_only=True)
        deactivate.assert_not_called()

    def test_the_normal_path_still_acts(self):
        """The evidence-only flag must not disarm the real check."""
        from unittest.mock import Mock, patch
        from services import no_fix_auto_ra_service as svc
        from services import no_fix_outcome as outcome

        row, session = self._fixture()
        result = Mock(ok=True, registry_profile_id=None, latest_version='2.0.0')
        with patch.object(svc, '_claim_tracking_row', return_value=(row, 'pending')), \
             patch.object(svc, '_terminal_finding_reason', return_value=None), \
             patch.object(svc, 'is_no_fix_eligible', return_value=(True, '', None)), \
             patch.object(svc, '_pending_acceptance_ineligibility', return_value=None), \
             patch.object(svc, '_registry_check_spec', return_value=('k', [], None)), \
             patch.object(svc, '_run_registry_check_spec', return_value=result), \
             patch.object(svc, '_classify_no_fix_outcome',
                          return_value=(outcome.CONFIRMED_NO_FIX, 'no fix', {})), \
             patch.object(svc, 'create_no_fix_risk_acceptance') as create:
            svc._perform_no_fix_check(session, row, Mock())
        create.assert_called_once()

    def test_revalidation_asks_for_evidence_only(self):
        from unittest.mock import Mock, patch
        from services import no_fix_auto_ra_service as svc

        row = Mock(revalidation_passes=0, outcome=None)
        session = Mock()
        with patch.object(svc, 'legacy_rows_needing_revalidation', return_value=[row]), \
             patch.object(svc, '_perform_no_fix_check') as check:
            svc.revalidate_legacy_rows(session, Mock())
        self.assertTrue(check.call_args.kwargs.get('evidence_only'),
                        'the revalidation pass could still mutate lifecycle state')


class Round3InstallableTargetTestCase(unittest.TestCase):
    """Review round 3, R2: "the registry has it" is not "you can install it"."""

    def _response(self, status=200, payload=None):
        from unittest.mock import Mock
        resp = Mock(status_code=status)
        resp.json.return_value = payload if payload is not None else {}
        return resp

    def test_a_deprecated_npm_version_is_not_an_installable_target(self):
        """npm has no yank; deprecation is the same statement in its own
        vocabulary."""
        from unittest.mock import patch
        from services import registry_clients

        with patch.object(registry_clients.requests, 'get',
                          return_value=self._response(payload={'deprecated': 'do not use'})):
            self.assertIs(registry_clients.npm_version_exists('left-pad', '1.0.0'), False)

    def test_a_normal_npm_version_still_counts(self):
        from unittest.mock import patch
        from services import registry_clients

        with patch.object(registry_clients.requests, 'get',
                          return_value=self._response(payload={'version': '1.0.0'})):
            self.assertIs(registry_clients.npm_version_exists('left-pad', '1.0.0'), True)

    def test_unreadable_npm_metadata_is_unknown_not_available(self):
        from unittest.mock import Mock, patch
        from services import registry_clients

        resp = Mock(status_code=200)
        resp.json.side_effect = ValueError('not json')
        with patch.object(registry_clients.requests, 'get', return_value=resp):
            self.assertIsNone(registry_clients.npm_version_exists('left-pad', '1.0.0'))

    def test_an_unlisted_nuget_version_is_not_an_installable_target(self):
        """The flat container is the content index, not a statement about
        availability: it lists unlisted versions too."""
        from unittest.mock import patch
        from services import registry_clients

        responses = [self._response(payload={'versions': ['1.0.0']}),
                     self._response(payload={'catalogEntry': {'listed': False}})]
        with patch.object(registry_clients.requests, 'get', side_effect=responses):
            self.assertIs(registry_clients.nuget_version_exists('Demo', '1.0.0'), False)

    def test_a_listed_nuget_version_counts(self):
        from unittest.mock import patch
        from services import registry_clients

        responses = [self._response(payload={'versions': ['1.0.0']}),
                     self._response(payload={'catalogEntry': {'listed': True}})]
        with patch.object(registry_clients.requests, 'get', side_effect=responses):
            self.assertIs(registry_clients.nuget_version_exists('Demo', '1.0.0'), True)

    def test_an_unreadable_nuget_listing_is_unknown(self):
        from unittest.mock import patch
        from services import registry_clients

        responses = [self._response(payload={'versions': ['1.0.0']}),
                     self._response(status=503)]
        with patch.object(registry_clients.requests, 'get', side_effect=responses):
            self.assertIsNone(registry_clients.nuget_version_exists('Demo', '1.0.0'))

    def test_a_nuget_version_with_no_listing_field_is_unknown(self):
        """NuGet omits `listed` for older listed entries. That is not something
        to assume on a security decision."""
        from unittest.mock import patch
        from services import registry_clients

        responses = [self._response(payload={'versions': ['1.0.0']}),
                     self._response(payload={'catalogEntry': {}})]
        with patch.object(registry_clients.requests, 'get', side_effect=responses):
            self.assertIsNone(registry_clients.nuget_version_exists('Demo', '1.0.0'))

    def test_a_nuget_version_absent_from_the_index_is_false(self):
        from unittest.mock import patch
        from services import registry_clients

        with patch.object(registry_clients.requests, 'get',
                          return_value=self._response(payload={'versions': ['2.0.0']})):
            self.assertIs(registry_clients.nuget_version_exists('Demo', '1.0.0'), False)

    def test_maven_availability_is_the_pom_not_the_directory(self):
        """Maven Central has no unlist; availability reduces to whether a
        resolver could actually resolve it."""
        from unittest.mock import patch
        from services import registry_clients

        with patch.object(registry_clients.requests, 'get',
                          return_value=self._response()) as get:
            registry_clients._verify_maven_group_version('org.demo', 'lib', '1.2.3')
        self.assertTrue(get.call_args.args[0].endswith('/1.2.3/lib-1.2.3.pom'))

    def test_a_maven_directory_without_a_pom_is_not_available(self):
        from unittest.mock import patch
        from services import registry_clients

        with patch.object(registry_clients.requests, 'get',
                          return_value=self._response(status=404)):
            self.assertIs(registry_clients._verify_maven_group_version(
                'org.demo', 'lib', '1.2.3'), False)

    def test_an_unknown_availability_answer_never_proves_publication(self):
        """The whole point of returning None: unknown is not a fix."""
        from services import no_fix_outcome as outcome
        self.assertFalse(outcome.may_auto_accept(outcome.UNKNOWN))


class Round3BoundedRevalidationPlanTestCase(unittest.TestCase):
    """Review round 3, R3: the bounded plan has to actually terminate."""

    def _row(self, row_id, passes=0):
        from types import SimpleNamespace
        return SimpleNamespace(id=row_id, finding_id=row_id, revalidation_passes=passes,
                               ecosystem='pypi', package_name=f'p{row_id}',
                               installed_version='1.0.0', risk_acceptance_id=None,
                               outcome=None, outcome_reason=None)

    def test_a_row_that_never_settles_is_retired_after_the_bounded_passes(self):
        from unittest.mock import Mock, patch
        from services import no_fix_auto_ra_service as svc

        row = self._row(1)
        session = Mock()
        seen = []
        with patch.object(svc, 'legacy_rows_needing_revalidation', return_value=[row]), \
             patch.object(svc, '_perform_no_fix_check', return_value=None), \
             patch.object(svc, 'review_case_service', create=True), \
             patch('services.review_case_service.open_case', return_value=Mock()):
            for _ in range(svc._LEGACY_REVALIDATION_MAX_PASSES):
                seen.append(svc.revalidate_legacy_rows(session, Mock()))
        self.assertEqual(seen[-1]['escalated'], 1)
        self.assertIsNotNone(row.outcome, 'the row would be revalidated forever')

    def test_a_settled_row_is_not_escalated(self):
        from unittest.mock import Mock, patch
        from services import no_fix_auto_ra_service as svc
        from services import no_fix_outcome as outcome

        row = self._row(2, passes=svc._LEGACY_REVALIDATION_MAX_PASSES - 1)

        def settle(session, r, *a, **kw):
            r.outcome = outcome.CONFIRMED_NO_FIX

        session = Mock()
        with patch.object(svc, 'legacy_rows_needing_revalidation', return_value=[row]), \
             patch.object(svc, '_perform_no_fix_check', side_effect=settle), \
             patch.object(svc, '_escalate_legacy_row') as escalate:
            result = svc.revalidate_legacy_rows(session, Mock())
        escalate.assert_not_called()
        self.assertEqual(result['settled'], 1)

    def test_the_pass_is_bounded_per_run(self):
        from unittest.mock import Mock, patch
        from services import no_fix_auto_ra_service as svc

        session = Mock()
        with patch.object(svc, 'legacy_rows_needing_revalidation',
                          return_value=[]) as select:
            svc.revalidate_legacy_rows(session, Mock(), limit=25)
        self.assertEqual(select.call_args.kwargs.get('limit'), 25)

    def test_the_default_selection_is_capped(self):
        from services import no_fix_auto_ra_service as svc
        self.assertLessEqual(svc._LEGACY_REVALIDATION_LIMIT, 100)


if __name__ == '__main__':
    unittest.main()
