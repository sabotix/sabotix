"""ADV-28 part 2: the `file_is_advisory_package` blocker, the dry run's keys, the Advisory tab's line, the finding
card's sentence and the dismissal note.

Production case 124736: Dependency-Check named `spring-webmvc-7.0.7.jar` `spring-core`; CVE-2026-41844's advisory names
`org.springframework:spring-webmvc`. The content check compared spring-core and closed it. Plan:
internal plan ADV-28.
"""
import os
import sys
import unittest
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests.adv28_support import NETTY, Adv28Case

WEBMVC = 'org.springframework:spring-webmvc'
IN_RANGE = '>= 7.0.0, < 7.0.8'


class BlockerTestCase(Adv28Case):
    PREFIX = 'adv28b'

    def _case(self, rng=IN_RANGE, **verdict):
        finding = self.finding('spring-core', '7.0.7', jar='spring-webmvc-7.0.7.jar')
        return finding, self.verdict(finding, [(WEBMVC, rng)], **verdict)

    def test_the_scanned_jar_is_the_advisory_package_in_range(self):
        from services import advisory_content_service as acs
        finding, verdict = self._case()
        self.assertEqual(self.blocker(finding, verdict), acs.BLOCK_FILE_IS_ADVISORY_PACKAGE)
        self.assertEqual(acs.file_is_advisory_package(finding, verdict),
                         {'package': WEBMVC, 'version': '7.0.7', 'in_range': True, 'file': 'spring-webmvc-7.0.7.jar',
                          'scanner_package': 'org.springframework:spring-core'})

    def test_a_version_that_cannot_be_compared_blocks_too(self):
        from services import advisory_content_service as acs
        finding, verdict = self._case(rng='>= banana')
        self.assertEqual(self.blocker(finding, verdict), acs.BLOCK_FILE_IS_ADVISORY_PACKAGE)
        self.assertIsNone(acs.file_is_advisory_package(finding, verdict)['in_range'])

    def test_out_of_range_does_not_block(self):
        from services import advisory_content_service as acs
        finding, verdict = self._case(rng='< 7.0.0')
        self.assertIsNone(acs.file_is_advisory_package(finding, verdict))
        self.assertIsNone(self.blocker(finding, verdict))

    def test_a_longer_artifact_name_is_not_the_advisory_package(self):
        from services import advisory_content_service as acs
        finding = self.finding('netty-transport', '4.1.132.Final', group=NETTY,
                               jar='netty-codec-dns-4.1.132.Final.jar')
        verdict = self.verdict(finding, [('io.netty:netty-codec', '< 4.1.133')])
        self.assertIsNone(acs.file_is_advisory_package(finding, verdict))
        other = self.finding('netty-transport', '4.1.132.Final', group=NETTY, jar='netty-codec-4.1.132.Final.jar',
                             cve='CVE-2026-42580')
        other_verdict = self.verdict(other, [('io.netty:netty-codec-dns', '< 4.1.133')])
        self.assertIsNone(acs.file_is_advisory_package(other, other_verdict))

    def test_the_scanners_own_jar_is_judged_as_before(self):
        finding = self.finding('spring-core', '7.0.7')
        verdict = self.verdict(finding, [(WEBMVC, IN_RANGE)])
        self.assertIsNone(self.blocker(finding, verdict))

    def test_order_after_verdict_not_checked_before_already_acted(self):
        from services import advisory_content_service as acs
        finding, verdict = self._case(verdict='match')
        self.assertEqual(self.blocker(finding, verdict), acs.BLOCK_VERDICT_NOT_CHECKED)
        finding2 = self.finding('spring-core', '7.0.7', jar='spring-webmvc-7.0.7.jar', cve='CVE-2026-41845')
        verdict2 = self.verdict(finding2, [(WEBMVC, IN_RANGE)], auto_action=acs.AUTO_DISMISSED)
        self.assertEqual(self.blocker(finding2, verdict2), acs.BLOCK_FILE_IS_ADVISORY_PACKAGE)
        finding3 = self.finding('spring-core', '7.0.7', jar='spring-webmvc-7.0.7.jar', cve='CVE-2026-41846')
        verdict3 = self.verdict(finding3, [(WEBMVC, IN_RANGE)], content_result='carries_code')
        self.assertEqual(self.blocker(finding3, verdict3), acs.BLOCK_NOT_ABSENT)

    def test_closing_leaves_it_open_and_counts_it(self):
        from models.native import NativeFinding
        from services import advisory_content_service as acs
        finding, _verdict = self._case()
        settings = self.app.config['SETTINGS_SERVICE']
        settings.set('ADV_CONTENT_AUTO_DISMISS_ENABLED', 'true')
        try:
            stats = acs.apply_content_dismissals(self.db.session, settings=settings)
        finally:
            settings.set('ADV_CONTENT_AUTO_DISMISS_ENABLED', 'false')
        self.assertEqual(stats['dismissed'], 0)
        self.assertEqual(stats['blocked'], {acs.BLOCK_FILE_IS_ADVISORY_PACKAGE: 1})
        self.assertFalse(self.fresh(NativeFinding, finding.id).false_p)


class DryRunTestCase(Adv28Case):
    PREFIX = 'adv28d'

    def test_the_dry_run_keys(self):
        from services import advisory_content_service as acs
        held = self.finding('spring-core', '7.0.7', jar='spring-webmvc-7.0.7.jar')
        self.verdict(held, [(WEBMVC, IN_RANGE)])
        # A closure of the same shape (the class A error), and one whose file is not the advisory package.
        closed = self.finding('spring-core', '7.0.7', jar='spring-webmvc-7.0.7.jar', cve='CVE-2026-41845',
                              false_p=True)
        self.verdict(closed, [(WEBMVC, IN_RANGE)], auto_action=acs.AUTO_DISMISSED)
        relabel = self.finding('spring-core', '7.0.7', jar='spring-orm-7.0.7.jar', cve='CVE-2026-41846',
                               false_p=True)
        self.verdict(relabel, [(WEBMVC, IN_RANGE)], auto_action=acs.AUTO_DISMISSED)
        # The scanner's own jar, same CVE: the held finding's file row tracks it, so it would close.
        plain = self.finding('spring-core', '7.0.7')
        self.verdict(plain, [(WEBMVC, IN_RANGE)])
        summary = acs.dry_run_summary(self.db.session)
        self.assertEqual(summary['left_to_people'], {acs.BLOCK_FILE_IS_ADVISORY_PACKAGE: 1})
        self.assertEqual(summary['would_close'], 1)
        identities = summary['artifact_identity']
        self.assertEqual((identities['differs'], identities['differs_closed'], identities['differs_open']), (3, 2, 1))
        self.assertEqual(identities[acs.BLOCK_FILE_IS_ADVISORY_PACKAGE], 2)
        self.assertEqual(identities['compared'], 0)
        self.assertIn('absent_package', summary)

    def test_the_advisory_tab_line(self):
        from models.native import NativeAdvisoryContentRun
        self.db.session.add(NativeAdvisoryContentRun(
            computed_at=datetime(2026, 10, 14, 6, 15), trigger='sweep',
            summary={'would_close': 3, 'left_to_people': {'file_is_advisory_package': 2},
                     'artifact_identity': {'differs': 279}}))
        self.db.session.commit()
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = self.admin_id
            sess['_fresh'] = True
        html = client.get('/config/settings/advisory').data.decode()
        self.assertIn('data-file-is-advisory-package="2"', html)
        self.assertIn('2 left to people: their scanned file is the advisory package', html)
        self.assertIn('data-artifact-differs="279"', html)

    def test_a_run_stored_before_adv_28_draws_no_line(self):
        from models.native import NativeAdvisoryContentRun
        self.db.session.add(NativeAdvisoryContentRun(computed_at=datetime(2026, 10, 1, 6, 15), trigger='sweep',
                                                     summary={'would_close': 3, 'left_to_people': {}}))
        self.db.session.commit()
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = self.admin_id
            sess['_fresh'] = True
        html = client.get('/config/settings/advisory').data.decode()
        self.assertNotIn('data-file-is-advisory-package', html)
        self.assertNotIn('data-artifact-differs', html)


class CardAndNoteTestCase(Adv28Case):
    PREFIX = 'adv28c'

    def test_the_finding_card_names_the_file(self):
        finding = self.finding('spring-core', '7.0.7', jar='spring-webmvc-7.0.7.jar')
        self.verdict(finding, [(WEBMVC, IN_RANGE)])
        finding_id = finding.id
        self.db.session.remove()
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = self.admin_id
            sess['_fresh'] = True
        html = client.get(f'/finding/{finding_id}').data.decode()
        self.assertIn('data-artifact-identity="org.springframework:spring-webmvc"', html)
        self.assertIn('The scanned file is spring-webmvc-7.0.7.jar (org.springframework:spring-webmvc 7.0.7); the '
                      'scanner named it org.springframework:spring-core 7.0.7.', html)
        self.assertIn(f'data-file-is-advisory-package="{WEBMVC}"', html)

    def test_the_dismissal_note_names_the_file(self):
        from services import advisory_content_service as acs
        finding = self.finding('spring-core', '7.0.7', jar='spring-orm-7.0.7.jar')
        verdict = self.verdict(finding, [(WEBMVC, IN_RANGE)])
        note = acs._dismissal_note(self.db.session, finding, verdict)
        self.assertIn('The scanned file is spring-orm-7.0.7.jar (org.springframework:spring-orm 7.0.7); the scanner '
                      'named it org.springframework:spring-core 7.0.7.', note)


if __name__ == '__main__':
    unittest.main()
