"""UPG-01-UX: the upgrade plan page reads as one row per package (internal plan UPG-01, Ilerleme).

The calculation (`build`) and the CSV stay one row per installed version; the page folds them with
`upgrade_plan_service.group_packages`. These tests pin the fold (one row for two installed versions with one target,
a chip with its own target when the targets differ, a finding counted once), the "major" chip and how it is decided
(`no_fix_outcome.major_version`; none when a version cannot be read), the Issue column that shows only when a row on
the page has an issue, the summary band over the whole plan and the CSV that did not change.

Run with `vm_pytest.sh --guard-lite <wt> <label> tests/test_upg_01_ux.py -q -n 2`.
"""
import csv
import io
import os
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests import test_upg_01_page as page_tests


def row(name='left-pad', installed='1.0.0', target='1.3.0', ecosystem='npm', closes=None, kev=0, unknown_fix=0,
        unorderable=0, ids=(1,), environments=(1,), os_package=False, at_or_below=0):
    from services.upgrade_plan_service import UpgradeRow
    closes = {'High': 1} if closes is None else closes
    return UpgradeRow(ecosystem=ecosystem, name=name, installed=installed, target=target, closes=closes, kev=kev,
                      open=dict(closes), unknown_fix=unknown_fix, unorderable=unorderable, finding_ids=tuple(ids),
                      environment_ids=tuple(environments), os_package=os_package, at_or_below=at_or_below)


class MajorVersionTest(unittest.TestCase):

    def test_the_major_follows_the_ecosystems_own_reading(self):
        from services.no_fix_outcome import major_version
        self.assertEqual(major_version('10.1.54', 'maven'), 10)
        self.assertEqual(major_version('v2.1.0', 'npm'), 2)
        self.assertEqual(major_version('1.4.2', 'pypi'), 1)
        self.assertEqual(major_version('3', None), 3)

    def test_a_version_that_cannot_be_read_has_no_major(self):
        from services.no_fix_outcome import major_version
        for ecosystem in ('npm', 'pypi', 'maven', None):
            self.assertIsNone(major_version('not-a-version', ecosystem), ecosystem)
            self.assertIsNone(major_version(None, ecosystem), ecosystem)
            self.assertIsNone(major_version('', ecosystem), ecosystem)

    def test_a_row_is_a_major_upgrade_only_when_both_versions_are_read_and_the_target_is_higher(self):
        from services.upgrade_plan_service import _is_major_upgrade
        self.assertTrue(_is_major_upgrade(row(installed='1.9.0', target='2.0.0')))
        self.assertFalse(_is_major_upgrade(row(installed='1.0.0', target='1.3.0')))
        self.assertFalse(_is_major_upgrade(row(installed='weird', target='2.0.0')))
        self.assertFalse(_is_major_upgrade(row(installed='1.0.0', target='weird')))
        self.assertFalse(_is_major_upgrade(row(installed='1.0.0', target=None)))
        self.assertFalse(_is_major_upgrade(row(installed='1.0.0', target='2.0.0', os_package=True)))


class GroupTest(unittest.TestCase):

    def test_two_versions_of_a_package_are_one_package_with_one_target_and_each_finding_once(self):
        from services.upgrade_plan_service import group_packages, summary
        rows = [row(installed='1.0.0', ids=(1, 2), closes={'High': 2}, environments=(1,)),
                row(installed='1.2.0', ids=(3,), closes={'Critical': 1}, kev=1, environments=(2,))]
        packages = group_packages(rows)
        self.assertEqual(len(packages), 1)
        package = packages[0]
        self.assertEqual((package.target, package.closed_total, package.kev), ('1.3.0', 3, 1))
        self.assertEqual(package.closes, {'High': 2, 'Critical': 1})
        self.assertEqual(package.finding_ids, (1, 2, 3))
        self.assertEqual(package.environment_ids, (1, 2))
        self.assertFalse(package.targets_differ)
        self.assertEqual(summary(rows), {'packages': 1, 'closed': 3, 'critical': 1, 'high': 2, 'no_fix': 0,
                                   'at_or_below': 0})

    def test_at_or_below_is_summed_apart_from_no_fix_over_versions_and_packages(self):
        from services.upgrade_plan_service import group_packages, summary
        rows = [row(installed='1.0.0', unknown_fix=1, at_or_below=2), row(installed='1.2.0', at_or_below=1),
                row(name='other', target=None, closes={}, ids=(9,), at_or_below=4)]
        packages = {package.name: package for package in group_packages(rows)}
        self.assertEqual((packages['left-pad'].unknown_fix, packages['left-pad'].at_or_below), (1, 3))
        self.assertEqual((packages['other'].unknown_fix, packages['other'].at_or_below), (0, 4))
        self.assertEqual((summary(rows)['no_fix'], summary(rows)['at_or_below']), (1, 7))

    def test_the_headline_is_the_highest_target_and_the_chips_keep_their_own(self):
        from services.upgrade_plan_service import group_packages
        package = group_packages([row(installed='1.0.0', target='1.3.0'), row(installed='1.2.0', target='1.5.0')])[0]
        self.assertEqual(package.target, '1.5.0')
        self.assertTrue(package.targets_differ)
        self.assertEqual({entry.installed: entry.target for entry in package.versions},
                         {'1.0.0': '1.3.0', '1.2.0': '1.5.0'})

    def test_a_package_is_not_the_same_package_in_another_ecosystem(self):
        from services.upgrade_plan_service import group_packages
        packages = group_packages([row(ecosystem='npm'), row(ecosystem='pypi')])
        self.assertEqual(len(packages), 2)

    def test_the_major_flag_is_the_versions_own(self):
        from services.upgrade_plan_service import group_packages
        package = group_packages([row(installed='1.0.0', target='2.1.0'), row(installed='2.0.0', target='2.1.0')])[0]
        self.assertTrue(package.major)
        self.assertEqual([entry.major for entry in package.versions], [True, False])
        quiet = group_packages([row(installed='1.0.0', target='1.3.0')])[0]
        self.assertFalse(quiet.major)

    def test_packages_keep_the_plans_order_kev_first_and_no_target_last(self):
        from services.upgrade_plan_service import group_packages
        packages = group_packages([row(name='low', closes={'Low': 1}), row(name='none', target=None, closes={}),
                                   row(name='kev', closes={'Low': 1}, kev=1), row(name='crit', closes={'Critical': 1})])
        self.assertEqual([package.name for package in packages], ['kev', 'crit', 'low', 'none'])


class UxPageTest(page_tests.PageCase):

    def two_versions(self, second_fix='1.3.0'):
        """left-pad 1.0.0 in the first environment and 1.2.0 in prod; the same advisory fixes both at 1.3.0, or the
        second one's own CVE at `second_fix`."""
        env2, test2 = self.second_environment_test()
        self.advisory('CVE-2022-0001', 'left-pad', '1.3.0', ecosystem='npm')
        self.npm('CVE-2022-0001', 'High', version='1.0.0')
        if second_fix == '1.3.0':
            self.npm('CVE-2022-0001', 'Critical', version='1.2.0', test_id=test2)
        else:
            self.advisory('CVE-2022-0002', 'left-pad', second_fix, ecosystem='npm', advisory_id='GHSA-dddd-aaaa-bbbb')
            self.npm('CVE-2022-0002', 'Critical', version='1.2.0', test_id=test2)
        return env2

    def test_two_installed_versions_with_one_target_are_one_row(self):
        self.two_versions()
        html = self.get().get_data(as_text=True)
        self.assertEqual(self.rows_in(html), [('left-pad', '1.0.0, 1.2.0', '1.3.0')])
        self.assertIn('<span>1.0.0 · env</span>', html)
        self.assertIn('<span>1.2.0 · prod</span>', html)
        self.assertEqual(html.count('<span class="m fw-semibold">1.3.0</span>'), 1)
        self.assertNotIn('→ 1.3.0', html)
        self.assertIn('data-upgrade-closes="2"', html)
        self.assertIn('data-upgrade-plan-total="1"', html)

    def test_two_targets_show_each_versions_own_in_its_chip_and_the_highest_as_the_headline(self):
        self.two_versions(second_fix='1.5.0')
        html = self.get().get_data(as_text=True)
        self.assertEqual(self.rows_in(html), [('left-pad', '1.0.0, 1.2.0', '1.5.0')])
        self.assertIn('<span>1.0.0 · env → 1.3.0</span>', html)
        self.assertIn('<span>1.2.0 · prod → 1.5.0</span>', html)
        self.assertEqual(html.count('<span class="m fw-semibold">1.5.0</span>'), 1)
        self.assertIn('data-upgrade-closes="2"', html)

    def test_closes_is_one_line_with_the_total_linking_to_the_findings_and_only_the_severities_with_findings(self):
        self.log4j_scenario()
        html = self.get().get_data(as_text=True)
        self.assertIn(f'/project/{self.project_id}?q={page_tests.LOG4J}', html.replace('%3A', ':'))
        for severity in ('Critical', 'High', 'Medium'):
            self.assertIn(f'data-upgrade-severity="{severity}"', html)
        self.assertNotIn('data-upgrade-severity="Low"', html)
        self.assertIn('1 crit', html)
        self.assertNotIn('<th scope="col">Findings</th>', html)
        self.assertNotIn('<th scope="col">Note</th>', html)
        self.assertEqual(html.count('data-upgrade-findings-link'), 1)

    def test_a_major_upgrade_is_marked_and_a_minor_one_is_not(self):
        self.advisory('CVE-2022-0001', 'left-pad', '2.0.0', ecosystem='npm')
        self.npm('CVE-2022-0001', version='1.0.0')
        html = self.get().get_data(as_text=True)
        self.assertIn('data-upgrade-major', html)
        self.assertIn('A major version: it may need code changes', html)

    def test_a_minor_upgrade_has_no_major_chip(self):
        self.advisory('CVE-2022-0001', 'left-pad', '1.3.0', ecosystem='npm')
        self.npm('CVE-2022-0001', version='1.0.0')
        html = self.get().get_data(as_text=True)
        self.assertNotIn('data-upgrade-major', html)

    def test_the_note_sits_under_the_target_only_when_there_is_one(self):
        self.advisory('CVE-2022-0001', 'left-pad', '1.3.0', ecosystem='npm')
        self.npm('CVE-2022-0001')
        quiet = self.get().get_data(as_text=True)
        self.assertNotIn('data-upgrade-note', quiet)
        self.npm('CVE-2022-0009')                                  # no known fix
        noted = self.get().get_data(as_text=True)
        self.assertIn('data-upgrade-note="partial"', noted)
        self.assertIn('1 finding has no known fix', noted)

    def test_the_issue_column_is_shown_only_when_a_row_has_an_issue(self):
        self.advisory('CVE-2022-0001', 'left-pad', '1.3.0', ecosystem='npm')
        self.npm('CVE-2022-0001')
        without = self.get().get_data(as_text=True)
        self.assertNotIn('<th scope="col">Issue</th>', without)
        self.assertNotIn('data-upgrade-issue', without)
        self.issue_group(SimpleNamespace(name='left-pad', installed='1.0.0'), number='42')
        with_issue = self.get().get_data(as_text=True)
        self.assertIn('<th scope="col">Issue</th>', with_issue)
        self.assertIn('GitLab #42', with_issue)

    def test_the_issue_of_any_version_of_the_package_is_on_its_row(self):
        self.two_versions()
        self.issue_group(SimpleNamespace(name='left-pad', installed='1.2.0'), number='77')
        html = self.get().get_data(as_text=True)
        self.assertEqual(len(self.rows_in(html)), 1)
        self.assertIn('GitLab #77', html)

    def test_the_summary_counts_the_whole_plan(self):
        self.log4j_scenario()
        self.advisory('CVE-2022-0001', 'left-pad', '1.3.0', ecosystem='npm')
        self.npm('CVE-2022-0001', 'Critical')
        html = self.get().get_data(as_text=True)
        self.assertIn('data-status-band="upgrade-plan-summary"', html)
        self.assertIn('Upgrading 2 packages closes 4 open findings (2 critical, 1 high).', html)
        self.assertIn('1 finding has no known fix', html)

    def test_the_summary_reads_every_page_not_the_one_shown(self):
        self.log4j_scenario()
        self.advisory('CVE-2022-0001', 'left-pad', '1.3.0', ecosystem='npm')
        self.npm('CVE-2022-0001', 'Critical')
        with patch('routes.upgrade_plan.PAGE_SIZE', 1):
            html = self.get().get_data(as_text=True)
        self.assertEqual(len(self.rows_in(html)), 1)
        self.assertIn('Upgrading 2 packages closes 4 open findings (2 critical, 1 high).', html)

    def test_a_plan_with_no_target_says_only_what_has_no_fix(self):
        self.npm('CVE-2022-0009', 'Critical', component='no-fix-lib')
        html = self.get().get_data(as_text=True)
        self.assertIn('data-status-band="upgrade-plan-summary"', html)
        self.assertIn('1 finding has no known fix', html)
        self.assertNotIn('Upgrading', html)

    def kotlin_scenario(self):
        for number in range(3):
            self.sca_finding('org.jetbrains.kotlin:kotlin-stdlib', '1.9.25', cve=f'CVE-2026-5391{number}',
                             severity='Critical', tags=['ecosystem:maven'], mitigation='2.4.20')
            self.sca_finding('org.jetbrains.kotlin:kotlin-stdlib', '1.9.25', cve=f'CVE-2020-2958{number}',
                             severity='Medium', tags=['ecosystem:maven'], mitigation='1.4.21')

    def test_a_fix_at_or_below_the_installed_version_is_a_note_under_the_target_and_not_no_known_fix(self):
        self.kotlin_scenario()
        html = self.get().get_data(as_text=True)
        self.assertIn('data-upgrade-closes="3"', html)
        self.assertIn('data-target="2.4.20"', html)
        self.assertIn('data-upgrade-at-or-below="3"', html)
        self.assertIn('3 findings name a fix at or below the installed version (likely false positives)', html)
        self.assertNotRegex(html, r'findings? ha(s|ve) no known fix')
        self.assertNotIn('data-upgrade-note="partial"', html)
        import re
        link = re.search(r'<a href="([^"]+)"[^>]*data-upgrade-at-or-below-link', html)
        self.assertIn('q=org.jetbrains.kotlin', link.group(1))

    def test_a_package_with_only_such_findings_is_not_labelled_no_known_fix(self):
        self.sca_finding('org.jetbrains.kotlin:kotlin-stdlib', '1.9.25', cve='CVE-2020-29582', severity='Medium',
                         tags=['ecosystem:maven'], mitigation='1.4.21')
        html = self.get().get_data(as_text=True)
        self.assertIn('data-upgrade-at-or-below="1"', html)
        self.assertIn('1 finding names a fix at or below the installed version (likely a false positive)', html)
        self.assertNotIn('No known fix', html)
        self.assertNotRegex(html, r'findings? ha(s|ve) no known fix')
        self.assertIn('data-status-band="upgrade-plan-summary"', html)

    def test_the_summary_and_the_note_count_the_unknown_and_the_at_or_below_findings_apart(self):
        self.kotlin_scenario()
        self.sca_finding('org.jetbrains.kotlin:kotlin-stdlib', '1.9.25', cve='CVE-2022-0001', severity='Low',
                         tags=['ecosystem:maven'])
        html = self.get().get_data(as_text=True)
        self.assertIn('Upgrading 1 package closes 3 open findings (3 critical, 0 high).', html)
        self.assertEqual(html.count('1 finding has no known fix'), 2)             # the row note and the band
        self.assertEqual(html.count('3 findings name a fix at or below the installed version'), 2)

    def test_the_csv_has_the_at_or_below_count_as_its_last_column_and_the_others_keep_their_place(self):
        from routes.upgrade_plan import CSV_COLUMNS
        self.kotlin_scenario()
        self.sca_finding('org.jetbrains.kotlin:kotlin-stdlib', '1.9.25', cve='CVE-2022-0001', severity='Low',
                         tags=['ecosystem:maven'])
        rows = list(csv.reader(io.StringIO(self.get(suffix='upgrade-plan.csv').get_data(as_text=True))))
        self.assertEqual(rows[0][-1], 'Fix at or below installed')
        self.assertEqual(rows[0][:-1], ['Project', 'Environments', 'Ecosystem', 'Package', 'Installed', 'Target', 'Closes',
                                        'Critical', 'High', 'Medium', 'Low', 'Info', 'KEV', 'Unknown fix',
                                        'Unorderable', 'Note', 'Issue'])
        self.assertEqual(rows[0], list(CSV_COLUMNS))
        line = dict(zip(rows[0], rows[1]))
        self.assertEqual((line['Unknown fix'], line['Fix at or below installed'], line['Note']),
                         ('1', '3', 'Some findings have no known fix'))

    def test_the_csv_keeps_one_row_per_installed_version(self):
        from routes.upgrade_plan import CSV_COLUMNS
        self.two_versions()
        response = self.get(suffix='upgrade-plan.csv')
        self.assertEqual(response.status_code, 200)
        rows = list(csv.reader(io.StringIO(response.get_data(as_text=True))))
        self.assertEqual(rows[0], list(CSV_COLUMNS))
        body = [dict(zip(rows[0], line)) for line in rows[1:]]
        self.assertEqual(sorted((line['Package'], line['Installed'], line['Target'], line['Closes'],
                                 line['Environments']) for line in body),
                         [('left-pad', '1.0.0', '1.3.0', '1', 'env'), ('left-pad', '1.2.0', '1.3.0', '1', 'prod')])


if __name__ == '__main__':
    unittest.main()
