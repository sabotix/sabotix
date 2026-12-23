"""ADV-28 part 7: the advisory's package is in no scan of the project (class G). Train 1: the dry run counts the
derived findings that would track it. Train 2: the daily pass opens them (behind ADV_DERIVED_FINDINGS_ENABLED), with
their own lifecycle, and writes `advisory_pkg_not_in_scan` where no version can be named.

Production case 233407: `spring-boot-starter-jetty` 3.5.9, CVE-2026-41001; the advisory names
`spring-boot-autoconfigure`, which no scan of the project reports. User decision 2026-10-14: derive only within the
closed finding's groupId, at its version; another groupId (`jline` 2 vs `org.jline`) gives no derived finding.
Plan: internal plan ADV-28.
"""
import os
import sys
import unittest
from unittest import mock

from sqlalchemy import text

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests.adv28_support import Adv28Case

BOOT = 'org.springframework.boot'
AUTOCONFIGURE = f'{BOOT}:spring-boot-autoconfigure'
CVE = 'CVE-2026-41001'


class AbsentPackageTestCase(Adv28Case):
    PREFIX = 'adv28g'

    def _starter(self):
        finding = self.finding('spring-boot-starter-jetty', '3.5.9', group=BOOT, cve=CVE)
        return finding, self.verdict(finding, [(AUTOCONFIGURE, '>= 3.5.0, < 3.5.10')])

    def test_a_same_group_package_is_derivable_at_the_finding_version(self):
        from services import derived_finding_service as derived
        finding, verdict = self._starter()
        self.assertEqual(derived.absent_advisory_packages(self.db.session, finding, verdict, {}),
                         [{'package': AUTOCONFIGURE, 'version': '3.5.9', 'relation': 'starter',
                           'state': derived.ABSENT_SAME_GROUP}])

    def test_the_dry_run_counts_it_and_opens_nothing(self):
        from models.native import NativeFinding
        from services import advisory_content_service as acs
        self._starter()
        before = self.db.session.query(NativeFinding).count()
        summary = acs.dry_run_summary(self.db.session)
        self.assertEqual(summary['would_close'], 1)
        self.assertEqual(summary['absent_package'], {'findings': 1, 'derivable': 1, 'targets': 1,
                                                     'by_state': {'same_group': 1}, 'by_relation': {'starter': 1}})
        self.assertEqual(self.db.session.query(NativeFinding).count(), before)

    def test_closures_count_too_and_one_target_per_project_package_version_cve(self):
        from services import advisory_content_service as acs
        for test_id in (self.test_id, self.other_test_id):
            finding = self.finding('spring-boot-starter-jetty', '3.5.9', group=BOOT, cve=CVE, test_id=test_id,
                                   false_p=True)
            self.verdict(finding, [(AUTOCONFIGURE, '< 3.5.10')], auto_action=acs.AUTO_DISMISSED)
        summary = acs.dry_run_summary(self.db.session)['absent_package']
        self.assertEqual((summary['findings'], summary['derivable'], summary['targets']), (2, 2, 1))

    def test_another_group_gives_no_version(self):
        from services import derived_finding_service as derived
        finding = self.finding('jline', '2.14.6', group='jline', cve='CVE-2026-50000')
        verdict = self.verdict(finding, [('org.jline:jline', '< 3.30.0')])
        self.assertEqual(derived.absent_advisory_packages(self.db.session, finding, verdict, {}),
                         [{'package': 'org.jline:jline', 'version': None, 'relation': None,
                           'state': derived.ABSENT_OTHER_GROUP}])

    def test_out_of_range_is_not_derivable(self):
        from services import derived_finding_service as derived
        finding = self.finding('spring-boot-starter-jetty', '3.6.0', group=BOOT, cve=CVE)
        verdict = self.verdict(finding, [(AUTOCONFIGURE, '< 3.5.10')])
        self.assertEqual(derived.absent_advisory_packages(self.db.session, finding, verdict, {})[0]['state'],
                         derived.ABSENT_NOT_AFFECTED)

    def test_a_package_in_the_project_is_not_absent(self):
        from services import derived_finding_service as derived
        self.finding('spring-boot-autoconfigure', '3.5.9', group=BOOT, cve='CVE-2026-49999')
        finding, verdict = self._starter()
        self.assertEqual(derived.absent_advisory_packages(self.db.session, finding, verdict, {}), [])

    def test_a_scanned_file_that_is_the_package_is_not_absent(self):
        from services import derived_finding_service as derived
        finding = self.finding('spring-boot', '3.5.9', group=BOOT, cve=CVE, jar='spring-boot-autoconfigure-3.5.9.jar')
        verdict = self.verdict(finding, [(AUTOCONFIGURE, '< 3.5.10')])
        self.assertEqual(derived.absent_advisory_packages(self.db.session, finding, verdict, {}), [])


class AbsentPackageLiveTestCase(Adv28Case):
    """Train 2: the live pass, its evidence, lifecycle, withdrawal and the page."""
    PREFIX = 'adv28h'

    def _starter(self):
        finding = self.finding('spring-boot-starter-jetty', '3.5.9', group=BOOT, cve=CVE)
        return finding, self.verdict(finding, [(AUTOCONFIGURE, '>= 3.5.0, < 3.5.10')])

    def tearDown(self):
        self.db.session.rollback()
        for table in ('n_lifecycle_outbox', 'scheduled_job_run'):
            self.db.session.execute(text(f'DELETE FROM {table}'))
        self.db.session.execute(text("DELETE FROM system_setting WHERE key = 'ADV_DERIVED_FINDINGS_ENABLED'"))
        self.db.session.commit()
        super().tearDown()

    # -- fixtures -----------------------------------------------------------------------------------------------------

    def _closed(self, name='spring-boot-starter-jetty', version='3.5.9', *, group=BOOT, packages=None, test_id=None,
                cve=CVE, **extra):
        """A finding ADV-13 closed on an `absent` result: false positive, auto_action dismissed_fp."""
        from services import advisory_content_service as acs
        finding = self.finding(name, version, group=group, cve=cve, test_id=test_id, false_p=True, **extra)
        verdict = self.verdict(finding, packages or [(AUTOCONFIGURE, '>= 3.5.0, < 3.5.10')],
                               auto_action=acs.AUTO_DISMISSED)
        return finding, verdict

    def _pass(self, *, on=True):
        from services import derived_finding_service as derived
        with mock.patch.object(derived, 'derived_enabled', return_value=on):
            return derived.run_absent_package_pass(self.db.session)

    def _absent(self):
        from models.native import NativeFinding
        from services import derived_finding_service as derived
        self.db.session.expire_all()
        return (self.db.session.query(NativeFinding)
                .filter(NativeFinding.derived_kind.in_([derived.DERIVED_KIND_ABSENT,
                                                        derived.DERIVED_KIND_ABSENT_WITHDRAWN]))
                .order_by(NativeFinding.id).all())

    def _lifecycle(self):
        from services import derived_finding_service as derived
        return derived.lifecycle_pass(self.db.session)

    def _admin(self):
        from models import User
        return self.db.session.get(User, f'{self.PREFIX}-admin')

    def test_D_plain_group_is_tagged_and_card_is_translated_but_starter_is_not(self):
        from flask import render_template
        from flask_babel import force_locale
        from services import derived_finding_service as derived
        from services.derived_finding_view_service import finding_card
        self._closed(name='spring-boot-helper')
        self.assertEqual(self._pass()['created'], 1)
        [made] = self._absent()
        self.assertIn(derived.VERSION_INFERRED_TAG, made.tags)
        self.assertIn('derived-relation:same_group', made.tags)
        for locale, badge, text in [('en', 'Version inferred · unverified', 'was not observed in any component inventory'),
                                     ('tr', 'Sürüm çıkarımlı · doğrulanmadı', 'hiçbir bileşen envanterinde görülmedi')]:
            with self.app.test_request_context(), force_locale(locale):
                card = finding_card(self.db.session, made)
                self.assertTrue(card['version_inferred'])
                self.assertIn('org.springframework.boot:spring-boot-helper 3.5.9', card['version_source'])
                html = render_template('partials/derived_finding_card.html', card=card, finding=made,
                                       can_withdraw_derived=False)
                self.assertIn(badge, html)
                self.assertIn(text, html)

    def test_D_starter_and_explicit_dependency_relations_are_not_plain_group_inferences(self):
        from services import derived_finding_service as derived
        self._closed()
        self._pass()
        [made] = self._absent()
        self.assertNotIn(derived.VERSION_INFERRED_TAG, made.tags)
        self.assertIn('derived-relation:starter', made.tags)
        self._closed(name='spring-boot-helper', version='3.5.8')
        with mock.patch.object(derived, '_feed_relations', return_value={AUTOCONFIGURE: 'depends_on'}):
            self._pass()
        dependency = next(f for f in self._absent() if f.component_version == '3.5.8')
        self.assertNotIn(derived.VERSION_INFERRED_TAG, dependency.tags)
        self.assertIn('derived-relation:depends_on', dependency.tags)

    def test_D_stronger_source_merge_refreshes_inference_metadata_without_a_second_row(self):
        from services import derived_finding_service as derived
        self._closed(name='spring-boot-helper')
        self._pass()
        [original] = self._absent()
        self.assertIn(derived.VERSION_INFERRED_TAG, original.tags)
        self._closed(name='spring-boot-starter-web')
        result = self._pass()
        self.assertEqual((result['created'], result['merged']), (0, 1))
        [same] = self._absent()
        self.assertEqual(same.id, original.id)
        self.assertNotIn(derived.VERSION_INFERRED_TAG, same.tags)
        self.assertIn('derived-relation:starter', same.tags)

    def test_D_migration_272_marks_only_open_plain_group_once_and_preserves_status(self):
        from services import derived_finding_service as derived
        from services.migration_service import _migrate_272_derived_version_inferred, _migration_list
        self._closed(name='spring-boot-helper')
        self._closed(version='3.5.8')  # starter relation, never marked
        self._pass()
        made = next(f for f in self._absent() if f.component_version == '3.5.9')
        made.tags = [tag for tag in made.tags if not tag.startswith(derived.RELATION_TAG_PREFIX)
                     and tag != derived.VERSION_INFERRED_TAG]
        self.db.session.commit()
        before = (made.active, made.false_p, made.derived_from_finding_ids, made.created)
        self.assertIn('272_derived_version_inferred', [name for name, _ in _migration_list()])
        self.assertEqual(_migrate_272_derived_version_inferred(self.app), 1)
        self.assertEqual(_migrate_272_derived_version_inferred(self.app), 0)
        self.db.session.expire_all()
        self.assertIn(derived.VERSION_INFERRED_TAG, made.tags)
        self.assertEqual((made.active, made.false_p, made.derived_from_finding_ids, made.created), before)
        other = next(f for f in self._absent() if f.component_version == '3.5.8')
        self.assertNotIn(derived.VERSION_INFERRED_TAG, other.tags)

    def test_D_migration_failure_rolls_back_all_tag_changes(self):
        from services import derived_finding_service as derived
        from services.migration_service import _migrate_272_derived_version_inferred
        self._closed(name='spring-boot-helper')
        self._closed(name='spring-boot-helper', version='3.5.8')
        self._pass()
        rows = self._absent()
        for row in rows:
            row.tags = ['sca', 'derived', 'ecosystem:maven']
        self.db.session.commit()
        evidence = derived.absent_source_evidence
        calls = 0
        def fails_after_one(session, finding):
            nonlocal calls
            calls += 1
            if calls == 2:
                raise RuntimeError('Synthetic evidence read failure')
            return evidence(session, finding)
        with mock.patch.object(derived, 'absent_source_evidence', side_effect=fails_after_one):
            with self.assertRaisesRegex(RuntimeError, 'Synthetic evidence read failure'):
                _migrate_272_derived_version_inferred(self.app)
        self.db.session.expire_all()
        self.assertTrue(all(derived.VERSION_INFERRED_TAG not in row.tags for row in rows))

    def test_B3_withdrawing_absent_package_keeps_the_original_content_closure(self):
        from models.dashboard import AuditLog
        from services import derived_finding_service as derived
        source, _verdict = self._closed()
        self._pass()
        [made] = self._absent()
        result = derived.withdraw_derived_findings(self.db.session, self._admin(), finding_id=made.id)
        self.assertEqual(result['withdrawn'], 1)
        self.assertTrue(source.false_p)
        self.assertEqual(self.db.session.query(AuditLog).filter_by(
                         action='derived_withdrawal_reopened').count(), 0)

    # -- opening ----------------------------------------------------------------------------------------------------

    def test_a_closed_finding_opens_the_derived_finding_at_its_version(self):
        from models.native import NativeFinding
        from services import derived_finding_service as derived
        finding, verdict = self._closed()
        verdict.advisory_packages = [dict(verdict.advisory_packages[0], first_patched_version='3.5.10')]
        self.db.session.commit()
        result = self._pass()
        self.assertEqual((result['created'], result['existing'], result['failed']), (1, 0, 0))
        [made] = self._absent()
        self.assertEqual(made.derived_kind, derived.DERIVED_KIND_ABSENT)
        self.assertEqual((made.component_name, made.component_version, made.cve), (AUTOCONFIGURE, '3.5.9', CVE))
        self.assertEqual(made.unique_id_from_tool, f'derived:advisory|{CVE}|maven|{AUTOCONFIGURE}|3.5.9')
        self.assertEqual(made.derived_from_finding_ids, [finding.id])
        self.assertIn(derived.DERIVED_TAG, made.tags)
        self.assertEqual(made.test.title, derived.DERIVED_TEST_TITLE)
        self.assertEqual(made.test.scan_tool.name, derived.DERIVED_TOOL_NAME)
        self.assertEqual((made.active, made.mitigated), (True, None))
        self.assertEqual(made.severity, 'High')
        self.assertIn('spring-boot-starter-jetty', made.description)
        self.assertIn('is in no scan of this project', made.description)
        self.assertIn('Upgrade org.springframework.boot:spring-boot-autoconfigure to 3.5.10 or later.', made.mitigation)
        self.assertIsNotNone(made.sla_expiration_date)
        # The closed finding is untouched, and so is its content result.
        self.db.session.expire_all()
        closed = self.db.session.get(NativeFinding, finding.id)
        self.assertTrue(closed.false_p)
        self.assertEqual(self.fresh(type(verdict), verdict.finding_id).content_result, 'absent')

    def test_the_derived_finding_is_one_per_project_package_version_and_cve(self):
        first, _ = self._closed()
        second, _ = self._closed('spring-boot-starter-web', test_id=self.other_test_id)
        result = self._pass()
        self.assertEqual((result['candidates'], result['targets'], result['created']), (2, 1, 1))
        [made] = self._absent()
        self.assertEqual(made.derived_from_finding_ids, sorted([first.id, second.id]))
        self.assertEqual(made.test.environment_id, self._env_of(first))   # the environment of the lowest finding id

    def _env_of(self, finding):
        from models.native import NativeTest
        return self.db.session.get(NativeTest, finding.test_id).environment_id

    def test_a_second_run_opens_nothing_and_the_dry_run_does_not_move(self):
        from services import advisory_content_service as acs
        self._closed()
        before = acs.dry_run_summary(self.db.session)['absent_package']
        self.assertEqual(self._pass()['created'], 1)
        again = self._pass()
        self.assertEqual((again['created'], again['existing'], again['failed']), (0, 1, 0))
        self.assertEqual(len(self._absent()), 1)
        self.assertEqual(acs.dry_run_summary(self.db.session)['absent_package'], before)

    def test_open_target_returns_the_row_it_made_for_the_same_uid(self):
        from services import derived_finding_service as derived
        self._closed()
        items = derived.absent_closed_candidates(self.db.session)
        [target] = derived.evaluate_absent(self.db.session, items)['targets'].values()
        first, created, _entry = derived.open_target(self.db.session, target)
        self.db.session.commit()
        second, created_again, _entry = derived.open_target(self.db.session, target)
        self.assertEqual((created, created_again, second.id), (True, False, first.id))

    def test_the_switch_off_opens_and_writes_nothing(self):
        from models.native import NativeFinding
        finding, verdict = self._closed()
        jline = self.finding('jline', '2.14.6', group='jline', cve='CVE-2026-50000', false_p=True)
        jline_verdict = self.verdict(jline, [('org.jline:jline', '< 3.30.0')], auto_action='dismissed_fp')
        evidence = list(jline_verdict.content_evidence)
        result = self._pass(on=False)
        self.assertEqual(result['enabled'], False)
        self.assertEqual(self.db.session.query(NativeFinding).filter(NativeFinding.derived_kind.isnot(None)).count(), 0)
        self.assertEqual(self.fresh(type(jline_verdict), jline.id).content_evidence, evidence)

    def test_the_real_switch_is_off_by_default(self):
        from services import derived_finding_service as derived
        self._closed()
        self.assertEqual(derived.run_absent_package_pass(self.db.session)['enabled'], False)
        self.assertEqual(self._absent(), [])

    def test_the_switch_confirmation_counts_the_absent_package_findings_and_writes_nothing(self):
        """Rush review: turning ADV_DERIVED_FINDINGS_ENABLED on also opens this kind, so its confirmation says how
        many, from `evaluate_absent` over the closed candidates (targets that would be opened), and the nightly cap."""
        from models.native import NativeFinding
        from services import derived_finding_service as derived
        self._closed()
        self._closed('spring-boot-starter-web', test_id=self.other_test_id)     # the same target: counted once
        with self.app.test_request_context():
            on = derived.enable_confirmation('true')
        self.assertIn('and 1 for a package the content check found in no scan of the project', on)
        self.assertIn(f'at most {derived.ABSENT_CREATE_CAP} of the second kind per night', on)
        self.db.session.rollback()
        self.assertEqual(self.db.session.query(NativeFinding).filter(NativeFinding.derived_kind.isnot(None)).count(), 0)

    def test_a_finding_adv13_would_close_but_has_not_derives_nothing(self):
        from services import advisory_content_service as acs
        self._starter()   # open, content absent, no blocker: the dry run counts it
        self.assertEqual(self._pass()['candidates'], 0)
        self.assertEqual(self._absent(), [])
        self.assertEqual(acs.dry_run_summary(self.db.session)['absent_package']['derivable'], 1)

    def test_another_group_writes_the_evidence_and_opens_nothing(self):
        from services import derived_finding_service as derived
        jline = self.finding('jline', '2.14.6', group='jline', cve='CVE-2026-50000', false_p=True)
        verdict = self.verdict(jline, [('org.jline:jline', '< 3.30.0')], auto_action='dismissed_fp')
        before = verdict.content_evidence[0]
        result = self._pass()
        self.assertEqual((result['created'], result['evidence'], result['targets']), (0, 1, 0))
        self.assertEqual(self._absent(), [])
        stored = self.fresh(type(verdict), jline.id)
        [item] = stored.content_evidence
        self.assertEqual(item[derived.NOT_IN_SCAN_KEY], {'package': 'org.jline:jline', 'reason': 'other_group'})
        self.assertEqual({k: v for k, v in item.items() if k != derived.NOT_IN_SCAN_KEY}, before)
        self.assertEqual(stored.content_result, 'absent')   # additive: the result is not touched
        # Idempotent: a second run changes nothing.
        self.assertEqual(self._pass()['evidence'], 0)

    def test_the_evidence_goes_when_the_package_turns_up(self):
        from services import derived_finding_service as derived
        jline = self.finding('jline', '2.14.6', group='jline', cve='CVE-2026-50000', false_p=True)
        verdict = self.verdict(jline, [('org.jline:jline', '< 3.30.0')], auto_action='dismissed_fp')
        self._pass()
        self.finding('jline', '3.0.0', group='org.jline', cve='CVE-2026-50001')
        self.assertEqual(self._pass()['evidence'], 1)
        [item] = self.fresh(type(verdict), jline.id).content_evidence
        self.assertNotIn(derived.NOT_IN_SCAN_KEY, item)

    def test_stale_advisory_data_opens_nothing(self):
        from datetime import timedelta
        from services import derived_finding_service as derived
        _finding, verdict = self._closed()
        verdict.advisory_data_as_of = verdict.advisory_data_as_of - timedelta(days=30)
        self.db.session.commit()
        result = self._pass()
        self.assertEqual((result['created'], result['skipped']), (0, {derived.REASON_ADVISORY_STALE: 1}))

    # -- the lifecycle ----------------------------------------------------------------------------------------------

    def test_the_package_appearing_as_a_scanner_finding_closes_it_as_a_duplicate(self):
        self._closed()
        self._pass()
        [made] = self._absent()
        self.assertEqual(self._lifecycle()['kept'], 1)
        self.assertIsNone(self._absent()[0].mitigated)
        real = self.finding('spring-boot-autoconfigure', '3.5.9', group=BOOT, cve=CVE, test_id=self.other_test_id)
        stats = self._lifecycle()
        self.assertEqual((stats['duplicate'], stats['mitigated'], stats['failed']), (1, 0, 0))
        [made] = self._absent()
        self.assertTrue(made.duplicate)
        self.assertEqual(made.duplicate_of_id, real.id)
        self.assertFalse(made.active)
        # Never reopened by the lifecycle, and not opened again by the pass.
        self.assertEqual(self._lifecycle()['reopened'], 0)
        self.assertEqual(self._pass()['created'], 0)
        self.assertEqual(len(self._absent()), 1)

    def test_a_person_reopening_the_source_makes_it_mitigated(self):
        from services import advisory_content_service as acs
        from services.finding_state_service import transition_finding_status
        from utils.audit import human_actor
        finding, verdict = self._closed()
        self._pass()
        admin = self._admin()
        ok, error = transition_finding_status(self.db.session, finding.id, 'false_p', False, actor=human_actor(admin),
                                              actor_email=admin.email, actor_name=admin.name, reason='Not a false positive')
        self.assertTrue(ok, error)
        self.assertEqual(self.fresh(type(verdict), finding.id).auto_action, acs.HUMAN_REOPENED)
        stats = self._lifecycle()
        self.assertEqual((stats['mitigated'], stats['duplicate'], stats['failed']), (1, 0, 0))
        [made] = self._absent()
        self.assertIsNotNone(made.mitigated)
        self.assertFalse(made.active)
        self.assertEqual(self._pass()['created'], 0)   # the same uid is never a second row

    def test_a_newer_import_replacing_the_source_makes_it_mitigated(self):
        from datetime import datetime
        finding, _verdict = self._closed()
        self._pass()
        finding.mitigated, finding.active = datetime(2026, 10, 15), False
        self.db.session.commit()
        self.assertEqual(self._lifecycle()['mitigated'], 1)
        [made] = self._absent()
        self.assertIsNotNone(made.mitigated)

    def test_one_source_still_closed_keeps_it_open(self):
        finding, _verdict = self._closed()
        other, _ = self._closed('spring-boot-starter-web', test_id=self.other_test_id)
        self._pass()
        other.false_p, other.active = False, True
        self.db.session.commit()
        self.assertEqual(self._lifecycle()['kept'], 1)
        self.assertIsNone(self._absent()[0].mitigated)

    def test_package_gone_does_not_apply(self):
        """No scan holds the package at any time, which is exactly why it was derived: the ADV-14 rule would close it
        on the first night."""
        from services import derived_finding_service as derived
        self._closed()
        self._pass()
        [made] = self._absent()
        self.assertEqual(derived.absent_lifecycle_decision(self.db.session, made)[0], derived.LIFECYCLE_KEEP)
        stats = self._lifecycle()
        self.assertEqual((stats['mitigated'], stats['kept']), (0, 1))

    # -- review fixes: sources, reopening, a fixed version, the SLA start, the cap ---------------------------------------

    def _lifecycle_closes_the_first_derived_finding(self):
        """A derived finding opened for a closed source; a re-import then replaces the source, and the lifecycle closes
        the derived finding as mitigated. Returns (the source, the derived finding)."""
        from datetime import datetime
        first, _verdict = self._closed()
        self._pass()
        [made] = self._absent()
        first.mitigated, first.active = datetime(2026, 10, 15), False
        self.db.session.commit()
        self.assertEqual(self._lifecycle()['mitigated'], 1)
        self.assertIsNotNone(self._absent()[0].mitigated)
        return first, made

    def test_a_replaced_source_closed_again_reopens_the_same_derived_row_and_merges_the_source(self):
        first, made = self._lifecycle_closes_the_first_derived_finding()
        second, _verdict = self._closed(test_id=self.other_test_id)     # the next import's finding, ADV-13 closed it
        result = self._pass()
        self.assertEqual((result['created'], result['merged'], result['reopened'], result['failed']), (0, 1, 1, 0))
        [again] = self._absent()                                         # no second row
        self.assertEqual(again.id, made.id)
        self.assertEqual((again.active, again.mitigated), (True, None))
        self.assertEqual(again.derived_from_finding_ids, sorted([first.id, second.id]))
        # Stays open under the lifecycle (its source is closed), and the next pass has nothing to do.
        self.assertEqual(self._lifecycle()['kept'], 1)
        repeat = self._pass()
        self.assertEqual((repeat['created'], repeat['merged'], repeat['reopened']), (0, 0, 0))
        from models.native import NativeFindingLifecycleEvent
        events = [(e.event_type, e.actor_email) for e in self.db.session.query(NativeFindingLifecycleEvent)
                  .filter_by(finding_id=made.id).order_by(NativeFindingLifecycleEvent.id)]
        self.assertEqual(events[-2:], [('mitigated', 'advisory-derived@secops.local'),
                                       ('reopened', 'advisory-derived@secops.local')])

    def test_a_new_source_is_merged_into_an_open_derived_finding(self):
        first, _verdict = self._closed()
        self._pass()
        second, _verdict = self._closed('spring-boot-starter-web', test_id=self.other_test_id)
        result = self._pass()
        self.assertEqual((result['created'], result['merged'], result['reopened']), (0, 1, 0))
        [made] = self._absent()
        self.assertEqual(made.derived_from_finding_ids, sorted([first.id, second.id]))

    def test_the_description_names_the_merged_sources_and_is_only_rewritten_when_the_set_changes(self):
        first, _verdict = self._closed()
        self._pass()
        [made] = self._absent()
        self.assertIn(f'#{first.id}', made.description)
        second, _verdict = self._closed('spring-boot-starter-web', test_id=self.other_test_id)
        self.assertEqual(self._pass()['merged'], 1)
        [merged] = self._absent()
        self.assertIn(f'#{first.id}', merged.description)
        self.assertIn(f'#{second.id}', merged.description)
        # Nothing changed: no write at all, the description is left exactly as it is.
        merged.description = merged.description + ' (edited marker)'
        self.db.session.commit()
        self.assertEqual(self._pass()['merged'], 0)
        [same] = self._absent()
        self.assertTrue(same.description.endswith('(edited marker)'))

    def test_a_derived_finding_a_person_closed_is_not_reopened(self):
        from services.finding_state_service import transition_finding_status
        from utils.audit import human_actor
        first, _verdict = self._closed()
        self._pass()
        [made] = self._absent()
        admin = self._admin()
        ok, error = transition_finding_status(self.db.session, made.id, 'false_p', True, actor=human_actor(admin),
                                              actor_email=admin.email, actor_name=admin.name, reason='Accepted')
        self.assertTrue(ok, error)
        second, _verdict = self._closed(test_id=self.other_test_id)
        result = self._pass()
        self.assertEqual((result['created'], result['reopened'], result['failed']), (0, 0, 0))
        [still] = self._absent()
        self.assertTrue(still.false_p)
        self.assertEqual(still.derived_from_finding_ids, sorted([first.id, second.id]))   # the source is still named

    def _advisory_rows(self):
        from models.native import NativeAdvisoryIntel
        self.db.session.add(NativeAdvisoryIntel(
            advisory_id='GHSA-adv28-g', cve=CVE, ecosystem='Maven', package_name=AUTOCONFIGURE,
            vulnerable_version_range='>= 3.5.0, < 3.5.10', first_patched_version='3.5.10', source='osv'))
        self.db.session.commit()

    def test_the_package_scanned_at_a_fixed_version_closes_it_but_one_in_range_keeps_it(self):
        from services import derived_finding_service as derived
        self._advisory_rows()
        self._closed()
        self._pass()
        [made] = self._absent()
        # In range without the CVE: not ours to close.
        in_range = self.finding('spring-boot-autoconfigure', '3.5.9', group=BOOT, cve='CVE-2026-49999',
                                test_id=self.other_test_id)
        self.assertEqual(derived.absent_lifecycle_decision(self.db.session, made)[0], derived.LIFECYCLE_KEEP)
        self.assertEqual(self._lifecycle()['kept'], 1)
        # A fixed version only: closed as mitigated, with the reason.
        in_range.component_version, in_range.file_path = '3.5.11', '/app/lib/spring-boot-autoconfigure-3.5.11.jar'
        self.db.session.commit()
        decision, detail = derived.absent_lifecycle_decision(self.db.session, made)
        self.assertEqual((decision, detail), (derived.LIFECYCLE_FIXED, {'versions': ['3.5.11']}))
        stats = self._lifecycle()
        self.assertEqual((stats['mitigated'], stats['duplicate'], stats['failed']), (1, 0, 0))
        [closed] = self._absent()
        self.assertIsNotNone(closed.mitigated)
        from models.native import NativeFindingLifecycleEvent
        last = (self.db.session.query(NativeFindingLifecycleEvent).filter_by(finding_id=made.id)
                .order_by(NativeFindingLifecycleEvent.id.desc()).first())
        self.assertEqual(last.event_type, 'mitigated')
        self.assertIn('now in a scan at a fixed version (3.5.11)', last.reason)

    def test_a_fixed_version_next_to_one_in_range_or_stale_data_keeps_it(self):
        from datetime import timedelta
        from models.native import NativeAdvisoryIntel
        from services import derived_finding_service as derived
        self._advisory_rows()
        self._closed()
        self._pass()
        [made] = self._absent()
        self.finding('spring-boot-autoconfigure', '3.5.11', group=BOOT, cve='CVE-2026-49998', test_id=self.other_test_id)
        self.finding('spring-boot-autoconfigure', '3.5.9', group=BOOT, cve='CVE-2026-49999')
        self.assertEqual(derived.absent_lifecycle_decision(self.db.session, made)[0], derived.LIFECYCLE_KEEP)
        self.db.session.query(NativeAdvisoryIntel).update({'updated_at': self.db.func.now() - timedelta(days=30)},
                                                         synchronize_session=False)
        self.db.session.commit()
        self.assertEqual(derived.absent_lifecycle_decision(self.db.session, made)[0], derived.LIFECYCLE_KEEP)

    def test_the_sla_starts_at_the_earliest_adv13_closure_not_at_the_sources_date(self):
        from datetime import date, timedelta
        from services.sla_service import SLAService
        from tests.adv28_support import now
        old = date.today() - timedelta(days=400)
        first, first_verdict = self._closed(date=old)
        second, second_verdict = self._closed('spring-boot-starter-web', test_id=self.other_test_id, date=old)
        first_verdict.auto_action_at = now() - timedelta(days=10)
        second_verdict.auto_action_at = now() - timedelta(days=3)
        self.db.session.commit()
        result = self._pass()
        self.assertEqual((result['created'], result['born_in_breach']), (1, 0))
        [made] = self._absent()
        self.assertEqual(made.date, SLAService.today() - timedelta(days=10))
        # Owner decision t53: `date` is the closure day, the SLA starts on the derivation day.
        self.assertEqual(made.sla_start_date, SLAService.today())
        self.assertGreater(made.sla_expiration_date, SLAService.today())

    def test_a_closure_a_year_old_is_not_born_in_breach(self):
        """Owner decision t53: the SLA starts on the derivation day, so even a year-old closure is born inside it."""
        from datetime import timedelta
        from tests.adv28_support import now
        _first, verdict = self._closed()
        verdict.auto_action_at = now() - timedelta(days=400)
        self.db.session.commit()
        result = self._pass()
        self.assertEqual((result['created'], result['born_in_breach']), (1, 0))

    def test_a_cap_on_creation_leaves_the_rest_to_the_next_run(self):
        from services import derived_finding_service as derived
        self._closed()
        self._closed(cve='CVE-2026-41002')
        with mock.patch.object(derived, 'ABSENT_CREATE_CAP', 1):
            first = self._pass()
            second = self._pass()
        self.assertEqual((first['created'], first['capped']), (1, 1))
        self.assertEqual((second['created'], second['capped'], second['existing']), (1, 0, 1))
        self.assertEqual(len(self._absent()), 2)

    def test_the_default_cap_is_one_hundred_a_night(self):
        from services import derived_finding_service as derived
        self.assertEqual(derived.ABSENT_CREATE_CAP, 100)

    # -- withdrawing --------------------------------------------------------------------------------------------------

    def test_withdraw_takes_it_back_and_it_is_not_opened_again(self):
        from services import advisory_content_service as acs
        from services import derived_finding_service as derived
        finding, _verdict = self._closed()
        self._pass()
        [made] = self._absent()
        result = derived.withdraw_derived_findings(self.db.session, self._admin(), finding_id=made.id)
        self.assertEqual((result['withdrawn'], result['failed']), (1, 0))
        [withdrawn] = self._absent()
        self.assertEqual(withdrawn.derived_kind, derived.DERIVED_KIND_ABSENT_WITHDRAWN)
        self.assertTrue(withdrawn.out_of_scope)
        self.assertFalse(withdrawn.active)
        self.assertEqual(self._pass()['created'], 0)
        self.assertEqual(len(self._absent()), 1)
        self.assertEqual(self._lifecycle()['checked'], 0)   # a withdrawn one is out of the lifecycle
        # It tracks nothing any more: the project index leaves it out.
        by_name, _by_artifact = acs._project_packages(self.db.session, self.project_id, {})
        self.assertNotIn(acs.normalized_package_name(AUTOCONFIGURE), by_name)
        # The closed finding stays closed.
        self.assertTrue(self.fresh(type(finding), finding.id).false_p)

    def test_withdraw_all_takes_the_absent_kind_too(self):
        from services import derived_finding_service as derived
        self._closed()
        self._pass()
        self.assertEqual(derived.withdraw_derived_findings(self.db.session, self._admin())['withdrawn'], 1)

    # -- the sweep and the page ---------------------------------------------------------------------------------------

    def test_the_content_sweep_runs_it_after_the_closing_step_and_before_the_dry_run(self):
        from services import advisory_content_service as acs
        order = []
        with mock.patch.object(acs, 'content_pass_needed', return_value=True), \
                mock.patch.object(acs, '_claim_content_sweep_slot', return_value=True), \
                mock.patch.object(acs, 'run_content_check',
                                  side_effect=lambda session: order.append('close') or {'check': {}}), \
                mock.patch('services.derived_finding_service.run_absent_package_pass',
                           side_effect=lambda session, settings=None: order.append('absent') or {'enabled': False}), \
                mock.patch.object(acs, 'store_dry_run_summary',
                                  side_effect=lambda session, trigger=None: order.append('dry_run')):
            result = acs.run_advisory_content_sweep(self.app)
        self.assertEqual(order, ['close', 'absent', 'dry_run'])
        self.assertEqual(result['absent_package'], {'enabled': False})

    def test_the_relocated_risk_page_lists_the_derived_finding_and_the_unknown_version_package(self):
        self._closed()
        jline = self.finding('jline', '2.14.6', group='jline', cve='CVE-2026-50000', false_p=True)
        self.verdict(jline, [('org.jline:jline', '< 3.30.0')], auto_action='dismissed_fp')
        self._pass()
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = f'{self.PREFIX}-admin'
            sess['_fresh'] = True
        page = client.get('/advisory/relocated-risk').get_data(as_text=True)
        self.assertIn('data-derived-kind="absent_package"', page)
        self.assertIn(AUTOCONFIGURE, page)
        self.assertIn('id="notInScan"', page)
        self.assertIn('data-not-in-scan-package="org.jline:jline"', page)
        self.assertIn(f'data-closed-finding="{jline.id}"', page)

    def test_the_not_in_scan_rows_follow_the_viewers_scope(self):
        from services import derived_finding_service as derived
        jline = self.finding('jline', '2.14.6', group='jline', cve='CVE-2026-50000', false_p=True)
        self.verdict(jline, [('org.jline:jline', '< 3.30.0')], auto_action='dismissed_fp')
        self._pass()
        self.assertEqual(derived.not_in_scan_rows(self.db.session, []), [])
        self.assertEqual(derived.not_in_scan_rows(self.db.session, [self.project_id + 1000]), [])
        [row] = derived.not_in_scan_rows(self.db.session, None)
        self.assertEqual((row['package'], row['key'], row['finding_count'], row['reason']),
                         ('org.jline:jline', 'CVE-2026-50000', 1, 'other_group'))
        self.assertEqual(len(derived.not_in_scan_rows(self.db.session, [self.project_id])), 1)


if __name__ == '__main__':
    unittest.main()
