"""INTG-12 part C: SCA grouping, one tracker issue per component and version (plan §3.2, §3.3, §3.8; K7 a, K54 a, K55 a).

The key (shaded jars, jar file names, case), what is not grouped, environments together, two rules and one issue, the
daily limit counting a group once, dry run, the delivery of the group's issue with its marker and of a later member's
comment, K55 a (a member gets no issue of its own, and the engine and a person's claim cannot both win, with two
sessions as in tests/test_manual_scan_postgresql.py), the CHECK an earlier pod's row passes, the recovery of a stale
group claim and the deletion of a Project. The tracker is a recording fake; nothing leaves the process.
"""
import os
import sys
import threading
import unittest
from datetime import timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests.intg05_support import PROJECT
from tests.intg12_support import RuleCase, naive_utc_now


class GroupKeyTest(unittest.TestCase):
    """The key is No-Fix's package reading, compared case-insensitively; a finding without a version has none."""

    @staticmethod
    def identity(name, version):
        from models.native import NativeFinding
        from services.issue_group_service import group_identity
        return group_identity(NativeFinding(component_name=name, component_version=version))

    def test_a_shaded_jar_groups_under_the_artifact_it_shades(self):
        shaded = self.identity('hive-jdbc-4.2.0-standalone.jar (shaded:org.apache.commons:commons-lang3:3.12.0)',
                               '4.2.0')
        plain = self.identity('org.apache.commons:commons-lang3', '3.12.0')
        self.assertEqual((shaded.name, shaded.version), ('org.apache.commons:commons-lang3', '3.12.0'))
        self.assertEqual(shaded.key, plain.key)

    def test_a_jar_file_name_and_its_artifact_are_one_component(self):
        keys = {self.identity('swagger-ui-5.32.2.jar', ' swagger-ui-es-bundle.js').key,
                self.identity('swagger-ui-5.32.2.jar', '5.32.2').key,
                self.identity('swagger-ui', '5.32.2').key}
        self.assertEqual(len(keys), 1)

    def test_case_does_not_split_a_group_and_the_version_does(self):
        self.assertEqual(self.identity('Log4j-Core', '2.14.1').key, self.identity('log4j-core', '2.14.1').key)
        self.assertNotEqual(self.identity('log4j-core', '2.14.1').key, self.identity('log4j-core', '2.17.0').key)

    def test_no_version_or_no_name_is_no_group(self):
        self.assertIsNone(self.identity('log4j-core', ''))
        self.assertIsNone(self.identity('log4j-core', None))
        self.assertIsNone(self.identity('', '1.0'))


class GroupingRunTest(RuleCase):

    def grouped_rule(self, **overrides):
        return self.make_rule(grouping='component_version', **overrides)

    def test_one_group_per_component_and_version_with_the_environments_together(self):
        f1 = self.sca_finding('log4j-core', '2.14.1', cve='CVE-2021-44228')
        f2 = self.sca_finding('Log4j-Core', '2.14.1', cve='CVE-2021-45046', test_id=self.other_environment())
        f3 = self.sca_finding('log4j-core', '2.17.0', cve='CVE-2021-44832')
        rule_id = self.grouped_rule()
        counts = self.run_rules()
        self.assertEqual(counts['staged'], 3)
        first, second = self.groups()
        self.assertEqual((self.members(first.id), self.members(second.id)), ([f1, f2], [f3]))
        self.assertEqual((first.member_count, first.state, first.rule_id), (2, 'open', rule_id))
        self.assertEqual(sorted(row.event_key for row in self.group_creations()),
                         sorted(f'issue_group_create:{g.id}' for g in (first, second)))
        self.assertEqual(self.creations(), [], 'no issue of its own for a grouped finding')
        self.assertEqual(self.decisions(rule_id), [(f1, 'staged', None), (f2, 'staged', 'group_member'),
                                                   (f3, 'staged', None)])
        summary = self.rule(rule_id).last_run_summary
        self.assertEqual((summary['groups'], summary['members_added'], summary['comments']), (2, 1, 0))
        self.assertEqual(len(self.audits('issue_group_created')), 2)

    def test_a_finding_without_a_version_or_that_is_not_a_package_gets_its_own_issue(self):
        versionless = self.sca_finding('log4j-core', None)
        code = self.sca_finding('log4j-core', '2.14.1', source_type='sast')
        self.grouped_rule()
        self.run_rules()
        self.assertEqual(self.groups(), [])
        self.assertEqual(self.staged_findings(), sorted([versionless, code]))

    def test_two_rules_make_one_group_and_one_issue(self):
        high = self.sca_finding(severity='High', cve='CVE-2021-1001')
        critical = self.sca_finding(severity='Critical', cve='CVE-2021-1002')
        self.grouped_rule(name='high', severities=['High'])
        self.grouped_rule(name='critical', severities=['Critical'])
        self.run_rules()
        (group,) = self.groups()
        self.assertEqual(self.members(group.id), [high, critical])
        self.assertEqual(len(self.group_creations()), 1)
        self.assertEqual(self.comment_rows(), [], 'a member of a group made in this run is listed, not commented')
        self.deliver()
        self.assertEqual(self.tracker.names().count('create_issue'), 1)

    def test_the_delivery_opens_one_issue_with_the_marker_the_label_and_the_bookkeeping(self):
        f1 = self.sca_finding(severity='High', cve='CVE-2021-44228')
        f2 = self.sca_finding(severity='Critical', cve='CVE-2021-45046')
        rule_id = self.grouped_rule()
        self.run_rules()
        (group,) = self.groups()
        counts = self.deliver()
        self.assertEqual(counts['created'], 1)
        (call,) = [c for c in self.tracker.calls if c[0] == 'create_issue']
        _name, ref, title, description = call
        self.assertEqual(ref, PROJECT)
        self.assertEqual(title, 'log4j-core 2.14.1: 2 vulnerabilities (Critical 1, High 1)')
        self.assertTrue(description.rstrip().endswith(f'<!-- secops-group:{group.id} -->'))
        self.assertIn(f'/finding/{f1}', description)
        self.assertIn(f'/finding/{f2}', description)
        self.assertIn('secops-auto', self.tracker.labels[0])
        from models.dashboard import IssueLink
        self.db.session.expire_all()
        link = self.db.session.query(IssueLink).filter_by(group_id=group.id).one()
        self.assertEqual((link.finding_id, link.link_state), (None, 'linked'))
        self.assertEqual(self.decisions(rule_id), [(f1, 'created', None), (f2, 'created', 'group_member')])
        from models.native import NativeIssueGroupMember, NativeIssueRuleDecision
        self.assertTrue(all(m.announced_at for m in self.db.session.query(NativeIssueGroupMember)))
        self.assertEqual({d.issue_link_id for d in self.db.session.query(NativeIssueRuleDecision)}, {link.id})
        (entry,) = self.audits('issue_create')
        self.assertEqual((entry.target_type, entry.target_id), ('issue_group', str(group.id)))
        # AUDIT-11 part B: the group, its component and the rule by number and name.
        self.assertIn(f'for issue group #{group.id} "log4j-core 2.14.1" (2 finding(s); Critical;', entry.detail)
        self.assertIn(f' by rule #{rule_id} "', entry.detail)
        self.deliver()
        self.run_rules()
        self.deliver()
        self.assertEqual(self.tracker.names().count('create_issue'), 1, 'delivered once, opened once')

    def test_a_later_member_is_announced_by_one_comment(self):
        self.sca_finding(cve='CVE-2021-1001')
        rule_id = self.grouped_rule()
        self.run_rules()
        self.deliver()
        later = self.sca_finding(cve='CVE-2021-1002', severity='Critical')
        self.run_rules()
        (row,) = self.comment_rows()
        self.assertEqual(row.event_key, f'issue_comment:group:{self.groups()[0].id}:{later}')
        self.assertEqual(self.rule(rule_id).last_run_summary['comments'], 1)
        self.assertEqual(len(self.audits('issue_group_member_added')), 1)
        self.deliver()
        (comment,) = self.tracker.comments()
        self.assertIn('CVE-2021-1002 (Critical', comment)
        self.assertIn(f'/finding/{later}', comment)
        self.assertEqual(self.decisions(rule_id)[-1], (later, 'created', 'group_member'))
        self.run_rules()
        self.deliver()
        self.assertEqual(len(self.tracker.comments()), 1)
        self.assertEqual(self.tracker.names().count('create_issue'), 1)

    def test_a_member_that_joins_before_the_issue_exists_is_listed_and_not_commented(self):
        first = self.sca_finding(cve='CVE-2021-1001')
        self.grouped_rule()
        self.run_rules()
        later = self.sca_finding(cve='CVE-2021-1002')
        self.run_rules()
        self.assertEqual(len(self.comment_rows()), 1)
        self.deliver()
        self.assertEqual(self.tracker.comments(), [])
        (call,) = [c for c in self.tracker.calls if c[0] == 'create_issue']
        self.assertIn(f'/finding/{first}', call[3])
        self.assertIn(f'/finding/{later}', call[3])

    def test_the_daily_limit_counts_a_group_once(self):
        a1 = self.sca_finding('a-lib', '1.0', priority=900)
        a2 = self.sca_finding('a-lib', '1.0', priority=800)
        self.sca_finding('b-lib', '1.0', priority=100)
        rule_id = self.grouped_rule(daily_cap=1)
        self.run_rules()
        (group,) = self.groups()
        self.assertEqual(self.members(group.id), [a1, a2])
        self.assertEqual(self.rule(rule_id).last_run_summary['deferred'], {'daily_cap': 1})

    def test_a_dry_run_makes_no_group_and_stages_nothing(self):
        a1, a2 = self.sca_finding('a-lib', '1.0'), self.sca_finding('a-lib', '1.0')
        b1 = self.sca_finding('b-lib', '1.0')
        rule_id = self.grouped_rule(mode='dry_run')
        counts = self.run_rules()
        self.assertEqual((counts['would_create'], counts['staged']), (3, 0))
        self.assertEqual(self.groups(), [])
        self.assertEqual((self.group_creations(), self.creations()), ([], []))
        self.assertEqual(self.decisions(rule_id), [(a1, 'would_create', None), (a2, 'would_create', 'group_member'),
                                                   (b1, 'would_create', None)])
        self.assertEqual(self.rule(rule_id).last_run_summary['groups'], 2)

    def test_a_member_gets_no_issue_of_its_own_and_other_rules_leave_it_alone(self):
        from services import issue_creation_service as creation
        from services import issue_rule_service
        member = self.sca_finding(cve='CVE-2021-1001')
        self.grouped_rule()
        self.run_rules()
        single_rule = self.make_rule(name='single')
        self.run_rules()
        self.assertEqual(self.decisions(single_rule), [])
        outcome = creation.create_issue_for_finding(member, PROJECT, 'gitlab', tracker=self.tracker)
        self.assertEqual(outcome.status, creation.COVERED_BY_GROUP)
        self.assertEqual(self.tracker.created, 0)
        self.assertIsNone(self.link_of(member))
        self.assertEqual(issue_rule_service.blocker_of(self.db.session, member), 'covered_by_group')

    def test_the_bulk_action_skips_a_member(self):
        import json
        member = self.sca_finding(cve='CVE-2021-1001')
        self.grouped_rule()
        self.run_rules()
        free = self.make_finding('free')
        client = self.client_for(self.admin)
        response = client.post('/projects/bulk', data={
            'action': 'create_issue', 'finding_ids': json.dumps([member, free]), 'project_id': str(self.project_id),
            'project_path': PROJECT, 'tracker_type': 'gitlab'})
        self.assertIn(response.status_code, (302, 303))
        self.assertEqual(sorted(row.aggregate_id for row in self.creations() if row.event_key.count(':') == 2),
                         [free])
        self.assertTrue(any('component and version' in message for _c, message in self.flashes(client)))

    def test_an_earlier_pods_row_passes_the_check_and_neither_or_both_does_not(self):
        from sqlalchemy.exc import IntegrityError
        from models.dashboard import IssueLink
        f = self.make_finding('old pod')
        self.link(f)
        self.sca_finding(cve='CVE-2021-1001')
        self.grouped_rule()
        self.run_rules()
        (group,) = self.groups()
        for values in ({}, {'finding_id': self.make_finding('both'), 'group_id': group.id}):
            with self.subTest(values), self.assertRaises(IntegrityError):
                self.db.session.add(IssueLink(tracker_type='gitlab', link_state='linked', **values))
                self.db.session.flush()
            self.db.session.rollback()

    def test_a_stale_group_claim_is_recovered_from_its_marker_or_released(self):
        from models.dashboard import IssueLink
        from services import issue_creation_service as creation
        self.sca_finding(cve='CVE-2021-1001')
        self.grouped_rule()
        self.run_rules()
        (group,) = self.groups()

        def stale_claim():
            link = IssueLink(group_id=group.id, tracker_type='gitlab', tracker_project_ref=PROJECT,
                             link_state='creating', status='opened',
                             created_at=naive_utc_now() - creation.CLAIM_TIMEOUT - timedelta(minutes=1))
            self.db.session.add(link)
            self.db.session.commit()
            return link

        self.assertEqual(creation.recover_claim(stale_claim(), tracker=self.tracker), creation.CLAIM_RELEASED)
        self.assertEqual(self.db.session.query(IssueLink).filter_by(group_id=group.id).count(), 0)
        (released,) = self.audits('issue_claim_released')
        self.assertEqual((released.target_type, released.target_id), ('issue_group', str(group.id)))

        searched = []

        class Searchable:
            SUPPORTS_MARKER_LOOKUP = True

            def find_issues_by_marker(self, project_ref, marker, created_after=None):
                searched.append(marker)
                return True, [{'number': '77', 'url': f'https://gitlab.example/{project_ref}/-/issues/77',
                               'issue_id': '977'}]

        self.assertEqual(creation.recover_claim(stale_claim(), tracker=Searchable()), creation.CLAIM_RECOVERED)
        self.assertEqual(searched, [f'secops-group:{group.id}'])
        self.db.session.expire_all()
        link = self.db.session.query(IssueLink).filter_by(group_id=group.id).one()
        self.assertEqual((link.link_state, link.issue_number), ('linked', '77'))

    def test_the_stale_claim_sweep_settles_a_group_claim(self):
        from models.dashboard import IssueLink
        from services import issue_creation_service as creation
        self.sca_finding(cve='CVE-2021-1001')
        self.grouped_rule()
        self.run_rules()
        (group,) = self.groups()
        self.db.session.add(IssueLink(group_id=group.id, tracker_type='gitlab', tracker_project_ref=PROJECT,
                                      link_state='creating', status='opened',
                                      created_at=naive_utc_now() - timedelta(hours=1)))
        self.db.session.commit()
        from unittest.mock import patch
        with patch('services.issue_tracker.registry.build_tracker', return_value=self.tracker):
            counts = creation.recover_stale_claims()
        self.assertEqual(counts[creation.CLAIM_RELEASED], 1)

    def test_deleting_the_project_takes_its_groups_and_their_issue_row(self):
        from models.dashboard import IssueLink
        from models.native import NativeIssueGroup, NativeIssueGroupMember
        from services.finding_deletion_service import delete_product
        self.sca_finding(cve='CVE-2021-1001')
        self.grouped_rule()
        self.run_rules()
        self.deliver()
        result = delete_product(self.db.session, self.project_id)
        self.db.session.commit()
        self.assertEqual((self.db.session.query(NativeIssueGroup).count(),
                          self.db.session.query(NativeIssueGroupMember).count(),
                          self.db.session.query(IssueLink).filter(IssueLink.group_id.isnot(None)).count()), (0, 0, 0))
        self.assertEqual(len(result.issue_links), 1)


class ClaimRaceTest(RuleCase):
    """K55 a with two sessions: the engine adding a finding to a group and a person's claim of the same finding take
    the finding's lock; the second waits for the first to commit and then sees it."""

    def _in_thread(self, work, done):
        def run():
            with self.app.app_context():
                from models import db
                try:
                    done['result'] = work(db.session)
                except Exception as exc:        # reported to the main thread
                    done['error'] = exc
                finally:
                    db.session.rollback()
                    db.session.remove()
            done['event'].set()
        thread = threading.Thread(target=run)
        thread.start()
        return thread

    def test_a_persons_click_waits_for_the_engine_and_is_told_the_group_covers_it(self):
        from services import issue_creation_service as creation
        from services import issue_group_service as groups
        from models.native import NativeFinding
        finding = self.sca_finding(cve='CVE-2021-1001')
        holding, release = threading.Event(), threading.Event()

        def engine(session):
            self.assertTrue(groups.finding_is_free(session, finding))
            identity = groups.group_identity(session.get(NativeFinding, finding))
            group, _created = groups.create_group(session, rule_id=None, project_id=self.project_id,
                                                  identity=identity)
            groups.add_member(session, group.id, finding)
            holding.set()
            release.wait(10)
            session.commit()
            return group.id

        engine_done = {'event': threading.Event()}
        engine_thread = self._in_thread(engine, engine_done)
        self.assertTrue(holding.wait(10))
        person_done = {'event': threading.Event()}
        person_thread = self._in_thread(
            lambda session: creation.create_issue_for_finding(finding, PROJECT, 'gitlab', tracker=self.tracker).status,
            person_done)
        self.assertFalse(person_done['event'].wait(1), "the person's claim did not wait for the engine's lock")
        release.set()
        engine_thread.join(10)
        person_thread.join(10)
        self.assertNotIn('error', engine_done)
        self.assertNotIn('error', person_done)
        self.assertEqual(person_done['result'], creation.COVERED_BY_GROUP)
        self.assertEqual(self.tracker.created, 0)
        self.assertIsNone(self.link_of(finding))

    def test_the_engine_waits_for_a_persons_claim_and_leaves_the_finding_alone(self):
        from models.dashboard import IssueLink
        from services import issue_group_service as groups
        finding = self.sca_finding(cve='CVE-2021-1001')
        holding, release = threading.Event(), threading.Event()

        def person(session):
            groups.lock_finding(session, finding)
            session.add(IssueLink(finding_id=finding, tracker_type='gitlab', tracker_project_ref=PROJECT,
                                  link_state='creating', status='opened', created_at=naive_utc_now()))
            session.flush()
            holding.set()
            release.wait(10)
            session.commit()

        person_done = {'event': threading.Event()}
        person_thread = self._in_thread(person, person_done)
        self.assertTrue(holding.wait(10))
        engine_done = {'event': threading.Event()}
        engine_thread = self._in_thread(lambda session: groups.finding_is_free(session, finding), engine_done)
        self.assertFalse(engine_done['event'].wait(1), 'the engine did not wait for the claim')
        release.set()
        person_thread.join(10)
        engine_thread.join(10)
        self.assertNotIn('error', person_done)
        self.assertNotIn('error', engine_done)
        self.assertFalse(engine_done['result'])
        self.grouped = self.make_rule(grouping='component_version')
        self.run_rules()
        self.assertEqual(self.groups(), [])


if __name__ == '__main__':
    unittest.main()
