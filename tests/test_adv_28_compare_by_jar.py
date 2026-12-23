"""ADV-28 part 4, train 2: the content check judges a Maven finding by the file in `file_path`, not the scanner's name.

Production case 124736: `spring-webmvc-7.0.7.jar` named `spring-core`; the advisory names spring-webmvc. Compared by name
the jar holds none of spring-webmvc's code (it is spring-core's list that was read); compared by file it is
spring-webmvc. Train 1 recorded the file's result (`artifact.compare_result`) and kept the name's; train 2 stores the
file's as the content result and keeps the name's in the evidence (`artifact.name_result`). Nothing here uses the
network: `http_get` and the version listers are mocked.
Plan: internal plan ADV-28.
"""
import os
import sys
import unittest
from contextlib import ExitStack
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests.adv28_support import NETTY, Adv28Case, fake_http_get, jar_bytes

WEBMVC = 'org.springframework:spring-webmvc'
NETTY_CODEC = 'io.netty:netty-codec'
IN_RANGE = '>= 7.0.0, < 7.0.8'
NETTY_RANGE = '< 4.1.133'
CORE_CLASSES = [f'org/springframework/core/Core{i}.class' for i in range(30)]
WEBMVC_CLASSES = [f'org/springframework/web/servlet/Mvc{i}.class' for i in range(30)]
ORM_CLASSES = [f'org/springframework/orm/Orm{i}.class' for i in range(30)]
CODEC_CLASSES = [f'io/netty/handler/codec/Codec{i}.class' for i in range(30)]
CODEC_DNS_CLASSES = [f'io/netty/handler/codec/dns/Dns{i}.class' for i in range(30)]

ROUTES = {
    'spring-core-7.0.7.jar': ('ok', jar_bytes(CORE_CLASSES)),
    'spring-webmvc-7.0.7.jar': ('ok', jar_bytes(WEBMVC_CLASSES)),
    'spring-orm-7.0.7.jar': ('ok', jar_bytes(ORM_CLASSES)),
    'netty-codec-4.1.132.jar': ('ok', jar_bytes(CODEC_CLASSES)),
    'netty-codec-dns-4.1.132.jar': ('ok', jar_bytes(CODEC_DNS_CLASSES)),
}
VERSIONS = ['7.0.6', '7.0.7', '7.0.8', '4.1.131', '4.1.132', '4.1.133']


class CompareByJarTestCase(Adv28Case):
    PREFIX = 'adv28j'

    def _ctx(self):
        from services import advisory_content_service as acs
        return acs.ContentContext(session=self.db.session, catalog=None, allow_public=True)

    def _network(self):
        """The registry stand-ins only."""
        from services import advisory_content_service as acs
        stack = ExitStack()
        stack.enter_context(mock.patch.object(acs, 'http_get', fake_http_get(ROUTES)))
        stack.enter_context(mock.patch.dict(acs._VERSION_LISTERS, {'maven': lambda ctx, package: list(VERSIONS)}))
        return stack

    def _live(self):
        """A full pass on: the check and the closing switched on, the context public, the registry mocked."""
        from services import advisory_content_service as acs
        stack = self._network()
        stack.enter_context(mock.patch.object(acs, 'content_check_enabled', lambda settings=None: True))
        stack.enter_context(mock.patch.object(acs, 'auto_dismiss_enabled', lambda settings=None: True))
        stack.enter_context(mock.patch.object(
            acs.ContentContext, 'build',
            classmethod(lambda cls, session, settings=None: cls(session=session, catalog=None, allow_public=True))))
        return stack

    def _closed(self, finding, packages=((WEBMVC, IN_RANGE),)):
        """A finding the content check closed on its name's `absent`, through ADV-13's own path. Returns its verdict."""
        from services import advisory_content_service as acs
        from services.false_positive_service import mark_false_positive
        verdict = self.verdict(finding, list(packages))
        fp = mark_false_positive(finding.id, actor=acs._actor(), actor_email=acs.SYSTEM_ACTOR_EMAIL,
                                 actor_name=acs.SYSTEM_ACTOR_NAME, justification='ADV-13 test closure',
                                 fp_name=f'Advisory content check: Finding #{finding.id}', commit=False)
        self.assertTrue(fp)
        verdict.auto_action, verdict.auto_action_at = acs.AUTO_DISMISSED, acs._now()
        self.db.session.commit()
        return verdict

    def _person_reopens(self, finding_id):
        from models import User
        from services.finding_state_service import transition_finding_status
        from utils.audit import human_actor
        person = self.db.session.get(User, self.person_id)
        ok, error = transition_finding_status(self.db.session, finding_id, 'false_p', False,
                                              actor=human_actor(person), actor_email=person.email,
                                              actor_name=person.name, reason='Wrong closure.', commit=True)
        self.assertTrue(ok, error)

    def _audit(self):
        """[(action, actor type, actor email)] of every audit row."""
        from models.dashboard import AuditLog
        return list(self.db.session.query(AuditLog.action, AuditLog.actor_type, AuditLog.user_email))

    # -- the file decides --------------------------------------------------------------------------------------------

    def test_the_file_decides_and_the_names_result_stays_in_the_evidence(self):
        from services import advisory_content_service as acs
        finding = self.finding('spring-core', '7.0.7', jar='spring-webmvc-7.0.7.jar')
        verdict = self.verdict(finding, [(WEBMVC, IN_RANGE)], content_result=None, evidence=[])
        with self._network():
            result, evidence = acs.check_finding(self._ctx(), finding, verdict)
        self.assertEqual(result, acs.CARRIES_CODE)        # spring-core's name alone would have said absent
        self.assertEqual([(item['advisory_package'], item['outcome']) for item in evidence],
                         [(WEBMVC, acs.BUNDLED)])         # the items are the file's comparison
        artifact = evidence[0]['artifact']
        self.assertEqual((artifact['package'], artifact['version'], artifact['source']), (WEBMVC, '7.0.7', 'file_path'))
        self.assertEqual(artifact['compare_result'], acs.CARRIES_CODE)
        self.assertEqual(artifact['compare_outcomes'], {WEBMVC: acs.BUNDLED})
        self.assertEqual(artifact['name_result'], acs.ABSENT)
        self.assertEqual(artifact['name_outcomes'], {WEBMVC: acs.DISJOINT})
        self.assertEqual(artifact['scanner_package'], 'org.springframework:spring-core')
        self.assertTrue(artifact['decides'])

    def test_a_longer_artifact_name_is_judged_as_itself_not_as_a_prefix(self):
        from services import advisory_content_service as acs
        # The scanner named netty-codec (the advisory's package); the file is netty-codec-dns. By the name the
        # finding carries the advisory's code; the file is another artifact, and no prefix makes it netty-codec.
        finding = self.finding('netty-codec', '4.1.132', group=NETTY, jar='netty-codec-dns-4.1.132.jar')
        verdict = self.verdict(finding, [(NETTY_CODEC, NETTY_RANGE)], content_result=None, evidence=[])
        with self._network():
            result, evidence = acs.check_finding(self._ctx(), finding, verdict)
        artifact = evidence[0]['artifact']
        self.assertEqual(artifact['package'], 'io.netty:netty-codec-dns')
        self.assertEqual((artifact['name_result'], result), (acs.CARRIES_CODE, acs.ABSENT))
        self.assertIsNone(acs.file_is_advisory_package(finding, verdict))

    def test_a_finding_with_no_differing_file_is_judged_by_its_name_as_before(self):
        from services import advisory_content_service as acs
        finding = self.finding('spring-core', '7.0.7')
        verdict = self.verdict(finding, [(WEBMVC, IN_RANGE)], content_result=None, evidence=[])
        with self._network():
            result, evidence = acs.check_finding(self._ctx(), finding, verdict)
        self.assertEqual(result, acs.ABSENT)
        self.assertEqual(len(evidence), 1)
        self.assertNotIn('artifact', evidence[0])
        self.assertFalse(acs.artifact_recheck_needed(finding, verdict))

    def test_a_file_that_is_the_advisory_package_in_range_is_never_absent(self):
        from services import advisory_content_service as acs
        # Whatever the comparison found, the file being the advisory's own package inside its range rules `absent` out.
        finding = self.finding('spring-core', '7.0.7', jar='spring-webmvc-7.0.7.jar')
        verdict = self.verdict(finding, [(WEBMVC, IN_RANGE)], content_result=None, evidence=[])
        with mock.patch.object(acs, 'check_pair', return_value={'advisory_package': WEBMVC, 'outcome': acs.DISJOINT}):
            artifact, _pairs = acs._artifact_compare(self._ctx(), finding, verdict, with_pairs=True)
        self.assertEqual(artifact['compare_result'], acs.UNDECIDED)
        self.assertTrue(artifact['file_is_advisory_package'])

    # -- rows stored before ---------------------------------------------------------------------------------------

    def _train_one_evidence(self):
        """A settled row's evidence as train 1 stored it: the name's items, the file's comparison beside them, no marker."""
        from services import advisory_content_service as acs
        artifact = {'package': WEBMVC, 'version': '7.0.7', 'differs': True, 'source': 'file_path',
                    'file': 'spring-webmvc-7.0.7.jar', 'scanner_package': 'org.springframework:spring-core',
                    'scanner_version': '7.0.7', 'compare_result': acs.CARRIES_CODE,
                    'compare_outcomes': {WEBMVC: acs.BUNDLED}}
        return [{'advisory_package': WEBMVC, 'outcome': acs.DISJOINT, 'artifact': artifact}]

    def test_a_settled_row_is_rechecked_once_under_the_new_rule(self):
        from models.native import NativeFindingAdvisoryVerdict
        from services import advisory_content_service as acs
        differing = self.finding('spring-core', '7.0.7', jar='spring-webmvc-7.0.7.jar')
        self.verdict(differing, [(WEBMVC, IN_RANGE)], evidence=self._train_one_evidence())
        plain = self.finding('spring-core', '7.0.7', cve='CVE-2026-50001')
        plain_row = self.verdict(plain, [(WEBMVC, IN_RANGE)])
        plain_evidence, plain_checked = list(plain_row.content_evidence), plain_row.content_checked_at
        ids = [differing.id, plain.id]
        with self._live():
            first = acs.record_content_results(self.db.session, ids, ctx=self._ctx())
            second = acs.record_content_results(self.db.session, ids, ctx=self._ctx())
        self.assertEqual((first['checked'], first['skipped_unchanged'], first.get('artifact_rechecked')), (1, 1, 1))
        self.assertEqual((second['checked'], second['skipped_unchanged'], second.get('artifact_rechecked')),
                         (0, 2, None))
        row = self.fresh(NativeFindingAdvisoryVerdict, differing.id)
        self.assertEqual(row.content_result, acs.CARRIES_CODE)
        self.assertEqual(acs.stored_artifact_compare(row)['name_result'], acs.ABSENT)
        self.assertTrue(acs.stored_artifact_compare(row)['decides'])
        untouched = self.fresh(NativeFindingAdvisoryVerdict, plain.id)
        self.assertEqual((untouched.content_result, untouched.content_evidence, untouched.content_checked_at),
                         (acs.ABSENT, plain_evidence, plain_checked))

    def test_a_row_judged_by_a_file_that_changed_is_rechecked(self):
        from services import advisory_content_service as acs
        finding = self.finding('spring-core', '7.0.7', jar='spring-webmvc-7.0.7.jar')
        verdict = self.verdict(finding, [(WEBMVC, IN_RANGE)], evidence=self._train_one_evidence())
        self.assertTrue(acs.artifact_recheck_needed(finding, verdict))         # not judged by the file yet
        with self._network():
            result, evidence = acs.check_finding(self._ctx(), finding, verdict)
        acs.store_content_result(verdict, result, evidence)
        self.assertFalse(acs.artifact_recheck_needed(finding, verdict))
        finding.file_path = '/app/lib/spring-orm-7.0.7.jar'                    # a re-import: another file now
        self.assertTrue(acs.artifact_recheck_needed(finding, verdict))
        finding.file_path = '/app/lib/spring-core-7.0.7.jar'                   # no longer differs: the name decides
        self.assertTrue(acs.artifact_recheck_needed(finding, verdict))

    # -- a failed fetch does not unsettle a row (review F1) ---------------------------------------------------------

    @staticmethod
    def _unavailable(*args, **kwargs):
        from services import advisory_content_service as acs
        return {'advisory_package': args[4], 'outcome': acs.UNAVAILABLE, 'missing': 'finding'}

    def test_a_fetch_failure_keeps_the_closure_closed_and_the_next_sweep_retries(self):
        from models.native import NativeFinding, NativeFindingAdvisoryVerdict
        from services import advisory_content_service as acs
        finding = self.finding('spring-core', '7.0.7', jar='spring-webmvc-7.0.7.jar')
        self._closed(finding)
        before = list(self.fresh(NativeFindingAdvisoryVerdict, finding.id).content_evidence)
        with self._live(), mock.patch.object(acs, 'check_pair', self._unavailable):
            run = acs.run_content_check(self.db.session, [finding.id])
        self.assertEqual((run['check'].get('artifact_rechecked'), run['check'].get('artifact_recheck_deferred'),
                          run['check']['checked'], run['reopen']['reopened']), (1, 1, 0, 0))
        row = self.fresh(NativeFindingAdvisoryVerdict, finding.id)
        self.assertEqual((row.content_result, row.auto_action), (acs.ABSENT, acs.AUTO_DISMISSED))
        self.assertTrue(self.fresh(NativeFinding, finding.id).false_p)
        # The old items stay; the file's identity and comparison sit beside them, without the marker.
        self.assertEqual([{k: v for k, v in item.items() if k != 'artifact'} for item in row.content_evidence], before)
        artifact = acs.stored_artifact_compare(row)
        self.assertEqual((artifact['package'], artifact['compare_result'], artifact['compare_outcomes']),
                         (WEBMVC, acs.UNDECIDED, {WEBMVC: acs.UNAVAILABLE}))
        self.assertTrue(artifact['deferred'])
        self.assertNotIn('decides', artifact)
        self.assertNotIn('name_result', artifact)
        self.assertFalse(acs.artifact_decides(row))
        self.assertTrue(acs.artifact_recheck_needed(finding, row))
        # The next sweep reads the jar and the file decides: it carries the code, so the closure is reopened.
        with self._live():
            again = acs.run_content_check(self.db.session, [finding.id])
        self.assertEqual((again['check'].get('artifact_rechecked'), again['check'].get('artifact_recheck_deferred'),
                          again['reopen']['reopened']), (1, None, 1))
        row = self.fresh(NativeFindingAdvisoryVerdict, finding.id)
        self.assertEqual((row.content_result, acs.artifact_decides(row)), (acs.CARRIES_CODE, True))
        self.assertFalse(self.fresh(NativeFinding, finding.id).false_p)

    def test_the_unavailable_clamp_applies_only_to_a_settled_row(self):
        """A row with no answer to keep stores the undecided result, as before."""
        from services import advisory_content_service as acs
        finding = self.finding('spring-core', '7.0.7', jar='spring-webmvc-7.0.7.jar')
        verdict = self.verdict(finding, [(WEBMVC, IN_RANGE)], content_result=None, evidence=[])
        with mock.patch.object(acs, 'check_pair', self._unavailable):
            result, evidence = acs.check_finding(self._ctx(), finding, verdict)
        self.assertEqual(result, acs.UNDECIDED)
        self.assertTrue(acs.store_rechecked_content_result(verdict, result, evidence))
        self.assertEqual((verdict.content_result, acs.artifact_decides(verdict)), (acs.UNDECIDED, True))

    def test_an_undecided_that_is_not_only_unavailable_still_reopens(self):
        from models.native import NativeFinding, NativeFindingAdvisoryVerdict
        from services import advisory_content_service as acs
        # The clamp: the file is the advisory's package in range, its comparison said disjoint -> undecided, an answer.
        clamped = self.finding('spring-core', '7.0.7', jar='spring-webmvc-7.0.7.jar')
        self._closed(clamped)
        # A real mixed comparison: one package unavailable, one disjoint -> undecided, an answer too.
        mixed = self.finding('spring-core', '7.0.7', jar='spring-orm-7.0.7.jar', cve='CVE-2026-50010')
        self._closed(mixed, packages=((WEBMVC, IN_RANGE), ('org.springframework:spring-aop', IN_RANGE)))

        def pairs(ctx, ecosystem, finding_package, finding_version, advisory_package, *args, **kwargs):
            outcome = acs.UNAVAILABLE if advisory_package.endswith('spring-aop') else acs.DISJOINT
            return {'advisory_package': advisory_package, 'outcome': outcome}
        with self._live(), mock.patch.object(acs, 'check_pair', pairs):
            run = acs.run_content_check(self.db.session, [clamped.id, mixed.id])
        self.assertEqual((run['check'].get('artifact_recheck_deferred'), run['check']['checked'],
                          run['reopen']['reopened']), (None, 2, 2))
        for finding in (clamped, mixed):
            row = self.fresh(NativeFindingAdvisoryVerdict, finding.id)
            self.assertEqual((row.content_result, acs.artifact_decides(row), row.auto_action),
                             (acs.UNDECIDED, True, acs.AUTO_REOPENED))
            self.assertFalse(self.fresh(NativeFinding, finding.id).false_p)
        self.assertTrue(acs.stored_artifact_compare(self.fresh(NativeFindingAdvisoryVerdict, clamped.id))
                        ['file_is_advisory_package'])

    # -- the closing side -----------------------------------------------------------------------------------------

    def test_a_jar_the_name_hid_can_now_close_and_the_blockers_still_apply(self):
        from models.native import NativeFinding, NativeFindingAdvisoryVerdict
        from services import advisory_content_service as acs
        # By name: the advisory's own package (carries the code, stays open). By file: netty-codec-dns, none of it.
        # Same CVE in two tests, so each finding is the other's tracker and `risk_untracked` does not hold either.
        free = self.finding('netty-codec', '4.1.132', group=NETTY, jar='netty-codec-dns-4.1.132.jar')
        urgent = self.finding('netty-codec', '4.1.132', group=NETTY, jar='netty-codec-dns-4.1.132.jar',
                              risk_level='urgent', test_id=self.other_test_id)
        for finding in (free, urgent):
            self.verdict(finding, [(NETTY_CODEC, NETTY_RANGE)], content_result=None, evidence=[])
        with self._live():
            run = acs.run_content_check(self.db.session, [free.id, urgent.id])
        for finding in (free, urgent):
            self.assertEqual(self.fresh(NativeFindingAdvisoryVerdict, finding.id).content_result, acs.ABSENT)
        self.assertEqual(run['dismiss']['dismissed'], 1)
        self.assertEqual(run['dismiss']['blocked'], {'urgent': 1})
        self.assertTrue(self.fresh(NativeFinding, free.id).false_p)
        self.assertFalse(self.fresh(NativeFinding, urgent.id).false_p)

    # -- the reopen side ------------------------------------------------------------------------------------------

    def test_a_content_check_closure_whose_file_carries_the_code_is_reopened(self):
        from models.native import NativeFinding, NativeFindingAdvisoryVerdict
        from services import advisory_content_service as acs
        finding = self.finding('spring-core', '7.0.7', jar='spring-webmvc-7.0.7.jar')
        self._closed(finding)
        with self._live():
            run = acs.run_content_check(self.db.session, [finding.id])
            again = acs.run_content_check(self.db.session, [finding.id])
        self.assertEqual((run['check'].get('artifact_rechecked'), run['reopen']['reopened']), (1, 1))
        self.assertEqual((again['reopen']['reopened'], again['dismiss']['dismissed']), (0, 0))
        row = self.fresh(NativeFindingAdvisoryVerdict, finding.id)
        self.assertEqual((row.content_result, row.auto_action), (acs.CARRIES_CODE, acs.AUTO_REOPENED))
        self.assertFalse(self.fresh(NativeFinding, finding.id).false_p)
        reopened = [(actor, email) for (action, actor, email) in self._audit()
                    if action == 'advisory_content_auto_reopened']
        self.assertEqual(reopened, [('system', acs.SYSTEM_ACTOR_EMAIL)])

    def test_a_closure_a_person_reopened_is_left_alone(self):
        from models.native import NativeFinding, NativeFindingAdvisoryVerdict
        from services import advisory_content_service as acs
        carries = self.finding('spring-core', '7.0.7', jar='spring-webmvc-7.0.7.jar')
        absent = self.finding('spring-core', '7.0.7', jar='spring-orm-7.0.7.jar', cve='CVE-2026-50003')
        for finding in (carries, absent):
            self._closed(finding)
            self._person_reopens(finding.id)
        before = {}
        for finding in (carries, absent):
            row = self.fresh(NativeFindingAdvisoryVerdict, finding.id)
            before[finding.id] = (row.auto_action, row.human_action)
            self.assertEqual(row.auto_action, acs.HUMAN_REOPENED)
        with self._live():
            run = acs.run_content_check(self.db.session, [carries.id, absent.id])
        self.assertEqual((run['reopen']['reopened'], run['dismiss']['dismissed']), (0, 0))
        for finding in (carries, absent):
            row = self.fresh(NativeFindingAdvisoryVerdict, finding.id)
            self.assertEqual((row.auto_action, row.human_action), before[finding.id])
            self.assertFalse(self.fresh(NativeFinding, finding.id).false_p)    # open, and never closed again
        self.assertNotIn('advisory_content_auto_reopened', [action for (action, _a, _e) in self._audit()])
        # The file's own result moved (it is data); the person's decision did not.
        self.assertEqual(self.fresh(NativeFindingAdvisoryVerdict, carries.id).content_result, acs.CARRIES_CODE)
        self.assertEqual(self.fresh(NativeFindingAdvisoryVerdict, absent.id).content_result, acs.ABSENT)
        self.assertEqual(run['dismiss']['blocked'], {acs.BLOCK_ALREADY_ACTED: 1})

    def test_a_finding_taken_out_of_false_positive_earlier_is_not_closed_by_the_file(self):
        from models.native import NativeFinding
        from services import advisory_content_service as acs
        # A person withdrew the closure, and nothing but the lifecycle events remembers it (`fp_withdrawn`).
        finding = self.finding('spring-core', '7.0.7', jar='spring-orm-7.0.7.jar')
        verdict = self._closed(finding)
        self._person_reopens(finding.id)
        verdict = self.fresh(type(verdict), finding.id)
        verdict.auto_action, verdict.human_action = None, None
        self.db.session.commit()
        with self._live():
            run = acs.run_content_check(self.db.session, [finding.id])
        self.assertEqual(run['dismiss']['dismissed'], 0)
        self.assertEqual(run['dismiss']['blocked'], {acs.BLOCK_FP_WITHDRAWN: 1})
        self.assertFalse(self.fresh(NativeFinding, finding.id).false_p)

    # -- the dry run after go-live ----------------------------------------------------------------------------------

    def test_the_dry_run_counts_what_the_file_changed_once_it_decides(self):
        from services import advisory_content_service as acs
        # A closure the sweep has rechecked: the file says carries_code, the name had said absent.
        finding = self.finding('spring-core', '7.0.7', jar='spring-webmvc-7.0.7.jar')
        verdict = self._closed(finding)
        with self._network():
            result, evidence = acs.check_finding(self._ctx(), finding, verdict)
        acs.store_content_result(verdict, result, evidence)
        self.db.session.commit()
        identities = acs.dry_run_summary(self.db.session)['artifact_identity']
        self.assertEqual((identities['decided'], identities['compared']), (1, 1))
        self.assertEqual((identities['compare_would_change'], identities['compare_would_reopen']), (1, 1))

    def test_the_dry_run_counts_what_the_file_would_change(self):
        from services import advisory_content_service as acs
        artifact = {'package': 'org.springframework:spring-orm', 'version': '7.0.7', 'differs': True,
                    'source': 'file_path', 'file': 'spring-orm-7.0.7.jar',
                    'scanner_package': 'org.springframework:spring-core', 'scanner_version': '7.0.7'}
        # Open, undecided by name, absent by file: a new closure once the sweep has rechecked it.
        new_close = self.finding('spring-core', '7.0.7', jar='spring-orm-7.0.7.jar')
        self.verdict(new_close, [(WEBMVC, IN_RANGE)], content_result=acs.UNDECIDED, evidence=[
            {'advisory_package': WEBMVC, 'outcome': acs.UNAVAILABLE,
             'artifact': dict(artifact, compare_result=acs.ABSENT)}])
        # Closed by name, carries the code by file: a reopen. Same CVE: its file row tracks the risk, so the open
        # one is not held for untracked risk.
        reopen = self.finding('spring-core', '7.0.7', jar='spring-webmvc-7.0.7.jar', false_p=True)
        self.verdict(reopen, [(WEBMVC, IN_RANGE)], auto_action=acs.AUTO_DISMISSED, evidence=[
            {'advisory_package': WEBMVC, 'outcome': acs.DISJOINT,
             'artifact': dict(artifact, package=WEBMVC, compare_result=acs.CARRIES_CODE)}])
        identities = acs.dry_run_summary(self.db.session)['artifact_identity']
        self.assertEqual(identities['compared'], 2)
        self.assertEqual(identities['decided'], 0)
        self.assertEqual(identities['compare_would_change'], 2)
        self.assertEqual(identities['compare_would_close_new'], 1)
        self.assertEqual(identities['compare_would_reopen'], 1)

    def test_a_new_closure_by_file_still_passes_every_blocker_first(self):
        from services import advisory_content_service as acs
        artifact = {'package': 'org.springframework:spring-orm', 'version': '7.0.7', 'differs': True,
                    'source': 'file_path', 'compare_result': acs.ABSENT}
        finding = self.finding('spring-core', '7.0.7', jar='spring-orm-7.0.7.jar', risk_level='urgent')
        self.verdict(finding, [(WEBMVC, IN_RANGE)], content_result=acs.UNDECIDED, evidence=[
            {'advisory_package': WEBMVC, 'outcome': acs.UNAVAILABLE, 'artifact': artifact}])
        identities = acs.dry_run_summary(self.db.session)['artifact_identity']
        self.assertEqual((identities['compared'], identities['compare_would_close_new']), (1, 0))


if __name__ == '__main__':
    unittest.main()
