"""ADV-28 part 8: the RETRO-01 kind `content_artifact_identity` over the content check's closures whose scanned file is
not the artifact the scanner named.

The shape of production's 279 (2026-10-14): 20 whose file is the advisory package in range (a person reopened them
before this kind exists: skipped), the rest relabelled (evidence only). A closure of the same kind that nobody reopened
is a reopen candidate. Plan: internal plan ADV-28.
"""
import json
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests.adv28_support import Adv28Case, fake_http_get, jar_bytes

WEBMVC = 'org.springframework:spring-webmvc'
IN_RANGE = '>= 7.0.0, < 7.0.8'
KIND = 'content_artifact_identity'
CORE_CLASSES = [f'org/springframework/core/Core{i}.class' for i in range(30)]
WEBMVC_CLASSES = [f'org/springframework/web/servlet/Mvc{i}.class' for i in range(30)]
ORM_CLASSES = [f'org/springframework/orm/Orm{i}.class' for i in range(30)]


class RetroContentArtifactTestCase(Adv28Case):
    PREFIX = 'adv28r'

    def _closed(self, jar, cve):
        """A finding the content check closed, through its own path."""
        from services import advisory_content_service as acs
        from models.native import NativeAdvisoryIntel
        from services.false_positive_service import mark_false_positive
        # The advisory row, so the verdict refresh after an apply judges it as production would.
        self.db.session.add(NativeAdvisoryIntel(advisory_id=f'GHSA-{cve[4:]}', cve=cve, ecosystem='Maven',
                                                package_name=WEBMVC, vulnerable_version_range=IN_RANGE,
                                                first_patched_version='7.0.8', source='osv'))
        finding = self.finding('spring-core', '7.0.7', jar=jar, cve=cve)
        verdict = self.verdict(finding, [(WEBMVC, IN_RANGE)])
        fp = mark_false_positive(finding.id, actor=acs._actor(), actor_email=acs.SYSTEM_ACTOR_EMAIL,
                                 actor_name=acs.SYSTEM_ACTOR_NAME, justification='ADV-13 test closure',
                                 fp_name=f'Advisory content check: Finding #{finding.id}', commit=False)
        self.assertTrue(fp)
        verdict.auto_action, verdict.auto_action_at = acs.AUTO_DISMISSED, acs._now()
        self.db.session.commit()
        return finding.id

    def _person_reopens(self, finding_id):
        from models import User
        from services.finding_state_service import transition_finding_status
        from utils.audit import human_actor
        person = self.db.session.get(User, self.person_id)
        ok, error = transition_finding_status(self.db.session, finding_id, 'false_p', False,
                                              actor=human_actor(person), actor_email=person.email,
                                              actor_name=person.name, reason='Wrong closure.', commit=True)
        self.assertTrue(ok, error)

    def _fixture(self):
        reopen = self._closed('spring-webmvc-7.0.7.jar', 'CVE-2026-41844')
        relabel = self._closed('spring-orm-7.0.7.jar', 'CVE-2026-41845')
        withdrawn = self._closed('spring-webmvc-7.0.7.jar', 'CVE-2026-41846')
        self._person_reopens(withdrawn)
        same = self._closed('spring-core-7.0.7.jar', 'CVE-2026-41847')
        return reopen, relabel, withdrawn, same

    def _admin(self):
        from models import User
        return self.db.session.get(User, self.admin_id)

    def test_preview_counts_reopen_relabel_and_skips(self):
        from services import retro_service
        reopen, relabel, withdrawn, same = self._fixture()
        kind = retro_service.get_kind(KIND)
        self.assertEqual(sorted(kind.candidates(self.db.session, {})), sorted([reopen, relabel, withdrawn]))
        run = retro_service.preview(KIND, self._admin())
        self.assertEqual((run.candidate_count, run.eligible_count), (3, 2))
        import json
        self.assertEqual(json.loads(run.reasons_json), {'fp_withdrawn': 1})
        self.assertEqual(json.loads(run.metrics_json), {'reopen': 1, 'relabel': 1})
        self.assertNotIn(same, kind.candidates(self.db.session, {}))

    def test_apply_reopens_the_wrong_closure_and_relabels_the_rest(self):
        from models.native import NativeFinding, NativeFindingAdvisoryVerdict
        from models.retro import RetroRun
        from services import advisory_content_service as acs
        from services import retro_service
        from models.dashboard import AuditLog
        reopen, relabel, withdrawn, _same = self._fixture()
        run = retro_service.preview(KIND, self._admin())
        retro_service.start_apply(run.id, self._admin(), confirm_count=run.eligible_count)
        retro_service.execute_apply(self.app, run.id)
        self.db.session.expire_all()
        run = self.db.session.get(RetroRun, run.id)
        self.assertEqual((run.status, run.applied_count, run.failed_count), ('applied', 2, 0))

        finding = self.db.session.get(NativeFinding, reopen)
        verdict = self.db.session.get(NativeFindingAdvisoryVerdict, reopen)
        self.assertFalse(finding.false_p)
        self.assertEqual(verdict.auto_action, acs.AUTO_REOPENED)
        # It stays open: the next pass is held by the new blocker.
        self.assertTrue(acs.file_is_advisory_package(finding, verdict))
        if verdict.verdict in acs.CHECKED_VERDICTS and verdict.content_result == acs.ABSENT:
            self.assertEqual(acs.dismissal_blocker(self.db.session, finding, verdict),
                             acs.BLOCK_FILE_IS_ADVISORY_PACKAGE)

        kept = self.db.session.get(NativeFinding, relabel)
        kept_verdict = self.db.session.get(NativeFindingAdvisoryVerdict, relabel)
        self.assertTrue(kept.false_p)
        self.assertEqual(kept_verdict.auto_action, acs.AUTO_DISMISSED)
        self.assertEqual(kept_verdict.content_result, acs.ABSENT)
        self.assertEqual(acs.stored_artifact_compare(kept_verdict)['package'], 'org.springframework:spring-orm')
        self.assertEqual(kept.component_name, 'spring-core')     # never rewritten

        self.assertTrue(self.db.session.get(NativeFinding, withdrawn).false_p is False)
        actions = {a for (a,) in self.db.session.query(AuditLog.action)}
        self.assertTrue({'advisory_content_auto_reopened', 'advisory_content_relabelled'} <= actions)

    def test_undo_closes_the_reopened_one_again(self):
        from models.native import NativeFinding, NativeFindingAdvisoryVerdict
        from models.retro import RetroRun
        from services import advisory_content_service as acs
        from services import retro_service
        reopen, relabel, _withdrawn, _same = self._fixture()
        run = retro_service.preview(KIND, self._admin())
        retro_service.start_apply(run.id, self._admin(), confirm_count=run.eligible_count)
        retro_service.execute_apply(self.app, run.id)
        retro_service.start_undo(run.id, self._admin())
        retro_service.execute_undo(self.app, run.id)
        self.db.session.expire_all()
        self.assertEqual(self.db.session.get(RetroRun, run.id).status, 'undone')
        self.assertTrue(self.db.session.get(NativeFinding, reopen).false_p)
        self.assertEqual(self.db.session.get(NativeFindingAdvisoryVerdict, reopen).auto_action, acs.AUTO_DISMISSED)
        # A relabel only added evidence; it stays.
        self.assertIsNotNone(acs.stored_artifact_compare(self.db.session.get(NativeFindingAdvisoryVerdict, relabel)))

    def test_relabel_stores_the_files_result_and_the_status_moves_only_in_the_normal_pass(self):
        """Train 2: with the content check on, a relabel writes the file's result (the name's stays in the evidence);
        the closure is reopened by the sweep's own reopen pass, not by the RETRO run."""
        from models.native import NativeFinding, NativeFindingAdvisoryVerdict
        from services import advisory_content_service as acs
        from services import retro_service
        # spring-orm sharing a third of spring-webmvc's classes: partial by file, absent by the name spring-core.
        routes = {'spring-core-7.0.7.jar': ('ok', jar_bytes(CORE_CLASSES)),
                  'spring-webmvc-7.0.7.jar': ('ok', jar_bytes(WEBMVC_CLASSES)),
                  'spring-orm-7.0.7.jar': ('ok', jar_bytes(ORM_CLASSES + WEBMVC_CLASSES[:10]))}
        relabel = self._closed('spring-orm-7.0.7.jar', 'CVE-2026-41845')
        run = retro_service.preview(KIND, self._admin())
        self.assertEqual(json.loads(run.metrics_json), {'reopen': 0, 'relabel': 1})
        build = classmethod(lambda cls, session, settings=None: cls(session=session, catalog=None, allow_public=True))
        with (mock.patch.object(acs, 'http_get', fake_http_get(routes)),
              mock.patch.dict(acs._VERSION_LISTERS, {'maven': lambda ctx, package: ['7.0.6', '7.0.7', '7.0.8']}),
              mock.patch.object(acs, 'content_check_enabled', lambda settings=None: True),
              mock.patch.object(acs.ContentContext, 'build', build)):
            retro_service.start_apply(run.id, self._admin(), confirm_count=run.eligible_count)
            retro_service.execute_apply(self.app, run.id)
        self.db.session.expire_all()
        finding = self.db.session.get(NativeFinding, relabel)
        verdict = self.db.session.get(NativeFindingAdvisoryVerdict, relabel)
        self.assertEqual(verdict.content_result, acs.PARTIAL_RESULT)       # the file's result, not the name's absent
        artifact = acs.stored_artifact_compare(verdict)
        self.assertEqual((artifact['name_result'], artifact['compare_result'], artifact['decides']),
                         (acs.ABSENT, acs.PARTIAL_RESULT, True))
        self.assertEqual(verdict.verdict, 'mismatch')
        self.assertTrue(finding.false_p)                                    # the status is the normal pass's
        self.assertEqual(verdict.auto_action, acs.AUTO_DISMISSED)
        self.assertEqual(finding.component_name, 'spring-core')
        # The kind now sees it as recorded, and the sweep's reopen pass moves the status.
        self.assertEqual(retro_service.get_kind(KIND).candidates(self.db.session, {}), [relabel])
        self.assertEqual(retro_service.preview(KIND, self._admin()).eligible_count, 0)
        self.assertEqual(acs.apply_content_reopens(self.db.session, [relabel])['reopened'], 1)
        self.assertFalse(self.db.session.get(NativeFinding, relabel).false_p)


    def _apply_with_check_on(self, run, check_pair):
        from services import advisory_content_service as acs
        from services import retro_service
        build = classmethod(lambda cls, session, settings=None: cls(session=session, catalog=None, allow_public=True))
        with (mock.patch.object(acs, 'check_pair', check_pair),
              mock.patch.object(acs, 'content_check_enabled', lambda settings=None: True),
              mock.patch.object(acs.ContentContext, 'build', build)):
            retro_service.start_apply(run.id, self._admin(), confirm_count=run.eligible_count)
            retro_service.execute_apply(self.app, run.id)
        self.db.session.expire_all()

    def test_a_relabel_whose_file_could_not_be_fetched_keeps_the_result_and_is_offered_again(self):
        """Review F1: nothing could be compared, so the closure's answer stands, the file's identity and comparison are
        recorded beside it without the marker, and the kind still lists the row for the next run."""
        from models.dashboard import AuditLog
        from models.native import NativeFinding, NativeFindingAdvisoryVerdict
        from services import advisory_content_service as acs
        from services import retro_service
        relabel = self._closed('spring-orm-7.0.7.jar', 'CVE-2026-41845')
        run = retro_service.preview(KIND, self._admin())
        self.assertEqual(run.eligible_count, 1)

        def unavailable(ctx, ecosystem, finding_package, finding_version, advisory_package, *args, **kwargs):
            return {'advisory_package': advisory_package, 'outcome': acs.UNAVAILABLE, 'missing': 'finding'}
        self._apply_with_check_on(run, unavailable)
        verdict = self.db.session.get(NativeFindingAdvisoryVerdict, relabel)
        self.assertEqual(verdict.content_result, acs.ABSENT)
        self.assertTrue(self.db.session.get(NativeFinding, relabel).false_p)
        artifact = acs.stored_artifact_compare(verdict)
        self.assertEqual((artifact['compare_result'], artifact['deferred']), (acs.UNDECIDED, True))
        self.assertFalse(acs.artifact_decides(verdict))
        [detail] = [d for (d,) in self.db.session.query(AuditLog.detail).filter(
            AuditLog.action == 'advisory_content_relabelled')]
        self.assertIn("stays 'absent'", detail)
        self.assertIn('could not be fetched', detail)
        # Offered again while the content check is on: the file does not decide yet.
        with mock.patch.object(acs, 'content_check_enabled', lambda settings=None: True):
            self.assertEqual(retro_service.preview(KIND, self._admin()).eligible_count, 1)

    def test_a_relabel_with_the_check_off_is_not_logged_again_when_the_file_is_recorded(self):
        """Review F10: with nothing to write, the run says `already_recorded` and leaves no audit row."""
        from models.dashboard import AuditLog
        from services import advisory_content_service as acs
        from services import retro_service
        self._closed('spring-orm-7.0.7.jar', 'CVE-2026-41845')
        first = retro_service.preview(KIND, self._admin())
        self.assertFalse(acs.content_check_enabled())
        retro_service.start_apply(first.id, self._admin(), confirm_count=first.eligible_count)
        retro_service.execute_apply(self.app, first.id)
        self.db.session.expire_all()

        def relabelled():
            return self.db.session.query(AuditLog).filter(AuditLog.action == 'advisory_content_relabelled').count()
        self.assertEqual(relabelled(), 1)
        second = retro_service.preview(KIND, self._admin())
        self.assertEqual((second.candidate_count, second.eligible_count), (1, 0))
        self.assertEqual(json.loads(second.reasons_json), {'already_recorded': 1})
        self.assertEqual(relabelled(), 1)


if __name__ == '__main__':
    unittest.main()
