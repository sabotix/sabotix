"""AUTOCLOSE-VERIFIED-01: no automatic close family takes a finding a person verified.

"A person" is `verified` with `verified_source` human (`verification_service.SOURCE_HUMAN`, what the UI records).
Import, CI, scanner and legacy (NULL source) verifications are not a person's statement and hold nothing: about 43 % of
the open findings are verified that way.

Inventory Watch (SBOM-01) already left a verified finding open next to `kev_or_urgent_blocker`; the other families did
not ask. One shared check (`threat_intel_service.verified_blocker`, reason `BLOCK_VERIFIED`) is now asked by each of:

- Inventory Watch (`inventory_match_service._close_hold`), through the shared check;
- the ADV-13 content auto-dismissal and the CPE check's dismissal blocker (`dismissal_blocker`);
- ADV-29 cross-ecosystem, ADV-25 kernel header and CPE-EXTRAS-02 pip extras (`human_refusal` of each `decide`), with the
  reason named in each RETRO preview;
- No-Fix auto risk acceptance, where an acceptance is created (`_pending_acceptance_ineligibility`);
- the AI automatic false positive gate (`get_auto_fp_gate_status`).

Every test also leaves an unverified twin that behaves as before. Each family reuses its own test fixtures (the base
class of its existing test file); the inherited tests of a file whose class holds them are switched off here.
"""
import json
import os
import sys
import unittest
from types import SimpleNamespace

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests import inventory_match_support as inventory_support
from tests import test_adv_13_auto_dismiss as adv13
from tests import test_adv_22_gate_current_verdict as adv22
from tests import test_adv_25_kernel_header_fp as kernel
from tests import test_adv_29_cross_ecosystem_auto_fp as cross
from tests import test_cpe_extras_02_pip_extras_auto_fp as pip_extras
from tests import test_no_fix_auto_ra_service as no_fix


HUMAN = 'human'


class SharedCheckTest(unittest.TestCase):

    def test_only_a_persons_verification_holds_and_the_intel_blockers_do_not_return_it(self):
        from services import threat_intel_service as tis
        from services.verification_service import SOURCE_HUMAN
        self.assertEqual(SOURCE_HUMAN, HUMAN)
        verified = SimpleNamespace(verified=True, verified_source=HUMAN, risk_level='low', intel_scored_at=None,
                                   derived_kind=None)
        plain = SimpleNamespace(verified=False, verified_source=None, risk_level='low', intel_scored_at=None,
                                derived_kind=None)
        intel = SimpleNamespace(lookup_failed=False, kev=False, has_intel_row=False, intel_updated_at=None)
        self.assertEqual(tis.verified_blocker(verified), tis.BLOCK_VERIFIED)
        self.assertIsNone(tis.verified_blocker(plain))
        self.assertIsNone(tis.verified_blocker(None))
        self.assertIsNone(tis.verified_blocker(SimpleNamespace()), 'no flag is not verified')
        for source in ('import', 'ci', 'scanner', 'legacy', None):
            with self.subTest(source):
                twin = SimpleNamespace(verified=True, verified_source=source)
                self.assertIsNone(tis.verified_blocker(twin), 'not a person: nothing is held')
        self.assertIsNone(tis.verified_blocker(SimpleNamespace(verified=False, verified_source=HUMAN)),
                          'a source without the flag is not verified')
        # The existing checks are untouched: a verified finding passes them as an unverified one does, so a site that
        # compares their answer with BLOCK_KEV / BLOCK_URGENT cannot meet the new reason by accident.
        for finding in (verified, plain):
            self.assertIsNone(tis.kev_or_urgent_blocker(finding, intel=intel))
            self.assertIsNone(tis.auto_action_blocker(finding, intel=intel))
        self.assertNotIn(tis.BLOCK_VERIFIED, (tis.BLOCK_KEV, tis.BLOCK_URGENT, tis.BLOCK_UNSCORED,
                                              tis.BLOCK_STALE_SCORE, tis.BLOCK_INTEL_UNAVAILABLE))


class InventoryWatchVerifiedTest(inventory_support.InventoryBase):

    def test_a_verified_finding_is_held_through_the_shared_check_and_a_plain_one_is_not(self):
        from services import threat_intel_service as tis
        verified = self.scanner_finding('CVE-2026-70001', 'lib-a', '1.0.0', verified=True, verified_source=HUMAN)
        plain = self.scanner_finding('CVE-2026-70002', 'lib-b', '1.0.0')
        imported = self.scanner_finding('CVE-2026-70003', 'lib-c', '1.0.0', verified=True, verified_source='import')
        self.assertEqual(self.inv.HELD_VERIFIED, tis.BLOCK_VERIFIED, 'one definition, one stored value')
        self.assertEqual(self.inv._close_hold(self.db.session, verified), tis.BLOCK_VERIFIED)
        self.assertIsNone(self.inv._close_hold(self.db.session, plain))
        self.assertIsNone(self.inv._close_hold(self.db.session, imported), 'an import verification holds nothing')


class ContentCheckVerifiedTest(adv13._DbCase):
    """ADV-13 content auto-dismissal, its dry run, and the CPE check's dismissal blocker."""

    def test_a_verified_finding_stays_open_and_the_dry_run_names_the_reason(self):
        from models.native import NativeFinding
        verified = self._finding(cve='CVE-2026-71001')
        verified.verified, verified.verified_source = True, HUMAN
        plain = self._finding(cve='CVE-2026-71002')
        imported = self._finding(cve='CVE-2026-71003')
        imported.verified, imported.verified_source = True, 'import'
        legacy = self._finding(cve='CVE-2026-71004')
        legacy.verified = True      # a verification from before provenance: NULL source
        for finding in (verified, plain, imported, legacy):
            self._absent(finding)
        self.db.session.commit()

        summary = adv13.acs.dry_run_summary(self.db.session)
        self.assertEqual(summary['left_to_people'], {adv13.acs.BLOCK_VERIFIED: 1})
        self.assertEqual(summary['would_close'], 3)

        stats = adv13.acs.apply_content_dismissals(self.db.session, [f.id for f in (verified, plain, imported, legacy)])
        self.assertEqual(stats['dismissed'], 3)
        self.assertEqual(stats['blocked'], {adv13.acs.BLOCK_VERIFIED: 1})
        self.db.session.expire_all()
        for closed in (plain, imported, legacy):
            self.assertTrue(self.db.session.get(NativeFinding, closed.id).false_p)
        kept = self.db.session.get(NativeFinding, verified.id)
        self.assertTrue(kept.active and not kept.false_p)

    def test_the_cpe_checks_blocker_names_it_before_the_later_blockers(self):
        from models.native import NativeFindingAdvisoryVerdict
        from services import cpe_check_service as ccs
        now = adv13._now()
        rows = {}
        for verified, cve in ((True, 'CVE-2026-71011'), (False, 'CVE-2026-71012')):
            finding = self._finding(cve=cve)
            finding.verified, finding.verified_source = verified, (HUMAN if verified else None)
            verdict = NativeFindingAdvisoryVerdict(
                finding_id=finding.id, ecosystem='maven', package_name='p', cve=cve, verdict='no_local_advisory',
                advisory_ids=[], advisory_packages=[], cpe_result=ccs.REFUTED, cpe_basis=list(ccs.AUTO_DISMISS_BASES))
            self.db.session.add(verdict)
            self.db.session.commit()
            rows[verified] = (finding, verdict)
        self.assertIn('verified_by_person', ccs.BLOCKERS)

        def blocker(verified):
            finding, verdict = rows[verified]
            return ccs.dismissal_blocker(self.db.session, finding, verdict, now=now, advisory_stale=True, brake=False)

        self.assertEqual(blocker(True), 'verified_by_person')
        self.assertEqual(blocker(False), 'advisory_stale', 'an unverified finding meets the next blocker, as before')


class CrossEcosystemVerifiedTest(cross._Base):

    def test_a_verified_candidate_is_refused_counted_and_left_open(self):
        rule = self.rule
        self._switch(True)
        verified = self._candidate(verified=True, verified_source=HUMAN)
        plain = self._candidate()
        self.assertEqual(self._decide(verified), (False, rule.REASON_VERIFIED))
        self.assertEqual(self._decide(plain), (True, None))

        run = self.retro.preview(cross.KIND, self.admin)
        self.assertEqual(json.loads(run.reasons_json), {rule.REASON_VERIFIED: 1})
        self.assertEqual(run.eligible_count, 1)
        from services import retro_cross_ecosystem_fp as kind_module
        self.assertIn(rule.REASON_VERIFIED, kind_module.REASON_LABELS)

        stats = self._pass()
        self.assertEqual(stats['closed'], 1)
        self.assertEqual(stats['refused'], {rule.REASON_VERIFIED: 1})
        self.assertTrue(self._is_open(verified))
        self.assertFalse(self._is_open(plain))


class KernelHeaderVerifiedTest(kernel._Base):

    def test_a_verified_finding_is_refused_counted_and_left_open(self):
        rule = self.rule
        self._switch(True)
        verified = self._finding(verified=True, verified_source=HUMAN)
        plain = self._finding()
        self.assertEqual(self._decide(verified), (False, rule.REASON_VERIFIED))
        self.assertEqual(self._decide(plain), (True, None))

        run = self.retro.preview(kernel.KIND, self.admin)
        self.assertEqual(json.loads(run.reasons_json), {rule.REASON_VERIFIED: 1})
        self.assertEqual(run.eligible_count, 1)
        from services import retro_kernel_header_fp as kind_module
        self.assertIn(rule.REASON_VERIFIED, kind_module.REASON_LABELS)

        self.assertEqual(self._pass()['closed'], 1)
        self.assertTrue(self._is_open(verified))
        self.assertFalse(self._is_open(plain))


class PipExtrasVerifiedTest(pip_extras._Base):

    def test_a_verified_finding_is_refused_counted_and_left_open(self):
        rule = self.rule
        self._switch(True)
        verified = self._candidate(verified=True, verified_source=HUMAN)
        plain = self._candidate()
        self.assertEqual(self._decide(verified), (False, rule.REASON_VERIFIED))
        self.assertEqual(self._decide(plain), (True, None))

        run = self.retro.preview(pip_extras.KIND, self.admin)
        self.assertEqual(json.loads(run.reasons_json), {rule.REASON_VERIFIED: 1})
        self.assertEqual(run.eligible_count, 1)
        from services import retro_pip_extras_fp as kind_module
        self.assertIn(rule.REASON_VERIFIED, kind_module.REASON_LABELS)

        self.assertEqual(self._pass()['closed'], 1)
        self.assertTrue(self._is_open(verified))
        self.assertFalse(self._is_open(plain))


class NoFixVerifiedTest(no_fix.TestNoFixAutoRAService):
    """The fixtures of the No-Fix test class; its own tests are not run again here."""

    def test_no_acceptance_is_created_for_a_verified_finding(self):
        from services.no_fix_auto_ra_service import (create_no_fix_risk_acceptance, is_no_fix_eligible)
        rows = {}
        for verified in (True, False, 'import'):
            finding = self._create_finding(active=True, risk_accepted=False, verified=bool(verified),
                                           verified_source=(HUMAN if verified is True else
                                                            'import' if verified == 'import' else None))
            row = no_fix.NativeNoFixAutoRA(finding_id=finding.id, ecosystem='pypi', package_name='reportlab',
                                           installed_version='4.5.1', status='pending')
            self.db.session.add(row)
            self.db.session.commit()
            rows[verified] = (finding, row)

        finding, row = rows[True]
        self.assertIsNone(create_no_fix_risk_acceptance(self.db.session, row, self.dojo_service))
        self.db.session.refresh(finding)
        self.db.session.refresh(row)
        self.assertFalse(finding.risk_accepted)
        self.assertEqual((row.status, row.skip_reason), ('ineligible', 'A person verified this finding'))
        # Eligibility itself is unchanged: it also decides whether an acceptance in force is revoked.
        self.assertTrue(is_no_fix_eligible(finding, session=self.db.session)[0])

        for twin in (False, 'import'):
            finding, row = rows[twin]
            ra = create_no_fix_risk_acceptance(self.db.session, row, self.dojo_service)
            self.assertIsNotNone(ra, twin)
            self.db.session.refresh(finding)
            self.assertTrue(finding.risk_accepted, twin)


class AiAutoFpVerifiedTest(adv22.Adv22TestCase):
    """The AI automatic false positive gate, on the fixtures of the ADV-22 gate tests (`verified=True`, no source)."""

    def _gate_for(self, **finding_values):
        from services.ai_review_service import get_auto_fp_gate_status
        finding = self._finding(cve='CVE-2026-72001')
        for key, value in finding_values.items():
            setattr(finding, key, value)
        self._verdict(finding, 'mismatch', cve='CVE-2026-72001')
        review = self._review(finding)
        return get_auto_fp_gate_status(review, finding, self.settings)

    def test_a_person_verified_finding_is_refused_and_the_other_verifications_are_not(self):
        gate = self._gate_for(verified=True, verified_source=HUMAN)
        self.assertEqual((gate['eligible'], gate['reason_code']), (False, 'verified_by_person'), gate)
        from services import retro_ai_fp
        self.assertIn('verified_by_person', retro_ai_fp.REASON_LABELS)
        for source in (None, 'import', 'ci', 'scanner', 'legacy'):
            with self.subTest(source):
                gate = self._gate_for(verified=True, verified_source=source)
                self.assertTrue(gate['eligible'], gate)
        self.assertTrue(self._gate_for(verified=False)['eligible'])


# The inherited tests of the No-Fix class run in its own file.
for _name in dir(no_fix.TestNoFixAutoRAService):
    if _name.startswith('test_') and _name not in NoFixVerifiedTest.__dict__:
        setattr(NoFixVerifiedTest, _name, None)


if __name__ == '__main__':
    unittest.main()
