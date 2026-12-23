"""
Lifecycle 09 — the CI gate evaluates what the scan actually observed.

The gate filtered on `NativeFinding.test_id == test_id`. A reimport matches each
reported finding against the row already in the stream, so a finding first seen
three imports ago and still reported today keeps the ORIGINAL test id — and a
pipeline gating on the test id it had just created saw an empty set and went
green while the critical it had just reported was still open.

Everything else here is the same failure in a different costume: a gate that
cannot establish what to look at used to answer "nothing found". An unknown test
id, another project's test id, a rejected or incomplete scan, and a mistyped
policy value all narrowed the evaluated set to nothing and passed.
"""
import io
import json
import os
import sys
import unittest
from datetime import date, timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")


def _trivy(*vulns, envelope=True):
    body = {"Results": [{"Target": "package-lock.json", "Type": "npm",
                         "Vulnerabilities": list(vulns)}]}
    if envelope:
        body.update({"SchemaVersion": 2, "ArtifactName": "app:latest",
                     "ArtifactType": "container_image"})
    return json.dumps(body).encode()


def _vuln(cve, severity="CRITICAL", pkg="critpkg"):
    return {"VulnerabilityID": cve, "PkgName": pkg, "InstalledVersion": "1.0.0",
            "Severity": severity, "Description": "d"}

from tests import pg_support


class Lifecycle09GateTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()

        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.ctx = self.app.app_context()
        self.ctx.push()

        from services.migration_service import run_migrations
        run_migrations(self.app)

        from models import db as _db
        self.db = _db
        self.client = self.app.test_client()

        from services.api_token_service import generate_api_token
        token_obj, raw = generate_api_token("gate-token", scopes="gate", all_projects=True)
        self.db.session.add(token_obj); self.db.session.commit()
        self.headers = {"Authorization": f"Token {raw}"}

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    # -- helpers -----------------------------------------------------------

    def _import(self, payload, reimport=False, **kw):
        from services.import_service import ImportService
        svc = ImportService(self.db.session)
        kw.setdefault('product_name', 'App')
        kw.setdefault('project_name', 'App')
        kw.setdefault('environment_name', 'dev')
        kw.setdefault('scan_type', 'Trivy Scan')
        fn = svc.reimport_scan if reimport else svc.import_scan
        return fn(file_obj=io.BytesIO(payload), filename="scan.json", **kw)

    def _product_id(self):
        from models.native import NativeProject
        return self.db.session.query(NativeProject).filter_by(name='App').first().id

    def _latest_test_id(self):
        from models.native import NativeTest
        return self.db.session.query(NativeTest).order_by(NativeTest.id.desc()).first().id

    def _gate(self, **params):
        params.setdefault('product_id', self._product_id())
        qs = "&".join(f"{k}={v}" for k, v in params.items() if v is not None)
        return self.client.get(f"/api/v2/gate/?{qs}", headers=self.headers)

    # =====================================================================
    # 1. A still-observed finding breaks the gate on the latest test id
    # =====================================================================

    def test_critical_breaks_the_gate_on_first_import(self):
        self._import(_trivy(_vuln("CVE-2024-0001")))
        resp = self._gate(test_id=self._latest_test_id(), max_critical=0)
        self.assertEqual(resp.status_code, 422)
        self.assertFalse(resp.get_json()['passed'])

    def test_the_same_critical_still_breaks_the_gate_on_an_unchanged_reimport(self):
        """The core bug: on reimport the finding keeps its ORIGINAL test id, so
        gating on the latest test id evaluated an empty set and passed."""
        self._import(_trivy(_vuln("CVE-2024-0001")))
        first_test = self._latest_test_id()
        self._import(_trivy(_vuln("CVE-2024-0001")), reimport=True)
        second_test = self._latest_test_id()
        self.assertNotEqual(first_test, second_test)

        resp = self._gate(test_id=second_test, max_critical=0)
        self.assertEqual(resp.status_code, 422,
                         "a finding the scan just reported again must still break the gate")
        body = resp.get_json()
        self.assertFalse(body['passed'])
        self.assertEqual(body['scope'], 'scan_observation')
        self.assertGreaterEqual(body['evaluated_findings'], 1)

    def test_a_finding_the_scan_no_longer_reports_does_not_break_the_gate(self):
        """The other half: the gate must not fail on something this scan did
        not observe. Otherwise it is just a product-wide gate wearing a test id."""
        self._import(_trivy(_vuln("CVE-2024-0001")))
        self._import(_trivy(_vuln("CVE-2024-0002", severity="LOW", pkg="lowpkg")), reimport=True)

        resp = self._gate(test_id=self._latest_test_id(), max_critical=0)
        self.assertEqual(resp.status_code, 200, resp.get_json())
        self.assertTrue(resp.get_json()['passed'])

    def test_product_scope_still_sees_the_whole_active_risk(self):
        """Without a test id the gate is a product gate, and stays one."""
        self._import(_trivy(_vuln("CVE-2024-0001")))
        # close_old_findings=False: the critical stays open. Otherwise the
        # reimport legitimately mitigates it and there is no product-wide risk
        # left to distinguish from the scan-scoped view.
        self._import(_trivy(_vuln("CVE-2024-0002", severity="LOW", pkg="lowpkg")),
                     reimport=True, close_old_findings=False)

        resp = self._gate(max_critical=0)
        self.assertEqual(resp.status_code, 422,
                         "the old critical is still open, whatever the latest scan reported")
        self.assertEqual(resp.get_json()['scope'], 'product')

    # =====================================================================
    # 2. A gate that cannot establish its scope fails closed
    # =====================================================================

    def test_unknown_test_id_is_not_a_pass(self):
        self._import(_trivy(_vuln("CVE-2024-0001")))
        resp = self._gate(test_id=999999, max_critical=0)
        self.assertEqual(resp.status_code, 404)
        self.assertFalse(resp.get_json()['passed'])
        self.assertEqual(resp.get_json()['reason'], 'unknown_test')

    def test_a_test_id_from_another_project_is_not_a_pass(self):
        """A mistyped pipeline variable used to narrow the set to zero and pass."""
        self._import(_trivy(_vuln("CVE-2024-0001")))
        foreign_test = self._latest_test_id()
        self._import(_trivy(_vuln("CVE-2024-0002")), product_name='Other',
                     project_name='Other', environment_name='dev')
        from models.native import NativeProject
        other_id = self.db.session.query(NativeProject).filter_by(name='Other').first().id

        resp = self.client.get(
            f"/api/v2/gate/?product_id={other_id}&test_id={foreign_test}&max_critical=0",
            headers=self.headers)
        self.assertEqual(resp.status_code, 400)
        self.assertEqual(resp.get_json()['reason'], 'test_product_mismatch')

    def test_an_incomplete_scan_is_not_a_pass(self):
        """A report whose completeness could not be established says nothing
        about what still exists — including nothing about it being clean."""
        from models.native import NativeTestImport
        self._import(_trivy(_vuln("CVE-2024-0001")))
        test_id = self._latest_test_id()
        imp = (self.db.session.query(NativeTestImport)
               .filter_by(test_id=test_id).order_by(NativeTestImport.id.desc()).first())
        imp.status = 'incomplete'
        self.db.session.commit()

        resp = self._gate(test_id=test_id, max_critical=0)
        self.assertEqual(resp.status_code, 422)
        self.assertEqual(resp.get_json()['reason'], 'scan_not_evaluable')
        self.assertEqual(resp.get_json()['scan_status'], 'incomplete')

    def test_an_invalid_policy_value_is_not_a_pass(self):
        """`max_risk_level=hihg` fell through the membership check and evaluated
        no rule at all."""
        self._import(_trivy(_vuln("CVE-2024-0001")))
        resp = self._gate(test_id=self._latest_test_id(), max_risk_level='hihg')
        self.assertEqual(resp.status_code, 400)
        self.assertEqual(resp.get_json()['reason'], 'invalid_policy')

    def test_a_negative_limit_is_not_a_pass(self):
        self._import(_trivy(_vuln("CVE-2024-0001")))
        resp = self._gate(test_id=self._latest_test_id(), max_critical=-1)
        self.assertEqual(resp.status_code, 400)
        self.assertEqual(resp.get_json()['reason'], 'invalid_policy')

    def test_a_valid_risk_level_still_works(self):
        self._import(_trivy(_vuln("CVE-2024-0001")))
        resp = self._gate(test_id=self._latest_test_id(), max_risk_level='urgent')
        self.assertIn(resp.status_code, (200, 422))
        self.assertNotEqual(resp.get_json().get('reason'), 'invalid_policy')

    # =====================================================================
    # 3. Human decisions remove a finding from the gate; the response says how
    # =====================================================================

    def test_a_risk_accepted_finding_does_not_break_the_gate(self):
        from models.native import NativeFinding
        self._import(_trivy(_vuln("CVE-2024-0001")))
        test_id = self._latest_test_id()
        f = self.db.session.query(NativeFinding).first()
        f.risk_accepted = True
        f.active = False
        self.db.session.commit()

        resp = self._gate(test_id=test_id, max_critical=0)
        self.assertEqual(resp.status_code, 200, resp.get_json())

    def test_a_false_positive_or_mitigated_finding_does_not_break_the_gate(self):
        from models.native import NativeFinding
        from datetime import datetime
        for label, apply in (('false positive', lambda f: setattr(f, 'false_p', True)),
                             ('mitigated', lambda f: setattr(f, 'mitigated', datetime(2026, 1, 1))),
                             ('duplicate', lambda f: setattr(f, 'duplicate', True)),
                             ('out of scope', lambda f: setattr(f, 'out_of_scope', True))):
            with self.subTest(decision=label):
                self._import(_trivy(_vuln("CVE-2024-0001")))
                test_id = self._latest_test_id()
                f = (self.db.session.query(NativeFinding)
                     .order_by(NativeFinding.id.desc()).first())
                apply(f)
                f.active = False
                self.db.session.commit()

                resp = self._gate(test_id=test_id, max_critical=0)
                self.assertEqual(resp.status_code, 200, resp.get_json())

    def test_the_response_states_what_was_evaluated(self):
        self._import(_trivy(_vuln("CVE-2024-0001")))
        resp = self._gate(test_id=self._latest_test_id(), max_critical=0)
        body = resp.get_json()
        self.assertEqual(body['scope'], 'scan_observation')
        self.assertEqual(body['scan_status'], 'ok')
        self.assertIsNotNone(body['test_import_id'])
        self.assertEqual(body['policy']['max_critical'], 0)
        # The pre-existing CI contract is unchanged.
        for key in ('passed', 'product_id', 'test_id', 'violations'):
            self.assertIn(key, body)

    def test_sla_breach_uses_the_same_evaluated_set(self):
        """The gate must not answer one question about the scan and another
        about the whole product."""
        from models.native import NativeFinding
        self._import(_trivy(_vuln("CVE-2024-0001")))
        old_finding = self.db.session.query(NativeFinding).first()
        old_finding.sla_expiration_date = date.today() - timedelta(days=5)
        self.db.session.commit()

        # A later scan in the same stream no longer reports it.
        self._import(_trivy(_vuln("CVE-2024-0002", severity="LOW", pkg="lowpkg")),
                     reimport=True, close_old_findings=False)
        resp = self._gate(test_id=self._latest_test_id(), fail_on_sla_breach='true')
        self.assertEqual(resp.status_code, 200,
                         "a breach this scan did not observe is not this scan's gate result")

        resp = self._gate(fail_on_sla_breach='true')
        self.assertEqual(resp.status_code, 422,
                         "but the product-wide gate still reports it")


    # =====================================================================
    # Tur 2 R1 — a supplied parameter that cannot be used is an error
    # =====================================================================

    def test_a_nonnumeric_limit_is_refused_not_ignored(self):
        """`type=int` returns None for an unusable value, which is also what an
        absent parameter looks like — so `max_critical=oops` silently became
        "no critical limit" and passed with a critical open."""
        self._import(_trivy(_vuln("CVE-2024-0001")))
        resp = self._gate(test_id=self._latest_test_id(), max_critical='oops')
        self.assertEqual(resp.status_code, 400)
        self.assertFalse(resp.get_json()['passed'])
        self.assertEqual(resp.get_json()['reason'], 'invalid_policy')

    def test_a_nonnumeric_test_id_does_not_widen_the_scope(self):
        """An unusable test_id fell back to None, turning a scan-scoped request
        into a product-wide one without saying so."""
        self._import(_trivy(_vuln("CVE-2024-0001")))
        resp = self._gate(test_id='oops', max_critical=10)
        self.assertEqual(resp.status_code, 400)
        self.assertEqual(resp.get_json()['reason'], 'invalid_policy')

    def test_malformed_parameter_values_are_all_refused(self):
        self._import(_trivy(_vuln("CVE-2024-0001")))
        test_id = self._latest_test_id()
        for name, value in (
            ('max_critical', '1.5'), ('max_critical', ''), ('max_critical', ' '),
            ('max_high', '-3'), ('max_medium', 'null'),
            ('test_id', '0'), ('test_id', '-1'), ('test_id', '1.5'),
            ('product_id', 'oops'), ('product_id', '0'),
            ('max_risk_level', ''), ('fail_on_sla_breach', 'yep'),
        ):
            with self.subTest(param=name, value=value):
                params = {'test_id': test_id, name: value}
                if name in ('test_id', 'product_id'):
                    params = {name: value, 'max_critical': 0}
                resp = self._gate(**params)
                self.assertEqual(resp.status_code, 400,
                                 f"{name}={value!r} must be refused, got {resp.get_json()}")
                self.assertFalse(resp.get_json()['passed'])

    def test_valid_boolean_spellings_still_work(self):
        self._import(_trivy(_vuln("CVE-2024-0001")))
        test_id = self._latest_test_id()
        for value, expected in (('true', True), ('TRUE', True), ('1', True),
                                ('false', False), ('0', False), ('no', False)):
            with self.subTest(value=value):
                resp = self._gate(test_id=test_id, fail_on_sla_breach=value)
                self.assertNotEqual(resp.status_code, 400, resp.get_json())
                self.assertEqual(resp.get_json()['policy']['fail_on_sla_breach'], expected)

    # =====================================================================
    # Tur 2 R2 — an unknown project is not a clean project
    # =====================================================================

    def test_an_unknown_project_is_not_a_pass(self):
        resp = self.client.get('/api/v2/gate/?product_id=999999&max_critical=0',
                               headers=self.headers)
        self.assertEqual(resp.status_code, 404)
        self.assertFalse(resp.get_json()['passed'])
        self.assertEqual(resp.get_json()['reason'], 'unknown_project')

    def test_a_genuinely_empty_project_still_passes(self):
        """The distinction that matters: nothing found IS a pass; nowhere to
        look is not."""
        from models.native import NativeProject, NativeProduct
        pt = NativeProduct(name='Portfolio'); self.db.session.add(pt); self.db.session.flush()
        empty = NativeProject(name='Empty', prod_type_id=pt.id)
        self.db.session.add(empty); self.db.session.commit()

        resp = self.client.get(f'/api/v2/gate/?product_id={empty.id}&max_critical=0',
                               headers=self.headers)
        self.assertEqual(resp.status_code, 200)
        self.assertTrue(resp.get_json()['passed'])
        self.assertEqual(resp.get_json()['evaluated_findings'], 0)

    # =====================================================================
    # Tur 2 R3 — a dismissal still under review is not a settled outcome
    # =====================================================================

    def _pending_review(self, finding_id, status_type='false_p'):
        from models.dashboard import AIReview
        row = AIReview(finding_id=finding_id, status_type=status_type,
                       user_email='u@t.com', user_name='U', verdict='pending',
                       reasoning='...', reverted=False)
        self.db.session.add(row); self.db.session.commit()
        return row

    def test_a_dismissal_with_a_pending_review_is_not_automatically_safe(self):
        """The gate read only the live flags, so "a human dismissed this and a
        machine is still deciding whether that was right" evaluated as clean."""
        from models.native import NativeFinding
        self._import(_trivy(_vuln("CVE-2024-0001")))
        test_id = self._latest_test_id()
        f = self.db.session.query(NativeFinding).first()
        f.false_p, f.active = True, False
        self.db.session.commit()
        self._pending_review(f.id)

        resp = self._gate(test_id=test_id, max_critical=0)
        self.assertEqual(resp.status_code, 422)
        body = resp.get_json()
        self.assertFalse(body['passed'])
        self.assertIn(f.id, body['pending_evaluations'])
        self.assertTrue(any(v['rule'] == 'pending_evaluation' for v in body['violations']))

    def test_a_pending_risk_acceptance_review_is_also_not_safe(self):
        from models.native import NativeFinding
        self._import(_trivy(_vuln("CVE-2024-0001")))
        test_id = self._latest_test_id()
        f = self.db.session.query(NativeFinding).first()
        f.risk_accepted, f.active = True, False
        self.db.session.commit()
        self._pending_review(f.id, status_type='risk_accepted')

        self.assertEqual(self._gate(test_id=test_id, max_critical=0).status_code, 422)

    def test_a_settled_review_leaves_the_dismissal_alone(self):
        """Once the review has an answer, the human decision stands and the
        gate is clean again — otherwise this would just be a permanent block."""
        from models.native import NativeFinding
        self._import(_trivy(_vuln("CVE-2024-0001")))
        test_id = self._latest_test_id()
        f = self.db.session.query(NativeFinding).first()
        f.false_p, f.active = True, False
        self.db.session.commit()
        review = self._pending_review(f.id)

        self.assertEqual(self._gate(test_id=test_id, max_critical=0).status_code, 422)

        review.verdict = 'confirmed'
        self.db.session.commit()

        resp = self._gate(test_id=test_id, max_critical=0)
        self.assertEqual(resp.status_code, 200, resp.get_json())
        self.assertEqual(resp.get_json()['pending_evaluations'], [])

    def test_a_pending_review_on_a_still_active_finding_changes_nothing(self):
        """Only a DISMISSAL under review is undetermined. An open finding is
        already counted by the severity rules; it must not be double-reported."""
        from models.native import NativeFinding
        self._import(_trivy(_vuln("CVE-2024-0001")))
        test_id = self._latest_test_id()
        f = self.db.session.query(NativeFinding).first()
        self._pending_review(f.id, status_type='AUTO_TRIAGE')

        body = self._gate(test_id=test_id, max_critical=0).get_json()
        self.assertEqual(body['pending_evaluations'], [])
        self.assertTrue(any(v['rule'] == 'max_critical' for v in body['violations']))


if __name__ == '__main__':
    unittest.main()
