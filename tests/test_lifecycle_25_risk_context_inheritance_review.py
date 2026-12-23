"""Lifecycle 25 — Tur 1 review bulgularının regresyon testleri.

Devralma özelliğinin kendisi `tests/test_risk_context_inheritance.py` içinde
test ediliyor. Bu dosya yalnızca review'da bulunan ve düzeltilen davranışları
sabitliyor; her test, düzeltme geri alındığında kırmızıya döner (diş kontrolleri
internal plan LIFECYCLE-25'de).

İzole SQLite, dışarı çıkan hiçbir çağrı yok. Ortam değişkenleri koşulsuz
atanıyor — `setdefault` kabukta tanımlı bir `DATABASE_URL`'i ezmediği için
testleri farkında olmadan canlı bir veritabanına yöneltebilir.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

_RISK_FIELDS = ('criticality', 'data_classification', 'compliance_scope',
                'has_auth', 'external_audience', 'internet_accessible')

from tests import pg_support


class RiskContextInheritanceReviewTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        os.environ["DISABLE_SCHEDULER"] = "1"

        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.app.config["WTF_CSRF_ENABLED"] = False
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()

        from models import db as _db, User
        self.db = _db
        self.admin = User(id="l25-admin", name="Admin", email="admin@l25.test")
        self.admin.role = "admin"
        self.db.session.add(self.admin)
        self.db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    # -- fixtures ----------------------------------------------------------

    def _pair(self, name, **portfolio_context):
        """A portfolio and one child project. The child always carries a strong
        context of its own; the portfolio carries only what the test gives it —
        by default nothing, which is the state every portfolio that existed
        before migration 095 is in."""
        from models.native import NativeProduct, NativeProject

        portfolio = NativeProduct(name=f"portfolio-{name}", **portfolio_context)
        self.db.session.add(portfolio); self.db.session.flush()
        project = NativeProject(
            name=f"service-{name}", prod_type_id=portfolio.id,
            inherit_risk_context=True,
            criticality="very_high", data_classification="secret",
            compliance_scope=["pci"], has_auth=True,
            external_audience=True, internet_accessible=True)
        self.db.session.add(project)
        self.db.session.commit()
        return portfolio, project

    def _score(self, project):
        from services.priority_service import compute_priority_breakdown
        from models.native import NativePrioritizationEngine

        engine = self.db.session.query(NativePrioritizationEngine).filter_by(is_default=True).first()

        class Finding:
            severity = 'Critical'
            cvssv3_score = None
            epss_score = 0.0
            kev_listed = False
            cve = None

        total, _components = compute_priority_breakdown(Finding(), project, engine)
        return total

    def _risk_context_form(self, html):
        """The risk-context part of the project settings form, exactly as the
        browser would submit it: selected <option>s and checked inputs inside
        `#riskContextWrapperProject`, plus the inheritance switch."""
        import re

        block = re.search(
            r'id="riskContextWrapperProject".*?<!-- SLA Overrides -->', html, re.S)
        self.assertIsNotNone(block, 'the risk context block is not on the page')
        block = block.group(0)

        form = {}
        for select in re.finditer(r'<select[^>]*name="([a-z_]+)"(.*?)</select>', block, re.S):
            field, body = select.group(1), select.group(2)
            chosen = re.search(r'<option value="([^"]+)"[^>]*\bselected\b', body)
            self.assertIsNotNone(chosen, f'no option selected for {field}')
            form[field] = chosen.group(1)

        form['compliance_scope'] = [match.group(1) for match in re.finditer(
            r'<input[^>]*name="compliance_scope"[^>]*value="([^"]+)"[^>]*checked', block)]

        for flag in ('has_auth', 'external_audience', 'internet_accessible'):
            if re.search(r'<input[^>]*name="%s"[^>]*checked' % flag, block):
                form[flag] = '1'

        # The switch itself lives just above the wrapper.
        if re.search(r'name="inherit_risk_context"[^>]*checked', html):
            form['inherit_risk_context'] = '1'
        return form

    def _login(self):
        with self.client.session_transaction() as sess:
            sess["_user_id"] = str(self.admin.id)
            sess["_fresh"] = True

    # -- R1 ----------------------------------------------------------------

    def test_inheriting_from_an_unconfigured_portfolio_does_not_lower_the_score(self):
        """The defect this review opened with. Every risk-context column on
        NativeProduct is nullable with no default, so every portfolio that
        predates migration 095 is entirely NULL. Reading those NULLs as real
        values ('none'/'internal'/False) turned the toggle into a silent
        downgrade: measured 726 (`urgent`) → 285 (`medium`) on this exact
        fixture before the fix."""
        _portfolio, project = self._pair("empty")

        inherited = self._score(project)
        project.inherit_risk_context = False
        self.db.session.commit()
        own = self._score(project)

        self.assertEqual(inherited, own,
                         "turning inheritance on changed the score even though the "
                         "portfolio specifies no risk context at all")

    def test_a_field_the_portfolio_does_specify_is_inherited(self):
        """The other half: inheritance is per field, not off. The portfolio
        names a criticality and nothing else, so that one field comes from the
        portfolio and the other five stay the project's own."""
        _portfolio, project = self._pair("partial", criticality="low")

        context = project.get_effective_risk_context()
        self.assertEqual(context['criticality'], 'low', 'the specified field was not inherited')
        self.assertEqual(context['data_classification'], 'secret')
        self.assertEqual(context['compliance_scope'], ['pci'])
        self.assertTrue(context['internet_accessible'])

    def test_false_at_the_portfolio_level_is_a_choice_and_inherits(self):
        """`False` is not "unspecified". An admin who unticks Internet
        Accessible on the portfolio means it, and the child has to follow —
        otherwise the only way to turn a flag off centrally would be to visit
        every project."""
        _portfolio, project = self._pair("explicit-false", internet_accessible=False,
                                         has_auth=False)

        context = project.get_effective_risk_context()
        self.assertFalse(context['internet_accessible'])
        self.assertFalse(context['has_auth'])

    def test_the_dict_and_the_properties_cannot_disagree(self):
        """There were two implementations of "effective context" in one model
        and they answered differently on a NULL parent field — the dict said
        'none', the property said 'very_high'. Scoring used the dict; nothing
        used the properties."""
        _portfolio, project = self._pair("agreement", criticality="low")

        context = project.get_effective_risk_context()
        self.assertEqual(project.effective_criticality, context['criticality'])
        self.assertEqual(project.effective_data_classification, context['data_classification'])
        self.assertEqual(project.effective_compliance_scope, context['compliance_scope'])
        self.assertEqual(project.effective_has_auth, context['has_auth'])
        self.assertEqual(project.effective_external_audience, context['external_audience'])
        self.assertEqual(project.effective_internet_accessible, context['internet_accessible'])

    # -- R2 ----------------------------------------------------------------

    def test_saving_the_settings_form_while_inheriting_keeps_the_project_overrides(self):
        """The settings form binds to the project's own values, so a save that
        does not touch the risk context must not change it.

        Before the fix the form rendered the *effective* values and the route
        wrote them straight back into the project's own columns: saving the
        modal for an unrelated reason (an SLA day, a dedup toggle) replaced the
        child's context with the parent's, and toggling inheritance off then
        restored nothing because there was nothing left to restore.
        """
        from models.native import NativeProject

        _portfolio, project = self._pair("roundtrip", criticality="low",
                                         data_classification="public",
                                         internet_accessible=False)
        project_id = project.id
        self._login()

        # The form is read out of the rendered page, not rebuilt from the model:
        # the defect lived in the template's bindings, so a test that composes
        # the POST body itself cannot see it. (Verified: with the bindings
        # reverted, this test goes red and a hand-built body does not.)
        page = self.client.get(f'/project/{project_id}')
        self.assertEqual(page.status_code, 200)
        form = self._risk_context_form(page.get_data(as_text=True))
        form['name'] = project.name

        response = self.client.post(f'/project/{project_id}/settings', data=form)
        self.assertIn(response.status_code, (200, 302))

        self.db.session.expire_all()
        saved = self.db.session.get(NativeProject, project_id)
        self.assertEqual(saved.criticality, 'very_high')
        self.assertEqual(saved.data_classification, 'secret')
        self.assertEqual(saved.compliance_scope, ['pci'])
        self.assertTrue(saved.internet_accessible)

        saved.inherit_risk_context = False
        self.db.session.commit()
        self.assertEqual(saved.get_effective_risk_context()['criticality'], 'very_high',
                         'the project could not get its own context back')

    def test_the_enriched_dict_separates_stored_values_from_effective_ones(self):
        """`raw_*` is what the form binds to, the bare keys are what the engine
        scores. A template binding a form field to the bare key is the defect
        above, so both have to exist and differ when they should."""
        from services.findings_service import FindingsService

        _portfolio, project = self._pair("enrich", criticality="low")
        info = FindingsService(self.db.session)._enrich_product(
            p=project, counts=(0,) * 10, last_import=None, oldest_date=None,
            dojo_url="http://d", gitlab_url="http://g")['info']

        self.assertEqual(info['raw_criticality'], 'very_high')
        self.assertEqual(info['criticality'], 'low')
        self.assertEqual(info['inherited_risk_fields'], ['criticality'],
                         'the UI cannot tell which fields are actually inherited')

    def test_project_settings_shows_effective_context_while_preserving_overrides(self):
        portfolio, project = self._pair(
            "effective-settings",
            criticality="very_high",
            data_classification="secret",
            compliance_scope=["gdpr", "nist"],
            has_auth=True,
            external_audience=True,
            internet_accessible=True,
        )
        self._login()

        body = self.client.get(f'/project/{project.id}').get_data(as_text=True)

        self.assertIn(f'Inheriting risk context from <strong>{portfolio.name}</strong>', body)
        self.assertIn('Effective context: <strong>Very High</strong>', body)
        self.assertIn('<strong>Secret</strong>', body)
        self.assertIn('compliance <strong>gdpr, nist</strong>', body)
        self.assertIn('internet accessible <strong>yes</strong>', body)
        # The disabled-looking controls still carry the project's own values;
        # switching inheritance off can restore them instead of copying the
        # parent's values into the row.
        form = self._risk_context_form(body)
        self.assertEqual(form['criticality'], 'very_high')
        self.assertEqual(form['data_classification'], 'secret')
        self.assertEqual(form['compliance_scope'], ['pci'])

    # -- R3 ----------------------------------------------------------------

    def test_every_value_the_risk_context_forms_offer_is_known_to_the_engine(self):
        """Drift guard. The product-level editor offered `pci_dss` (scored 0,
        because the engine knows `pci`) and a `pii` data classification (no
        entry in DATA_CLASS_SCORES, so it silently scored as Internal). A form
        that can express something the engine cannot score is a form that lies
        about the score."""
        import re

        from services.priority_service import (COMPLIANCE_FRAMEWORKS, CRITICALITY_SCORES,
                                               DATA_CLASS_SCORES)

        templates = ('templates/project.html', 'templates/product_detail.html')
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

        for name in templates:
            body = open(os.path.join(root, name)).read()
            with self.subTest(template=name, field='compliance_scope'):
                for block in re.findall(r"\{%\s*for fw in \[(.*?)\]\s*%\}", body, re.S):
                    for key in re.findall(r"\('([a-z0-9_\-]+)'", block):
                        self.assertIn(key, COMPLIANCE_FRAMEWORKS,
                                      f"{name} offers compliance framework '{key}'")
            with self.subTest(template=name, field='data_classification'):
                for block in re.findall(
                        r'<select[^>]*name="data_classification".*?</select>', body, re.S):
                    for key in re.findall(r'<option value="([a-z0-9_\-]+)"', block):
                        self.assertIn(key, DATA_CLASS_SCORES,
                                      f"{name} offers data classification '{key}'")
            with self.subTest(template=name, field='criticality'):
                for block in re.findall(
                        r'<select[^>]*name="criticality".*?</select>', body, re.S):
                    for key in re.findall(r'<option value="([a-z0-9_\-]+)"', block):
                        self.assertIn(key, CRITICALITY_SCORES,
                                      f"{name} offers criticality '{key}'")

    def test_a_legacy_framework_spelling_still_scores(self):
        """Rows already saved as 'pci_dss' exist; they scored zero. Normalising
        on read means they start counting without a data migration."""
        from services.priority_service import _compliance_score, normalize_compliance_scope

        self.assertEqual(normalize_compliance_scope(['pci_dss']), ['pci'])
        self.assertEqual(_compliance_score({'compliance_scope': ['pci_dss']}),
                         _compliance_score({'compliance_scope': ['pci']}))
        self.assertEqual(normalize_compliance_scope(['pci', 'pci_dss']), ['pci'],
                         'the alias and the canonical key were counted twice')
        self.assertEqual(normalize_compliance_scope(['not_a_framework']), [])

    # -- R4 ----------------------------------------------------------------

    def test_the_recompute_scope_query_runs_and_agrees_with_the_recompute(self):
        """`_count_findings_for_product` read `NativeProject.product_id`, which
        does not exist. Every call raised AttributeError, the caller logged it
        and returned, and no re-score has run since — so a product whose
        context changed kept its old scores until the next import."""
        from datetime import date

        from models.native import (NativeEnvironment, NativeFinding, NativeScanTool,
                                   NativeTest)
        from utils.priority_recompute import _count_findings_for_product

        _portfolio, project = self._pair("recompute")
        environment = NativeEnvironment(name="dev", product_id=project.id,
                                        type="ci_cd", status="active")
        self.db.session.add(environment); self.db.session.flush()
        tool = NativeScanTool(name="Trivy L25")
        self.db.session.add(tool); self.db.session.flush()
        test = NativeTest(environment_id=environment.id, scan_tool_id=tool.id,
                          scan_date=date.today())
        self.db.session.add(test); self.db.session.flush()
        for i in range(3):
            self.db.session.add(NativeFinding(test_id=test.id, title=f"f{i}",
                                              severity="High", date=date.today(),
                                              active=True))
        self.db.session.commit()

        self.assertEqual(_count_findings_for_product(project.id), 3)

    def test_changing_the_portfolio_context_rescores_inheriting_children(self):
        """End to end: the portfolio's context changes, and a child that
        inherits gets new stored priorities for its existing findings without
        anything being reimported."""
        from datetime import date

        from models.native import (NativeEnvironment, NativeFinding, NativeProduct,
                                   NativeScanTool, NativeTest)
        from services.priority_service import recompute_findings_for_product

        portfolio, project = self._pair("rescore", criticality="low",
                                        data_classification="public",
                                        internet_accessible=False,
                                        external_audience=False, has_auth=False,
                                        compliance_scope=[])
        environment = NativeEnvironment(name="dev", product_id=project.id,
                                        type="ci_cd", status="active")
        self.db.session.add(environment); self.db.session.flush()
        tool = NativeScanTool(name="Trivy L25b")
        self.db.session.add(tool); self.db.session.flush()
        test = NativeTest(environment_id=environment.id, scan_tool_id=tool.id,
                          scan_date=date.today())
        self.db.session.add(test); self.db.session.flush()
        finding = NativeFinding(test_id=test.id, title="f", severity="Critical",
                                date=date.today(), active=True)
        self.db.session.add(finding)
        self.db.session.commit()

        recompute_findings_for_product(project.id, session=self.db.session)
        self.db.session.commit()
        before = self.db.session.get(NativeFinding, finding.id).priority

        portfolio = self.db.session.get(NativeProduct, portfolio.id)
        portfolio.criticality = 'very_high'
        portfolio.data_classification = 'secret'
        portfolio.internet_accessible = True
        self.db.session.commit()

        recompute_findings_for_product(project.id, session=self.db.session)
        self.db.session.commit()
        after = self.db.session.get(NativeFinding, finding.id).priority

        self.assertGreater(after, before,
                           "the child's stored priority did not follow the portfolio")


if __name__ == '__main__':
    unittest.main()
