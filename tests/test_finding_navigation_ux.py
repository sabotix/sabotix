"""
tests/test_finding_navigation_ux.py

"The screens are weak and there is no link to the vulnerability."

Three decision lists described a finding without letting anyone reach it:
False Positives printed a bare count, Risk Acceptances kept every finding link
inside a modal, and the Review Queue printed a stripped title with neither
severity nor id. The same information was hand-written three times and had
drifted to three different spellings, so the fix is one macro plus the wiring
that makes each screen use it.

These tests hold four things in place:

1. `ui.finding_link` renders and never calls `url_for()` — macros in
   `components.html` are imported without context and their unit tests render
   without a request context, which is what an earlier `url_for()` attempt broke.
2. The False Positive list links every linked finding, and its count chip is the
   way into them rather than a dead number.
3. Withdrawing a bundle records WHY — the route used to drop the reason the
   service already accepted.
4. All three screens use the shared macro, so a fourth spelling cannot appear
   quietly.
"""
import os
import sys
import unittest
from datetime import date, timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from flask import render_template_string

from tests import pg_support

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _read(relative_path):
    with open(os.path.join(REPO_ROOT, relative_path), encoding='utf-8') as handle:
        return handle.read()


def _make_hierarchy(db, name):
    """Portfolio → Project → Environment → Test. The project resolves through
    `product_id`, never the retired `engagement` hop: environments created after
    the merge have no engagement and a walk through it silently sees nothing."""
    from models.native import (
        NativeProduct, NativeProject, NativeEnvironment, NativeScanTool, NativeTest,
    )
    portfolio = NativeProduct(name=f"Portfolio {name}")
    db.session.add(portfolio)
    db.session.flush()

    project = NativeProject(name=name, prod_type_id=portfolio.id)
    db.session.add(project)
    db.session.flush()

    environment = NativeEnvironment(name="production", product_id=project.id)
    db.session.add(environment)
    db.session.flush()

    tool = db.session.query(NativeScanTool).filter_by(name="Trivy UX").first()
    if tool is None:
        tool = NativeScanTool(name="Trivy UX")
        db.session.add(tool)
        db.session.flush()

    test = NativeTest(environment_id=environment.id, scan_tool_id=tool.id,
                      scan_date=date.today())
    db.session.add(test)
    db.session.flush()
    return project, environment, test


def _make_finding(db, test_id, title, severity="High"):
    from models.native import NativeFinding
    finding = NativeFinding(test_id=test_id, title=title, severity=severity,
                            date=date.today(), active=True)
    db.session.add(finding)
    db.session.flush()
    return finding


class FindingLinkMacroTestCase(unittest.TestCase):
    """The macro itself. No database — these are the render-shape assertions."""

    def setUp(self):
        from app import create_app
        os.environ["DISABLE_SCHEDULER"] = "1"
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.ctx = self.app.app_context()
        self.ctx.push()

    def tearDown(self):
        self.ctx.pop()

    def test_severity_title_id_and_href_all_come_from_the_arguments(self):
        html = render_template_string("""
            {% import 'partials/components.html' as ui %}
            {{ ui.finding_link(None, href='/finding/7', finding_id=7,
                               severity='critical', title='SQL Injection in login') }}
        """)
        self.assertIn('href="/finding/7"', html)
        self.assertIn('SQL Injection in login', html)
        self.assertIn('#7', html)
        self.assertIn('Critical', html)
        self.assertIn('severity-chip', html)

    def test_a_missing_finding_falls_back_to_its_id_and_drops_the_severity(self):
        """A review case outlives the finding it named. Printing 'Info' because
        the row is gone would invent a severity that was never assessed."""
        html = render_template_string("""
            {% import 'partials/components.html' as ui %}
            {{ ui.finding_link(None, href='/finding/11', finding_id=11,
                               show_severity=False) }}
        """)
        self.assertIn('Finding #11', html)
        self.assertIn('href="/finding/11"', html)
        self.assertNotIn('severity-chip', html)

    def test_the_macro_body_never_calls_url_for(self):
        """Stated as a source assertion, not only a render assertion.

        The render assertions above would start passing — while the rule was
        still broken — the moment something set `SERVER_NAME`, at which point
        `url_for()` works outside a request context. The rule is about the macro
        body, so that is what this checks."""
        source = _read('templates/partials/components.html')
        self.assertIn('{% macro finding_link(', source)
        body = source.split('{% macro finding_link(', 1)[1].split('{% endmacro %}', 1)[0]
        self.assertNotIn('url_for(', body,
                         'finding_link must take its href as an argument: macros '
                         'render without a request context in their unit tests')


class FindingNavigationRoutesTestCase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        os.environ["DISABLE_SCHEDULER"] = "1"
        os.environ["VALKEY_URL"] = ""
        os.environ["REDIS_URL"] = ""

        from app import create_app
        cls.app = create_app()
        cls.app.config["TESTING"] = True
        cls.app.config["WTF_CSRF_ENABLED"] = False
        cls.ctx = cls.app.app_context()
        cls.ctx.push()

        from services.migration_service import run_migrations
        run_migrations(cls.app)

        from models import db as _db, User
        cls.db = _db

        admin = User.query.filter_by(id="ux_admin").first()
        if admin is None:
            admin = User(id="ux_admin", name="UX Admin", email="ux@secops.local")
            admin.role = "sec_admin"
            cls.db.session.add(admin)
            cls.db.session.commit()
        cls.admin = admin

    @classmethod
    def tearDownClass(cls):
        cls.db.session.remove()
        cls.ctx.pop()

    def setUp(self):
        self.db.session.rollback()
        self.client = self.app.test_client()

    def login(self):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(self.admin.id)
            sess['_fresh'] = True

    # -- fixture builders -------------------------------------------------

    def _project(self, name):
        project, _env, test = _make_hierarchy(self.db, name)
        self.db.session.commit()
        return project, test

    def _app_user_id(self):
        from models.native import NativeAppUser
        row = self.db.session.query(NativeAppUser).filter_by(email="ux@secops.local").first()
        if row is None:
            row = NativeAppUser(username="uxadmin", email="ux@secops.local",
                                first_name="UX", last_name="Admin")
            self.db.session.add(row)
            self.db.session.flush()
        return row.id

    def _false_positive_bundle(self, name, finding_title, severity="High"):
        from models.native import NativeFalsePositive, NativeFalsePositiveFinding
        project, test = self._project(name)
        finding = _make_finding(self.db, test.id, finding_title, severity=severity)
        finding.false_p = True
        finding.active = False
        fp = NativeFalsePositive(
            name=f"FP bundle {name}",
            justification="The vulnerable line is unreachable in production.")
        self.db.session.add(fp)
        self.db.session.flush()
        self.db.session.add(NativeFalsePositiveFinding(false_positive_id=fp.id,
                                                       finding_id=finding.id))
        self.db.session.commit()
        return fp, finding, project

    def _risk_acceptance_bundle(self, name, finding_title):
        from models.native import NativeRiskAcceptance, NativeRiskAcceptanceFinding
        project, test = self._project(name)
        finding = _make_finding(self.db, test.id, finding_title)
        ra = NativeRiskAcceptance(name=f"RA bundle {name}",
                                  proof="Compensating control is in place.",
                                  status='approved', created_by_id=self._app_user_id())
        self.db.session.add(ra)
        self.db.session.flush()
        self.db.session.add(NativeRiskAcceptanceFinding(risk_acceptance_id=ra.id,
                                                        finding_id=finding.id))
        self.db.session.commit()
        return ra, finding, project

    def _review_case(self, name, finding_title):
        from services import review_case_service
        project, test = self._project(name)
        finding = _make_finding(self.db, test.id, finding_title, severity="Critical")
        case = review_case_service.open_case(
            self.db.session, finding.id, review_case_service.TYPE_STALE_VERIFICATION,
            "The verification was made against evidence that has since changed.",
            detail="The evidence fingerprint moved after the last re-scan.",
            product_id=project.id,
            due_date=date.today() + timedelta(days=30),
        )
        self.db.session.commit()
        return case, finding, project

    # -- False Positives --------------------------------------------------

    def test_the_false_positive_list_links_every_linked_finding(self):
        self.login()
        fp, finding, _project = self._false_positive_bundle(
            'ux-fp-links', 'Reachable SQL injection')
        body = self.client.get('/false-positives/').get_data(as_text=True)

        self.assertIn(f'id="fpDetailsModal{fp.id}"', body,
                      'the bundle has no detail surface to reach its findings from')
        self.assertIn(f'href="/finding/{finding.id}"', body,
                      'the finding is still a number with no route to it')
        self.assertIn('Reachable SQL injection', body)

    def test_the_false_positive_count_chip_is_the_way_into_the_findings(self):
        self.login()
        fp, _finding, _project = self._false_positive_bundle(
            'ux-fp-count', 'Count chip finding')
        body = self.client.get('/false-positives/').get_data(as_text=True)

        target = f'data-bs-target="#fpDetailsModal{fp.id}"'
        self.assertGreaterEqual(
            body.count(target), 2,
            'the count chip is still a dead number: only the Details button opens '
            'the modal')

    def test_the_false_positive_list_offers_withdraw_with_a_reason(self):
        self.login()
        fp, _finding, _project = self._false_positive_bundle(
            'ux-fp-withdraw-ui', 'Withdraw UI finding')
        body = self.client.get('/false-positives/').get_data(as_text=True)

        self.assertIn(f'id="fpWithdrawModal{fp.id}"', body)
        self.assertIn('Withdraw', body,
                      'the action still says Delete while the backend retires')
        self.assertIn('name="reason"', body,
                      'withdrawal has no way to say WHY')

    def test_withdrawing_a_bundle_records_the_reason_it_was_given(self):
        from models.native import NativeFalsePositive

        self.login()
        fp, _finding, _project = self._false_positive_bundle(
            'ux-fp-reason', 'Reason-carrying finding')

        resp = self.client.post(f'/false-positives/{fp.id}/delete',
                                data={'reason': 'The mocked dependency is gone.'},
                                follow_redirects=True)
        self.assertEqual(resp.status_code, 200)

        self.db.session.expire_all()
        refreshed = self.db.session.get(NativeFalsePositive, fp.id)
        self.assertIsNotNone(refreshed.retired_at)
        self.assertEqual(
            refreshed.retired_reason, 'The mocked dependency is gone.',
            'the reason the user typed was dropped between the form and the record')

    def test_withdrawing_without_a_reason_still_falls_back_to_the_default(self):
        """The form marks the reason required, but a direct POST must not record
        empty text: the service owns the fallback."""
        from models.native import NativeFalsePositive

        self.login()
        fp, _finding, _project = self._false_positive_bundle(
            'ux-fp-no-reason', 'No-reason finding')

        resp = self.client.post(f'/false-positives/{fp.id}/delete',
                                data={}, follow_redirects=True)
        self.assertEqual(resp.status_code, 200)

        self.db.session.expire_all()
        refreshed = self.db.session.get(NativeFalsePositive, fp.id)
        self.assertEqual(refreshed.retired_reason,
                         'The false positive bundle was withdrawn.')

    def test_removing_one_finding_leaves_the_rest_of_the_bundle_alone(self):
        from models.native import NativeFalsePositiveFinding, NativeFalsePositive

        self.login()
        fp, first, _project = self._false_positive_bundle(
            'ux-fp-remove', 'First linked finding')
        second = _make_finding(self.db, first.test_id, 'Second linked finding')
        self.db.session.add(NativeFalsePositiveFinding(false_positive_id=fp.id,
                                                       finding_id=second.id))
        self.db.session.commit()

        resp = self.client.post(
            f'/false-positives/{fp.id}/remove-finding/{first.id}',
            follow_redirects=True)
        self.assertEqual(resp.status_code, 200)

        self.db.session.expire_all()
        remaining = {row.finding_id for row in self.db.session.query(
            NativeFalsePositiveFinding).filter_by(false_positive_id=fp.id).all()}
        self.assertNotIn(first.id, remaining, 'the finding was not unlinked')
        self.assertIn(second.id, remaining,
                      'removing one finding took an unrelated one with it')
        self.assertIsNone(
            self.db.session.get(NativeFalsePositive, fp.id).retired_at,
            'removing one finding withdrew the whole bundle')

    # -- Risk Acceptances -------------------------------------------------

    def test_the_risk_acceptance_count_opens_the_details_modal(self):
        self.login()
        ra, finding, _project = self._risk_acceptance_bundle(
            'ux-ra-count', 'RA count finding')
        body = self.client.get('/risk-acceptances/').get_data(as_text=True)

        target = f'data-bs-target="#detailsModal{ra.id}"'
        self.assertGreaterEqual(
            body.count(target), 2,
            'the Linked Findings count is still a dead chip: reaching a finding '
            'requires knowing to press Details first')
        self.assertIn(f'href="/finding/{finding.id}"', body)

    # -- Review Queue -----------------------------------------------------

    def test_the_review_queue_shows_severity_id_and_project(self):
        self.login()
        _case, finding, project = self._review_case(
            'ux-review-queue', 'Critical unreviewed finding')
        body = self.client.get('/review-queue').get_data(as_text=True)

        self.assertIn('severity-chip', body,
                      'a critical case and an informational one still look alike')
        self.assertIn(f'#{finding.id}', body, 'the finding id is not shown')
        self.assertIn(project.name, body,
                      'the case does not say which project it belongs to')
        self.assertIn(f'href="/finding/{finding.id}"', body)

    # -- One macro, three screens -----------------------------------------

    def test_the_remove_action_confirms_without_inline_javascript(self):
        """The no-inline-JS rule: "Avoid inline JS. Use addEventListener at bottom of
        templates." The Remove action shipped with onsubmit="return confirm(...)"
        inline on the form. The confirm itself is wanted -- removing a finding
        from a bundle reopens it -- so it moves to the shared
        [data-confirm-submit] handler in secops.js rather than being dropped.

        Asserted rather than left to review because the inline form is the
        shorter thing to write, and nothing else in the suite would notice.
        """
        markup = _read('templates/false_positive/list.html')

        self.assertNotIn('onsubmit=', markup,
                         'the Remove form went back to an inline onsubmit handler')
        self.assertIn('data-confirm-submit=', markup,
                      'the Remove action no longer confirms before reopening a finding')

        script = _read('static/js/secops.js')
        self.assertIn('data-confirm-submit', script,
                      'secops.js does not wire up the shared confirm handler')

    def test_all_three_screens_use_the_shared_finding_macro(self):
        """The point of the macro is that a fourth spelling cannot appear
        quietly. This is what fails when someone hand-writes the finding row
        again on one of the three screens."""
        for relative in ('templates/false_positive/list.html',
                         'templates/risk_acceptance/list.html',
                         'templates/review_queue.html'):
            self.assertIn('ui.finding_link(', _read(relative),
                          f'{relative} does not use the shared finding_link macro')