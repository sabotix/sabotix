"""MET-01: the metrics scope contract.

These tests exist because MET-00 measured the defects they guard against: a non-admin and
an admin saw identical numbers on 18 of 18 comparable routes, and a project holding zero
findings cost the same as the global view over 100,000. Both follow from a scope that is
re-derived per widget and an authorization check that lives on one route instead of in the
data. The rules below are the contract that replaces that.

No database is touched: the hierarchy lookups are behind a seam so the rules can be tested
on their own.
"""

import unittest
from datetime import date
from types import SimpleNamespace
from werkzeug.datastructures import MultiDict

from services.metrics_scope_service import (
    DEFAULT_DAYS,
    MetricsScope,
    ScopeNotFound,
    ScopeValidationError,
    resolve_metrics_scope,
    resolve_allowed_project_ids,
    scoped_project_ids_or_none,
)


class FakeHierarchy:
    """Answers the three hierarchy questions resolution asks, from plain dicts."""

    def __init__(self, project_to_portfolio=None, environment_to_project=None, portfolios=None):
        self.project_to_portfolio = project_to_portfolio or {}
        self.environment_to_project = environment_to_project or {}
        self.portfolios = set(portfolios or self.project_to_portfolio.values())

    def project_product_type_name(self, project_id):
        return self.project_to_portfolio.get(project_id)

    def environment_project_id(self, environment_id):
        return self.environment_to_project.get(environment_id)

    def product_type_exists(self, name):
        return name in self.portfolios

    def product_type_id(self, name):
        """Ids are the 1-based position of the sorted names: contoso 1, fintech 2."""
        names = sorted(self.portfolios)
        return names.index(name) + 1 if name in names else None

    def product_type_name(self, product_type_id, allowed=None):
        names = sorted(self.portfolios)
        if not 1 <= product_type_id <= len(names):
            return None
        name = names[product_type_id - 1]
        if allowed is not None and not any(pid in allowed for pid, owner in self.project_to_portfolio.items()
                                           if owner == name):
            return None
        return name


def user(role="user", uid="u1"):
    return SimpleNamespace(id=uid, role=role, is_authenticated=True)


def args(**kwargs):
    md = MultiDict()
    for key, value in kwargs.items():
        if isinstance(value, (list, tuple)):
            for item in value:
                md.add(key, str(item))
        else:
            md.add(key, str(value))
    return md


HIERARCHY = FakeHierarchy(
    project_to_portfolio={1: "contoso", 2: "contoso", 3: "fintech"},
    environment_to_project={10: 1, 11: 2, 30: 3},
    portfolios={"contoso", "fintech"},
)


def resolve(u, a, hierarchy=HIERARCHY, access=None, **kwargs):
    return resolve_metrics_scope(
        u, a, hierarchy=hierarchy,
        access_map_provider=(lambda _u: access) if access is not None else (lambda _u: {}),
        today=date(2026, 9, 19), **kwargs)


class TestAuthorizationIsResolvedFirst(unittest.TestCase):

    def test_admin_is_unrestricted_and_not_an_empty_set(self):
        scope = resolve(user("admin"), args())
        self.assertIsNone(scope.allowed_project_ids)
        self.assertTrue(scope.is_unrestricted)
        self.assertFalse(scope.has_no_access)
        self.assertIsNone(scope.project_ids_for_query())

    def test_sec_admin_is_unrestricted(self):
        self.assertTrue(resolve(user("sec_admin"), args()).is_unrestricted)

    def test_granted_user_is_restricted_to_granted_projects(self):
        scope = resolve(user(), args(), access={1: "viewer", 2: "developer"})
        self.assertEqual(scope.allowed_project_ids, frozenset({1, 2}))
        self.assertEqual(scope.project_ids_for_query(), frozenset({1, 2}))

    def test_user_with_no_grants_sees_nothing_not_everything(self):
        """The defect this whole task exists for: empty must not mean unfiltered."""
        scope = resolve(user(), args(), access={})
        self.assertTrue(scope.has_no_access)
        self.assertFalse(scope.is_unrestricted)
        self.assertEqual(scope.project_ids_for_query(), frozenset())

    def test_role_is_read_from_the_user_not_from_the_request(self):
        scope = resolve(user(), args(product_type_id=1), access={1: "viewer"})
        self.assertEqual(scope.role, "user")
        self.assertEqual(scope.allowed_project_ids, frozenset({1}))


class TestSelectionCannotWiden(unittest.TestCase):

    def test_selecting_a_project_narrows_to_that_project(self):
        scope = resolve(user(), args(product_id=1), access={1: "viewer", 2: "viewer"})
        self.assertEqual(scope.project_ids_for_query(), frozenset({1}))

    def test_selecting_a_project_outside_the_grant_is_refused(self):
        with self.assertRaises(ScopeNotFound) as ctx:
            resolve(user(), args(product_id=3), access={1: "viewer"})
        self.assertEqual(ctx.exception.field, "product_id")

    def test_unknown_and_forbidden_projects_give_the_same_answer(self):
        """Distinguishing them would enumerate ids that are small and sequential."""
        forbidden = None
        unknown = None
        try:
            resolve(user(), args(product_id=3), access={1: "viewer"})
        except ScopeNotFound as e:
            forbidden = str(e)
        try:
            resolve(user(), args(product_id=999), access={1: "viewer"})
        except ScopeNotFound as e:
            unknown = str(e)
        self.assertEqual(forbidden, unknown)
        self.assertIsNotNone(forbidden)

    def test_no_silent_global_fallback_for_a_refused_selection(self):
        """A refused selection raises; it never degrades into the org-wide view."""
        with self.assertRaises(ScopeNotFound):
            resolve(user(), args(product_id=3), access={1: "viewer"})

    def test_a_project_from_another_portfolio_is_a_validation_error(self):
        with self.assertRaises(ScopeValidationError) as ctx:
            resolve(user("admin"), args(product_type_id=2, product_id=1))
        self.assertEqual(ctx.exception.field, "product_id")

    def test_query_restriction_intersects_selection_with_grant(self):
        """Belt and braces: the intersection holds even if a caller builds a scope by hand."""
        scope = MetricsScope(allowed_project_ids=frozenset({1, 2}), project_id=3)
        self.assertEqual(scope.project_ids_for_query(), frozenset())


class TestParameterNames(unittest.TestCase):

    def test_product_id_means_project(self):
        scope = resolve(user("admin"), args(product_id=2))
        self.assertEqual(scope.project_id, 2)

    def test_the_old_type_name_is_ignored(self):
        """ALIAS-CLEANUP-01: `type` (a Product name) is no longer read, whatever it holds."""
        for value in ("contoso", "fintech", "does-not-exist"):
            with self.subTest(value=value):
                scope = resolve(user("admin"), args(type=value))
                self.assertIsNone(scope.product_type)
                self.assertIsNone(scope.product_type_id)
                self.assertTrue(scope.is_global)

    def test_the_old_type_name_does_not_narrow_a_project_selection(self):
        scope = resolve(user("admin"), args(type="fintech", product_id=1))
        self.assertEqual(scope.project_id, 1)
        self.assertIsNone(scope.product_type)


class TestProductById(unittest.TestCase):
    """SELECTOR-STD-01 P8: the Product is `product_type_id`; `type` (its name) is no longer read (ALIAS-CLEANUP-01)."""

    def test_the_id_names_the_product_and_carries_its_name(self):
        scope = resolve(user("admin"), args(product_type_id=1))
        self.assertEqual((scope.product_type_id, scope.product_type), (1, "contoso"))

    def test_an_unknown_id_is_not_found(self):
        with self.assertRaises(ScopeNotFound) as ctx:
            resolve(user("admin"), args(product_type_id=99))
        self.assertEqual(ctx.exception.field, "product_type_id")

    def test_a_product_with_no_visible_project_is_not_found(self):
        with self.assertRaises(ScopeNotFound):
            resolve(user(), args(product_type_id=2), access={1: "viewer"})
        self.assertEqual(resolve(user(), args(product_type_id=1), access={1: "viewer"}).product_type, "contoso")

    def test_an_id_and_a_different_old_name_give_the_id(self):
        scope = resolve(user("admin"), args(product_type_id=1, type="fintech"))
        self.assertEqual((scope.product_type_id, scope.product_type), (1, "contoso"))

    def test_a_project_of_another_product_is_a_validation_error(self):
        with self.assertRaises(ScopeValidationError) as ctx:
            resolve(user("admin"), args(product_type_id=2, product_id=1))
        self.assertEqual(ctx.exception.field, "product_id")
        scope = resolve(user("admin"), args(product_type_id=1, product_id=2))
        self.assertEqual((scope.product_type_id, scope.project_id), (1, 2))

    def test_a_malformed_id_is_a_validation_error(self):
        with self.assertRaises(ScopeValidationError):
            resolve(user("admin"), args(product_type_id="abc"))


class TestEnvironmentScope(unittest.TestCase):
    """Environment scope does not exist in today's routes at all; MET-00 recorded that."""

    def test_environment_selection_implies_its_project(self):
        scope = resolve(user("admin"), args(environment_id=11))
        self.assertEqual(scope.environment_id, 11)
        self.assertEqual(scope.project_id, 2)
        self.assertEqual(scope.project_ids_for_query(), frozenset({2}))

    def test_environment_outside_the_selected_project_is_refused(self):
        with self.assertRaises(ScopeValidationError) as ctx:
            resolve(user("admin"), args(product_id=1, environment_id=11))
        self.assertEqual(ctx.exception.field, "environment_id")

    def test_environment_outside_the_grant_is_refused(self):
        with self.assertRaises(ScopeNotFound):
            resolve(user(), args(environment_id=30), access={1: "viewer"})

    def test_unknown_environment_is_refused(self):
        with self.assertRaises(ScopeNotFound):
            resolve(user("admin"), args(environment_id=9999))


class TestParameterValidation(unittest.TestCase):

    def test_default_period_when_absent(self):
        scope = resolve(user("admin"), args())
        self.assertEqual(scope.days, DEFAULT_DAYS)
        self.assertEqual(scope.end_date, date(2026, 9, 19))
        self.assertEqual((scope.end_date - scope.start_date).days, DEFAULT_DAYS)

    def test_negative_and_zero_days_are_refused(self):
        for value in (0, -1, -3650):
            with self.assertRaises(ScopeValidationError):
                resolve(user("admin"), args(days=value))

    def test_days_beyond_the_ceiling_are_refused_not_clamped(self):
        """Clamping would answer a different question under the asked-for label."""
        with self.assertRaises(ScopeValidationError) as ctx:
            resolve(user("admin"), args(days=100000))
        self.assertEqual(ctx.exception.field, "days")

    def test_the_ceiling_is_configurable(self):
        self.assertEqual(resolve(user("admin"), args(days=500), max_days=730).days, 500)
        with self.assertRaises(ScopeValidationError):
            resolve(user("admin"), args(days=500), max_days=90)

    def test_non_numeric_days_and_ids_are_refused(self):
        with self.assertRaises(ScopeValidationError):
            resolve(user("admin"), args(days="thirty"))
        with self.assertRaises(ScopeValidationError):
            resolve(user("admin"), args(product_id="abc"))

    def test_severity_is_normalised_to_the_stored_spelling(self):
        self.assertEqual(resolve(user("admin"), args(severity="critical")).severity, "Critical")
        self.assertEqual(resolve(user("admin"), args(severity="HIGH")).severity, "High")

    def test_an_unknown_severity_is_refused_rather_than_ignored(self):
        """Ignoring it would widen the result while the UI still shows the filter."""
        with self.assertRaises(ScopeValidationError) as ctx:
            resolve(user("admin"), args(severity="Catastrophic"))
        self.assertEqual(ctx.exception.field, "severity")

    def test_severity_all_is_treated_as_absent_not_refused(self):
        """The sidebar's Metrics sub-tabs (templates/base.html `qs`) carry the CURRENT
        page's whole querystring into these routes, so a workbench page with its own
        severity filter cleared (severity=All, its own "no filter" spelling) reaches here
        on every click into Metrics -- production 400, environment_id=182. 'All' is a
        second spelling of "no filter", not a typo, so it must not 400 the way
        test_an_unknown_severity_is_refused_rather_than_ignored's garbage does."""
        for spelling in ("All", "all", "ALL", " All "):
            self.assertIsNone(resolve(user("admin"), args(severity=spelling)).severity)

    def test_empty_values_are_treated_as_absent(self):
        scope = resolve(user("admin"), args(product_type_id="", product_id="", severity=""))
        self.assertIsNone(scope.product_type)
        self.assertIsNone(scope.project_id)
        self.assertIsNone(scope.severity)
        self.assertTrue(scope.is_global)

    def test_contradictory_repeated_parameters_are_refused(self):
        with self.assertRaises(ScopeValidationError) as ctx:
            resolve(user("admin"), args(product_id=[1, 2]))
        self.assertEqual(ctx.exception.field, "product_id")

    def test_repeating_the_same_value_is_accepted(self):
        self.assertEqual(resolve(user("admin"), args(product_id=[2, 2])).project_id, 2)


class TestCacheIdentity(unittest.TestCase):

    def test_two_users_with_different_access_do_not_share_a_cache_key(self):
        """Caching on the selection alone would serve one user's rows to another."""
        a = resolve(user(uid="a"), args(), access={1: "viewer"})
        b = resolve(user(uid="b"), args(), access={1: "viewer", 2: "viewer"})
        self.assertNotEqual(a.cache_key(), b.cache_key())

    def test_admin_and_restricted_user_do_not_share_a_cache_key(self):
        self.assertNotEqual(
            resolve(user("admin"), args()).cache_key(),
            resolve(user(), args(), access={1: "viewer"}).cache_key(),
        )

    def test_no_access_and_unrestricted_do_not_share_a_cache_key(self):
        self.assertNotEqual(
            resolve(user("admin"), args()).cache_key(),
            resolve(user(), args(), access={}).cache_key(),
        )

    def test_the_same_user_and_selection_is_stable(self):
        first = resolve(user(), args(product_id=1, days=7), access={1: "viewer"})
        second = resolve(user(), args(product_id=1, days=7), access={1: "viewer"})
        self.assertEqual(first.cache_key(), second.cache_key())


class TestAllowedProjectIdsHelper(unittest.TestCase):

    def test_unrestricted_roles_skip_the_access_map_entirely(self):
        calls = []

        def provider(u):
            calls.append(u)
            return {1: "viewer"}

        self.assertIsNone(resolve_allowed_project_ids(user("admin"), provider))
        self.assertEqual(calls, [])

    def test_a_restricted_user_is_a_frozenset_of_ids(self):
        result = resolve_allowed_project_ids(user(), lambda u: {5: "viewer", 6: "owner"})
        self.assertEqual(result, frozenset({5, 6}))

    def test_a_missing_access_map_is_no_access(self):
        self.assertEqual(resolve_allowed_project_ids(user(), lambda u: None), frozenset())


class TestScopedProjectIdsHelper(unittest.TestCase):
    """Services taking a `product_ids` list read None as "everything"; the empty case
    must stay an empty list or "no access" becomes "no filter"."""

    def test_unrestricted_is_none(self):
        self.assertIsNone(scoped_project_ids_or_none(
            MetricsScope(allowed_project_ids=None)))

    def test_no_access_is_an_empty_list_not_none(self):
        self.assertEqual(scoped_project_ids_or_none(
            MetricsScope(allowed_project_ids=frozenset())), [])

    def test_selection_wins_over_the_full_grant(self):
        self.assertEqual(
            scoped_project_ids_or_none(
                MetricsScope(allowed_project_ids=frozenset({1, 2, 3}), project_id=2)),
            [2])

    def test_ids_are_sorted_so_the_query_text_is_stable(self):
        self.assertEqual(
            scoped_project_ids_or_none(
                MetricsScope(allowed_project_ids=frozenset({9, 2, 5}))),
            [2, 5, 9])

    def test_absent_scope_places_no_restriction(self):
        self.assertIsNone(scoped_project_ids_or_none(None))


class TestFindingScopeFilter(unittest.TestCase):
    """The SQL condition that narrows a finding query. Compiled, not executed."""

    def _sql(self, condition):
        from sqlalchemy.dialects import postgresql
        return str(condition.compile(dialect=postgresql.dialect(),
                                     compile_kwargs={"literal_binds": True}))

    def test_unrestricted_scope_adds_no_condition(self):
        from services.metrics_scope_service import finding_scope_filter
        self.assertIsNone(finding_scope_filter(MetricsScope(allowed_project_ids=None)))
        self.assertIsNone(finding_scope_filter(None))

    def test_no_access_is_an_impossible_condition_not_a_missing_one(self):
        """Dropping the filter here would answer "no access" with the global number."""
        from services.metrics_scope_service import finding_scope_filter
        condition = finding_scope_filter(MetricsScope(allowed_project_ids=frozenset()))
        self.assertIsNotNone(condition)
        self.assertIn("false", self._sql(condition).lower())

    def test_project_restriction_goes_through_environment_product_id(self):
        from services.metrics_scope_service import finding_scope_filter
        sql = self._sql(finding_scope_filter(
            MetricsScope(allowed_project_ids=frozenset({4, 7}))))
        self.assertIn("n_finding.test_id IN", sql)
        self.assertIn("n_test", sql)
        self.assertIn("n_environment", sql)
        self.assertIn("n_environment.product_id IN (4, 7)", sql)

    def test_a_selected_project_narrows_to_that_project_alone(self):
        from services.metrics_scope_service import finding_scope_filter
        sql = self._sql(finding_scope_filter(
            MetricsScope(allowed_project_ids=frozenset({4, 7}), project_id=7)))
        self.assertIn("n_environment.product_id IN (7)", sql)

    def test_environment_selection_narrows_by_environment_not_project(self):
        from services.metrics_scope_service import finding_scope_filter
        sql = self._sql(finding_scope_filter(
            MetricsScope(allowed_project_ids=None, environment_id=42, project_id=7)))
        self.assertIn("n_test.environment_id = 42", sql)
        self.assertNotIn("n_environment.product_id", sql)

    def test_the_condition_is_a_subquery_so_it_cannot_multiply_rows(self):
        """These queries already join; another join could change their counts."""
        from services.metrics_scope_service import finding_scope_filter
        sql = self._sql(finding_scope_filter(
            MetricsScope(allowed_project_ids=frozenset({1}))))
        self.assertTrue(sql.strip().startswith("n_finding.test_id IN"))


if __name__ == "__main__":
    unittest.main()
