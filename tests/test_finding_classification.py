import os
import sys
from unittest.mock import MagicMock

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from services.findings_service import FindingsService


def _finding(tool_name="Trivy Scan", description="", file_path="", component_name="", tags=None):
    f = MagicMock()
    f.test.scan_tool.name = tool_name
    f.description = description
    f.file_path = file_path
    f.component_name = component_name
    f.tags = tags or []
    return f


def _classify(**kwargs):
    svc = FindingsService(MagicMock())
    return svc._determine_auto_classification(_finding(**kwargs))


import unittest


class TestFindingClassification(unittest.TestCase):
    def test_trivy_language_target_python_classified_as_package(self):
        self.assertEqual(_classify(file_path="Python", component_name="joserfc"), "package")

    def test_trivy_language_target_java_classified_as_package(self):
        self.assertEqual(_classify(file_path="Java", component_name="netty-codec-http"), "package")

    def test_trivy_language_target_is_case_insensitive(self):
        self.assertEqual(_classify(file_path="PYTHON", component_name="pillow"), "package")

    def test_trivy_os_image_target_still_classified_as_os(self):
        self.assertEqual(_classify(file_path="myapp:a1b2c3d4", component_name="libc6"), "os")

    def test_manifest_file_path_still_classified_as_package(self):
        self.assertEqual(_classify(file_path="app/requirements.txt", component_name="flask"), "package")

    def test_dependency_check_tool_still_classified_as_package(self):
        self.assertEqual(_classify(tool_name="Dependency Check Scan", file_path="", component_name="lodash"), "package")

    def test_description_substring_kernel_runpm_classified_as_os(self):
        res = _classify(
            tool_name="Trivy Scan",
            file_path="ubuntu:22.04",
            component_name="linux-libc-dev",
            description="kernel: interconnect: Fix locking for runpm vs reclaim"
        )
        self.assertEqual(res, "os")

    def test_description_exact_word_npm_classified_as_package(self):
        res = _classify(
            tool_name="Trivy Scan",
            file_path="ubuntu:22.04",
            component_name="custom-tool",
            description="Vulnerable npm package detected"
        )
        self.assertEqual(res, "package")

    def test_description_type_python_pkg_indicator_classified_as_package(self):
        res = _classify(
            tool_name="Trivy Scan",
            file_path="ubuntu:22.04",
            component_name="custom-tool",
            description="Detected vulnerability with type: python-pkg embedded"
        )
        self.assertEqual(res, "package")

    def test_fortify_classified_as_sast(self):
        """Fortify SAST findings with source files must classify as 'sast', not 'package'."""
        self.assertEqual(
            _classify(tool_name="Fortify Scan", file_path="src/main/java/App.java", component_name=""),
            "sast"
        )
        self.assertEqual(
            _classify(tool_name="Fortify (FPR)", file_path="src/components/UserList.tsx", component_name=""),
            "sast"
        )
        self.assertEqual(
            _classify(tool_name="Fortify", file_path="deploy.groovy", component_name=""),
            "sast"
        )

    # -------------------------------------------------------------------------
    # FDI-01: DAST, Secret, License classification tests
    # -------------------------------------------------------------------------
    def test_fdi01_dast_tools_classified_as_dast(self):
        """ZAP, Nuclei, Burp, Nikto, DAST runner must classify as 'dast'."""
        dast_scanners = ["OWASP ZAP", "ZAP Scan", "Burp Suite", "Nikto Scanner", "Nuclei", "DAST runner"]
        for tool in dast_scanners:
            with self.subTest(tool=tool):
                self.assertEqual(_classify(tool_name=tool, file_path=""), "dast")

    def test_fdi01_dast_url_file_path_classified_as_dast(self):
        """URL file_path (http/https) must classify as 'dast' even with .html or source extension."""
        urls = [
            "https://app.example.com/api/v1/users",
            "http://target.local:8080/index.html",
            "https://myhost.org/login.php?redirect=test",
        ]
        for url in urls:
            with self.subTest(url=url):
                self.assertEqual(_classify(tool_name="Generic Scanner", file_path=url), "dast")

    def test_fdi01_dast_tags_classified_as_dast(self):
        """Findings tagged with dast, zap, or nuclei classify as 'dast'."""
        for tag in ["dast", "zap", "nuclei", "burp"]:
            with self.subTest(tag=tag):
                self.assertEqual(_classify(tool_name="Custom Tool", tags=[tag]), "dast")

    def test_fdi01_secret_tools_classified_as_secret(self):
        """Gitleaks and TruffleHog must classify as 'secret' even when file_path is source code."""
        self.assertEqual(_classify(tool_name="Gitleaks Scan", file_path="src/config.py"), "secret")
        self.assertEqual(_classify(tool_name="TruffleHog", file_path="secrets.env"), "secret")
        self.assertEqual(_classify(tool_name="Custom Secret Scanner", file_path="app.js"), "secret")

    def test_fdi01_secret_tags_classified_as_secret(self):
        """Findings tagged with secret, secrets, or gitleaks classify as 'secret'."""
        for tag in ["secret", "secrets", "gitleaks", "trufflehog"]:
            with self.subTest(tag=tag):
                self.assertEqual(_classify(tool_name="Scanner", tags=[tag]), "secret")

    def test_fdi01_license_classified_as_license(self):
        """Trivy license or findings tagged with license classify as 'license'."""
        self.assertEqual(_classify(tool_name="Trivy License", file_path="package.json"), "license")
        self.assertEqual(_classify(tool_name="Trivy Scan", tags=["license"], file_path="requirements.txt"), "license")
        self.assertEqual(_classify(tool_name="License-Checker", tags=["trivy-license"]), "license")

    def test_fdi01_set_finding_classification_allows_new_types(self):
        """set_finding_classification accepts all valid types ('os', 'package', 'sast', 'dast', 'secret', 'license')."""
        session_mock = MagicMock()
        svc = FindingsService(session_mock)
        # Mock finding classification row
        c_mock = MagicMock()
        session_mock.query.return_value.filter_by.return_value.first.return_value = c_mock

        valid_types = ['os', 'package', 'sast', 'dast', 'secret', 'license']
        for st in valid_types:
            with self.subTest(source_type=st):
                self.assertTrue(svc.set_finding_classification(123, st))
                self.assertEqual(c_mock.source_type, st)

        # Invalid type rejected
        self.assertFalse(svc.set_finding_classification(123, 'invalid_type'))
        self.assertFalse(svc.set_finding_classification(123, ''))


#: The parsers `_TAG_VERDICT_PARSERS` lists, each with the scan tool name an import files its findings under (the
#: classifier never reads it for this verdict) and the tag it writes on every finding.
LISTED_PARSERS = (("Trivy Scan", "trivy"), ("CycloneDX SBOM", "cyclonedx"), ("Anchore Grype", "grype"),
                  ("GitLab Container Scan", "gitlab"))


class TestParserTagVerdict(unittest.TestCase):
    """PARSE-12 follow-ups: a parser's own `os-package` / `sca` tags decide a dependency finding's class, before the
    guesses from the path, the description and the component. Trivy, CycloneDX, Grype and GitLab: see
    `_TAG_VERDICT_PARSERS`."""

    def test_the_listed_parsers_are_the_four_that_say_what_a_package_is(self):
        from services.findings_service import _TAG_VERDICT_PARSERS
        self.assertEqual(sorted(_TAG_VERDICT_PARSERS), sorted(tag for _tool, tag in LISTED_PARSERS))

    def test_os_package_tag_is_os_whatever_the_description_path_or_component_says(self):
        for tool, parser in LISTED_PARSERS:
            with self.subTest(parser=parser):
                self.assertEqual(_classify(tool_name=tool, tags=[parser, "os-package"],
                                           description="A flaw in the npm package manager.",
                                           file_path="registry.example.test/vendor/app:1.0 (debian 12.7)",
                                           component_name="cargo"), "os")

    def test_sca_tag_is_package_even_when_the_path_names_no_manifest(self):
        for tool, parser in LISTED_PARSERS:
            for path in ("usr/local/bin/app", "payments/Deployment/api", "app/uv.lock", ""):
                with self.subTest(parser=parser, path=path):
                    self.assertEqual(_classify(tool_name=tool, tags=[parser, "sca"], file_path=path,
                                               component_name="examplepkg"), "package")

    def test_an_sbom_finding_has_no_path_and_is_still_judged(self):
        """CycloneDX writes no `file_path`: before the tags, the library (`log4j-core`) and the OS package (`libc6`)
        were both `os`, the inference's answer for a finding with nothing to go on."""
        self.assertEqual(_classify(tool_name="CycloneDX SBOM", tags=["cyclonedx", "sca"],
                                   component_name="log4j-core"), "package")
        self.assertEqual(_classify(tool_name="CycloneDX SBOM", tags=["cyclonedx", "os-package"],
                                   component_name="libc6"), "os")

    def test_a_stored_sca_finding_on_an_os_target_is_left_to_the_inference(self):
        """Every Trivy vulnerability was tagged `sca` until the parser learned `os-package`, and a stored finding that
        no reimport has touched since still carries `sca` alone: on an OS target it is an OS package."""
        for target in ("debian (debian 10.8)", "registry.example.test/app:1.0 (alpine 3.19.1)",
                       "app (amazon 2 (Karoo))", "app:1.0 (suse linux enterprise server 15.5)",
                       "app (wolfi 20230201)"):
            with self.subTest(target=target):
                self.assertEqual(_classify(tags=["trivy", "sca"], file_path=target, component_name="apt"), "os")
        # The inference is what answers there, hints and all.
        self.assertEqual(_classify(tags=["trivy", "sca"], file_path="debian (debian 10.8)", component_name="apt",
                                   description="Vulnerable npm package detected"), "package")

    def test_a_path_that_is_not_an_os_target_is_a_package(self):
        for path in ("Loose File License(s)", "app/lib (x86)/tool", "usr/local/bin/app", "a b (c)"):
            with self.subTest(path=path):
                self.assertEqual(_classify(tags=["trivy", "sca"], file_path=path, component_name="examplepkg"),
                                 "package")

    def test_a_made_up_target_cannot_make_the_judgement_slow(self):
        """A report chooses its targets; the OS-target pattern must not be quadratic on the ones built to hurt."""
        import time
        started = time.monotonic()
        for target in ("a (b " * 50000, "a" * 250000, "(" * 250000, "a " * 125000 + "(", "a (b " * 50000 + ")",
                       "a (b " + "c" * 250000):
            _classify(tags=["trivy", "sca"], file_path=target, component_name="examplepkg")
        self.assertLess(time.monotonic() - started, 2.0)

    def test_a_licence_or_a_secret_keeps_its_class(self):
        self.assertEqual(_classify(tags=["trivy", "sca", "license"], file_path="usr/local/bin/app"), "license")
        self.assertEqual(_classify(tags=["trivy", "os-package", "secret"], file_path="usr/local/bin/app"), "secret")

    def test_os_package_wins_over_sca_when_a_finding_has_both(self):
        """A reimport adds the report's tags to a stored finding's and removes none: a stored OS package of a listed
        parser (`sca` from an older parser, then `os-package` from today's) carries both, and is an OS package. The
        order of the tags does not matter, and nothing else on the finding (path, description, component) changes it."""
        hints = (dict(),
                 dict(file_path="usr/local/bin/app", component_name="examplepkg"),
                 dict(file_path="payments/Deployment/api", component_name="libc6"),
                 dict(file_path="app/requirements.txt", component_name="flask",
                      description="A flaw in the npm package manager."),
                 dict(file_path="debian (debian 10.8)", component_name="apt"))
        for tool, parser in LISTED_PARSERS:
            for tags in ([parser, "sca", "os-package"], [parser, "os-package", "sca"],
                         [parser, "sca", "ecosystem:npm", "os-package"]):
                for hint in hints:
                    with self.subTest(parser=parser, tags=tags, hint=hint):
                        self.assertEqual(_classify(tool_name=tool, tags=tags, **hint), "os")

    def test_sca_alone_is_still_a_package_and_os_package_alone_still_an_os_package(self):
        for tool, parser in LISTED_PARSERS:
            with self.subTest(parser=parser):
                self.assertEqual(_classify(tool_name=tool, tags=[parser, "sca"], file_path="app/lib"), "package")
                self.assertEqual(_classify(tool_name=tool, tags=[parser, "os-package"], file_path="app/lib"), "os")

    def test_a_trivy_finding_with_neither_tag_keeps_the_inference(self):
        self.assertEqual(_classify(tags=["trivy", "misconfig"], file_path="Dockerfile"), "os")
        self.assertEqual(_classify(tags=["trivy", "misconfig"], file_path="app/package.json"), "package")

    def test_a_listed_parser_finding_that_is_not_a_dependency_keeps_the_inference(self):
        """`gitlab` is on every GitLab report type: only a finding with `sca` or `os-package` has a verdict."""
        self.assertEqual(_classify(tool_name="GitLab SAST Report", tags=["gitlab", "sast"], file_path="src/app.py"),
                         "sast")
        self.assertEqual(_classify(tool_name="GitLab Secret Detection Report", tags=["gitlab", "secret"],
                                   file_path="src/app.py"), "secret")
        self.assertEqual(_classify(tool_name="GitLab DAST Report", tags=["gitlab", "dast"],
                                   file_path="https://app.example.test/login"), "dast")

    def test_another_parsers_tags_are_not_read(self):
        """A parser that is not listed keeps the inference, tag or not: OSV's `sca` also stands for a distribution's
        packages. The class is the same with the tags taken away."""
        for tool, tags in (("OSV Scan", ["sca", "osv"]), ("Dependency Check Scan", ["dependency-check", "sca"]),
                           ("Custom Scanner", ["custom", "os-package"]), ("Custom Scanner", ["custom", "sca"])):
            bare = [t for t in tags if t not in ("sca", "os-package")]
            for hints in (dict(file_path="", component_name="libc6"),
                          dict(file_path="debian", component_name="x", description="Vulnerable npm package"),
                          dict(file_path="app/requirements.txt", component_name="flask")):
                with self.subTest(tool=tool, tags=tags, hints=hints):
                    self.assertEqual(_classify(tool_name=tool, tags=tags, **hints),
                                     _classify(tool_name=tool, tags=bare, **hints))


class TestDerivedTagVerdict(unittest.TestCase):
    def test_every_known_language_ecosystem_is_a_package_without_sca(self):
        from services.advisory_ecosystems import LANGUAGE_ECOSYSTEMS
        from services.derived_finding_service import DERIVED_TAG
        for ecosystem in LANGUAGE_ECOSYSTEMS:
            with self.subTest(ecosystem=ecosystem):
                self.assertEqual(_classify(tool_name='Derived (advisory relocation)',
                                           tags=[DERIVED_TAG, f'ecosystem:{ecosystem}']), 'package')
                # Adding an ecosystem hint alone never changes an ordinary finding's verdict.
                self.assertEqual(_classify(tool_name='Generic scanner', tags=[f'ecosystem:{ecosystem}']), 'os')

    def test_derived_sca_is_a_package_but_unknown_ecosystems_alone_are_not(self):
        self.assertEqual(_classify(tags=['derived', 'sca']), 'package')
        for tags in (['derived'], ['derived', 'ecosystem:made-up'], ['derived', 'ecosystem:debian:12']):
            self.assertEqual(_classify(tags=tags), 'os')

    def test_derived_os_package_wins_over_language_and_sca_hints(self):
        from services.inventory_match_service import OS_PACKAGE_TAG
        self.assertEqual(_classify(tags=['derived', 'sca', 'ecosystem:pypi', OS_PACKAGE_TAG],
                                   file_path='requirements.txt', description='Vulnerable npm package'), 'os')

    def test_earlier_dast_secret_licence_and_snyk_code_rules_keep_their_order(self):
        for tool, extra, expected in [('ZAP', [], 'dast'), ('Gitleaks', [], 'secret'),
                                       ('Trivy', ['license'], 'license'), ('Snyk Code', [], 'sast')]:
            with self.subTest(tool=tool):
                self.assertEqual(_classify(tool_name=tool, tags=['derived', 'sca', 'ecosystem:pypi'] + extra),
                                 expected)


from tests.inventory_match_support import InventoryBase


class DerivedClassificationMigrationTest(InventoryBase):
    def test_four_kinds_cache_package_and_migration_preserves_manual_and_os_choices(self):
        from datetime import date
        from unittest.mock import patch
        from models.dashboard import AuditLog, FindingClassification
        from models.native import NativeFinding
        from services import derived_finding_service as derived
        from services.cna_package_service import SIGNAL_TAG
        from services.inventory_match_service import OS_PACKAGE_TAG
        from services.migration_service import _migrate_271_derived_package_classification, _migration_list

        self.assertIn('271_derived_package_classification', [name for name, _fn in _migration_list()])
        test = derived.derived_test(self.db.session, self.env1)
        service = FindingsService(self.db.session)
        for kind, cna in [(derived.DERIVED_KIND_ADVISORY, False), (derived.DERIVED_KIND_ABSENT, False),
                          (derived.DERIVED_KIND_INVENTORY, False), (derived.DERIVED_KIND_INVENTORY, True)]:
            finding = NativeFinding(test_id=test.id, title='litellm', severity='High', date=date.today(),
                                    derived_kind=kind, component_name='litellm', file_path='',
                                    tags=['derived', 'sca', 'ecosystem:pypi'] + ([SIGNAL_TAG] if cna else []))
            self.db.session.add(finding)
            self.db.session.commit()
            self.assertEqual(service.get_finding_classification(finding.id), 'package')
            self.assertEqual(self.db.session.query(FindingClassification).filter_by(
                finding_id=finding.id).one().source_type, 'package')

        # The migration repairs only cached OS classes of derived language packages, including mixed-case tags.
        cases = [('fix', derived.DERIVED_KIND_ADVISORY, ['derived', 'ecosystem:PyPI'], 'os', False, 'package'),
                 ('manual', derived.DERIVED_KIND_INVENTORY, ['derived', 'ecosystem:pypi'], 'os', True, 'os'),
                 ('os-package', derived.DERIVED_KIND_INVENTORY,
                  ['derived', 'sca', 'ecosystem:pypi', OS_PACKAGE_TAG], 'os', False, 'os'),
                 ('ordinary', None, ['ecosystem:pypi'], 'os', False, 'os'),
                 ('unknown', derived.DERIVED_KIND_ADVISORY, ['derived', 'ecosystem:made-up'], 'os', False, 'os'),
                 ('sca-only', derived.DERIVED_KIND_ADVISORY, ['derived', 'sca'], 'os', False, 'os'),
                 ('other-class', derived.DERIVED_KIND_ADVISORY, ['derived', 'ecosystem:pypi'],
                  'sast', False, 'sast'),
                 ('already-package', derived.DERIVED_KIND_ADVISORY, ['derived', 'ecosystem:pypi'],
                  'package', False, 'package')]
        rows = []
        for title, kind, tags, source, manual, expected in cases:
            finding = NativeFinding(test_id=test.id, title=title, severity='High', date=date.today(),
                                    derived_kind=kind, tags=tags)
            self.db.session.add(finding)
            self.db.session.flush()
            classification = FindingClassification(finding_id=finding.id, source_type=source)
            self.db.session.add(classification)
            if manual:
                self.db.session.add(AuditLog(action='classify_finding', target_type='finding',
                                             target_id=str(finding.id), user_name='Reviewer',
                                             user_email='reviewer@example.test', user_role='admin'))
            rows.append((finding, classification, expected))
        self.db.session.commit()
        created = [classification.created_at for _, classification, _ in rows]
        with patch('services.migration_service.logger.info') as log:
            self.assertEqual(_migrate_271_derived_package_classification(self.app), 1)
            self.assertEqual(_migrate_271_derived_package_classification(self.app), 0)
            self.assertEqual([call.args[1] for call in log.call_args_list], [1, 0])
        self.db.session.expire_all()
        for finding, classification, expected in rows:
            self.assertEqual(service.get_finding_classification(finding.id), expected, finding.title)
        self.assertEqual([classification.created_at for _, classification, _ in rows], created)


if __name__ == "__main__":
    unittest.main()
