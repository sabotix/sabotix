"""PARSE-02 — Anchore Grype, npm audit (v7+) and pip-audit parsers.

Board contract (internal plan, "Parser sözleşmesi"): explicit
severity tables, stable identities that keep every advisory apart (BUG-06), a
GHSA never in `cve`, no CWE on an SCA finding (OWASP-06), `ParseError` for
malformed input, and a stated verdict on whether an empty report proves a
finished run.
"""
import copy
import io
import json
import logging
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'fixtures', 'parsers')
SEVERITIES = {'Critical', 'High', 'Medium', 'Low', 'Info'}


def _raw(directory, name):
    with open(os.path.join(FIXTURES, directory, name), 'rb') as fh:
        return fh.read()


def _json(directory, name):
    return json.loads(_raw(directory, name))


def _file(payload):
    if isinstance(payload, (dict, list)):
        payload = json.dumps(payload)
    if isinstance(payload, str):
        payload = payload.encode()
    return io.BytesIO(payload)


def _by_uid(findings):
    return {f.unique_id_from_tool: f for f in findings}


def _summary(findings):
    """What an import would store, keyed by identity; order-free."""
    return {f.unique_id_from_tool: (f.severity, f.title, f.cve, f.component_name, f.component_version,
                                     f.mitigation, f.file_path)
            for f in findings}


class _ContractMixin:
    """Checks every parser in this file must pass, over its own fixtures."""

    parser_cls = None
    directory = None
    malformed = (b'', b'   ', b'{"truncated": ', b'not json at all', b'[1, 2, 3]', b'"a string"')

    def parser(self):
        return self.parser_cls()

    def parse(self, payload):
        return self.parser().parse(_file(payload), 'report.json')

    def report(self, payload):
        return self.parser().parse_report(_file(payload), 'report.json')

    def test_contract_over_findings_fixture(self):
        findings = self.parse(_raw(self.directory, 'findings.json'))
        self.assertTrue(findings)
        uids = [f.unique_id_from_tool for f in findings]
        self.assertTrue(all(uids), 'every finding has an identity')
        self.assertEqual(len(uids), len(set(uids)), 'no two findings share an identity')
        for f in findings:
            self.assertIn(f.severity, SEVERITIES)
            self.assertTrue(f.cve == '' or f.cve.startswith('CVE-'), f.cve)
            self.assertEqual(f.cwe, '', 'SCA CWE stays on the CVE record (OWASP-06)')
            self.assertTrue(f.component_name)

    def test_empty_fixture_is_a_finished_clean_run(self):
        result = self.report(_raw(self.directory, 'empty.json'))
        self.assertIs(result.format_valid, True)
        self.assertIs(result.scan_complete, True)
        self.assertEqual(result.findings, [])
        self.assertTrue(result.may_close_old)

    def test_findings_fixture_may_close(self):
        result = self.report(_raw(self.directory, 'findings.json'))
        self.assertTrue(result.may_close_old, result.diagnostics)

    def test_malformed_input_raises_parse_error(self):
        from services.parsers import ParseError
        for payload in self.malformed:
            with self.subTest(payload=payload):
                with self.assertRaises(ParseError):
                    self.parse(payload)
                self.assertIs(self.report(payload).format_valid, False)

    def test_another_tools_report_is_not_this_format(self):
        from services.parsers import ParseError
        other = {'SchemaVersion': 2, 'ArtifactName': 'app', 'Results': []}  # a Trivy report
        with self.assertRaises(ParseError):
            self.parse(other)
        self.assertIs(self.report(other).format_valid, False)


# ---------------------------------------------------------------------------
# Anchore Grype
# ---------------------------------------------------------------------------

class GrypeParserTest(_ContractMixin, unittest.TestCase):
    directory = 'Anchore Grype'

    @property
    def parser_cls(self):
        from services.parsers.grype import GrypeParser
        return GrypeParser

    def findings(self):
        return self.parse(_raw(self.directory, 'findings.json'))

    def _one(self, vuln_id, package):
        matches = [f for f in self.findings()
                   if vuln_id in f.unique_id_from_tool and f.component_name == package]
        self.assertEqual(len(matches), 1, [f.unique_id_from_tool for f in self.findings()])
        return matches[0]

    def test_every_match_is_a_finding(self):
        self.assertEqual(len(self.findings()), 6)

    def test_language_package_fields(self):
        f = self._one('CVE-2021-44228', 'log4j-core')
        self.assertEqual(f.severity, 'Critical')
        self.assertEqual(f.cve, 'CVE-2021-44228')
        self.assertEqual(f.component_version, '2.14.1')
        self.assertEqual(f.ecosystem, 'maven')
        self.assertEqual(f.purl_namespace, 'org.apache.logging.log4j')
        self.assertEqual(f.cvssv3_score, 10.0)
        self.assertEqual(f.file_path, '/app/lib/log4j-core-2.14.1.jar')
        self.assertIn('2.15.0', f.mitigation)
        self.assertIn('sca', f.tags)
        self.assertIn('ecosystem:maven', f.tags)
        self.assertNotIn('os-package', f.tags)

    def test_ghsa_is_never_the_cve_but_its_related_cve_is(self):
        f = self._one('GHSA-p6mc-m468-83gw', 'lodash')
        self.assertEqual(f.cve, 'CVE-2020-8203')
        self.assertIn('GHSA-p6mc-m468-83gw', f.title)
        self.assertEqual(f.cvssv3_score, 7.4, 'CVSS falls back to the related record')

        lone = self._one('GHSA-vh95-rmgr-6w4m', '@scope/minimist')
        self.assertEqual(lone.cve, '')
        self.assertEqual(lone.purl_namespace, '@scope')
        self.assertEqual(lone.ecosystem, 'npm')

    def test_two_advisories_on_one_package_stay_two_findings(self):
        """BUG-06: the advisory is part of the identity."""
        lodash = [f for f in self.findings() if f.component_name == 'lodash']
        self.assertEqual(len(lodash), 2)
        self.assertEqual({f.severity for f in lodash}, {'High', 'Medium'})
        self.assertEqual(len({f.unique_id_from_tool for f in lodash}), 2)

    def test_no_fix_leaves_mitigation_empty(self):
        """No-Fix Auto-RA reads an empty mitigation as 'no fix'; boilerplate would hide it."""
        self.assertEqual(self._one('GHSA-vh95-rmgr-6w4m', '@scope/minimist').mitigation, '')
        self.assertEqual(self._one('CVE-2019-9192', 'libc6').mitigation, '')

    def test_os_packages_are_tagged_and_have_no_ecosystem(self):
        f = self._one('CVE-2019-9192', 'libc6')
        self.assertIn('os-package', f.tags)
        self.assertNotIn('sca', f.tags)
        self.assertEqual(f.ecosystem, '')

    def test_the_purl_type_tells_an_os_package_when_the_artifact_names_no_type(self):
        """The OS PURL types are the list every parser shares (`base.OS_PURL_TYPES`); the classifier reads the tag."""
        def tags(purl):
            match = {'vulnerability': {'id': 'CVE-2024-0001', 'severity': 'High'},
                     'artifact': {'name': 'pkg', 'version': '1.0', 'purl': purl}}
            (finding,) = self.parse({'matches': [match], 'descriptor': {'name': 'grype'}})
            return finding.tags[:2]

        for purl in ('pkg:deb/debian/pkg@1.0', 'pkg:rpm/redhat/pkg@1.0', 'pkg:apk/alpine/pkg@1.0',
                     'pkg:alpm/arch/pkg@1.0', 'pkg:ebuild/sys-libs/pkg@1.0', 'pkg:portage/sys-libs/pkg@1.0'):
            with self.subTest(purl=purl):
                self.assertEqual(tags(purl), ['grype', 'os-package'])
        for purl in ('pkg:npm/pkg@1.0', 'pkg:pypi/pkg@1.0', 'pkg:maven/org.example/pkg@1.0', 'pkg:generic/pkg@1.0', ''):
            with self.subTest(purl=purl):
                self.assertEqual(tags(purl), ['grype', 'sca'])

    def test_severity_table(self):
        self.assertEqual(self._one('CVE-2019-9192', 'libc6').severity, 'Info')        # Negligible
        unknown = self._one('CVE-2023-0464', 'libssl1.1')
        self.assertEqual(unknown.severity, 'Info')                                    # Unknown
        self.assertIn('OpenSSL', unknown.description, 'description falls back to the related record')

    def test_unrecognised_severity_word_reads_info_and_is_logged_once(self):
        data = _json(self.directory, 'findings.json')
        data['matches'][0]['vulnerability']['severity'] = 'Urgent'
        data['matches'][1]['vulnerability']['severity'] = 'Urgent'
        with self.assertLogs('services.parsers', level='WARNING') as logs:
            findings = self.parse(data)
        self.assertEqual(sum(1 for f in findings if f.severity == 'Info'), 4)
        warnings = [r for r in logs.records if r.levelno == logging.WARNING]
        self.assertEqual(len(warnings), 1)
        self.assertIn("'urgent': 2", warnings[0].getMessage())

    def test_known_words_log_nothing(self):
        logger = logging.getLogger('services.parsers')
        with self.assertNoLogs(logger, level='WARNING'):
            self.findings()

    def test_row_order_does_not_change_the_result(self):
        data = _json(self.directory, 'findings.json')
        reordered = copy.deepcopy(data)
        reordered['matches'].reverse()
        for match in reordered['matches']:
            match['artifact']['locations'].reverse()
        self.assertEqual(_summary(self.parse(data)), _summary(self.parse(reordered)))

    def test_os_package_upgrade_keeps_the_identity_language_upgrade_does_not(self):
        """One installed version per OS package: a base-image bump that keeps the
        CVE is the same finding (as Trivy). A lockfile can hold several versions
        of a language package, so there the version is part of the identity."""
        data = _json(self.directory, 'findings.json')
        before = {(f.component_name, f.cve or f.title): f.unique_id_from_tool for f in self.parse(data)}
        bumped = copy.deepcopy(data)
        for match in bumped['matches']:
            match['artifact']['version'] += '.1'
        after = {(f.component_name, f.cve or f.title): f.unique_id_from_tool for f in self.parse(bumped)}
        self.assertEqual(before[('libc6', 'CVE-2019-9192')], after[('libc6', 'CVE-2019-9192')])
        self.assertNotEqual(before[('log4j-core', 'CVE-2021-44228')], after[('log4j-core', 'CVE-2021-44228')])

    def test_scanned_image_tag_is_not_in_the_identity(self):
        data = _json(self.directory, 'findings.json')
        retagged = copy.deepcopy(data)
        retagged['source']['target']['userInput'] = 'registry.example.com/team/app:1.4.3'
        self.assertEqual(set(_by_uid(self.parse(data))), set(_by_uid(self.parse(retagged))))

    def test_report_without_descriptor_cannot_prove_a_finished_run(self):
        data = _json(self.directory, 'empty.json')
        del data['descriptor']
        result = self.report(data)
        self.assertIs(result.format_valid, True)
        self.assertIsNone(result.scan_complete)
        self.assertFalse(result.may_close_old)

    def test_match_without_vulnerability_id_is_malformed(self):
        from services.parsers import ParseError
        data = _json(self.directory, 'findings.json')
        del data['matches'][2]['vulnerability']['id']
        with self.assertRaises(ParseError):
            self.parse(data)
        self.assertIs(self.report(data).format_valid, False)


# ---------------------------------------------------------------------------
# npm audit (v7+)
# ---------------------------------------------------------------------------

class NpmAuditParserTest(_ContractMixin, unittest.TestCase):
    directory = 'NPM Audit v7+ Scan'

    @property
    def parser_cls(self):
        from services.parsers.npm_audit import NpmAuditParser
        return NpmAuditParser

    def findings(self):
        return self.parse(_raw(self.directory, 'findings.json'))

    def _advisory(self, advisory):
        matches = [f for f in self.findings() if f.unique_id_from_tool.startswith(advisory + '|')]
        self.assertEqual(len(matches), 1, [f.unique_id_from_tool for f in self.findings()])
        return matches[0]

    def test_each_advisory_in_via_is_one_finding(self):
        """`report-helper` is only vulnerable through lodash (a string in `via`): the
        advisories are lodash's, so it adds no finding of its own."""
        findings = self.findings()
        self.assertEqual(len(findings), 4)
        self.assertNotIn('report-helper', {f.component_name for f in findings})

    def test_two_advisories_on_lodash_stay_apart(self):
        lodash = [f for f in self.findings() if f.component_name == 'lodash']
        self.assertEqual({f.severity for f in lodash}, {'High', 'Medium'})
        self.assertEqual(len({f.unique_id_from_tool for f in lodash}), 2)

    def test_severity_table_moderate_is_medium(self):
        self.assertEqual(self._advisory('GHSA-35jh-r3h4-6jhm').severity, 'High')
        self.assertEqual(self._advisory('GHSA-29mw-wpgm-hmr9').severity, 'Medium')
        self.assertEqual(self._advisory('GHSA-67hx-6x53-jw92').severity, 'Critical')

    def test_advisory_without_ghsa_keeps_its_npm_id(self):
        f = self._advisory('npm-advisory:1099001')
        self.assertEqual(f.severity, 'Info')
        self.assertEqual(f.component_name, 'tiny-legacy-lib')
        self.assertIsNone(f.cvssv3_score, 'a zero score is "no score"')
        self.assertEqual(f.mitigation, '', 'fixAvailable false means no fix')

    def test_fields(self):
        f = self._advisory('GHSA-67hx-6x53-jw92')
        self.assertEqual(f.component_name, '@babel/traverse')
        self.assertEqual(f.purl_namespace, '@babel')
        self.assertEqual(f.ecosystem, 'npm')
        self.assertEqual(f.cve, '', 'npm audit names no CVE; the GHSA stays out of cve')
        self.assertEqual(f.cvssv3_score, 9.3)
        self.assertIn('7.23.2', f.mitigation)
        self.assertIn('https://github.com/advisories/GHSA-67hx-6x53-jw92', f.refs)
        self.assertIn('sca', f.tags)
        self.assertIn('ecosystem:npm', f.tags)

        lodash = self._advisory('GHSA-35jh-r3h4-6jhm')
        self.assertIn('npm audit fix', lodash.mitigation)
        self.assertIn('report-helper', lodash.description, 'what pulls it in is shown')
        self.assertIn('<4.17.21', lodash.description)

    def test_semver_major_fix_is_named(self):
        data = _json(self.directory, 'findings.json')
        data['vulnerabilities']['lodash']['fixAvailable'] = {
            'name': 'report-helper', 'version': '2.0.0', 'isSemVerMajor': True}
        lodash = [f for f in self.parse(data) if f.component_name == 'lodash']
        for f in lodash:
            self.assertIn('report-helper', f.mitigation)
            self.assertIn('2.0.0', f.mitigation)
            self.assertIn('major', f.mitigation.lower())

    def test_unrecognised_severity_word_reads_info_and_is_logged_once(self):
        data = _json(self.directory, 'findings.json')
        data['vulnerabilities']['lodash']['via'][0]['severity'] = 'severe'
        with self.assertLogs('services.parsers', level='WARNING') as logs:
            findings = self.parse(data)
        f = [x for x in findings if x.unique_id_from_tool.startswith('GHSA-35jh-r3h4-6jhm|')][0]
        self.assertEqual(f.severity, 'Info')
        warnings = [r for r in logs.records if r.levelno == logging.WARNING]
        self.assertEqual(len(warnings), 1)
        self.assertIn("'severe': 1", warnings[0].getMessage())

    def test_known_words_log_nothing(self):
        with self.assertNoLogs(logging.getLogger('services.parsers'), level='WARNING'):
            self.findings()

    def test_row_order_does_not_change_the_result(self):
        data = _json(self.directory, 'findings.json')
        reordered = copy.deepcopy(data)
        reordered['vulnerabilities'] = dict(reversed(list(data['vulnerabilities'].items())))
        for entry in reordered['vulnerabilities'].values():
            entry['via'].reverse()
            entry['nodes'].reverse()
        self.assertEqual(_summary(self.parse(data)), _summary(self.parse(reordered)))

    def test_npm6_report_is_refused_with_a_reason(self):
        from services.parsers import ParseError
        npm6 = {'actions': [], 'advisories': {}, 'muted': [], 'metadata': {'vulnerabilities': {}}}
        with self.assertRaises(ParseError):
            self.parse(npm6)
        result = self.report(npm6)
        self.assertIs(result.format_valid, False)
        self.assertIn('npm 6', ' '.join(result.diagnostics))

    def test_npm_error_output_is_an_incomplete_run(self):
        error = {'error': {'code': 'ENOLOCK', 'summary': 'This command requires an existing lockfile.',
                           'detail': 'Try creating one first with: npm i --package-lock-only'}}
        result = self.report(error)
        self.assertIs(result.format_valid, True)
        self.assertIs(result.scan_complete, False)
        self.assertEqual(result.findings, [])
        self.assertIn('ENOLOCK', ' '.join(result.diagnostics))

    def test_report_without_metadata_cannot_prove_a_finished_run(self):
        data = _json(self.directory, 'empty.json')
        del data['metadata']
        result = self.report(data)
        self.assertIs(result.format_valid, True)
        self.assertIsNone(result.scan_complete)


# ---------------------------------------------------------------------------
# pip-audit
# ---------------------------------------------------------------------------

class PipAuditParserTest(_ContractMixin, unittest.TestCase):
    directory = 'pip-audit Scan'

    @property
    def parser_cls(self):
        from services.parsers.pip_audit import PipAuditParser
        return PipAuditParser

    malformed = (b'', b'   ', b'{"truncated": ', b'not json at all', b'"a string"', b'[1, 2, 3]',
                 b'{"dependencies": {}}', b'{"dependencies": [{"version": "1.0", "vulns": []}]}')

    def findings(self, name='findings.json'):
        return self.parse(_raw(self.directory, name))

    def test_fields(self):
        by_uid = {f.unique_id_from_tool.split('|')[0]: f for f in self.findings()}
        self.assertEqual(set(by_uid), {'PYSEC-2021-98', 'GHSA-xpfp-f569-q3p2'})
        pysec = by_uid['PYSEC-2021-98']
        self.assertEqual(pysec.cve, 'CVE-2021-33203', 'the CVE comes from the aliases')
        self.assertEqual(pysec.component_name, 'django')
        self.assertEqual(pysec.component_version, '3.2.0')
        self.assertEqual(pysec.ecosystem, 'pypi')
        self.assertIn('3.2.4', pysec.mitigation)
        self.assertIn('GHSA-68w8-qjq3-2gfm', pysec.description)
        self.assertIn('sca', pysec.tags)
        self.assertIn('ecosystem:pypi', pysec.tags)

        ghsa = by_uid['GHSA-xpfp-f569-q3p2']
        self.assertEqual(ghsa.cve, '')
        self.assertEqual(ghsa.mitigation, '')

    def test_pip_audit_states_no_severity_so_every_finding_is_medium(self):
        """pip-audit's JSON has no severity field. Medium is the stated default
        (as DefectDojo and our OSV parser); it is not an unrecognised word."""
        with self.assertNoLogs(logging.getLogger('services.parsers'), level='WARNING'):
            findings = self.findings()
        self.assertEqual({f.severity for f in findings}, {'Medium'})

    def test_legacy_list_format(self):
        findings = self.findings('findings-legacy.json')
        self.assertEqual(len(findings), 2)
        self.assertEqual({f.component_name for f in findings}, {'flask'})
        self.assertTrue(all(f.cve == '' for f in findings))

    def test_skipped_dependencies_are_reported_not_hidden(self):
        result = self.report(_raw(self.directory, 'findings.json'))
        self.assertEqual(result.coverage.get('skipped'), 1)
        self.assertIn('internal-toolkit', ' '.join(result.diagnostics))
        self.assertTrue(result.may_close_old, 'a skip is a finished run: pip-audit could not audit that package')

    def test_nothing_audited_cannot_close(self):
        for data in ({'dependencies': [], 'fixes': []},
                     {'dependencies': [{'name': 'internal-toolkit', 'skip_reason': 'not on PyPI'}], 'fixes': []},
                     []):
            with self.subTest(data=data):
                result = self.report(data)
                self.assertIs(result.format_valid, True)
                self.assertIsNone(result.scan_complete)
                self.assertFalse(result.may_close_old)

    def test_upgrade_that_keeps_the_advisory_keeps_the_identity(self):
        """An environment holds one version per package, like an OS."""
        data = _json(self.directory, 'findings.json')
        bumped = copy.deepcopy(data)
        bumped['dependencies'][0]['version'] = '3.2.1'
        self.assertEqual(set(_by_uid(self.parse(data))), set(_by_uid(self.parse(bumped))))

    def test_row_order_does_not_change_the_result(self):
        data = _json(self.directory, 'findings.json')
        reordered = copy.deepcopy(data)
        reordered['dependencies'].reverse()
        for dep in reordered['dependencies']:
            for vuln in dep.get('vulns', []):
                vuln.get('aliases', []).reverse()
            dep.get('vulns', []).reverse()
        self.assertEqual(_summary(self.parse(data)), _summary(self.parse(reordered)))

    def test_report_text_is_kept_as_data(self):
        """Report text is stored as given; escaping is the template's job, not the parser's."""
        data = _json(self.directory, 'findings.json')
        data['dependencies'][0]['vulns'][0]['description'] = '<script>alert(1)</script>'
        f = [x for x in self.parse(data) if x.unique_id_from_tool.startswith('PYSEC-2021-98|')][0]
        self.assertIn('<script>alert(1)</script>', f.description)



# ---------------------------------------------------------------------------
# Delivery 2: exactly one CVE, wrong types never a 500, a safe merge log line
# ---------------------------------------------------------------------------

class OneCveOnlyTest(unittest.TestCase):
    """ADV-12's rule: `cve` is set only when the tool names exactly one CVE. With
    several, choosing one is a guess; they are listed in the description instead."""

    def test_grype_advisory_with_several_related_cves(self):
        from services.parsers.grype import GrypeParser
        data = _json('Anchore Grype', 'findings.json')
        match = data['matches'][1]
        match['relatedVulnerabilities'].append({'id': 'CVE-2020-9999', 'namespace': 'nvd:cpe'})
        f = [x for x in GrypeParser().parse(_file(data), 'g.json')
             if x.unique_id_from_tool.startswith('GHSA-p6mc-m468-83gw|')][0]
        self.assertEqual(f.cve, '')
        self.assertIn('CVE-2020-8203', f.description)
        self.assertIn('CVE-2020-9999', f.description)

    def test_grype_record_that_is_a_cve_keeps_its_own_id(self):
        from services.parsers.grype import GrypeParser
        data = _json('Anchore Grype', 'findings.json')
        data['matches'][0]['relatedVulnerabilities'] = [{'id': 'CVE-2021-45046'}]
        f = [x for x in GrypeParser().parse(_file(data), 'g.json') if x.component_name == 'log4j-core'][0]
        self.assertEqual(f.cve, 'CVE-2021-44228')

    def test_pip_audit_advisory_with_several_cve_aliases(self):
        from services.parsers.pip_audit import PipAuditParser
        data = _json('pip-audit Scan', 'findings.json')
        data['dependencies'][0]['vulns'][0]['aliases'] = ['CVE-2021-33203', 'CVE-2021-33571', 'GHSA-68w8-qjq3-2gfm']
        f = [x for x in PipAuditParser().parse(_file(data), 'p.json')
             if x.unique_id_from_tool.startswith('PYSEC-2021-98|')][0]
        self.assertEqual(f.cve, '')
        self.assertIn('CVE-2021-33203', f.description)
        self.assertIn('CVE-2021-33571', f.description)


def _mutations():
    """(parser key, fixture, path into the report, value) for every list- or
    object-typed field a parser walks: a wrong type there must be read or
    refused, never an AttributeError/TypeError that the import answers with 500."""
    wrong = (5, 'text', {'k': 'v'}, [1, 'x'])
    grype = [('matches', 0, 'vulnerability', 'cvss'), ('matches', 0, 'vulnerability', 'urls'),
             ('matches', 0, 'vulnerability', 'fix'), ('matches', 0, 'vulnerability', 'fix', 'versions'),
             ('matches', 1, 'relatedVulnerabilities'), ('matches', 1, 'relatedVulnerabilities', 0, 'cvss'),
             ('matches', 0, 'artifact', 'locations'), ('matches', 0, 'vulnerability', 'cvss', 0, 'metrics')]
    npm = [('vulnerabilities', 'lodash', 'nodes'), ('vulnerabilities', 'lodash', 'effects'),
           ('vulnerabilities', 'lodash', 'via', 0, 'cvss'), ('vulnerabilities', 'lodash', 'fixAvailable'),
           ('metadata',), ('metadata', 'vulnerabilities')]
    pip = [('dependencies', 0, 'vulns', 0, 'aliases'), ('dependencies', 0, 'vulns', 0, 'fix_versions')]
    for key, paths in (('Anchore Grype', grype), ('NPM Audit v7+ Scan', npm), ('pip-audit Scan', pip)):
        for path in paths:
            for value in wrong:
                yield key, path, value


def _set(data, path, value):
    target = data
    for step in path[:-1]:
        target = target[step]
    target[path[-1]] = value


class WrongTypesAreNeverA500Test(unittest.TestCase):

    def test_wrong_types(self):
        from services.parsers import ParseError, _predefined_parsers
        parsers = _predefined_parsers()
        for key, path, value in _mutations():
            with self.subTest(key=key, path=path, value=value):
                data = _json(key, 'findings.json')
                _set(data, path, value)
                try:
                    parsers[key].parse_report(_file(data), 'r.json')
                except ParseError:
                    pass


class MergeLogLineTest(unittest.TestCase):

    def test_an_uploaded_file_name_cannot_forge_a_log_line(self):
        from services.parsers.base import ParsedFinding
        from services.parsers.identity import merge_same_identity
        rows = [ParsedFinding(title='t', severity='Low', description='d', unique_id_from_tool='same'),
                ParsedFinding(title='t', severity='High', description='d', unique_id_from_tool='same')]
        with self.assertLogs('services.parsers.identity', level='INFO') as logs:
            merged = merge_same_identity(rows, 'Anchore Grype', 'report.json\nERROR forged line')
        self.assertEqual([f.severity for f in merged], ['High'])
        self.assertNotIn('\n', logs.records[0].getMessage())
        self.assertIn('report.json', logs.records[0].getMessage())


if __name__ == '__main__':
    unittest.main()
