"""PARSE-11: CycloneDX XML (spec 1.4 to 1.7), read under the scan type "CycloneDX SBOM".

Plan: internal plan PARSE-11. Decisions: K1 (a) 1.4 to 1.7 (the version is not read, as in the
JSON path), K2 (a) the 1.2/1.3 vulnerability extension is refused with a message, K3 (a) one scan type for both formats.

What the tests hold, in the order of the plan's list:

- equality: a BOM and its JSON twin read to the same findings: the tool's id, the hash an import computes, the title,
  severity, `cve`, component, version, ecosystem, namespace and tags (DefectDojo's `log4j.xml`, and the CycloneDX
  specification's own 1.5, 1.6 and 1.7 samples), and so do 400 generated BOMs written in both formats (`RandomBoms...`);
- the mapping: first rating, several `affects`, a vulnerability with no component, the `cve` of a reference, nested
  components and `metadata/component` not read (as in JSON), prefixes, components after vulnerabilities, text trimmed;
- what a value that cannot be read does: noted, read as absent, the report no longer closes;
- the authority to close: `<vulnerabilities/>` is complete with 0 findings, a missing element is not;
- what is refused: the 1.2/1.3 vulnerability extension, a root that is not a CycloneDX `bom`, XXE, billion laughs,
  malformed XML and an encoding Python cannot use;
- the stream: a BOM with 5,000 vulnerabilities is read within a time and a memory bound;
- the import on PostgreSQL: a stream that changes from XML to JSON, and back, keeps every finding.

The samples are recorded in tests/fixtures/parsers/THIRD_PARTY.md: the ones the contract and the identity lock read
are in `tests/fixtures/parsers/CycloneDX SBOM/`; the specification's 1.5 and 1.7 pairs and its 1.6 JSON are only here,
in `tests/fixtures/parsers-twins/CycloneDX SBOM/`; the 1.2 extension sample is in `tests/fixtures/parsers-unsupported/`.
"""
import dataclasses
import io
import json
import os
import random
import re
import sys
import time
import tracemalloc
import unittest
from xml.sax.saxutils import escape

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests import parser_fixtures as fx
from services.dedup_service import DedupService
from services.parsers import ParseError, _predefined_parsers
from services.parsers.cyclonedx import CycloneDXParser
from services.parsers.severity_words import collect_unrecognised

KEY = 'CycloneDX SBOM'
FIXTURES = os.path.dirname(fx.FIXTURE_ROOT)
TWINS = os.path.join(FIXTURES, 'parsers-twins', KEY)
UNSUPPORTED = os.path.join(FIXTURES, 'parsers-unsupported', KEY)

EXTENSION_MESSAGE = 'CycloneDX 1.2/1.3 vulnerability extension is not read; export CycloneDX 1.4 or later'
NS = 'http://cyclonedx.org/schema/bom/1.5'
EXT_NS = 'http://cyclonedx.org/schema/ext/vulnerability/1.0'


def report(raw, filename='bom.xml'):
    return CycloneDXParser().parse_report(io.BytesIO(raw), filename)


def _read(directory, name):
    with open(os.path.join(directory, name), 'rb') as fh:
        return fh.read()


def _twin(name):
    return _read(TWINS, name)


def identity(finding):
    """What a reimport matches on, and what the page shows of the component."""
    return (finding.unique_id_from_tool, finding.title, finding.severity, finding.cve, finding.component_name,
            finding.component_version, finding.ecosystem, finding.purl_namespace, tuple(finding.tags))


def hashes(findings):
    dedup = DedupService(None)
    fields = DedupService.HASH_FIELDS_PER_SCAN_TYPE[KEY]
    return [dedup.compute_hash(f, KEY, fields=fields) for f in findings]


# ---------------------------------------------------------------------------
# Builders: the documented shape of the CycloneDX XML (spec 1.4 to 1.7), nothing else
# ---------------------------------------------------------------------------

def component(name, version='1.0.0', ref=None, group=None, purl=None, inside=''):
    attrs = f' bom-ref="{ref}"' if ref is not None else ''
    parts = [f'<group>{group}</group>' if group else '', f'<name>{name}</name>',
             f'<version>{version}</version>' if version else '', f'<purl>{purl}</purl>' if purl else '', inside]
    return f'<component type="library"{attrs}>{"".join(parts)}</component>'


def rating(word=None):
    """A rating with a severity word, or (None) one that is only a score, as Grype writes its second rating."""
    if word is None:
        return '<rating><score>9.8</score><method>CVSSv31</method></rating>'
    return f'<rating><severity>{word}</severity></rating>'


def vulnerability(vid, *, ratings=None, affects=None, references=None, description=None, detail=None,
                  recommendation=None, inside=''):
    """`ratings`, `affects` and `references` are lists; None leaves the element out, [] writes it empty."""
    def wrap(tag, items):
        return '' if items is None else f'<{tag}>{"".join(items)}</{tag}>' if items else f'<{tag}/>'
    parts = [f'<id>{vid}</id>' if vid is not None else '',
             wrap('references', None if references is None else [f'<reference><id>{r}</id></reference>' for r in references]),
             wrap('ratings', ratings),
             f'<description>{description}</description>' if description is not None else '',
             f'<detail>{detail}</detail>' if detail is not None else '',
             f'<recommendation>{recommendation}</recommendation>' if recommendation is not None else '',
             wrap('affects', None if affects is None else [f'<target><ref>{r}</ref></target>' for r in affects]),
             inside]
    return f'<vulnerability>{"".join(parts)}</vulnerability>'


def bom(components=None, vulnerabilities=None, ns=NS, before='', after='', attrs=' version="1"'):
    """A BOM. `components` and `vulnerabilities` are the XML inside the element; None leaves the element out."""
    c = f'<components>{components}</components>' if components is not None else ''
    v = f'<vulnerabilities>{vulnerabilities}</vulnerabilities>' if vulnerabilities is not None else ''
    return (f'<?xml version="1.0" encoding="UTF-8"?><bom xmlns="{ns}"{attrs}>{before}{c}{v}{after}</bom>'
            ).encode('utf-8')


def prefixed(raw, prefix='cdx'):
    """The same BOM written with a namespace prefix on every element instead of a default namespace."""
    text = raw.decode('utf-8').replace(' xmlns="', f' xmlns:{prefix}="', 1)
    return re.sub(r'<(/?)([A-Za-z])', rf'<\1{prefix}:\2', text).encode('utf-8')


LODASH = component('lodash', '4.17.20', ref='pkg:npm/lodash@4.17.20', purl='pkg:npm/lodash@4.17.20')


# ===========================================================================
# Equality: the XML and the JSON twin are the same findings
# ===========================================================================

#: label -> (XML, JSON twin, findings). The 1.4 pair is DefectDojo's (the JSON twin is also a parser fixture with a
#: golden); 1.5, 1.6 and 1.7 are the CycloneDX specification's `valid-vulnerability-1.N` (1 vulnerability each).
PAIRS = {
    'DefectDojo log4j (1.4)': (lambda: fx.read_fixture(KEY, 'real-defectdojo-log4j.xml'),
                               lambda: fx.read_fixture(KEY, 'real-defectdojo-log4j.json'), 8),
    'specification 1.5': (lambda: _twin('real-cyclonedx-spec-valid-vulnerability-1.5.xml'),
                          lambda: _twin('real-cyclonedx-spec-valid-vulnerability-1.5.json'), 1),
    'specification 1.6': (lambda: fx.read_fixture(KEY, 'real-cyclonedx-spec-valid-vulnerability-1.6.xml'),
                          lambda: _twin('real-cyclonedx-spec-valid-vulnerability-1.6.json'), 1),
    'specification 1.7': (lambda: _twin('real-cyclonedx-spec-valid-vulnerability-1.7.xml'),
                          lambda: _twin('real-cyclonedx-spec-valid-vulnerability-1.7.json'), 1),
}


class XmlEqualsItsJsonTwinTest(unittest.TestCase):

    def test_each_pair_reads_to_the_same_findings_and_the_same_identities(self):
        for label, (xml, json_, count) in PAIRS.items():
            with self.subTest(pair=label):
                from_xml, from_json = report(xml()), report(json_(), 'bom.json')
                self.assertEqual(len(from_json.findings), count)
                self.assertEqual([identity(f) for f in from_xml.findings], [identity(f) for f in from_json.findings])
                # The hash an import stores: a stream that changes format keeps every finding.
                self.assertEqual(hashes(from_xml.findings), hashes(from_json.findings))

    def test_each_pair_has_the_same_verdict_and_the_same_coverage(self):
        for label, (xml, json_, _count) in PAIRS.items():
            with self.subTest(pair=label):
                from_xml, from_json = report(xml()), report(json_(), 'bom.json')
                self.assertEqual((from_xml.format_valid, from_xml.scan_complete), (True, True), from_xml.diagnostics)
                self.assertEqual((from_xml.format_valid, from_xml.scan_complete, from_xml.diagnostics),
                                 (from_json.format_valid, from_json.scan_complete, from_json.diagnostics))
                # RPT-01 part 1: `scan_meta` is what each file says about its own making. DefectDojo's two log4j
                # files were exported ten seconds apart, so their timestamps differ; the counts are what must agree
                # (`test_rpt_01_scan_metadata.py` holds the two readers to one document on a true twin).
                self.assertEqual({k: v for k, v in from_xml.coverage.items() if k != 'scan_meta'},
                                 {k: v for k, v in from_json.coverage.items() if k != 'scan_meta'})
                self.assertTrue(from_xml.may_close_old)

    def test_every_field_of_a_finding_is_the_same(self):
        """The description, the mitigation and the rest are not identity, but a format must not change what a
        reader of the finding sees either."""
        for label, (xml, json_, _count) in PAIRS.items():
            with self.subTest(pair=label):
                as_xml = [dataclasses.asdict(f) for f in report(xml()).findings]
                as_json = [dataclasses.asdict(f) for f in report(json_(), 'bom.json').findings]
                self.assertEqual(as_xml, as_json)

    def test_the_specification_sample_reads_its_cve_from_the_references(self):
        """The id is Snyk's; the CVE is the first reference whose id is one (as for the JSON twin)."""
        finding, = report(fx.read_fixture(KEY, 'real-cyclonedx-spec-valid-vulnerability-1.6.xml')).findings
        self.assertEqual((finding.unique_id_from_tool, finding.cve, finding.severity),
                         ('SNYK-JAVA-COMFASTERXMLJACKSONCORE-32111|jackson-databind@2.9.4', 'CVE-2018-7489', 'Critical'))
        self.assertEqual((finding.component_name, finding.component_version, finding.ecosystem,
                          finding.purl_namespace), ('jackson-databind', '2.9.4', 'maven', 'com.fasterxml.jackson.core'))
        self.assertEqual(finding.tags, ['cyclonedx', 'sca'])

    def test_log4j_reads_eight_findings_four_with_a_cve_and_four_with_an_advisory_only(self):
        result = report(fx.read_fixture(KEY, 'real-defectdojo-log4j.xml'))
        self.assertEqual(len(result.findings), 8)
        self.assertEqual(sorted(f.severity for f in result.findings), ['Critical'] * 4 + ['High'] + ['Medium'] * 3)
        self.assertEqual(sorted(bool(f.cve) for f in result.findings), [False] * 4 + [True] * 4)
        self.assertEqual({(f.component_name, f.component_version) for f in result.findings}, {('log4j-core', '2.13.2')})

    def test_the_order_of_the_vulnerabilities_and_the_components_changes_no_identity(self):
        """The contract's row-order rule for the XML samples (the real-sample order test only reverses JSON)."""
        import xml.etree.ElementTree as ET
        for name in ('real-defectdojo-log4j.xml', 'real-cyclonedx-spec-valid-vulnerability-1.6.xml'):
            with self.subTest(sample=name):
                raw = fx.read_fixture(KEY, name)
                root = ET.fromstring(raw)
                namespace = root.tag[1:root.tag.index('}')]
                ET.register_namespace('', namespace)
                for section in root:
                    if section.tag.endswith('}components') or section.tag.endswith('}vulnerabilities'):
                        children = list(section)
                        for child in children:
                            section.remove(child)
                        section.extend(reversed(children))
                reversed_raw = ET.tostring(root, encoding='utf-8', xml_declaration=True)
                before, after = report(raw), report(reversed_raw)
                self.assertEqual((after.format_valid, after.scan_complete), (before.format_valid, before.scan_complete))
                self.assertEqual(sorted(identity(f) for f in after.findings), sorted(identity(f) for f in before.findings))
                self.assertEqual(sorted(hashes(after.findings)), sorted(hashes(before.findings)))

    def test_a_sample_without_the_vulnerabilities_is_the_same_clean_report_in_both_formats(self):
        xml = report(fx.read_fixture(KEY, 'empty-xml.xml'))
        as_json = report(fx.read_fixture(KEY, 'empty.json'), 'empty.json')
        self.assertEqual((xml.format_valid, xml.scan_complete, xml.findings, xml.coverage),
                         (as_json.format_valid, as_json.scan_complete, as_json.findings, as_json.coverage))
        self.assertEqual((xml.format_valid, xml.scan_complete, xml.findings), (True, True, []))


class RandomBomsReadAlikeTest(unittest.TestCase):
    """The plan's "equality comes from the structure", tried on BOMs nobody wrote: a seeded generator makes a BOM with
    the odd cases both formats have (missing, empty, repeated and unresolved values) and writes it as JSON and as XML;
    the two must read to the same findings, verdict and coverage. No string has leading or trailing whitespace: an
    XML text is trimmed and a JSON string is not, which is tested on its own."""

    SEED = 20260930
    CASES = 400
    WORDS = ('critical', 'High', 'medium', 'LOW', 'info', 'none', 'unknown', 'moderate', '', 'x y')
    IDS = ('CVE-2021-44228', 'CVE-2020-1', 'GHSA-7rjr-3q55-vv33', '6ec66dee-2e02-4d0f-8a53-c7d2fba1b9a4', 'OSV-2020-1',
           'cve-2021-44228', 'a|b@c', 'ID with spaces', '')
    NAMES = ('lodash', 'log4j-core', 'a', 'same', 'Zlib1g', 'name|pipe', 'unicode-\u00e9\u00df')
    REFS = ('r1', 'r2', 'r3', 'lodash', 'same', 'pkg:npm/lodash@4.17.20', 'nowhere')
    PURLS = ('pkg:npm/lodash@4.17.20', 'pkg:maven/org.example/thing@1.0', 'pkg:pypi/requests@2.0', 'pkg:deb/debian/x@1',
             'pkg:golang/github.com/a/b@v1', 'not a purl', 'pkg:npm/%40scope/pkg@1.0.0', '')
    TEXTS = ('Upgrade.', 'a & b < c > d', 'quote "x" and \'y\'', 'line one\nline two', '', '\u00e9 unicode')

    @classmethod
    def _maybe(cls, rng, value, odds=0.75):
        return value if rng.random() < odds else None

    def _bom(self, rng):
        components = []
        for _ in range(rng.randint(0, 6)):
            comp = {}
            for key, pool in (('bom-ref', self.REFS), ('name', self.NAMES), ('version', ('1.0', '2.3.4', '', '1:1.2-3')),
                              ('group', ('org.example', 'com.acme', '')), ('purl', self.PURLS)):
                value = self._maybe(rng, rng.choice(pool), 0.7)
                if value is not None:
                    comp[key] = value
            components.append(comp)
        vulnerabilities = None if rng.random() < 0.15 else []
        for _ in range(rng.randint(0, 6) if vulnerabilities is not None else 0):
            vuln = {}
            for key, pool in (('id', self.IDS), ('description', self.TEXTS), ('detail', self.TEXTS),
                              ('recommendation', self.TEXTS)):
                value = self._maybe(rng, rng.choice(pool), 0.6)
                if value is not None:
                    vuln[key] = value
            if rng.random() < 0.6:
                vuln['references'] = [({'id': rng.choice(self.IDS)} if rng.random() < 0.9 else {})
                                      for _ in range(rng.randint(0, 3))]
            if rng.random() < 0.8:
                vuln['ratings'] = [({'severity': rng.choice(self.WORDS)} if rng.random() < 0.8 else {})
                                   for _ in range(rng.randint(0, 3))]
            if rng.random() < 0.8:
                vuln['affects'] = [({'ref': rng.choice(self.REFS)} if rng.random() < 0.9 else {})
                                   for _ in range(rng.randint(0, 3))]
            vulnerabilities.append(vuln)
        return components, vulnerabilities

    @staticmethod
    def _as_json(components, vulnerabilities):
        bom = {'bomFormat': 'CycloneDX', 'specVersion': '1.5', 'components': components}
        if vulnerabilities is not None:
            bom['vulnerabilities'] = vulnerabilities
        return json.dumps(bom).encode('utf-8')

    @staticmethod
    def _as_xml(components, vulnerabilities):
        def text(tag, value):
            return f'<{tag}>{escape(value)}</{tag}>'

        def component_xml(comp):
            attrs = f' bom-ref="{escape(comp["bom-ref"], {chr(34): "&quot;"})}"' if 'bom-ref' in comp else ''
            return (f'<component type="library"{attrs}>' +
                    ''.join(text(key, comp[key]) for key in ('group', 'name', 'version', 'purl') if key in comp) +
                    '</component>')

        def vulnerability_xml(vuln):
            parts = [text(key, vuln[key]) for key in ('id',) if key in vuln]
            if 'references' in vuln:
                parts.append('<references>' + ''.join(
                    '<reference>' + (text('id', r['id']) if 'id' in r else '') + '</reference>'
                    for r in vuln['references']) + '</references>')
            if 'ratings' in vuln:
                parts.append('<ratings>' + ''.join(
                    '<rating>' + (text('severity', r['severity']) if 'severity' in r else '') + '</rating>'
                    for r in vuln['ratings']) + '</ratings>')
            parts += [text(key, vuln[key]) for key in ('description', 'detail', 'recommendation') if key in vuln]
            if 'affects' in vuln:
                parts.append('<affects>' + ''.join(
                    '<target>' + (text('ref', t['ref']) if 'ref' in t else '') + '</target>'
                    for t in vuln['affects']) + '</affects>')
            return '<vulnerability>' + ''.join(parts) + '</vulnerability>'

        return bom(''.join(component_xml(c) for c in components),
                   None if vulnerabilities is None else ''.join(vulnerability_xml(v) for v in vulnerabilities))

    def test_a_bom_written_as_json_and_as_xml_reads_the_same(self):
        rng = random.Random(self.SEED)
        with_findings = 0
        for case in range(self.CASES):
            components, vulnerabilities = self._bom(rng)
            from_json = report(self._as_json(components, vulnerabilities), 'bom.json')
            from_xml = report(self._as_xml(components, vulnerabilities))
            with self.subTest(case=case, components=components, vulnerabilities=vulnerabilities):
                # The one message that names the format: a JSON "array" is an XML "element".
                json_says = [d.replace('"vulnerabilities" array', '<vulnerabilities> element')
                             for d in from_json.diagnostics]
                self.assertEqual((from_xml.format_valid, from_xml.scan_complete, from_xml.diagnostics, from_xml.coverage),
                                 (from_json.format_valid, from_json.scan_complete, json_says, from_json.coverage))
                self.assertEqual([dataclasses.asdict(f) for f in from_xml.findings],
                                 [dataclasses.asdict(f) for f in from_json.findings])
            with_findings += bool(from_json.findings)
        self.assertGreater(with_findings, self.CASES // 2)      # the generator makes BOMs with something to compare


# ===========================================================================
# The mapping: what the JSON path reads, the XML path reads the same way
# ===========================================================================

class XmlMappingTest(unittest.TestCase):

    def findings(self, raw):
        result = report(raw)
        self.assertIs(result.format_valid, True, result.diagnostics)
        return result.findings

    def test_the_first_rating_gives_the_severity(self):
        raw = bom(LODASH, vulnerability('CVE-2021-23337', ratings=[rating('low'), rating('critical')],
                                        affects=['pkg:npm/lodash@4.17.20']))
        self.assertEqual([f.severity for f in self.findings(raw)], ['Low'])

    def test_a_first_rating_without_a_severity_or_no_rating_at_all_is_info_and_not_counted(self):
        for label, ratings in (('score only', [rating(None), rating('critical')]), ('no rating', []),
                               ('no ratings element', None), ('blank severity', [rating('  ')])):
            with self.subTest(case=label), collect_unrecognised() as unrecognised:
                raw = bom(LODASH, vulnerability('CVE-2021-23337', ratings=ratings, affects=['pkg:npm/lodash@4.17.20']))
                self.assertEqual([f.severity for f in self.findings(raw)], ['Info'])
                self.assertEqual(unrecognised.total, 0)

    def test_the_severity_words_are_the_json_tables(self):
        for word, expected in (('critical', 'Critical'), ('HIGH', 'High'), (' Medium ', 'Medium'), ('low', 'Low'),
                               ('info', 'Info'), ('none', 'Info'), ('unknown', 'Info')):
            with self.subTest(word=word), collect_unrecognised() as unrecognised:
                raw = bom(LODASH, vulnerability('CVE-2021-23337', ratings=[rating(word)], affects=[]))
                self.assertEqual([f.severity for f in self.findings(raw)], [expected])
                self.assertEqual(unrecognised.total, 0)

    def test_a_word_no_table_knows_is_info_and_counted_as_for_json(self):
        with collect_unrecognised() as unrecognised:
            raw = bom(LODASH, vulnerability('CVE-2021-23337', ratings=[rating('moderate')], affects=[]))
            self.assertEqual([f.severity for f in self.findings(raw)], ['Info'])
        self.assertEqual(dict(unrecognised.words), {'moderate': 1})

    def test_each_affected_component_is_a_finding_of_its_own(self):
        raw = bom(component('a', '1', ref='ref-a') + component('b', '2', ref='ref-b') + component('c', '3', ref='ref-c'),
                  vulnerability('CVE-2024-0001', ratings=[rating('high')], affects=['ref-a', 'ref-c', 'ref-b']))
        found = self.findings(raw)
        self.assertEqual([f.unique_id_from_tool for f in found],
                         ['CVE-2024-0001|a@1', 'CVE-2024-0001|c@3', 'CVE-2024-0001|b@2'])
        self.assertEqual([f.title for f in found],
                         ['CVE-2024-0001 in a', 'CVE-2024-0001 in c', 'CVE-2024-0001 in b'])

    def test_a_vulnerability_that_names_no_component_is_one_finding_with_no_component(self):
        for label, affects in (('no affects element', None), ('empty affects', []), ('unknown ref', ['nowhere']),
                               ('ref to another BOM', ['urn:cdx:3e671687-395b-41f5-a30f-a58921a69b79/1#x'])):
            with self.subTest(case=label):
                raw = bom(LODASH, vulnerability('CVE-2024-0002', ratings=[rating('high')], affects=affects))
                finding, = self.findings(raw)
                self.assertEqual((finding.unique_id_from_tool, finding.title, finding.component_name,
                                  finding.component_version), ('CVE-2024-0002', 'CVE-2024-0002', '', ''))

    def test_a_target_without_a_ref_is_a_finding_with_no_component(self):
        raw = bom(LODASH, '<vulnerability><id>CVE-2024-0003</id><affects><target/></affects></vulnerability>')
        finding, = self.findings(raw)
        self.assertEqual((finding.unique_id_from_tool, finding.component_name), ('CVE-2024-0003', ''))

    def test_a_vulnerability_with_no_id_is_named_after_its_component(self):
        raw = bom(LODASH, vulnerability(None, affects=['pkg:npm/lodash@4.17.20']))
        finding, = self.findings(raw)
        self.assertEqual((finding.title, finding.unique_id_from_tool), ('Vulnerability in lodash', '|lodash@4.17.20'))

    def test_the_cve_is_the_id_or_else_the_first_cve_reference(self):
        cases = (
            ('CVE-2021-44228', ['CVE-2000-0001'], 'CVE-2021-44228'),
            ('GHSA-7rjr-3q55-vv33', ['GHSA-aaaa-bbbb-cccc', 'CVE-2021-44228', 'CVE-2021-45046'], 'CVE-2021-44228'),
            ('6ec66dee-2e02-4d0f-8a53-c7d2fba1b9a4', ['CVE-2021-44228'], 'CVE-2021-44228'),
            ('GHSA-7rjr-3q55-vv33', ['GHSA-aaaa-bbbb-cccc'], ''),
            ('GHSA-7rjr-3q55-vv33', [], ''),
            ('cve-2021-44228', [], ''),
        )
        for vid, references, expected in cases:
            with self.subTest(id=vid, references=references):
                raw = bom(LODASH, vulnerability(vid, references=references, affects=[]))
                self.assertEqual([f.cve for f in self.findings(raw)], [expected])

    def test_description_falls_back_to_detail_and_then_to_the_id_and_recommendation_is_the_mitigation(self):
        for kwargs, description in (({'description': 'from description', 'detail': 'from detail'}, 'from description'),
                                    ({'description': '', 'detail': 'from detail'}, 'from detail'),
                                    ({'detail': 'from detail'}, 'from detail'),
                                    ({}, 'Vulnerability CVE-2024-0004')):
            with self.subTest(kwargs=kwargs):
                raw = bom(LODASH, vulnerability('CVE-2024-0004', affects=[], recommendation='Upgrade.', **kwargs))
                finding, = self.findings(raw)
                self.assertEqual((finding.description, finding.mitigation), (description, 'Upgrade.'))

    def test_a_component_is_found_by_bom_ref_and_else_by_name(self):
        raw = bom(component('named', '7') + component('reffed', '8', ref='the-ref'),
                  vulnerability('CVE-2024-0005', affects=['named', 'the-ref', 'reffed']))
        self.assertEqual([(f.component_name, f.component_version) for f in self.findings(raw)],
                         [('named', '7'), ('reffed', '8'), ('', '')])

    def test_the_group_is_the_maven_namespace_and_the_purl_type_is_the_ecosystem(self):
        maven = component('log4j-core', '2.17.0', ref='m', group='org.apache.logging.log4j',
                          purl='pkg:maven/org.apache.logging.log4j/log4j-core@2.17.0')
        no_purl = component('thing', '1', ref='n', group='org.example')
        npm = component('lodash', '4.17.20', ref='p', purl='pkg:npm/lodash@4.17.20')
        pypi = component('requests', '2.0', ref='y', purl='pkg:pypi/requests@2.0')
        unknown = component('x', '1', ref='u', purl='pkg:deb/debian/x@1')
        raw = bom(maven + no_purl + npm + pypi + unknown,
                  vulnerability('CVE-2024-0006', affects=['m', 'n', 'p', 'y', 'u']))
        self.assertEqual([(f.component_name, f.ecosystem, f.purl_namespace) for f in self.findings(raw)],
                         [('log4j-core', 'maven', 'org.apache.logging.log4j'), ('thing', '', 'org.example'),
                          ('lodash', 'npm', ''), ('requests', 'pypi', ''), ('x', '', 'debian')])

    def test_the_text_of_an_element_is_its_trimmed_content(self):
        """An XML file indented by a tool or by hand must not change an identity."""
        raw = (f'<bom xmlns="{NS}"><components><component type="library" bom-ref=" r ">'
               f'<name>\n      lodash\n    </name><version> 4.17.20 </version></component></components>'
               f'<vulnerabilities><vulnerability><id>\n  CVE-2021-23337\n</id><ratings><rating><severity>\n high\n'
               f'</severity></rating></ratings><affects><target><ref>\n r \n</ref></target></affects>'
               f'</vulnerability></vulnerabilities></bom>').encode()
        finding, = self.findings(raw)
        self.assertEqual((finding.unique_id_from_tool, finding.severity, finding.cve),
                         ('CVE-2021-23337|lodash@4.17.20', 'High', 'CVE-2021-23337'))

    def test_a_cdata_section_and_entities_are_text(self):
        raw = bom(LODASH, '<vulnerability><id>CVE-2021-23337</id><description><![CDATA[a <b> & c]]></description>'
                          '<recommendation>x &amp; y &lt;z&gt;</recommendation></vulnerability>')
        finding, = self.findings(raw)
        self.assertEqual((finding.description, finding.mitigation), ('a <b> & c', 'x & y <z>'))

    def test_a_prefix_makes_no_difference(self):
        plain = bom(LODASH, vulnerability('CVE-2021-23337', ratings=[rating('high')], affects=['pkg:npm/lodash@4.17.20']))
        for prefix in ('cdx', 'bom'):
            with self.subTest(prefix=prefix):
                self.assertIn(f'<{prefix}:bom'.encode(), prefixed(plain, prefix))
                self.assertEqual([identity(f) for f in self.findings(prefixed(plain, prefix))],
                                 [identity(f) for f in self.findings(plain)])

    def test_the_version_of_the_specification_is_not_read(self):
        """As the JSON path does not read `specVersion`: 1.4 to 1.7 are the same elements."""
        raw_for = lambda ns: bom(LODASH, vulnerability('CVE-2021-23337', ratings=[rating('high')],
                                                      affects=['pkg:npm/lodash@4.17.20']), ns=ns)
        expected = [identity(f) for f in self.findings(raw_for(NS))]
        for version in ('1.4', '1.6', '1.7'):
            with self.subTest(version=version):
                self.assertEqual([identity(f) for f in self.findings(raw_for(f'http://cyclonedx.org/schema/bom/{version}'))],
                                 expected)

    def test_nested_components_and_the_metadata_component_are_not_read_as_in_json(self):
        """JSON reads only the top-level `components`; so does XML (plan: both together, later)."""
        nested = component('outer', '1', ref='outer', inside=f'<components>{component("inner", "2", ref="inner")}</components>')
        metadata = f'<metadata>{component("meta", "3", ref="meta")}</metadata>'
        raw = bom(nested, vulnerability('CVE-2024-0007', affects=['outer', 'inner', 'meta']), before=metadata)
        self.assertEqual([(f.component_name, f.component_version) for f in self.findings(raw)],
                         [('outer', '1'), ('', ''), ('', '')])

    def test_the_components_a_vulnerability_carries_as_its_tools_are_not_components_of_the_bom(self):
        """`vulnerability/tools/components/component` (1.5 and later) is the tool that found it."""
        tools = f'<tools><components>{component("analyzer", "9", ref="tool")}</components></tools>'
        raw = bom(LODASH, vulnerability('CVE-2024-0008', affects=['tool', 'pkg:npm/lodash@4.17.20'], inside=tools))
        self.assertEqual([f.component_name for f in self.findings(raw)], ['', 'lodash'])

    def test_components_after_the_vulnerabilities_give_the_same_findings(self):
        """The schema puts `components` first; a BOM that does not still resolves every reference."""
        vulns = ''.join(vulnerability(f'CVE-2024-{n:04d}', ratings=[rating('high')], affects=['ref-a', 'ref-b'])
                        for n in range(1, 4))
        comps = component('a', '1', ref='ref-a') + component('b', '2', ref='ref-b')
        in_order = bom(comps, vulns)
        swapped = (f'<bom xmlns="{NS}"><vulnerabilities>{vulns}</vulnerabilities>'
                   f'<components>{comps}</components></bom>').encode()
        expected = [identity(f) for f in self.findings(in_order)]
        self.assertEqual(len(expected), 6)
        self.assertEqual([identity(f) for f in self.findings(swapped)], expected)
        self.assertEqual(report(swapped).coverage, report(in_order).coverage)

    def test_vulnerabilities_with_no_components_element_at_all_are_read(self):
        raw = bom(None, vulnerability('CVE-2024-0009', ratings=[rating('low')], affects=['x']))
        finding, = self.findings(raw)
        self.assertEqual((finding.unique_id_from_tool, finding.severity, finding.component_name),
                         ('CVE-2024-0009', 'Low', ''))

    def test_elements_of_another_namespace_are_ignored_not_read_as_ours(self):
        """CycloneDX allows elements of any other namespace beside its own. An `id`, a rating or a `ref` of another
        namespace is not the vulnerability's, and one that comes first must not win over the real one."""
        x = 'xmlns:x="http://example.invalid/ext"'
        vuln = (f'<vulnerability><x:id {x}>NOT-THIS</x:id><id>CVE-2021-23337</id>'
                f'<x:ratings {x}><x:rating><x:severity>low</x:severity></x:rating></x:ratings>'
                f'<ratings><rating><severity>high</severity></rating></ratings>'
                f'<affects><target><x:ref {x}>nowhere</x:ref><ref>pkg:npm/lodash@4.17.20</ref></target></affects>'
                f'<x:affects {x}><x:target><x:ref>elsewhere</x:ref></x:target></x:affects></vulnerability>')
        component_with_extension = component('lodash', '4.17.20', ref='pkg:npm/lodash@4.17.20',
                                             inside=f'<x:name {x}>NOT-LODASH</x:name>')
        raw = bom(component_with_extension, vuln, after=f'<x:extra {x}><x:vulnerability/></x:extra>')
        result = report(raw)
        self.assertEqual((result.format_valid, result.scan_complete), (True, True), result.diagnostics)
        finding, = result.findings
        self.assertEqual((finding.unique_id_from_tool, finding.severity, finding.component_name),
                         ('CVE-2021-23337|lodash@4.17.20', 'High', 'lodash'))

    def test_an_unread_part_of_the_report_changes_nothing(self):
        """Metadata, services, dependencies, compositions and properties are skipped, whatever they hold."""
        before = ('<metadata><timestamp>2022-07-22T09:45:22+01:00</timestamp><tools><tool><name>grype</name></tool></tools>'
                  '</metadata>')
        after = ('<services><service><name>s</name></service></services>'
                 '<dependencies><dependency ref="a"><dependency ref="b"/></dependency></dependencies>'
                 '<compositions><composition><aggregate>complete</aggregate></composition></compositions>'
                 '<properties><property name="k">v</property></properties>')
        plain = bom(LODASH, vulnerability('CVE-2021-23337', ratings=[rating('high')], affects=['pkg:npm/lodash@4.17.20']))
        rich = bom(LODASH, vulnerability('CVE-2021-23337', ratings=[rating('high')], affects=['pkg:npm/lodash@4.17.20']),
                   before=before, after=after)
        self.assertEqual([identity(f) for f in self.findings(rich)], [identity(f) for f in self.findings(plain)])
        self.assertEqual(report(rich).scan_complete, True)


# ===========================================================================
# What a value that cannot be read does: noted, read as absent, the report no longer closes (PARSE-09 part 1)
# ===========================================================================

class XmlUnreadableValuesTest(unittest.TestCase):

    def check(self, raw, expected_uid):
        result = report(raw)
        self.assertIs(result.format_valid, True, result.diagnostics)
        self.assertEqual([f.unique_id_from_tool for f in result.findings], [expected_uid])
        self.assertIsNone(result.scan_complete, result.diagnostics)
        self.assertTrue(any('could not be read' in d for d in result.diagnostics), result.diagnostics)
        return result

    def test_a_text_element_that_holds_elements_is_noted_and_read_as_absent(self):
        """The XML of JSON's `"id": {}`: the value is of a kind the format never writes there."""
        raw = bom(LODASH, '<vulnerability><id><x/></id><affects><target><ref>pkg:npm/lodash@4.17.20</ref></target>'
                          '</affects></vulnerability>')
        result = self.check(raw, '|lodash@4.17.20')
        self.assertIn('vulnerabilities[0].id', ' '.join(result.diagnostics))

    def test_two_elements_where_the_format_has_one_are_noted_and_the_first_is_read(self):
        raw = bom(LODASH, '<vulnerability><id>CVE-2024-0001</id><id>CVE-2024-0002</id>'
                          '<affects><target><ref>pkg:npm/lodash@4.17.20</ref></target></affects></vulnerability>')
        result = self.check(raw, 'CVE-2024-0001|lodash@4.17.20')
        self.assertIn('vulnerabilities[0]', ' '.join(result.diagnostics))

    def test_an_element_in_affects_that_is_not_a_target_is_noted(self):
        raw = bom(LODASH, '<vulnerability><id>CVE-2024-0003</id><affects><target><ref>pkg:npm/lodash@4.17.20</ref>'
                          '</target><component/></affects></vulnerability>')
        self.check(raw, 'CVE-2024-0003|lodash@4.17.20')

    def test_a_component_element_that_holds_elements_in_its_name_is_noted(self):
        raw = bom('<component type="library" bom-ref="r"><name><b>x</b></name><version>1</version></component>',
                  vulnerability('CVE-2024-0004', affects=['r']))
        result = report(raw)
        self.assertIs(result.format_valid, True, result.diagnostics)
        self.assertIsNone(result.scan_complete)
        self.assertIn('components[0].name', ' '.join(result.diagnostics))


# ===========================================================================
# The authority to close
# ===========================================================================

class XmlCompletenessTest(unittest.TestCase):

    def verdict(self, raw):
        result = report(raw)
        return result.format_valid, result.scan_complete, len(result.findings), result

    def test_an_empty_vulnerabilities_element_is_a_complete_scan_with_no_findings(self):
        for label, raw in (('self-closing', bom(LODASH, None, after='<vulnerabilities/>')),
                           ('empty pair', bom(LODASH, '')),
                           ('whitespace', bom(LODASH, '\n  \n')),
                           ('no components either', bom(None, ''))):
            with self.subTest(case=label):
                fv, complete, count, result = self.verdict(raw)
                self.assertEqual((fv, complete, count), (True, True, 0), result.diagnostics)
                self.assertTrue(result.may_close_old)
                self.assertEqual(result.diagnostics, [])

    def test_a_bom_without_the_element_is_not_evidence_a_scan_ran(self):
        for label, raw in (('components only', bom(LODASH)), ('no components', bom(None)),
                           ('empty components', bom(''))):
            with self.subTest(case=label):
                fv, complete, count, result = self.verdict(raw)
                self.assertEqual((fv, complete, count), (True, None, 0))
                self.assertFalse(result.may_close_old)
                self.assertIn('SBOM is not evidence', ' '.join(result.diagnostics))

    def test_a_report_with_findings_is_complete(self):
        raw = bom(LODASH, vulnerability('CVE-2021-23337', ratings=[rating('high')], affects=['pkg:npm/lodash@4.17.20']))
        self.assertEqual(self.verdict(raw)[:3], (True, True, 1))

    def test_the_coverage_counts_what_the_report_lists(self):
        raw = bom(component('a') + component('b'), vulnerability('CVE-2024-0001', affects=['a']) +
                  vulnerability('CVE-2024-0002', affects=['b']) + vulnerability('CVE-2024-0003', affects=[]))
        self.assertEqual(report(raw).coverage, {'components': 2, 'vulnerabilities': 3})

    def test_describe_report_and_parse_report_agree_on_every_sample(self):
        parser = CycloneDXParser()
        samples = [fx.read_fixture(KEY, name) for name in ('real-defectdojo-log4j.xml', 'empty-xml.xml',
                                                            'real-cyclonedx-spec-valid-vulnerability-1.6.xml')]
        samples += [bom(LODASH), bom(LODASH, '')]
        for raw in samples:
            fv, complete, _diagnostics, coverage = parser.describe_report(io.BytesIO(raw), 'bom.xml')
            result = parser.parse_report(io.BytesIO(raw), 'bom.xml')
            self.assertEqual((fv, complete, coverage), (result.format_valid, result.scan_complete, result.coverage))


# ===========================================================================
# What is refused
# ===========================================================================

class XmlRefusedTest(unittest.TestCase):

    def assertRefused(self, raw, *fragments, filename='bom.xml'):
        """`describe_report` says format-invalid, `parse` raises our ParseError, `parse_report` returns nothing."""
        parser = CycloneDXParser()
        fv, complete, diagnostics, _coverage = parser.describe_report(io.BytesIO(raw), filename)
        self.assertIs(fv, False, diagnostics)
        self.assertIsNot(complete, True)
        text = ' '.join(diagnostics)
        for fragment in fragments:
            self.assertIn(fragment, text)
        with self.assertRaises(ParseError) as caught:
            parser.parse(io.BytesIO(raw), filename)
        self.assertNotIsInstance(caught.exception, SyntaxError)   # the stdlib ParseError is a 500 for the import
        self.assertIn(filename, str(caught.exception))
        result = parser.parse_report(io.BytesIO(raw), filename)
        self.assertEqual((result.format_valid, result.findings, result.may_close_old), (False, [], False))
        return text

    # -- the 1.2 / 1.3 extension (K2) ------------------------------------------------------------------------

    def test_the_vulnerability_extension_sample_is_refused_with_the_reason(self):
        raw = _read(UNSUPPORTED, 'real-defectdojo-grype-extension-excerpt.xml')
        self.assertIn(b'xmlns:v="' + EXT_NS.encode() + b'"', raw)
        self.assertEqual(raw.count(b'<v:vulnerability '), 5)
        self.assertRefused(raw, EXTENSION_MESSAGE)

    def test_a_small_extension_report_is_refused_whatever_the_version_and_the_prefix(self):
        for version in ('1.2', '1.3'):
            for prefix in ('v', 'vuln'):
                with self.subTest(version=version, prefix=prefix):
                    raw = (f'<bom xmlns="http://cyclonedx.org/schema/bom/{version}" xmlns:{prefix}="{EXT_NS}">'
                           f'<components><component type="library"><name>a</name><version>1</version>'
                           f'<{prefix}:vulnerabilities><{prefix}:vulnerability ref="x"><{prefix}:id>CVE-2020-0001</{prefix}:id>'
                           f'</{prefix}:vulnerability></{prefix}:vulnerabilities></component></components></bom>').encode()
                    self.assertRefused(raw, EXTENSION_MESSAGE)

    def test_the_extension_is_refused_even_next_to_the_core_vulnerabilities_element(self):
        """Reading one half of a report that has both would close what the other half still reports."""
        ext = (f'<component type="library" xmlns:v="{EXT_NS}"><name>a</name><version>1</version>'
               f'<v:vulnerabilities><v:vulnerability ref="x"><v:id>CVE-2020-0001</v:id></v:vulnerability>'
               f'</v:vulnerabilities></component>')
        self.assertRefused(bom(ext, vulnerability('CVE-2021-23337', affects=[])), EXTENSION_MESSAGE)

    def test_a_bom_that_only_declares_the_extension_namespace_is_read(self):
        raw = (f'<bom xmlns="http://cyclonedx.org/schema/bom/1.3" xmlns:v="{EXT_NS}"><components>'
               f'<component type="library"><name>a</name><version>1</version></component></components></bom>').encode()
        result = report(raw)
        self.assertEqual((result.format_valid, result.scan_complete, result.findings), (True, None, []))

    # -- a root that is not a CycloneDX BOM -------------------------------------------------------------------

    def test_a_root_that_is_not_bom_is_refused(self):
        for raw in (b'<project xmlns="http://cyclonedx.org/schema/bom/1.5"/>', b'<unrelated/>',
                    b'<?xml version="1.0"?><issues burpVersion="2024"><issue/></issues>',
                    b'<html><body>502 Bad Gateway</body></html>'):
            with self.subTest(raw=raw[:40]):
                self.assertRefused(raw, 'expected <bom>')

    def test_a_bom_without_a_namespace_is_not_cyclonedx(self):
        """A `<bom>` with no namespace names no spec version: this design choice is pinned."""
        raw = (b'<bom version="1"><components><component type="library"><name>a</name><version>1</version></component>'
               b'</components><vulnerabilities><vulnerability><id>CVE-2021-1</id></vulnerability></vulnerabilities></bom>')
        self.assertRefused(raw, 'namespace')

    def test_a_bom_in_another_namespace_is_not_cyclonedx(self):
        for ns in ('http://example.invalid/bom', 'http://cyclonedx.org/schema/bom', 'http://cyclonedx.org/schema/bom/latest',
                   'https://cyclonedx.org/schema/bom/1.5', 'http://cyclonedx.org/schema/ext/vulnerability/1.0'):
            with self.subTest(namespace=ns):
                self.assertRefused(bom(LODASH, '', ns=ns), 'namespace')

    def test_a_namespace_with_a_trailing_newline_is_not_a_cyclonedx_namespace(self):
        self.assertRefused(f'<bom xmlns="{NS}&#10;"><vulnerabilities/></bom>'.encode(), 'namespace')

    def test_other_tools_xml_reports_are_refused(self):
        for key, name in (('Dependency Check Scan', 'real-defectdojo-version-6-5-3.xml'),
                          ('Burp Scan', 'real-defectdojo-seven-findings.xml'),
                          ('ZAP Scan', 'real-defectdojo-dvwa-baseline-dojo.xml'),
                          ('OpenVAS Parser', 'real-defectdojo-many-vuln.xml')):
            with self.subTest(report=f'{key}/{name}'):
                self.assertRefused(fx.read_fixture(key, name), 'expected <bom>', filename=name)

    # -- malformed XML and entity attacks (xml_stream) ------------------------------------------------------

    def test_malformed_xml_is_refused_not_read_as_far_as_it_goes(self):
        good = bom(LODASH, vulnerability('CVE-2021-23337', affects=['pkg:npm/lodash@4.17.20']))
        for label, raw in (('truncated', good[:len(good) // 2]), ('no closing root', good.replace(b'</bom>', b'')),
                           ('mismatched tag', good.replace(b'</vulnerability>', b'</vulnerabilities>', 1)),
                           ('NUL byte', good.replace(b'lodash', b'lod\x00ash', 1)),
                           ('not UTF-8', good.replace(b'lodash', b'lod\xffash', 1)),
                           ('trailing garbage', good + b'<extra/>')):
            with self.subTest(case=label):
                self.assertRefused(raw, 'not well-formed')

    def test_xxe_is_refused_and_no_file_is_read(self):
        raw = (f'<?xml version="1.0"?><!DOCTYPE bom [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
               f'<bom xmlns="{NS}"><components><component type="library"><name>&xxe;</name><version>1</version>'
               f'</component></components><vulnerabilities/></bom>').encode()
        text = self.assertRefused(raw, 'refused')
        self.assertNotIn('root:', text)

    def test_an_external_parameter_entity_is_refused(self):
        raw = (f'<?xml version="1.0"?><!DOCTYPE bom [<!ENTITY % p SYSTEM "http://example.invalid/x.dtd"> %p;]>'
               f'<bom xmlns="{NS}"><vulnerabilities/></bom>').encode()
        self.assertRefused(raw, 'refused')

    def test_billion_laughs_is_refused_before_anything_is_expanded(self):
        lol = '<!ENTITY lol "lol">' + ''.join(
            f'<!ENTITY lol{i} "{(f"&lol{i - 1};" if i > 1 else "&lol;") * 10}">' for i in range(1, 10))
        raw = (f'<?xml version="1.0"?><!DOCTYPE bom [{lol}]><bom xmlns="{NS}"><components><component type="library">'
               f'<name>&lol9;</name></component></components><vulnerabilities/></bom>').encode()
        started = time.perf_counter()
        self.assertRefused(raw, 'refused')
        self.assertLess(time.perf_counter() - started, 2.0)

    def test_an_encoding_python_cannot_use_is_refused_not_a_crash(self):
        """expat raised a LookupError or a ValueError for these, which the import answers with a 500; the PARSE-09
        fuzzer found it when it mutated the declaration of a CycloneDX fixture."""
        for name in ('NaN', 'text', 'hex', 'shift_jis', 'utf-32'):
            with self.subTest(encoding=name):
                raw = (f'<?xml version="1.0" encoding="{name}"?><bom xmlns="{NS}"><vulnerabilities/></bom>').encode()
                self.assertRefused(raw, 'not well-formed')

    def test_a_plain_dtd_without_entities_is_not_what_is_refused(self):
        """xml_stream lets a DTD of ELEMENT/ATTLIST declarations through (Burp's export carries one)."""
        raw = (f'<?xml version="1.0"?><!DOCTYPE bom [<!ELEMENT bom ANY>]><bom xmlns="{NS}"><vulnerabilities/></bom>'
               ).encode()
        self.assertEqual(report(raw).scan_complete, True)

    # -- two of what the schema allows once, and what is not a vulnerability ------------------------------

    def test_two_vulnerabilities_elements_are_refused_as_ambiguous(self):
        raw = bom(LODASH, vulnerability('CVE-2021-23337', affects=[]), after='<vulnerabilities/>')
        self.assertRefused(raw, 'more than one <vulnerabilities>')

    def test_two_components_elements_are_refused_as_ambiguous(self):
        raw = bom(LODASH, '', before=f'<components>{component("a")}</components>')
        self.assertRefused(raw, 'more than one <components>')

    def test_an_element_of_the_schema_inside_vulnerabilities_that_is_not_a_vulnerability_is_refused(self):
        """As JSON refuses `"vulnerabilities": [1, "x"]` (PARSE-09 part 0): it cannot be read, and it might
        have been a vulnerability."""
        self.assertRefused(bom(LODASH, vulnerability('CVE-2021-23337', affects=[]) + '<component/>'),
                           '<component> in <vulnerabilities> is not a <vulnerability>')


# ===========================================================================
# Sniffing the format, and what JSON does not lose
# ===========================================================================

class FormatSniffTest(unittest.TestCase):

    def test_leading_whitespace_a_byte_order_mark_and_a_comment_before_the_root_are_xml(self):
        good = bom(LODASH, vulnerability('CVE-2021-23337', ratings=[rating('high')], affects=['pkg:npm/lodash@4.17.20']))
        expected = [identity(f) for f in report(good).findings]
        self.assertEqual(len(expected), 1)
        bare = good.split(b'?>', 1)[1]      # the XML declaration must be the first thing in a file; these have none
        for label, raw in (('leading newline and spaces', b'\n  \t' + bare),
                           ('UTF-8 byte order mark before the declaration', b'\xef\xbb\xbf' + good),
                           ('mark, then whitespace', b'\xef\xbb\xbf\r\n' + bare),
                           ('no XML declaration', bare),
                           ('comment before the root', good.replace(b'<bom ', b'<!-- a scan --><bom ', 1)),
                           ('CRLF line ends', good.replace(b'><', b'>\r\n<')),
                           ('whitespace longer than a read', b' ' * 100_000 + bare)):
            with self.subTest(case=label):
                result = report(raw)
                self.assertEqual((result.format_valid, result.scan_complete), (True, True), result.diagnostics)
                self.assertEqual([identity(f) for f in result.findings], expected)

    def test_a_text_stream_is_read_as_xml_too(self):
        good = bom(LODASH, vulnerability('CVE-2021-23337', affects=[])).decode()
        result = CycloneDXParser().parse_report(io.StringIO(good), 'bom.xml')
        self.assertEqual((result.format_valid, len(result.findings)), (True, 1))

    def test_json_is_still_json_and_a_report_that_is_neither_is_still_refused(self):
        parser = CycloneDXParser()
        for raw in (b'', b'  \n\t ', b'{"unrelated": true}', b'[1, 2, 3]', b'this is not a scan report\n',
                    bytes(range(256))):
            with self.subTest(raw=raw[:30]):
                fv, _complete, diagnostics, _coverage = parser.describe_report(io.BytesIO(raw), 'r.json')
                self.assertIs(fv, False, diagnostics)
                with self.assertRaises(ParseError):
                    parser.parse(io.BytesIO(raw), 'r.json')
        # A leading UTF-8 byte order mark is ignored (PARSE-09 part 2): the same JSON with one reads as JSON.
        fv, complete, diagnostics, _coverage = parser.describe_report(
            io.BytesIO(b'\xef\xbb\xbf{"bomFormat": "CycloneDX", "vulnerabilities": []}'), 'r.json')
        self.assertIs(fv, True, diagnostics)
        self.assertIs(complete, True, diagnostics)

    def test_a_stream_that_cannot_say_where_it_stands_is_read_as_json_as_before(self):
        """The sniff peeks and rewinds; a stream without `tell` cannot be rewound, so it is not peeked at."""
        class ReadOnly:
            def __init__(self, raw):
                self._file = io.BytesIO(raw)

            def read(self, *args):
                return self._file.read(*args)

        parser = CycloneDXParser()
        fv, _complete, diagnostics, _coverage = parser.describe_report(ReadOnly(bom(LODASH, '')), 'bom.xml')
        self.assertIs(fv, False)
        self.assertIn('not valid JSON', ' '.join(diagnostics))

    def test_the_registry_key_reads_both_formats(self):
        parser = _predefined_parsers()[KEY]
        self.assertIsInstance(parser, CycloneDXParser)
        self.assertEqual(len(parser.parse_report(io.BytesIO(fx.read_fixture(KEY, 'real-defectdojo-log4j.xml')),
                                                 'x.xml').findings), 8)
        self.assertEqual(len(parser.parse_report(io.BytesIO(fx.read_fixture(KEY, 'real-defectdojo-log4j.json')),
                                                 'x.json').findings), 8)


# ===========================================================================
# The stream: a large report is read within a bound
# ===========================================================================

def synthetic_bom(vulnerabilities, bulk=30, components_last=False):
    """A BOM of `vulnerabilities` vulnerabilities over half as many components. `bulk` advisories per vulnerability
    are in the file and never read: they are what a whole-document read would hold and a stream lets go."""
    count = max(1, vulnerabilities // 2)
    comps = ''.join(component(f'pkg-{n}', f'1.{n}', ref=f'ref-{n}', purl=f'pkg:npm/pkg-{n}@1.{n}') for n in range(count))
    advisories = '<advisories>' + ''.join(
        f'<advisory><title>Advisory {n}</title><url>https://example.invalid/advisories/{n}</url></advisory>'
        for n in range(bulk)) + '</advisories>'
    vulns = ''.join(vulnerability(f'CVE-2024-{n:05d}', ratings=[rating('high'), rating(None)],
                                  affects=[f'ref-{n % count}'], description=f'Vulnerability number {n}. ' * 4,
                                  recommendation='Upgrade.', references=[f'CVE-2024-{n:05d}'], inside=advisories)
                    for n in range(vulnerabilities))
    if components_last:
        return (f'<bom xmlns="{NS}"><vulnerabilities>{vulns}</vulnerabilities><components>{comps}</components></bom>'
                ).encode()
    return bom(comps, vulns)


class XmlStreamTest(unittest.TestCase):
    VULNERABILITIES = 5000

    def test_five_thousand_vulnerabilities_are_read_within_a_time_bound(self):
        raw = synthetic_bom(self.VULNERABILITIES)
        self.assertGreater(len(raw), 10 * 1024 * 1024)
        started = time.perf_counter()
        result = report(raw)
        elapsed = time.perf_counter() - started
        self.assertEqual((result.format_valid, result.scan_complete, len(result.findings)),
                         (True, True, self.VULNERABILITIES), result.diagnostics)
        self.assertEqual(result.coverage, {'components': self.VULNERABILITIES // 2,
                                           'vulnerabilities': self.VULNERABILITIES})
        self.assertEqual(len({f.unique_id_from_tool for f in result.findings}), self.VULNERABILITIES)
        self.assertEqual({f.severity for f in result.findings}, {'High'})
        self.assertLess(elapsed, 30.0, f'{elapsed:.1f} s for {len(raw)} bytes')

    def test_the_components_after_the_vulnerabilities_are_read_within_the_same_bound(self):
        raw = synthetic_bom(self.VULNERABILITIES, bulk=2, components_last=True)
        started = time.perf_counter()
        result = report(raw)
        elapsed = time.perf_counter() - started
        self.assertEqual((result.scan_complete, len(result.findings)), (True, self.VULNERABILITIES))
        self.assertTrue(all(f.component_name for f in result.findings))
        self.assertLess(elapsed, 30.0, f'{elapsed:.1f} s')

    def test_the_memory_does_not_grow_with_what_the_parser_does_not_read(self):
        """A whole-document read of this file holds every unread advisory; the stream lets each vulnerability go
        once it is read. Compared with the same file read whole, so the bound does not depend on the machine."""
        import defusedxml.ElementTree as DefusedET
        raw = synthetic_bom(self.VULNERABILITIES, bulk=12)

        def peak(work):
            tracemalloc.start()
            try:
                work()
                return tracemalloc.get_traced_memory()[1]
            finally:
                tracemalloc.stop()

        streamed = peak(lambda: report(raw))
        whole = peak(lambda: DefusedET.fromstring(raw))
        self.assertLess(streamed, whole / 2, f'streamed {streamed / 2 ** 20:.1f} MiB, whole {whole / 2 ** 20:.1f} MiB')
        self.assertLess(streamed, 64 * 2 ** 20, f'{streamed / 2 ** 20:.1f} MiB')


# ===========================================================================
# The import: a stream that changes format keeps every finding (PostgreSQL)
# ===========================================================================

class StreamSurvivesAFormatChangeTest(unittest.TestCase):
    """The plan's risk: "a stream that goes from JSON to XML keeps its identities". Through the real import: the same
    BOM in the other format is a reimport that adds nothing and closes nothing."""

    def setUp(self):
        from tests import pg_support
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(self.app)
        from models import db
        self.db = db

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _import(self, raw, filename, reimport=False, build='2'):
        """The first run (build 1), or a reimport with close_old_findings as a newer run: without build ids the
        order of the runs is unknown and close-old is skipped whatever the report says."""
        from services.import_service import ImportService
        service = ImportService(self.db.session)
        if reimport:
            call, kwargs = service.reimport_scan, {'close_old_findings': True, 'build_id': build}
        else:
            call, kwargs = service.import_scan, {'build_id': '1'}
        return call(product_name='MyApp', project_name='backend', environment_name='dev', scan_type=KEY,
                    file_obj=io.BytesIO(raw), filename=filename, **kwargs)

    def _active(self):
        from models import NativeFinding
        rows = self.db.session.query(NativeFinding).filter_by(active=True).all()
        return sorted((f.id, f.unique_id_from_tool) for f in rows)

    def _format_change(self, first, then):
        self._import(fx.read_fixture(KEY, first), first)
        before = self._active()
        self.assertEqual(len(before), 8)
        result = self._import(fx.read_fixture(KEY, then), then, reimport=True)
        self.assertEqual((result.status, result.findings_parsed, result.findings_new, result.findings_closed),
                         ('ok', 8, 0, 0))
        self.assertEqual(self._active(), before)
        from models import NativeFinding
        self.assertEqual(self.db.session.query(NativeFinding).count(), 8)

    def test_json_then_xml_adds_nothing_and_closes_nothing(self):
        self._format_change('real-defectdojo-log4j.json', 'real-defectdojo-log4j.xml')

    def test_xml_then_json_adds_nothing_and_closes_nothing(self):
        self._format_change('real-defectdojo-log4j.xml', 'real-defectdojo-log4j.json')

    def test_an_xml_report_that_is_refused_closes_nothing(self):
        self._import(fx.read_fixture(KEY, 'real-defectdojo-log4j.json'), 'bom.json')
        before = self._active()
        result = self._import(_read(UNSUPPORTED, 'real-defectdojo-grype-extension-excerpt.xml'), 'bom.xml', reimport=True)
        self.assertEqual((result.status, result.findings_closed, result.findings_new), ('format_invalid', 0, 0))
        self.assertIn(EXTENSION_MESSAGE, result.diagnostics)
        self.assertEqual(self._active(), before)

    def test_an_xml_bom_with_an_empty_vulnerabilities_element_closes_the_stream_and_one_without_does_not(self):
        self._import(fx.read_fixture(KEY, 'real-defectdojo-log4j.xml'), 'bom.xml')
        inventory = self._import(bom(LODASH), 'bom.xml', reimport=True)
        self.assertEqual((inventory.status, inventory.findings_closed), ('unknown', 0))
        self.assertEqual(len(self._active()), 8)
        clean = self._import(fx.read_fixture(KEY, 'empty-xml.xml'), 'empty-xml.xml', reimport=True, build='3')
        self.assertEqual((clean.status, clean.findings_closed), ('ok', 8))
        self.assertEqual(self._active(), [])


if __name__ == '__main__':
    unittest.main()
