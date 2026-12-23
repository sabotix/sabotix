"""RPT-07 part 1: the Fortify parser keeps the PCI DSS v4.0.1 requirements a rule names, one tag each.

`altcategoryPCI4.0.1` ("Requirement 3.3.2,Requirement 3.3.3,Requirement 6.2.4") used to give the presence tag
`PCI-4.0.1` only. It now also gives `PCI-4.0.1:<requirement>`; the presence tag stays (Appendix A's count of it does not
move). Tags are not a dedup input: the finding's uid, `sast_identity` and `hash_code` are the same with or without the
group (the identity lock, `test_parser_identity_lock.py`, is the full check).
"""
import io
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from services.parsers.fortify import PCI_REQUIREMENT_TAG_LIMIT, FortifyParser, _pci_requirements  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

_RULE = '<Rule id="{cid}"><MetaInfo>{groups}</MetaInfo></Rule>'
_VULN = ('<Vulnerability><ClassInfo><ClassID>{cid}</ClassID><Type>SQL Injection</Type></ClassInfo>'
         '<InstanceInfo><InstanceID>{iid}</InstanceID><InstanceSeverity>3.0</InstanceSeverity></InstanceInfo>'
         '<AnalysisInfo><Unified><Trace><Primary><Entry><Node><SourceLocation path="src/a.java" line="{line}"/>'
         '</Node></Entry></Primary></Trace></Unified></AnalysisInfo></Vulnerability>')


def fvdl(pci_values):
    """A report with one finding per entry of `pci_values` (a rule with that `altcategoryPCI4.0.1`, or None for a rule
    without the group)."""
    rules, vulns = [], []
    for n, value in enumerate(pci_values):
        groups = '<Group name="altcategoryCWE">CWE ID 89</Group>'
        if value is not None:
            groups += f'<Group name="altcategoryPCI4.0.1">{value}</Group>'
        rules.append(_RULE.format(cid=f'class{n}', groups=groups))
        vulns.append(_VULN.format(cid=f'class{n}', iid=f'iid{n}', line=10 + n))
    return ('<?xml version="1.0"?><FVDL><EngineData><RuleInfo>' + ''.join(rules) + '</RuleInfo></EngineData>'
            '<Vulnerabilities>' + ''.join(vulns) + '</Vulnerabilities></FVDL>').encode()


def parse(data, name='a.fvdl'):
    return FortifyParser().parse(io.BytesIO(data), name)


def pci_tags(finding):
    return [t for t in finding.tags if t.startswith('PCI-')]


class RequirementListTestCase(unittest.TestCase):

    def test_the_forms_the_rules_write(self):
        self.assertEqual(_pci_requirements('Requirement 6.2.4'), ['6.2.4'])
        self.assertEqual(_pci_requirements('Requirement 3.3.2, 3.3.3, 3.5.1, 6.2.4'), ['3.3.2', '3.3.3', '3.5.1', '6.2.4'])
        self.assertEqual(_pci_requirements('Requirement 6.2.4,Requirement 4.2.1'), ['6.2.4', '4.2.1'])
        self.assertEqual(_pci_requirements('Requirement 2.2.6'), ['2.2.6'])

    def test_nothing_readable_gives_nothing(self):
        for text in ('None', '', None, 'Requirements apply', 'see the standard'):
            self.assertEqual(_pci_requirements(text), [])

    def test_repeats_are_dropped_and_the_list_is_bounded(self):
        self.assertEqual(_pci_requirements('Requirement 6.2.4, Requirement 6.2.4'), ['6.2.4'])
        many = ', '.join(f'Requirement {n}.1' for n in range(1, 20))
        self.assertEqual(len(_pci_requirements(many)), PCI_REQUIREMENT_TAG_LIMIT)


class ParserTestCase(unittest.TestCase):

    def test_each_requirement_is_a_tag_and_the_presence_tag_stays(self):
        findings = parse(fvdl(['Requirement 6.2.4', 'Requirement 3.3.2,Requirement 3.3.3,Requirement 3.5.1,Requirement 6.2.4']))
        self.assertEqual(pci_tags(findings[0]), ['PCI-4.0.1', 'PCI-4.0.1:6.2.4'])
        self.assertEqual(pci_tags(findings[1]), ['PCI-4.0.1', 'PCI-4.0.1:3.3.2', 'PCI-4.0.1:3.3.3',
                                                 'PCI-4.0.1:3.5.1', 'PCI-4.0.1:6.2.4'])

    def test_none_and_a_rule_without_the_group_give_no_requirement_tag(self):
        findings = parse(fvdl(['None', None]))
        self.assertEqual([pci_tags(f) for f in findings], [[], []])

    def test_other_pci_editions_and_ssf_are_not_read(self):
        data = fvdl(['Requirement 6.2.4']).replace(
            b'<Group name="altcategoryPCI4.0.1">', b'<Group name="altcategoryPCI4.0">'
            b'Requirement 6.5.1</Group><Group name="altcategoryPCISSF1.2">Control Objective 3.3</Group>'
            b'<Group name="altcategoryPCI4.0.1">')
        self.assertEqual([t for t in parse(data)[0].tags if t.startswith('PCI-')], ['PCI-4.0.1', 'PCI-4.0.1:6.2.4'])

    def test_the_identity_does_not_read_the_requirement_tags(self):
        from services.dedup_service import DedupService
        report = fvdl(['Requirement 3.3.2,Requirement 6.2.4'])
        with_pci, stripped = parse(report)[0], parse(report)[0]
        stripped.tags = [t for t in stripped.tags if not t.startswith('PCI-')]
        self.assertNotEqual(with_pci.tags, stripped.tags)
        self.assertEqual(with_pci.unique_id_from_tool, stripped.unique_id_from_tool)
        self.assertEqual(with_pci.sast_identity, stripped.sast_identity)
        dedup = DedupService(db_session=None)
        for scan_type in ('Fortify Scan', 'Fortify', 'Fortify (FPR)'):
            self.assertEqual(dedup.compute_hash(with_pci, scan_type), dedup.compute_hash(stripped, scan_type))


class RuleShapesTestCase(unittest.TestCase):
    """One rule of each shape the Fortify rules write for the group (the ones real exports carry), built by hand: a
    single requirement, four requirements, a different four, two in the other order, the last one alone and `None`. The
    public twin of the private real-report test in `test_rpt_07_fortify_pci_tags_real_reports.py`."""

    SHAPES = (
        ('Requirement 6.2.4', ('6.2.4',)),
        ('Requirement 3.3.2,Requirement 3.3.3,Requirement 3.5.1,Requirement 6.2.4', ('3.3.2', '3.3.3', '3.5.1', '6.2.4')),
        ('Requirement 3.2.1,Requirement 6.2.4,Requirement 6.5.3,Requirement 6.5.6', ('3.2.1', '6.2.4', '6.5.3', '6.5.6')),
        ('Requirement 6.2.4,Requirement 4.2.1', ('6.2.4', '4.2.1')),
        ('Requirement 2.2.6', ('2.2.6',)),
        ('None', ()),
    )

    def test_the_requirement_tags_follow_the_rules(self):
        findings = parse(fvdl([text for text, _want in self.SHAPES]))
        self.assertEqual(len(findings), len(self.SHAPES))
        for f, (text, want) in zip(findings, self.SHAPES):
            got = tuple(t.split(':', 1)[1] for t in f.tags if t.startswith('PCI-4.0.1:'))
            self.assertEqual(got, want, text)
            self.assertEqual('PCI-4.0.1' in f.tags, bool(want), text)
            self.assertTrue(len(got) <= PCI_REQUIREMENT_TAG_LIMIT)


if __name__ == '__main__':
    unittest.main()
