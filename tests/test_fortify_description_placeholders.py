"""Fortify description templates are filled per Vulnerability.

Fortify's <Description> is a template shared by every instance of a rule:
`<Replace key="X"/>` slots, a <Paragraph> with an <AltParagraph> fallback, and
<IfDef>/<IfNotDef> branches. The parser used to print every slot as "[X]" and
both the paragraph and its fallback. The fixture below is synthetic; it mirrors
the shapes of a real FVDL (inline and pooled trace nodes, a Context function,
<ReplacementDefinitions>) without any real code.
"""
import io
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from services.dedup_service import DedupService
from services.parsers.fortify import FortifyParser

_ABSTRACT_SEMANTIC = (
    '&lt;Content&gt;&lt;Paragraph&gt;The call to &lt;Replace key="PrimaryCall.name" link="PrimaryLocation"/&gt; '
    'in &lt;Replace key="EnclosingFunction.name"/&gt; in &lt;Replace key="PrimaryLocation.file"/&gt; on line '
    '&lt;Replace key="PrimaryLocation.line"/&gt; uses a weak cipher.'
    '&lt;AltParagraph&gt;The program uses a weak cipher.&lt;/AltParagraph&gt;&lt;/Paragraph&gt;&lt;/Content&gt;'
)
_RECOMMENDATIONS = (
    '&lt;Content&gt;Use a strong cipher.'
    '&lt;IfNotDef var="ConditionalDescriptions"&gt;Generic example.&lt;/IfNotDef&gt;'
    '&lt;IfDef var="ConditionalDescriptions"&gt;&lt;Paragraph&gt;Framework example A.&lt;/Paragraph&gt;&lt;/IfDef&gt;'
    '&lt;/Content&gt;'
)
_ABSTRACT_FLOW = (
    '&lt;Content&gt;&lt;Paragraph&gt;The method &lt;Replace key="EnclosingFunction.name"/&gt; sends unvalidated data.'
    '&lt;AltParagraph&gt;Sending unvalidated data is unsafe.&lt;/AltParagraph&gt;&lt;/Paragraph&gt;&lt;/Content&gt;'
)
_EXPLANATION_FLOW = (
    '&lt;Content&gt;1. Data enters.\n&lt;Paragraph&gt;The data enters at &lt;Replace key="SourceFunction"/&gt; in '
    '&lt;Replace key="SourceLocation.file"/&gt; on line &lt;Replace key="SourceLocation.line"/&gt;.&lt;/Paragraph&gt;\n'
    '2. Data leaves.\n&lt;Paragraph&gt;The data is sent at &lt;Replace key="SinkFunction"/&gt; in '
    '&lt;Replace key="SinkLocation.file"/&gt; on line &lt;Replace key="SinkLocation.line"/&gt;.&lt;/Paragraph&gt;\n'
    'Closing text.&lt;/Content&gt;'
)


def _semantic_vuln(instance_id, function, call, path, line, extra=''):
    return f"""
    <Vulnerability>
      <ClassInfo><ClassID>weak-cipher</ClassID><Type>Weak Encryption</Type></ClassInfo>
      <InstanceInfo><InstanceID>{instance_id}</InstanceID><InstanceSeverity>3.0</InstanceSeverity></InstanceInfo>
      <AnalysisInfo><Unified>
        <Context><Function name="{function}" namespace="demo" enclosingClass="Demo"/></Context>
        <Trace><Primary><Entry>
          <Node isDefault="true">
            <SourceLocation path="{path}" line="{line}"/>
            <Action type="InCall">{call}</Action>
          </Node>
        </Entry></Primary></Trace>
        {extra}
      </Unified></AnalysisInfo>
    </Vulnerability>"""


def _flow_vuln(instance_id, sink_action):
    return f"""
    <Vulnerability>
      <ClassInfo><ClassID>xss</ClassID><Type>Cross-Site Scripting</Type><Subtype>Persistent</Subtype></ClassInfo>
      <InstanceInfo><InstanceID>{instance_id}</InstanceID><InstanceSeverity>4.0</InstanceSeverity></InstanceInfo>
      <AnalysisInfo><Unified>
        <Context><Function name="render" namespace="demo" enclosingClass="View"/></Context>
        <Trace><Primary>
          <Entry><NodeRef id="1"/></Entry>
          <Entry><NodeRef id="2"/></Entry>
          <Entry>
            <Node isDefault="true">
              <SourceLocation path="src/app/View.java" line="40"/>
              {sink_action}
            </Node>
          </Entry>
        </Primary></Trace>
      </Unified></AnalysisInfo>
    </Vulnerability>"""


def _fvdl(vulns):
    return f"""<?xml version="1.0"?>
<FVDL xmlns="xmlns://www.fortifysoftware.com/schema/fvdl">
  <Build><SourceFiles/></Build>
  <Vulnerabilities>{''.join(vulns)}</Vulnerabilities>
  <UnifiedNodePool>
    <Node id="1">
      <SourceLocation path="src/app/Repo.java" line="12"/>
      <Action type="OutCall">findById(return)</Action>
      <Reason><Trace><Primary><Entry><NodeRef id="2"/></Entry></Primary></Trace></Reason>
    </Node>
    <Node id="2">
      <SourceLocation path="src/app/Service.java" line="20"/>
      <Action type="Assign">model</Action>
    </Node>
  </UnifiedNodePool>
  <Description classID="weak-cipher" contentType="preformatted">
    <Abstract>{_ABSTRACT_SEMANTIC}</Abstract>
    <Explanation>&lt;Content&gt;Weak ciphers can be broken.&lt;/Content&gt;</Explanation>
    <Recommendations>{_RECOMMENDATIONS}</Recommendations>
  </Description>
  <Description classID="xss" contentType="preformatted">
    <Abstract>{_ABSTRACT_FLOW}</Abstract>
    <Explanation>{_EXPLANATION_FLOW}</Explanation>
    <Recommendations>&lt;Content&gt;Validate output.&lt;/Content&gt;</Recommendations>
  </Description>
  <EngineData/>
</FVDL>
""".encode()


def _parse(*vulns):
    findings = FortifyParser().parse(io.BytesIO(_fvdl(vulns)), 'audit.fvdl')
    return {f.unique_id_from_tool: f for f in findings}


class TestFortifyTemplateFilling(unittest.TestCase):

    def test_each_instance_gets_its_own_values(self):
        found = _parse(
            _semantic_vuln('a1', 'decrypt', 'getInstance()', 'src/crypto/Keys.java', 24),
            _semantic_vuln('a2', 'encrypt', 'getInstance()', 'src/crypto/Box.java', 7),
        )
        self.assertIn('The call to getInstance() in decrypt() in Keys.java on line 24 uses a weak cipher.',
                      found['a1'].description)
        self.assertIn('The call to getInstance() in encrypt() in Box.java on line 7 uses a weak cipher.',
                      found['a2'].description)

    def test_filled_paragraph_does_not_also_print_its_fallback(self):
        f = _parse(_semantic_vuln('a1', 'decrypt', 'getInstance()', 'src/Keys.java', 24))['a1']
        self.assertNotIn('The program uses a weak cipher.', f.description)
        self.assertNotIn('[', f.description)

    def test_unresolved_key_falls_back_to_alt_paragraph(self):
        # No Action on the primary node: PrimaryCall.name has no value.
        vuln = _semantic_vuln('a1', 'decrypt', 'x', 'src/Keys.java', 24).replace(
            '<Action type="InCall">x</Action>', '')
        f = _parse(vuln)['a1']
        self.assertIn('The program uses a weak cipher.', f.description)
        self.assertNotIn('in decrypt() in Keys.java', f.description)
        self.assertNotIn('PrimaryCall', f.description)
        self.assertNotIn('[', f.description)

    def test_pooled_dataflow_trace_supplies_source_and_sink(self):
        f = _parse(_flow_vuln('x1', '<Action type="InCall">print()</Action>'))['x1']
        self.assertIn('The method render() sends unvalidated data.', f.description)
        self.assertNotIn('Sending unvalidated data is unsafe.', f.description)
        self.assertIn('The data enters at findById() in Repo.java on line 12.', f.description)
        self.assertIn('The data is sent at print() in View.java on line 40.', f.description)

    def test_unresolved_paragraph_without_fallback_is_left_out(self):
        # A Return sink names no function: the sink sentence has no generic
        # form, so it is dropped and the text around it stays.
        f = _parse(_flow_vuln('x1', '<Action type="Return">Return</Action>'))['x1']
        self.assertIn('The data enters at findById() in Repo.java on line 12.', f.description)
        self.assertNotIn('The data is sent at', f.description)
        self.assertIn('2. Data leaves.', f.description)
        self.assertIn('Closing text.', f.description)
        self.assertNotIn('[', f.description)

    def test_replacement_definitions_win_over_the_trace(self):
        defs = """<ReplacementDefinitions>
          <Def key="PrimaryCall.name" value="Cipher.getInstance()"/>
          <Def key="EnclosingFunction.name" value="Keys.decrypt()"/>
          <LocationDef key="PrimaryLocation" path="src/other/Real.java" line="99" lineEnd="99"/>
        </ReplacementDefinitions>"""
        f = _parse(_semantic_vuln('a1', 'decrypt', 'getInstance()', 'src/Keys.java', 24, extra=defs))['a1']
        self.assertIn('The call to Cipher.getInstance() in Keys.decrypt() in Real.java on line 99',
                      f.description)

    def test_value_that_looks_like_markup_is_kept_and_escaped(self):
        defs = '<ReplacementDefinitions><Def key="PrimaryCall.name" value="load&lt;T&gt;()"/></ReplacementDefinitions>'
        f = _parse(_semantic_vuln('a1', 'decrypt', 'x()', 'src/Keys.java', 24, extra=defs))['a1']
        self.assertIn('The call to load&lt;T&gt;() in decrypt()', f.description)

    def test_ifdef_branches_print_one_side(self):
        f = _parse(_semantic_vuln('a1', 'decrypt', 'getInstance()', 'src/Keys.java', 24))['a1']
        self.assertIn('Generic example.', f.mitigation)
        self.assertNotIn('Framework example A.', f.mitigation)

        defs = '<ReplacementDefinitions><Def key="ConditionalDescriptions" value="true"/></ReplacementDefinitions>'
        f = _parse(_semantic_vuln('a2', 'decrypt', 'getInstance()', 'src/Keys.java', 24, extra=defs))['a2']
        self.assertIn('Framework example A.', f.mitigation)
        self.assertNotIn('Generic example.', f.mitigation)


class TestFortifyIdentityUnchanged(unittest.TestCase):

    def test_description_is_not_part_of_the_fortify_hash(self):
        """The filled text differs per run of the template; the finding's
        identity must not. Fortify dedups on unique_id_from_tool alone."""
        a = _parse(_semantic_vuln('same', 'decrypt', 'getInstance()', 'src/Keys.java', 24))['same']
        b = _parse(_semantic_vuln('same', 'decrypt', 'x', 'src/Keys.java', 24).replace(
            '<Action type="InCall">x</Action>', ''))['same']
        self.assertNotEqual(a.description, b.description)
        dedup = DedupService(db_session=None)
        for scan_type in ('Fortify Scan', 'Fortify', 'Fortify (FPR)'):
            with self.subTest(scan_type=scan_type):
                self.assertEqual(dedup.get_hash_fields(scan_type), ['unique_id_from_tool'])
                self.assertEqual(dedup.compute_hash(a, scan_type), dedup.compute_hash(b, scan_type))


if __name__ == '__main__':
    unittest.main()
