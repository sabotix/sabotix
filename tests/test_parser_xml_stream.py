"""services/parsers/xml_stream.py — streaming, defused XML for scanner reports.

Every built-in XML parser reads through `iter_xml`. It must:
- refuse entity declarations and external entities (XXE, billion laughs),
- never open a network connection,
- turn every malformed input into our `ParseError` (an import 400), never into
  the stdlib `xml.etree.ElementTree.ParseError`, which is a SyntaxError and
  reaches the API as a 500,
- let a parser drop what it has read, so a large report is not held whole.
"""
import io
import os
import socket
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from services.parsers import ParseError
from services.parsers.xml_stream import iter_xml, local_name, release


def _read_all(payload):
    return [(event, local_name(elem.tag)) for event, elem, _parent in iter_xml(io.BytesIO(payload))]


class WellFormedInputTests(unittest.TestCase):
    def test_start_and_end_events_carry_the_parent(self):
        seen = []
        for event, elem, parent in iter_xml(io.BytesIO(b'<a><b><c/></b></a>')):
            seen.append((event, elem.tag, parent.tag if parent is not None else None))
        self.assertEqual(seen, [
            ('start', 'a', None), ('start', 'b', 'a'), ('start', 'c', 'b'),
            ('end', 'c', 'b'), ('end', 'b', 'a'), ('end', 'a', None),
        ])

    def test_local_name_drops_the_namespace(self):
        self.assertEqual(local_name('{https://example.invalid/ns}dependency'), 'dependency')
        self.assertEqual(local_name('dependency'), 'dependency')

    def test_a_text_stream_is_accepted(self):
        events = [(e, el.tag) for e, el, _ in iter_xml(io.StringIO('<a>ok</a>'))]
        self.assertEqual(events, [('start', 'a'), ('end', 'a')])

    def test_an_internal_dtd_without_entities_is_accepted(self):
        # Burp's XML export carries an internal DTD of ELEMENT/ATTLIST
        # declarations and no entities. Refusing every DTD would refuse Burp.
        payload = (b'<?xml version="1.0"?>\n'
                   b'<!DOCTYPE issues [\n'
                   b'<!ELEMENT issues (issue*)>\n'
                   b'<!ATTLIST issues burpVersion CDATA "">\n'
                   b'<!ELEMENT issue (name)>\n'
                   b']>\n'
                   b'<issues burpVersion="2024.1"><issue><name>x</name></issue></issues>')
        self.assertIn(('end', 'issue'), _read_all(payload))

    def test_released_elements_do_not_accumulate_under_the_root(self):
        # iterparse reads ahead one chunk, so the root briefly holds the items
        # of that chunk. What must not happen is growth with the document: a
        # whole-document read would hold all 5,000 at once.
        item = b'<item><v>' + b'x' * 180 + b'</v></item>'
        total = 5000
        payload = b'<items>' + item * total + b'</items>'
        root = None
        count = 0
        most_held = 0
        for event, elem, parent in iter_xml(io.BytesIO(payload)):
            if event == 'start' and parent is None:
                root = elem
            if event == 'end' and elem.tag == 'item':
                count += 1
                release(elem, parent)
                most_held = max(most_held, len(root))
        self.assertEqual(count, total)
        self.assertLess(most_held, total // 10)
        self.assertEqual(len(root), 0)

    def test_the_encodings_a_report_declares_are_read(self):
        for name in ('UTF-8', 'utf-8', 'ISO-8859-1', 'latin-1', 'cp1252', 'US-ASCII'):
            with self.subTest(encoding=name):
                payload = f'<?xml version="1.0" encoding="{name}"?><a><b/></a>'.encode('ascii')
                self.assertEqual(_read_all(payload)[-1], ('end', 'a'))

    def test_release_keeps_the_root_attributes(self):
        # Clearing the root would also drop its attributes (burpVersion,
        # exportTime); release removes the child from its parent instead.
        root = None
        for event, elem, parent in iter_xml(io.BytesIO(b'<r v="1"><i/></r>')):
            if event == 'start' and parent is None:
                root = elem
            if event == 'end' and elem.tag == 'i':
                release(elem, parent)
        self.assertEqual(root.get('v'), '1')


class RefusedInputTests(unittest.TestCase):
    def assertParseError(self, payload):
        with self.assertRaises(ParseError) as ctx:
            _read_all(payload)
        # Our ParseError, not the stdlib one: that is a SyntaxError and turns
        # the import into a 500.
        self.assertNotIsInstance(ctx.exception, SyntaxError)
        return ctx.exception

    def test_xxe_external_entity_is_refused(self):
        exc = self.assertParseError(
            b'<?xml version="1.0"?>\n'
            b'<!DOCTYPE r [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>\n'
            b'<r>&xxe;</r>')
        self.assertIn('refused', str(exc))

    def test_billion_laughs_is_refused(self):
        self.assertParseError(
            b'<?xml version="1.0"?>\n'
            b'<!DOCTYPE r [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;">]>\n'
            b'<r>&b;</r>')

    def test_a_parameter_entity_is_refused(self):
        self.assertParseError(
            b'<?xml version="1.0"?>\n'
            b'<!DOCTYPE r [<!ENTITY % p SYSTEM "http://example.invalid/x.dtd"> %p;]>\n'
            b'<r/>')

    def test_truncated_xml(self):
        self.assertParseError(b'<issues><issue><name>x</name>')

    def test_empty_input(self):
        self.assertParseError(b'')
        self.assertParseError(b'   \n')

    def test_input_that_is_not_xml(self):
        self.assertParseError(b'Plugin,CVE,Host\n19506,,10.0.0.5\n')
        self.assertParseError(b'{"results": []}')

    def test_an_encoding_python_cannot_use_is_refused(self):
        # expat asks Python for the encoding the declaration names. An unknown name, a codec that is not a text
        # encoding and a multi-byte one it cannot use are a LookupError or a ValueError there, which the import
        # answered with a 500 (the PARSE-09 fuzzer found it through a CycloneDX fixture; Burp and Tenable had it).
        for name in ('NaN', 'text', 'hex', 'rot13', 'shift_jis', 'utf-32', 'utf-7', 'undefined', 'mbcs', 'x' * 50_000):
            with self.subTest(encoding=name[:12]):
                exc = self.assertParseError(f'<?xml version="1.0" encoding="{name}"?><a/>'.encode())
                self.assertIn('not well-formed', str(exc))
                self.assertLess(len(str(exc)), 400)     # the name is the report's own text: a short quote of it

    def test_the_error_names_the_problem(self):
        exc = self.assertParseError(b'<a><b></a>')
        self.assertIn('well-formed', str(exc))


class NoNetworkTests(unittest.TestCase):
    def test_an_external_dtd_is_never_fetched(self):
        payload = (b'<?xml version="1.0"?>\n'
                   b'<!DOCTYPE r SYSTEM "http://example.invalid/r.dtd">\n'
                   b'<r><i/></r>')
        with mock.patch.object(socket.socket, 'connect', side_effect=AssertionError('network used')) as connect, \
                mock.patch('urllib.request.urlopen', side_effect=AssertionError('network used')) as urlopen:
            try:
                _read_all(payload)
            except ParseError:
                pass
        connect.assert_not_called()
        urlopen.assert_not_called()


if __name__ == '__main__':
    unittest.main()
