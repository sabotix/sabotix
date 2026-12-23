"""Streaming, defused XML reading for scanner reports.

Every built-in parser that reads XML goes through `iter_xml`:

    for event, elem, parent in iter_xml(file_obj):
        if event == 'end' and local_name(elem.tag) == 'ReportItem':
            findings.append(read_item(elem))
            release(elem, parent)

What it guarantees:

- **Defused.** `defusedxml` refuses entity declarations (XXE, billion laughs)
  and external entities. A plain DTD of ELEMENT/ATTLIST declarations is allowed,
  because Burp's XML export carries one; refusing every DTD would refuse Burp.
- **No network.** expat never fetches an external DTD, and external entities
  are refused before anything could be resolved.
- **Malformed input is our `ParseError`.** The stdlib
  `xml.etree.ElementTree.ParseError` is a SyntaxError, which the import API does
  not catch as a client error and answers with a 500. Empty, truncated, non-XML,
  refused input and an encoding the declaration names that Python cannot use all
  become `services.parsers.ParseError`, which it answers with a 400.
- **Streaming.** The report is read in chunks. What a parser has finished with
  it drops with `release`, so a large report is never held whole; the import's
  size limit (`SCAN_IMPORT_MAX_BYTES`) still applies before parsing.
"""
import io

import defusedxml.ElementTree as DefusedET
from defusedxml.common import DefusedXmlException

from . import ParseError


def local_name(tag) -> str:
    """`tag` without its `{namespace}` prefix."""
    tag = str(tag)
    return tag.rsplit('}', 1)[-1] if '}' in tag else tag


def _binary(file_obj):
    """A binary stream over `file_obj`, from its start.

    An upload is already binary. A text stream (tests, callers holding a str)
    is encoded as UTF-8, which reads it whole; that path is not for large input.
    """
    try:
        file_obj.seek(0)
    except Exception:
        pass
    probe = file_obj.read(0)
    if isinstance(probe, str):
        return io.BytesIO(file_obj.read().encode('utf-8'))
    return file_obj


def iter_xml(file_obj):
    """Yield `(event, element, parent)` for every 'start' and 'end' event.

    `parent` is the enclosing element, None for the root. On 'end' the element
    is complete, with all its children. Raises `ParseError` for empty,
    malformed or refused input, possibly after some events were yielded: a
    parser must not act on a partial read, only return what `parse` completes.
    """
    stack = []
    source = _binary(file_obj)      # outside the try: what goes wrong with our own stream is not the report's fault
    try:
        for event, elem in DefusedET.iterparse(source, events=('start', 'end')):
            if event == 'start':
                parent = stack[-1] if stack else None
                stack.append(elem)
            else:
                stack.pop()
                parent = stack[-1] if stack else None
            yield event, elem, parent
    except DefusedXmlException as exc:
        raise ParseError(
            f"XML declares entities or external references, which are refused ({type(exc).__name__})"
        ) from exc
    except DefusedET.ParseError as exc:
        raise ParseError(f"not well-formed XML: {exc}") from exc
    except (LookupError, ValueError) as exc:
        # expat asks Python for the encoding the declaration names, and what Python answers is not expat's own error:
        # an unknown name (`encoding="NaN"`), a codec that is not a text encoding (`hex`) and a multi-byte one expat
        # cannot use (`shift_jis`, `utf-32`) raise a LookupError or a ValueError, which the import answers with a 500.
        # The PARSE-09 fuzzer found it through a CycloneDX fixture; Burp and Tenable had it too.
        raise ParseError(f"not well-formed XML: {str(exc)[:200]}") from exc


def release(elem, parent):
    """Drop a finished element so the document is not held whole.

    Removes it from its parent rather than clearing the parent: clearing would
    also drop the parent's attributes (a Burp root's `burpVersion`) and any
    sibling the parser has not reached yet.
    """
    if parent is not None:
        parent.remove(elem)
    else:
        elem.clear()
