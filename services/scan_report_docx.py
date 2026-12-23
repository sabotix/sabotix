"""RPT-02 part 2 and 2b: the scan report as a Word document (DOCX), drawn from the view the PDF is drawn from.

`render(view, kind)` is the DOCX counterpart of the PDF templates (`templates/reports/scan_report.html`,
`scan_report_delta.html` and `scan_report_portfolio.html`, with their shared base). It takes the view dictionary that
`scan_report_service._view`, `_view_delta` and `_view_portfolio` build, inside `force_locale(language)`, so a Word file
and a PDF of one report say the same things, in the same order, with the same dates and the same translated words:
every sentence here is a `gettext` of the msgid the template uses (the catalogue holds it once). The few Word-only
texts are marked below. "Same content, same order, same labels" is the promise; the pagination, the fonts and the
shading of a bar are Word's, not the PDF's.

Layout. Section titles are Word's `Heading 1` (the PDF's `h2`) and sub-titles `Heading 2`, so the navigation pane and a
table of contents the reader inserts (References, Table of Contents) work. The contents page is a static list without
page numbers: a Word TOC field is empty until the reader updates it, and LibreOffice leaves it blank. Page numbers are
`PAGE` and `NUMPAGES` fields in the footer. A4, the PDF's margins, a first page (the cover) without header and footer.
Tables are fixed-layout with explicit widths, the header row repeats on every page and no row splits across pages.
Fonts are Calibri and Consolas (a reader without them gets Word's substitutes; Turkish letters are in all of them).
Severity bars are cell shading, as the PDF draws them.

The file carries no person: the core properties' author is the instance name, `last_modified_by` is empty, and the
created and modified times are the report's generation time (`doc.generated_at`). Scanner text goes in as text runs only,
never as markup, a field or a link.
"""
import base64
import io
import logging
import re
from datetime import datetime

from docx import Document
from docx.enum.style import WD_STYLE_TYPE
from docx.enum.table import WD_CELL_VERTICAL_ALIGNMENT, WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_TAB_ALIGNMENT
from docx.oxml import OxmlElement, parse_xml
from docx.oxml.ns import nsdecls, qn
from docx.shared import Cm, Pt, RGBColor, Twips
from flask_babel import gettext, ngettext

from models.native import NativeScanReport
from services.locale_service import enum_label, format_ldate

logger = logging.getLogger(__name__)

BODY_FONT = 'Calibri'
MONO_FONT = 'Consolas'
INK = '1E293B'
DARK = '0F172A'
MUTED = '64748B'
SOFT = '475569'
RULE = 'E2E8F0'
PANEL = 'F8FAFC'
CODE_FILL = 'F1F5F9'
KEV_RED = 'A51C2C'
AMBER = 'A16207'
ORANGE = 'C85F10'
GREY = '94A3B8'
#: The usable width between the margins of an A4 page with 1.6 cm sides, in cm.
WIDTH = 17.8

SEVERITY_ORDER = ('Critical', 'High', 'Medium', 'Low', 'Info')
STYLE_TABLE = 'SecOps Data'
STYLE_CONTENTS_TITLE = 'Contents Title'

_PPR_AFTER_SHD = ('w:tabs', 'w:suppressAutoHyphens', 'w:kinsoku', 'w:wordWrap', 'w:overflowPunct', 'w:topLinePunct',
                  'w:autoSpaceDE', 'w:autoSpaceDN', 'w:bidi', 'w:adjustRightInd', 'w:snapToGrid', 'w:spacing',
                  'w:ind', 'w:contextualSpacing', 'w:mirrorIndents', 'w:suppressOverlap', 'w:jc', 'w:textDirection',
                  'w:textAlignment', 'w:textboxTightWrap', 'w:outlineLvl', 'w:divId', 'w:cnfStyle', 'w:rPr',
                  'w:sectPr', 'w:pPrChange')
_TCPR_AFTER_SHD = ('w:noWrap', 'w:tcMar', 'w:textDirection', 'w:tcFitText', 'w:vAlign', 'w:hideMark')


class DocxRenderError(Exception):
    """The data is not a report this module can write. Not a `LocalizedError`: it is a bug, so the queue retries it."""


# -- rich text -----------------------------------------------------------------------------------------------------
# A cell or a paragraph is a string, a dict `{'t': text, 'b': bold, 'i': italic, 'color': 'RRGGBB', 'size': pt,
# 'mono': bool}` or a list of them. A "\n" inside a text is a line break.

#: Characters XML 1.0 does not allow (C0 controls other than tab, LF and CR; lone surrogates; U+FFFE, U+FFFF).
#: python-docx raises ValueError on them, and one in a scanner's path or description failed every Word report of the
#: scope (review 086 R2).
_XML_INVALID_RE = re.compile('[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff\ufffe\uffff]')


def _xml_safe(text):
    """`text` without the characters a Word document cannot hold. Every text the writer puts in the document goes
    through here (`_add_text`, the headings, the document properties)."""
    return _XML_INVALID_RE.sub('', str(text if text is not None else ''))


def _add_text(par, text):
    """The one way text becomes a run."""
    return par.add_run(_xml_safe(text))


def _bold(text, color=None):
    return {'t': str(text), 'b': True, 'color': color}


def _muted(text):
    return {'t': str(text), 'color': MUTED}


def _coloured(text, color, bold=False):
    return {'t': str(text), 'color': _hex(color), 'b': bold}


def _not_recorded():
    return {'t': gettext('Not recorded'), 'i': True, 'color': MUTED}


def _nr(value):
    """`value`, or the italic "Not recorded" when it is missing (a 0 is a value)."""
    if value is None or value == '' or value == []:
        return _not_recorded()
    return value


def _hex(colour):
    return (colour or INK).lstrip('#').upper()


def _d(value, skeleton='yMMMd'):
    """A date or moment in the report's language (`|ldate`); '' when missing."""
    return format_ldate(value, skeleton) if value else ''


def _join(items, separator=', '):
    return separator.join(str(i) for i in items if i not in (None, ''))


# -- low-level Word helpers ------------------------------------------------------------------------------------------

def _set_font(font_owner, name):
    """Set the font of a style or run, dropping a theme font that would win over the name (Word reads `asciiTheme`
    before `ascii`)."""
    font_owner.font.name = name
    element = font_owner.element if hasattr(font_owner, 'element') else font_owner._element
    rpr = element.get_or_add_rPr()
    fonts = rpr.rFonts
    if fonts is not None:
        for attr in ('w:asciiTheme', 'w:hAnsiTheme', 'w:eastAsiaTheme', 'w:cstheme'):
            if fonts.get(qn(attr)) is not None:
                del fonts.attrib[qn(attr)]
        fonts.set(qn('w:eastAsia'), name)
        fonts.set(qn('w:cs'), name)


def _shade_cell(cell, fill):
    tc_pr = cell._tc.get_or_add_tcPr()
    for old in tc_pr.findall(qn('w:shd')):
        tc_pr.remove(old)
    shd = OxmlElement('w:shd')
    shd.set(qn('w:val'), 'clear')
    shd.set(qn('w:color'), 'auto')
    shd.set(qn('w:fill'), fill)
    tc_pr.insert_element_before(shd, *_TCPR_AFTER_SHD)


def _cell_borders(cell, **sides):
    """`top`, `bottom`, `left`, `right` as `(colour, eighths of a point)`, or None for no border on that side."""
    tc_pr = cell._tc.get_or_add_tcPr()
    for old in tc_pr.findall(qn('w:tcBorders')):
        tc_pr.remove(old)
    borders = OxmlElement('w:tcBorders')
    for side in ('top', 'left', 'bottom', 'right'):
        spec = sides.get(side, 'none')
        element = OxmlElement(f'w:{side}')
        if spec in (None, 'none'):
            element.set(qn('w:val'), 'nil')
        else:
            colour, size = spec
            element.set(qn('w:val'), 'single')
            element.set(qn('w:sz'), str(size))
            element.set(qn('w:space'), '0')
            element.set(qn('w:color'), colour)
        borders.append(element)
    tc_pr.insert_element_before(borders, 'w:shd', *_TCPR_AFTER_SHD)


def _cell_margins(cell, top=60, left=100, bottom=60, right=100):
    tc_pr = cell._tc.get_or_add_tcPr()
    for old in tc_pr.findall(qn('w:tcMar')):
        tc_pr.remove(old)
    margins = OxmlElement('w:tcMar')
    for side, value in (('top', top), ('left', left), ('bottom', bottom), ('right', right)):
        element = OxmlElement(f'w:{side}')
        element.set(qn('w:w'), str(value))
        element.set(qn('w:type'), 'dxa')
        margins.append(element)
    tc_pr.insert_element_before(margins, 'w:textDirection', 'w:tcFitText', 'w:vAlign', 'w:hideMark')


def _par_border(par_or_style_ppr, *, top=None, bottom=None, box=None):
    """A paragraph border on the paragraph's (or a style's) `pPr`; each side `(colour, eighths of a point)`."""
    ppr = par_or_style_ppr
    for old in ppr.findall(qn('w:pBdr')):
        ppr.remove(old)
    borders = OxmlElement('w:pBdr')
    for side, spec in (('top', top or box), ('left', box), ('bottom', bottom or box), ('right', box)):
        if not spec:
            continue
        element = OxmlElement(f'w:{side}')
        element.set(qn('w:val'), 'single')
        element.set(qn('w:sz'), str(spec[1]))
        element.set(qn('w:space'), '2' if box else '1')
        element.set(qn('w:color'), spec[0])
        borders.append(element)
    ppr.insert_element_before(borders, 'w:shd', *_PPR_AFTER_SHD)


def _par_shade(ppr, fill):
    shd = OxmlElement('w:shd')
    shd.set(qn('w:val'), 'clear')
    shd.set(qn('w:color'), 'auto')
    shd.set(qn('w:fill'), fill)
    ppr.insert_element_before(shd, *_PPR_AFTER_SHD)


def _format_par(par, *, before=0, after=0, line=1.0, align=None, keep_next=False, keep_together=False):
    fmt = par.paragraph_format
    fmt.space_before = Pt(before)
    fmt.space_after = Pt(after)
    fmt.line_spacing = line
    if align:
        par.alignment = align
    if keep_next:
        fmt.keep_with_next = True
    if keep_together:
        fmt.keep_together = True


def _style_run(run, *, size=None, color=None, bold=None, italic=None, mono=False):
    if size:
        run.font.size = Pt(size)
    if color:
        run.font.color.rgb = RGBColor.from_string(_hex(color))
    if bold is not None:
        run.font.bold = bold
    if italic is not None:
        run.font.italic = italic
    if mono:
        _set_font(run, MONO_FONT)


def _fill(par, content, *, size=None, color=None, bold=False, italic=False, mono=False):
    """Write `content` (see "rich text" above) into the paragraph as runs."""
    items = content if isinstance(content, (list, tuple)) else [content]
    for item in items:
        if item is None:
            continue
        spec = item if isinstance(item, dict) else {'t': str(item)}
        lines = str(spec.get('t', '')).split('\n')
        for number, line in enumerate(lines):
            run = _add_text(par, line)
            _style_run(run, size=spec.get('size') or size, color=spec.get('color') or color,
                       bold=spec.get('b') if spec.get('b') is not None else (True if bold else None),
                       italic=spec.get('i') if spec.get('i') is not None else (True if italic else None),
                       mono=spec.get('mono') or mono)
            if number < len(lines) - 1:
                run.add_break()


def _field(par, instruction, *, size, color):
    """A field (`PAGE`, `NUMPAGES`) as the begin / instruction / separate / result / end runs Word writes itself, each
    run carrying the font size and colour (a one-element simple field loses them in LibreOffice)."""
    def run_with(child):
        run = OxmlElement('w:r')
        rpr = OxmlElement('w:rPr')
        colour = OxmlElement('w:color')
        colour.set(qn('w:val'), color)
        rpr.append(colour)
        for tag in ('w:sz', 'w:szCs'):
            element = OxmlElement(tag)
            element.set(qn('w:val'), str(int(size * 2)))
            rpr.append(element)
        run.append(rpr)
        run.append(child)
        par._p.append(run)

    for kind in ('begin', None, 'separate', 'result', 'end'):
        if kind is None:
            child = OxmlElement('w:instrText')
            child.set(qn('xml:space'), 'preserve')
            child.text = f' {instruction} '
        elif kind == 'result':
            child = OxmlElement('w:t')
            child.text = '1'
        else:
            child = OxmlElement('w:fldChar')
            child.set(qn('w:fldCharType'), kind)
        run_with(child)


def _picture(par, uri, width_pt, height_pt):
    """The logo from the view's `data:` URI as an inline picture; False when it cannot be read."""
    match = re.match(r'^data:image/[a-z]+;base64,(.+)$', uri or '', re.DOTALL)
    if not match:
        return False
    try:
        par.add_run().add_picture(io.BytesIO(base64.b64decode(match.group(1))), width=Pt(width_pt),
                                  height=Pt(height_pt))
    except Exception:
        logger.warning('scan report docx: the logo could not be placed, the site name is used', exc_info=True)
        return False
    return True


_TABLE_STYLE_XML = (
    '<w:style %s w:type="table" w:customStyle="1" w:styleId="SecOpsData">'
    '<w:name w:val="SecOps Data"/><w:basedOn w:val="TableNormal"/><w:uiPriority w:val="59"/><w:qFormat/>'
    '<w:pPr><w:spacing w:after="0" w:line="240" w:lineRule="auto"/></w:pPr>'
    '<w:tblPr><w:tblBorders>'
    '<w:top w:val="single" w:sz="4" w:space="0" w:color="E2E8F0"/>'
    '<w:bottom w:val="single" w:sz="4" w:space="0" w:color="E2E8F0"/>'
    '<w:insideH w:val="single" w:sz="4" w:space="0" w:color="E2E8F0"/>'
    '</w:tblBorders>'
    '<w:tblCellMar><w:top w:w="40" w:type="dxa"/><w:left w:w="80" w:type="dxa"/>'
    '<w:bottom w:w="40" w:type="dxa"/><w:right w:w="80" w:type="dxa"/></w:tblCellMar></w:tblPr>'
    '</w:style>' % nsdecls('w'))


# -- the writer --------------------------------------------------------------------------------------------------------

class _Writer:
    """One Word document being written: the page, the styles, and the blocks every report kind is made of."""

    def __init__(self, view, language_code, default_title):
        self.v = view
        self.doc = Document()
        self.toc = []
        self.toc_anchor = None
        self.cls_text = view.get('classification') or gettext('Confidential')
        document = view.get('doc') or {}
        self.title = document.get('title') or default_title
        self.severity_colours = {k: _hex(c) for k, c in (view.get('severity_colours') or {}).items()}
        self._language = language_code
        self._setup()

    # -- page and styles ---------------------------------------------------------------------------------------------

    def _setup(self):
        doc = self.doc
        section = doc.sections[0]
        section.page_width, section.page_height = Cm(21), Cm(29.7)
        section.left_margin = section.right_margin = Cm(1.6)
        section.top_margin, section.bottom_margin = Cm(2.45), Cm(2.1)
        section.header_distance, section.footer_distance = Cm(0.9), Cm(0.8)
        section.different_first_page_header_footer = True

        styles = doc.styles
        normal = styles['Normal']
        _set_font(normal, BODY_FONT)
        normal.font.size = Pt(9.5)
        normal.font.color.rgb = RGBColor.from_string(INK)
        normal.paragraph_format.space_after = Pt(4)
        normal.paragraph_format.line_spacing = 1.1
        lang = OxmlElement('w:lang')
        lang.set(qn('w:val'), 'tr-TR' if self._language == 'tr' else 'en-GB')
        normal.element.get_or_add_rPr().append(lang)

        heading1 = styles['Heading 1']
        _set_font(heading1, BODY_FONT)
        heading1.font.size = Pt(16)
        heading1.font.bold = True
        heading1.font.color.rgb = RGBColor.from_string(DARK)
        heading1.paragraph_format.space_before = Pt(18)
        heading1.paragraph_format.space_after = Pt(8)
        heading1.paragraph_format.keep_with_next = True
        _par_border(heading1.element.get_or_add_pPr(), bottom=(DARK, 12))

        heading2 = styles['Heading 2']
        _set_font(heading2, BODY_FONT)
        heading2.font.size = Pt(11.5)
        heading2.font.bold = True
        heading2.font.color.rgb = RGBColor.from_string(DARK)
        heading2.paragraph_format.space_before = Pt(12)
        heading2.paragraph_format.space_after = Pt(4)
        heading2.paragraph_format.keep_with_next = True

        contents = styles.add_style(STYLE_CONTENTS_TITLE, WD_STYLE_TYPE.PARAGRAPH)
        contents.base_style = heading1
        outline = OxmlElement('w:outlineLvl')
        outline.set(qn('w:val'), '9')                    # body text: not in the navigation pane
        contents.element.get_or_add_pPr().append(outline)

        styles.element.append(parse_xml(_TABLE_STYLE_XML))

        properties = doc.core_properties
        document = self.v.get('doc') or {}
        moment = self.v.get('generated_at') or datetime(2000, 1, 1)
        properties.author = _xml_safe(self.v.get('site_name') or '')
        properties.last_modified_by = ''
        properties.created = properties.modified = moment.replace(tzinfo=None)
        properties.title = _xml_safe(f"{self.title or ''} {document.get('report_no') or ''}".strip())
        properties.comments = ''
        properties.keywords = ''
        properties.subject = ''

    @staticmethod
    def _right_tab(par, position):
        """One right-aligned tab stop at the margin; the Header and Footer styles' own centre and right stops are
        cleared so a single tab character reaches the margin."""
        stops = par.paragraph_format.tab_stops
        for default in (Twips(4680), Twips(9360)):
            stops.add_tab_stop(default, WD_TAB_ALIGNMENT.CLEAR)
        stops.add_tab_stop(position, WD_TAB_ALIGNMENT.RIGHT)

    def header_footer(self):
        """The header and footer of every page after the cover (the first page has none)."""
        v = self.v
        document = v.get('doc') or {}
        section = self.doc.sections[0]
        right_edge = Cm(WIDTH)
        title = self.title + (f" · {document['report_no']}" if document.get('report_no') else '')

        header = section.header
        header.is_linked_to_previous = False
        par = header.paragraphs[0]
        _format_par(par)
        self._right_tab(par, right_edge)
        logo = v.get('logo')
        if not (logo and _picture(par, logo.get('uri'), logo['small_width'], logo['small_height'])):
            _fill(par, _bold(v.get('site_name') or ''), size=8, color=MUTED)
        _fill(par, '\t' + title, size=8, color=MUTED)
        _par_border(par._p.get_or_add_pPr(), bottom=('CBD5E1', 6))

        footer = section.footer
        footer.is_linked_to_previous = False
        par = footer.paragraphs[0]
        _format_par(par)
        self._right_tab(par, right_edge)
        left = f"{v.get('site_name') or ''} · {self.cls_text}" + (
            f" · {document['report_no']}" if document.get('report_no') else '')
        _fill(par, left + '\t', size=7.5, color=MUTED)
        # The PDF's "Page <pdf:pagenumber> of <pdf:pagecount>" msgid is reused: its Turkish keeps the two markers.
        parts = re.split(r'(<pdf:pagenumber>|<pdf:pagecount>)', gettext('Page <pdf:pagenumber> of <pdf:pagecount>'))
        for part in parts:
            if part == '<pdf:pagenumber>':
                _field(par, 'PAGE', size=7.5, color=MUTED)
            elif part == '<pdf:pagecount>':
                _field(par, 'NUMPAGES', size=7.5, color=MUTED)
            elif part:
                _fill(par, part, size=7.5, color=MUTED)
        _par_border(par._p.get_or_add_pPr(), top=('CBD5E1', 6))

    # -- text blocks -------------------------------------------------------------------------------------------------

    def h1(self, text, *, page_break=False, toc=True):
        par = self.doc.add_paragraph(_xml_safe(text), style='Heading 1')
        if page_break:
            par.paragraph_format.page_break_before = True
        if toc:
            self.toc.append((0, text))
        return par

    def h2(self, text, *, toc=False):
        par = self.doc.add_paragraph(_xml_safe(text), style='Heading 2')
        if toc:
            self.toc.append((1, text))
        return par

    def p(self, content, *, size=None, color=None, italic=False, bold=False, after=4, before=0, align=None,
          keep_next=False, container=None):
        par = (container or self.doc).add_paragraph()
        _format_par(par, before=before, after=after, line=1.1, align=align, keep_next=keep_next)
        _fill(par, content, size=size, color=color, italic=italic, bold=bold)
        return par

    def note(self, content, **kw):
        return self.p(content, size=8, color=SOFT, **kw)

    def small(self, content, **kw):
        return self.p(content, size=8, **kw)

    def spacer(self, points=6):
        par = self.doc.add_paragraph()
        _format_par(par, after=0)
        par.paragraph_format.line_spacing = Pt(points)
        return par

    def code(self, lines, caption=None, container=None):
        target = container or self.doc
        if caption:
            self.p(caption, size=7.5, color=SOFT, after=1, before=3, keep_next=True, container=target)
        par = target.add_paragraph()
        _format_par(par, after=4, line=1.0)
        _par_border(par._p.get_or_add_pPr(), box=(RULE, 4))
        _par_shade(par._p.get_or_add_pPr(), CODE_FILL)
        items = [str(line) for line in lines or ['']]
        for number, line in enumerate(items):
            run = _add_text(par, line)
            _style_run(run, size=7.5, mono=True)
            if number < len(items) - 1:
                run.add_break()
        return par

    def segments(self, parts, container=None):
        """Scanner text as the report keeps it: paragraphs and code blocks."""
        for seg in parts or []:
            if seg.get('kind') == 'code':
                self.code(seg.get('lines'), seg.get('caption'), container=container)
            else:
                self.p(seg.get('text') or '', size=8, after=3, container=container)

    # -- tables -------------------------------------------------------------------------------------------------------

    def table(self, widths, header=None, rows=(), *, size=8, aligns=None, header_size=None, style=STYLE_TABLE,
              repeat_header=True):
        """A fixed-layout table. `header` is a list of cell contents (white on dark, repeated on every page); a row is
        a list of cell contents or `{'cells': [...], 'fill': 'RRGGBB', 'bold': bool, 'color': 'RRGGBB',
        'merge': [(first, last)]}` (a merged span counts as one cell of `cells`)."""
        columns = len(widths)
        table = self.doc.add_table(rows=0, cols=columns)
        table.style = style
        table.autofit = False
        table.alignment = WD_TABLE_ALIGNMENT.LEFT
        self._fix_widths(table, widths)
        aligns = aligns or ['l'] * columns
        if header:
            row = table.add_row()
            self._row_flags(row, header=repeat_header)
            for index, content in enumerate(header):
                cell = row.cells[index]
                cell.width = Cm(widths[index])
                _shade_cell(cell, DARK)
                self._write_cell(cell, content, size=header_size or size, color='FFFFFF', bold=True,
                                 align=aligns[index])
        for spec in rows:
            self._add_row(table, widths, spec, size, aligns)
        self._after_table()
        return table

    def _add_row(self, table, widths, spec, size, aligns):
        spec = spec if isinstance(spec, dict) else {'cells': spec}
        row = table.add_row()
        self._row_flags(row)
        for index, width in enumerate(widths):
            row.cells[index].width = Cm(width)
        cells = row.cells
        visual = []
        merges = {first: last for first, last in spec.get('merge') or []}
        index = 0
        while index < len(widths):
            if index in merges:
                merged = cells[index].merge(cells[merges[index]])
                visual.append((merged, index))
                index = merges[index] + 1
            else:
                visual.append((cells[index], index))
                index += 1
        for (cell, column), content in zip(visual, spec['cells']):
            if spec.get('fill'):
                _shade_cell(cell, spec['fill'])
            self._write_cell(cell, content, size=size, color=spec.get('color'), bold=spec.get('bold', False),
                             align=aligns[column])

    def _write_cell(self, cell, content, *, size, color=None, bold=False, align='l'):
        par = cell.paragraphs[0]
        _format_par(par, line=1.0, align={'r': WD_ALIGN_PARAGRAPH.RIGHT, 'c': WD_ALIGN_PARAGRAPH.CENTER}.get(align))
        _fill(par, content, size=size, color=color, bold=bold)

    @staticmethod
    def _row_flags(row, header=False):
        tr_pr = row._tr.get_or_add_trPr()
        tr_pr.append(OxmlElement('w:cantSplit'))
        if header:
            tr_pr.append(OxmlElement('w:tblHeader'))

    @staticmethod
    def _fix_widths(table, widths):
        total = int(sum(widths) * 567)
        table_width = table._tbl.tblPr.find(qn('w:tblW'))
        if table_width is None:
            table_width = OxmlElement('w:tblW')
            table._tbl.tblPr.append(table_width)
        table_width.set(qn('w:type'), 'dxa')
        table_width.set(qn('w:w'), str(total))
        for column, width in zip(table.columns, widths):
            column.width = Cm(width)

    def _after_table(self):
        """A small gap after a table (a paragraph of its own: two tables side by side would merge in Word)."""
        par = self.doc.add_paragraph()
        _format_par(par, after=0)
        par.paragraph_format.line_spacing = Pt(7)

    def kv(self, rows, *, key_width=5.3, size=8.5):
        """A two-column key / value table: shaded key cells, value cells in the report's colours."""
        table = self.doc.add_table(rows=0, cols=2)
        table.style = STYLE_TABLE
        table.autofit = False
        widths = (key_width, WIDTH - key_width)
        self._fix_widths(table, widths)
        for key, value in rows:
            row = table.add_row()
            self._row_flags(row)
            for index in (0, 1):
                row.cells[index].width = Cm(widths[index])
            _shade_cell(row.cells[0], PANEL)
            self._write_cell(row.cells[0], key, size=size, color=SOFT, bold=True)
            self._write_cell(row.cells[1], value, size=size)
        self._after_table()
        return table

    def callout(self, label, level, colour, sentences, rule):
        """The executive summary's risk box: the level on its colour, the reasoning beside it."""
        table = self.doc.add_table(rows=1, cols=2)
        table.autofit = False
        widths = (4.0, WIDTH - 4.0)
        self._fix_widths(table, widths)
        row = table.rows[0]
        self._row_flags(row)
        left, right = row.cells
        left.width, right.width = Cm(widths[0]), Cm(widths[1])
        _shade_cell(left, _hex(colour))
        left.vertical_alignment = WD_CELL_VERTICAL_ALIGNMENT.CENTER
        _cell_margins(left, 120, 140, 120, 140)
        par = left.paragraphs[0]
        _format_par(par, align=WD_ALIGN_PARAGRAPH.CENTER)
        _fill(par, label, size=8, color='FFFFFF')
        par = left.add_paragraph()
        _format_par(par, align=WD_ALIGN_PARAGRAPH.CENTER)
        _fill(par, level, size=16, color='FFFFFF', bold=True)
        _shade_cell(right, PANEL)
        _cell_borders(right, top=(RULE, 4), bottom=(RULE, 4), right=(RULE, 4))
        _cell_margins(right, 120, 160, 120, 160)
        par = right.paragraphs[0]
        _format_par(par, after=4, line=1.1)
        _fill(par, ' '.join(s for s in sentences if s), size=8.5)
        par = right.add_paragraph()
        _format_par(par, line=1.1)
        _fill(par, rule, size=8, color=MUTED)
        self._after_table()

    def panel(self, text):
        """A shaded box with one paragraph of running text (the compliance appendix's introduction)."""
        table = self.doc.add_table(rows=1, cols=1)
        table.autofit = False
        self._fix_widths(table, (WIDTH,))
        cell = table.rows[0].cells[0]
        cell.width = Cm(WIDTH)
        _shade_cell(cell, PANEL)
        _cell_borders(cell, top=(RULE, 4), bottom=(RULE, 4), left=(RULE, 4), right=(RULE, 4))
        _cell_margins(cell, 120, 160, 120, 160)
        self._write_cell(cell, text, size=8)
        self._after_table()

    def kpis(self, items, *, size=18):
        """A row of boxed figures: `[(number content, label content)]`."""
        count = len(items)
        table = self.doc.add_table(rows=1, cols=count)
        table.autofit = False
        widths = [WIDTH / count] * count
        self._fix_widths(table, widths)
        row = table.rows[0]
        self._row_flags(row)
        for cell, (number, label) in zip(row.cells, items):
            cell.width = Cm(WIDTH / count)
            _cell_borders(cell, top=('CBD5E1', 6), bottom=('CBD5E1', 6), left=('CBD5E1', 6), right=('CBD5E1', 6))
            _cell_margins(cell, 100, 60, 100, 60)
            par = cell.paragraphs[0]
            _format_par(par, align=WD_ALIGN_PARAGRAPH.CENTER)
            _fill(par, number, size=size, color=DARK, bold=True)
            par = cell.add_paragraph()
            _format_par(par, align=WD_ALIGN_PARAGRAPH.CENTER)
            _fill(par, label, size=8, color=SOFT)
        self._after_table()

    def bars(self, rows, *, label_width=3.4, count_width=3.4, bar_width=None):
        """Horizontal bars as cell shading, one small table per bar: `[(label content, count, share, colour, text)]`,
        where `count` sizes the bar against the largest."""
        bar_width = bar_width or (WIDTH - label_width - count_width)
        biggest = max([r[1] for r in rows] or [0]) or 1
        for label, count, colour, text in rows:
            fill = max(0.15, bar_width * count / biggest) if count else 0
            rest = bar_width - fill
            widths = [label_width] + ([fill] if fill else []) + ([rest] if rest > 0.01 else []) + [count_width]
            table = self.doc.add_table(rows=1, cols=len(widths))
            table.autofit = False
            self._fix_widths(table, widths)
            row = table.rows[0]
            self._row_flags(row)
            cells = row.cells
            for cell, width in zip(cells, widths):
                cell.width = Cm(width)
                _cell_margins(cell, 20, 60, 20, 60)
                cell.vertical_alignment = WD_CELL_VERTICAL_ALIGNMENT.CENTER
            self._write_cell(cells[0], label, size=8.5)
            index = 1
            if fill:
                _shade_cell(cells[index], _hex(colour))
                self._write_cell(cells[index], '', size=8)
                index += 1
            if rest > 0.01:
                self._write_cell(cells[index], '', size=8)
            self._write_cell(cells[-1], text, size=8.5, align='r')
        self._after_table()

    def severity_name(self, name):
        return _coloured(enum_label(name, 'severity'), self.severity_colours.get(name, '6B7280'), bold=True)

    def hash_lines(self, lines):
        return [{'t': lines[0] + '\n' + lines[1], 'size': 8, 'mono': True}]

    # -- contents ------------------------------------------------------------------------------------------------------

    def contents_anchor(self):
        """The contents page: its title now, its entries once the headings exist (`finish`)."""
        par = self.doc.add_paragraph(gettext('Contents'), style=STYLE_CONTENTS_TITLE)
        par.paragraph_format.page_break_before = True
        self.toc_anchor = self.doc.add_paragraph()
        _format_par(self.toc_anchor)

    def finish(self):
        """Fill the contents page (a static list of the section titles) and return the document bytes."""
        for level, text in self.toc:
            par = self.toc_anchor.insert_paragraph_before()
            _format_par(par, before=6 if level == 0 else 2, after=0)
            if level:
                par.paragraph_format.left_indent = Cm(0.7)
            _fill(par, text, size=10 if level == 0 else 8.5, color=DARK if level == 0 else '334155')
        out = io.BytesIO()
        self.doc.save(out)
        return out.getvalue()

    # -- cover, document control, approval and definitions (the shared base) ---------------------------------------------

    def cover(self, subtitle, scope_rows, tiles, note):
        v = self.v
        document = v.get('doc') or {}
        site = v.get('site_name') or ''
        generated = v.get('generated_at')

        band = self.doc.add_table(rows=1, cols=1)
        band.autofit = False
        self._fix_widths(band, (WIDTH,))
        cell = band.rows[0].cells[0]
        cell.width = Cm(WIDTH)
        _shade_cell(cell, DARK)
        _cell_margins(cell, 560, 400, 560, 400)
        par = cell.paragraphs[0]
        _format_par(par, after=26)
        par.paragraph_format.tab_stops.add_tab_stop(Cm(WIDTH - 0.8), WD_TAB_ALIGNMENT.RIGHT)
        _fill(par, [_bold(site, 'CBD5E1'), '\t', _bold(self.cls_text, 'FFFFFF')], size=10)
        par = cell.add_paragraph()
        _format_par(par, after=6, line=1.0)
        _fill(par, self.title, size=16 if len(self.title) > 56 else 24, color='FFFFFF', bold=True)
        par = cell.add_paragraph()
        _format_par(par, after=14)
        _fill(par, subtitle, size=12, color='CBD5E1')
        self._after_table()

        par = self.doc.add_paragraph()
        _format_par(par, before=18, after=14)
        logo = v.get('logo')
        if not (logo and _picture(par, logo.get('uri'), logo['width'], logo['height'])):
            _fill(par, site, size=20, color=DARK, bold=True)

        rows = [(gettext('Report number'),
                 [_bold(document.get('report_no') or gettext('Not recorded'))] +
                 ([' · ' + gettext('Revision %(n)s', n=document['revision'])] if document.get('revision') else [])),
                (gettext('Report date'), _nr(_d(generated)))] + scope_rows + [
                (gettext('Prepared by'), site)]
        if document.get('prepared_for'):
            rows.append((gettext('Prepared for'), document['prepared_for']))
        self.kv(rows, key_width=5.6, size=9)

        table = self.doc.add_table(rows=1, cols=len(tiles))
        table.autofit = False
        self._fix_widths(table, [WIDTH / len(tiles)] * len(tiles))
        row = table.rows[0]
        for cell, (number, label) in zip(row.cells, tiles):
            cell.width = Cm(WIDTH / len(tiles))
            _cell_borders(cell, top=('CBD5E1', 6), bottom=('CBD5E1', 6), left=('CBD5E1', 6), right=('CBD5E1', 6))
            _cell_margins(cell, 140, 60, 140, 60)
            par = cell.paragraphs[0]
            _format_par(par, align=WD_ALIGN_PARAGRAPH.CENTER)
            _fill(par, number, size=17, color=DARK, bold=True)
            par = cell.add_paragraph()
            _format_par(par, align=WD_ALIGN_PARAGRAPH.CENTER)
            _fill(par, label, size=8, color=SOFT)
        self._after_table()

        par = self.doc.add_paragraph()
        _format_par(par, before=24)
        stamp = self.doc.add_table(rows=1, cols=1)
        stamp.autofit = False
        stamp.alignment = WD_TABLE_ALIGNMENT.CENTER
        self._fix_widths(stamp, (7.0,))
        cell = stamp.rows[0].cells[0]
        cell.width = Cm(7.0)
        _cell_borders(cell, top=(KEV_RED, 16), bottom=(KEV_RED, 16), left=(KEV_RED, 16), right=(KEV_RED, 16))
        _cell_margins(cell, 120, 300, 120, 300)
        par = cell.paragraphs[0]
        _format_par(par, align=WD_ALIGN_PARAGRAPH.CENTER)
        _fill(par, self.cls_text, size=15, color=KEV_RED, bold=True)
        self.p(note, size=8, color=SOFT, align=WD_ALIGN_PARAGRAPH.CENTER, before=6)

        foot = self.doc.add_table(rows=1, cols=3)
        foot.autofit = False
        widths = (WIDTH / 3,) * 3
        self._fix_widths(foot, widths)
        row = foot.rows[0]
        texts = (f"{gettext('Prepared by')}: {site}", document.get('report_no') or gettext('Not recorded'),
                 _d(generated))
        for index, (cell, text) in enumerate(zip(row.cells, texts)):
            cell.width = Cm(widths[index])
            _shade_cell(cell, DARK)
            _cell_margins(cell, 130, 160, 130, 160)
            par = cell.paragraphs[0]
            _format_par(par, align=(WD_ALIGN_PARAGRAPH.LEFT, WD_ALIGN_PARAGRAPH.CENTER, WD_ALIGN_PARAGRAPH.RIGHT)[index])
            _fill(par, text, size=8, color='CBD5E1')

    def document_control(self, scope_rows):
        v = self.v
        document = v.get('doc') or {}
        requested_by = v.get('requested_by')
        generated = v.get('generated_at')
        self.h1('1. ' + gettext('Document control'), page_break=True)
        schedule = v.get('schedule')
        if schedule:
            # RPT-04-F3: a scheduled report has no person behind it; the words are the PDF's.
            if schedule.get('id') is None:
                generated_by = gettext('Scheduled report')
            elif schedule.get('cadence') == 'monthly':
                generated_by = gettext('Schedule #%(id)s (monthly)', id=schedule['id'])
            else:
                generated_by = gettext('Schedule #%(id)s (weekly)', id=schedule['id'])
        elif requested_by:
            generated_by = requested_by.get('name') or ''
            if requested_by.get('role'):
                generated_by += f" ({enum_label(requested_by['role'], 'role')})"
        else:
            generated_by = _not_recorded()
        if generated:
            generated_at = (f"{_d(generated, 'yMMMdHm')} UTC · {v['generated_local'].strftime('%H:%M')} "
                            f"({gettext('local time')})")
        else:
            generated_at = _not_recorded()
        snapshot = v.get('snapshot_lines') or ['', '']
        rows = [(gettext('Report number'), _nr(document.get('report_no'))),
                (gettext('Revision'), _nr(document.get('revision'))),
                (gettext('Generated by'), generated_by),
                (gettext('Generated at'), generated_at)] + scope_rows + [
                (gettext('Language'), v.get('language_name')),
                (gettext('Classification'), self.cls_text),
                (gettext('Data snapshot (SHA-256)'), self.hash_lines(snapshot)),
                (gettext('Verification address'), v.get('verify_url')),
                (gettext('Produced with'), gettext('Produced by %(site)s, version %(version)s.',
                                                   site=v.get('site_name'), version=document.get('app_version')))]
        self.kv(rows)
        # Word-only texts: the PDF's note names "this PDF file", and a Word file is an editable copy.
        self.note(gettext('A document cannot contain its own checksum. The report number and the data snapshot above '
                          'identify what this report was drawn from; the SHA-256 of this Word file is stored when it '
                          'is generated. To check a copy, compute its SHA-256 and compare it with the stored one at '
                          'the verification address, with the report number.'))
        self.note(gettext('This document is an editable copy: once it is changed, its checksum no longer matches, and '
                          'the verification page recognises the file only as it was issued.'))

        self.h2('1.1 ' + gettext('Approval'))
        self.note(gettext('Prepared by shows the person who requested this report. Reviewed by and Approved by are '
                          'completed by hand when the report is reviewed and approved: write the name, title and date '
                          'on the lines and sign.'))
        sig = self.doc.add_table(rows=0, cols=3)
        sig.style = 'Table Grid'
        sig.autofit = False
        self._fix_widths(sig, (WIDTH / 3,) * 3)
        row = sig.add_row()
        self._row_flags(row, header=False)
        for cell, text in zip(row.cells, (gettext('Prepared by'), gettext('Reviewed by'), gettext('Approved by'))):
            cell.width = Cm(WIDTH / 3)
            _shade_cell(cell, DARK)
            self._write_cell(cell, text, size=8.5, color='FFFFFF', bold=True)
        role = enum_label(requested_by['role'], 'role') if requested_by and requested_by.get('role') else ''
        requested_at = _d(v.get('requested_at')) if v.get('requested_at') else ''
        line, date_line = '_' * 20, '____ / ____ / ________'
        lines = [
            (gettext('Name'), (requested_by or {}).get('name') or '', line, line),
            (gettext('Title'), role, line, line),
            (gettext('Date'), requested_at, date_line, date_line),
            (gettext('Signature'), '', line, line)]
        for label, first, second, third in lines:
            row = sig.add_row()
            self._row_flags(row)
            for cell, value in zip(row.cells, (first, second, third)):
                cell.width = Cm(WIDTH / 3)
                _cell_margins(cell, 50, 100, 50, 100)
                self._write_cell(cell, [{'t': label + ': ', 'color': SOFT}, value], size=8.5)
            if label == gettext('Signature'):
                row.height = Cm(1.3)
        self._after_table()
        self.audit_sections(v.get('audit_sections') or [])

    def audit_sections(self, sections):
        """AUD-01: sections 1.2 and 1.3, the blocks `services/scan_report_audit.build` made (the PDF draws the same)."""
        for section in sections:
            self.h2(f"{section['number']} {section['title']}")
            for block in section['blocks']:
                kind = block['t']
                if kind == 'label':
                    self.p(block['text'], bold=True, size=8.5, after=2, before=4)
                elif kind == 'p':
                    self.p(block['text'], size=8.5)
                elif kind == 'ul':
                    for item in block['items']:
                        self.p('•  ' + item, size=8.5, after=2)
                elif kind == 'table':
                    self.table(block['widths'], block['header'], block['rows'], aligns=['l'] * len(block['header']))

    def definitions(self, letter, rows):
        self.h1(gettext('Appendix %(letter)s — Definitions', letter=letter))
        self.kv(rows)

    # -- parts shared by the report kinds -----------------------------------------------------------------------------

    def finding_title(self, f):
        """A finding's title cell: the category (or title) with CWE and CVE under it, and the KEV mark."""
        content = [f.get('category') or f.get('title') or '']
        if f.get('cwe') or f.get('cve'):
            content.append('\n')
            content.append(_muted(_join([f.get('cwe'), f.get('cve')], ' · ')))
            if f.get('kev'):
                content += [' ', _coloured('KEV', KEV_RED, bold=True)]
        return content

    @staticmethod
    def owasp_code(f):
        owasp = f.get('owasp') or []
        if not owasp:
            return {'t': '—', 'color': GREY}
        return owasp[0]['code'] + ('+' if len(owasp) > 1 else '')

    @staticmethod
    def location_cell(f):
        content = [_nr(f.get('location'))]
        if f.get('line'):
            content.append(f":{f['line']}")
        elif f.get('component_version'):
            content.append(f"@{f['component_version']}")
        return content

    @staticmethod
    def state_cell(f, labels):
        content = [labels[f['state']] if f.get('state') in labels else enum_label(f.get('state'), 'finding_state')]
        detail = None
        if f.get('state') == 'fixed' and f.get('closed_day'):
            detail = gettext('Closed %(date)s', date=_d(f['closed_day']))
        elif f.get('state') == 'risk_accepted' and f.get('ra_expires_day'):
            detail = gettext('Until %(date)s', date=_d(f['ra_expires_day']))
        elif f.get('first_seen_day'):
            detail = gettext('Seen %(date)s', date=_d(f['first_seen_day']))
        if detail:
            content += ['\n', _muted(detail)]
        return content

    @staticmethod
    def place(f):
        """A finding's location with its line (the short tables that have no room for the component version)."""
        return [_nr(f.get('location'))] + ([f":{f['line']}"] if f.get('line') else [])

    def top_open_table(self, items):
        """"Most severe open (or new) findings": severity, title, OWASP, location."""
        rows = [[self.severity_name(f['severity']), f.get('category') or f.get('title'), self.owasp_code(f),
                 self.place(f)] for f in items]
        self.table((2.1, 7.8, 1.7, 6.2), [gettext('Severity'), gettext('Title'), 'OWASP', gettext('Location')], rows)

    def advice_block(self, advice, note):
        self.h2(gettext('Priority recommendations'))
        if advice:
            rows = [[f'{number}.', advice_text(a)] for number, a in enumerate(advice, start=1)]
            self.table((0.9, WIDTH - 0.9), None, rows, size=8.5)
        self.note(note)

    def owasp_api_table(self, rows, state_open, intro):
        self.h2(gettext('OWASP API Security Top 10 2023'), toc=True)
        self.p(intro, size=8, color=SOFT)
        self.table((1.8, WIDTH - 1.8 - 2.2 - 2.2, 2.2, 2.2),
                   [gettext('Code'), gettext('Category'), state_open, gettext('All')],
                   [[c['code'], _nr(c.get('name')), _bold(c['open_count']), c['count']] for c in rows],
                   aligns=['l', 'l', 'r', 'r'])

    def standards_appendix(self, letter, sources, standards, *, pci=True, intro=None, page_break=True):
        self.h1(gettext('Appendix %(letter)s — Standards', letter=letter), page_break=page_break)
        if intro:
            self.note(intro)
        self.h2(gettext('How the OWASP Top 10 2025 category was found'))
        self.table((WIDTH - 2.6, 2.6), [gettext('Basis'), gettext('Findings')], [
            [gettext('A third-party component (library or operating-system package): Software Supply Chain Failures'),
             sources.get('category', 0)],
            [gettext("The scanner's own OWASP Top 10 2025 tag"), sources['tag']],
            [gettext('A tag of an earlier edition, translated to its 2025 category'), sources['edition']],
            [gettext('The weakness (CWE) the scanner reports, through the 2025 CWE mapping'), sources['cwe']],
            [gettext('Not mapped'), sources['unmapped']]], aligns=['l', 'r'])
        if standards.get('cwe_top25'):
            self.p(gettext('%(n)s findings belong to a weakness in the MITRE CWE Top 25.', n=standards['cwe_top25']))
        if pci and standards.get('pci'):
            self.h2(gettext('PCI DSS'))
            self.table((WIDTH - 2.6, 2.6), [gettext('Requirement set'), gettext('Findings')],
                       [[p['tag'], p['count']] for p in standards['pci']], aligns=['l', 'r'])

    def detail_block(self, f, rows):
        """One finding of the detail section: a title bar, the facts, the justification, description, fix, references."""
        colour = self.severity_colours.get(f.get('severity'), '6B7280')
        bar = self.doc.add_table(rows=1, cols=3)
        bar.autofit = False
        widths = (0.25, WIDTH - 0.25 - 2.6, 2.6)
        self._fix_widths(bar, widths)
        row = bar.rows[0]
        self._row_flags(row)
        edge, title, sev = row.cells
        for cell, width in zip(row.cells, widths):
            cell.width = Cm(width)
            if cell is not edge:
                _shade_cell(cell, CODE_FILL)
                _cell_margins(cell, 80, 120, 80, 120)
        _shade_cell(edge, colour)
        for cell in row.cells:
            for par in cell.paragraphs:
                par.paragraph_format.keep_with_next = True
        self._write_cell(title, f"#{f['no']} · {f.get('category') or f.get('title')}", size=9.5, bold=True, color=DARK)
        self._write_cell(sev, self.severity_name(f['severity']), size=9, align='r')
        title.paragraphs[0].paragraph_format.keep_with_next = True
        facts = self.doc.add_table(rows=0, cols=2)
        facts.style = STYLE_TABLE
        facts.autofit = False
        fact_widths = (WIDTH * 0.24, WIDTH * 0.76)
        self._fix_widths(facts, fact_widths)
        for key, value in rows:
            line = facts.add_row()
            self._row_flags(line)
            for index in (0, 1):
                line.cells[index].width = Cm(fact_widths[index])
            self._write_cell(line.cells[0], key, size=8, color=SOFT)
            self._write_cell(line.cells[1], value, size=8)
        self._after_table()
        text = f.get('text') or {}
        fp = f.get('false_positive')
        if f.get('state') == 'false_positive' and fp:
            self.p(gettext('Justification'), size=8, bold=True, color=DARK, after=1, keep_next=True)
            for para in fp.get('justification') or []:
                self.p(para, size=8, after=2)
        if text.get('description'):
            self.p(gettext('Description'), size=8, bold=True, color=DARK, after=1, keep_next=True)
            self.segments(text['description'])
        if text.get('recommendation'):
            box = self.doc.add_table(rows=1, cols=1)
            box.autofit = False
            self._fix_widths(box, (WIDTH,))
            cell = box.rows[0].cells[0]
            cell.width = Cm(WIDTH)
            _shade_cell(cell, PANEL)
            _cell_borders(cell, top=('CBD5E1', 6), bottom=('CBD5E1', 6), left=('CBD5E1', 6), right=('CBD5E1', 6))
            _cell_margins(cell, 80, 140, 80, 140)
            par = cell.paragraphs[0]
            _format_par(par, after=2)
            _fill(par, gettext('Recommended fix'), size=8, color=DARK, bold=True)
            self.segments(text['recommendation'], container=cell)
            self._after_table()
        if text.get('references'):
            self.p(gettext('References'), size=8, bold=True, color=DARK, after=1, keep_next=True)
            for url in text['references']:
                self.p(url, size=8, color=MUTED, after=1)

    def owasp_fact(self, f):
        if f.get('owasp'):
            return '; '.join(f"{o['code']} {o.get('name') or ''}".strip() for o in f['owasp'])
        return gettext('Not mapped')

    def cve_fact(self, f):
        content = [f['cve']]
        if f.get('kev'):
            content += [' · ', _coloured('KEV', KEV_RED, bold=True)]
        if f.get('epss') is not None:
            content.append(f" · EPSS {f['epss'] * 100:.1f}%")
        if f.get('cvss'):
            content.append(f" · CVSS {f['cvss']}")
        return content

    def common_facts(self, f, labels, *, status=True, with_compliance=False):
        """The fact rows an environment and a comparison share, in the template's order."""
        rows = []
        if status:
            state = labels.get(f.get('state')) or enum_label(f.get('state'), 'finding_state')
            if f.get('state') == 'fixed' and f.get('closed_day'):
                state += ' · ' + gettext('Closed %(date)s', date=_d(f['closed_day']))
            rows.append((gettext('Status'), state))
        if f.get('location'):
            location = f['location'] + (f":{f['line']}" if f.get('line') else '') + (
                f" @ {f['component_version']}" if f.get('component_version') else '')
            rows.append((gettext('Location'), location))
        if f.get('cwe'):
            rows.append(('CWE', f['cwe']))
        if f.get('cve'):
            rows.append(('CVE', self.cve_fact(f)))
        rows.append((gettext('OWASP Top 10 2025'), self.owasp_fact(f)))
        mapped = f.get('compliance_lines') if with_compliance else None
        if mapped:
            pci = []
            for e in mapped.get('pci') or []:
                entry = e['req']
                if e.get('cls_name'):
                    entry += f" ({e['cls']} — {e['cls_name']})"
                elif e.get('name'):
                    entry += f" {e['name']}"
                pci.append(entry)
            rows.append((gettext('PCI DSS v4.0.1'), '; '.join(pci) if pci else gettext('Not mapped')))
            rows.append((gettext('ISO/IEC 27001:2022'),
                         '; '.join(f"{e['ctrl']}" + (f" {e['name']}" if e.get('name') else '')
                                   for e in mapped.get('iso') or [])))
        if f.get('owasp_api'):
            rows.append((gettext('OWASP API Security Top 10 2023'),
                         '; '.join(f"{o['code']} {o.get('name') or ''}".strip() for o in f['owasp_api'])))
        if f.get('scanner_id'):
            rows.append((gettext('Scanner identifier'), {'t': f['scanner_id'], 'size': 7}))
        fortify = f.get('fortify')
        if fortify:
            value = enum_label(fortify.get('folder'), 'severity')
            if fortify.get('impact') is not None and fortify.get('likelihood') is not None:
                value += ' · ' + gettext('impact %(impact)s, likelihood %(likelihood)s', impact=fortify['impact'],
                                         likelihood=fortify['likelihood'])
            rows.append((gettext('Fortify priority'), value))
        rows.append((gettext('First seen'), _nr(_d(f.get('first_seen_day')))))
        ra = f.get('risk_acceptance')
        if f.get('state') == 'risk_accepted' and ra:
            if ra.get('approved_by'):
                text = gettext('Approved by %(name)s', name=ra['approved_by'])
                if ra.get('approver_role'):
                    text += f" ({enum_label(ra['approver_role'], 'role')})"
                if f.get('ra_approved_day'):
                    text += ' · ' + _d(f['ra_approved_day'])
            else:
                text = gettext('Approved by an automatic rule')
            text += '\n' + (gettext('Valid until %(day)s', day=_d(f['ra_expires_day'])) if f.get('ra_expires_day')
                            else gettext('No end date'))
            rows.append((gettext('Risk acceptance'), text))
        if f.get('fortify_note'):
            rows.append((gettext('Severity source'), gettext('Scanner severity (InstanceSeverity)')))
        return rows


# -- sentences shared by the kinds --------------------------------------------------------------------------------------

def rule_text():
    """The overall risk level's rule, as the executive summary prints it."""
    return gettext('Rule: Critical when an open Critical finding exists; otherwise High when an open High finding or an '
                   'open finding in the CISA KEV catalogue exists; otherwise Medium when an open Medium finding '
                   'exists; otherwise Low while any finding is open. Only open findings count.')


def advice_text(a):
    """One priority recommendation as a sentence (environment, comparison and project/product reports)."""
    kind = a['kind']
    if kind == 'riskiest':
        listed = '; '.join(f"{e['label']} ({e['risk_label']}, {gettext('%(open)s open', open=e['open'])})"
                           for e in a['environments'])
        return f"{gettext('Start with the riskiest environments:')} {listed}."
    if kind == 'critical':
        text = gettext('Fix the %(n)s open Critical findings first.', n=a['n'])
        if a.get('groups'):
            text += ' ' + gettext('Largest groups:') + ' ' + ', '.join(f"{g['label']} ({g['n']})"
                                                                       for g in a['groups']) + '.'
        return text
    if kind == 'kev':
        return gettext('%(n)s open findings concern vulnerabilities in the CISA Known Exploited Vulnerabilities '
                       'catalogue: they are exploited in the wild and take priority regardless of severity.', n=a['n'])
    if kind == 'no_run':
        return gettext('Environments with no scan run: %(n)s. Scan them: until then nothing is known about their '
                       'risk.', n=a['n'])
    if kind == 'owasp':
        return gettext('%(code)s %(name)s: %(open)s open findings (%(critical)s Critical, %(high)s High). Address '
                       'this category as a whole; the findings share a cause and a fix.', code=a['code'],
                       name=a.get('name') or '', open=a['open'], critical=a['critical'], high=a['high'])
    if kind == 'high':
        return gettext('No Critical finding is open; the %(n)s open High findings come first.', n=a['n'])
    if kind == 'risk_accepted':
        text = gettext('%(n)s findings are under an approved risk acceptance.', n=a['n'])
        if a.get('first_end_day'):
            return text + ' ' + gettext('The earliest acceptance ends on %(day)s; review it before then.',
                                        day=_d(a['first_end_day']))
        return text + ' ' + gettext('At least one acceptance has no end date.')
    if kind == 'clean':
        return gettext('No finding is open in this scope. Keep the scan in the delivery pipeline so a new finding is '
                       'caught at the next run.')
    return ''


def _severity_bar_rows(w, bars):
    return [(w.severity_name(b['severity']), b['count'], b['colour'], f"{b['count']} ({b['share']}%)") for b in bars]


def _owasp_table(w, v):
    """The OWASP Top 10 2025 table of the environment and project/product reports."""
    owasp, counts, labels = v['owasp'], v['counts'], v['state_labels']
    head = [gettext('Code'), gettext('Category')] + [enum_label(s, 'severity') for s in v['severities']] + [
        labels['open'], gettext('All')]
    widths = (1.3, WIDTH - 1.3 - 7 * 1.45) + (1.45,) * 7
    rows = []
    for c in owasp['categories']:
        row = [('—' if c['unmapped'] else c['code']), gettext('Not mapped') if c['unmapped'] else c['name']]
        row += [c['open'][s] for s in v['severities']]
        row += [_bold(c['open_count']), c['count']]
        rows.append({'cells': row, 'color': None if c['count'] else GREY})
    total = ['', gettext('Total')] + [counts['matrix'][s]['open'] for s in v['severities']] + [
        counts['by_state']['open'], counts['total']]
    rows.append({'cells': total, 'fill': PANEL, 'bold': True})
    w.table(widths, head, rows, aligns=['l', 'l'] + ['r'] * 7)


# -- the environment report ------------------------------------------------------------------------------------------------

def _environment_path(scope):
    return (f"{scope['product']} › " if scope.get('product') else '') + f"{scope['project']} › {scope['environment']}"


def _scan_dates(v):
    if v.get('first_scan_day') and v.get('last_scan_day') and v['first_scan_day'] != v['last_scan_day']:
        return f"{_d(v['first_scan_day'])} – {_d(v['last_scan_day'])}"
    return _nr(_d(v.get('last_scan_day')))


def _findings_included(v):
    options = v['options']
    return (', '.join(enum_label(s, 'finding_state') for s in options['states']) + '; ' +
            gettext('severity %(severity)s and above', severity=enum_label(options['min_severity'], 'severity')))


def _environment_report(w, v):
    scope, counts, labels = v['scope'], v['counts'], v['state_labels']
    streams = v['streams']
    appendix = v['appendix']
    if scope.get('mode') == 'latest':
        mode = gettext('the latest scan run of each scanner stream')
    elif scope.get('mode') == 'import':
        mode = ', '.join(gettext('scan run %(id)s', id=s['import']['id']) for s in streams)
    else:
        mode = gettext('the current state of the environment')

    scanner = ', '.join(v['scanners']) if v.get('scanners') else _nr(scope.get('scanner'))
    w.cover(_environment_path(scope), [
        (gettext('Scan date'), _scan_dates(v)), (gettext('Scanner'), scanner),
        (gettext('Product'), _nr(scope.get('product'))), (gettext('Project'), scope['project']),
        (gettext('Environment'), scope['environment'])], [
        (counts['total'], gettext('Findings')), (counts['by_state']['open'], labels['open']),
        (_coloured(v['risk_label'], v['risk_colour']), gettext('Overall risk level')),
        (counts['by_severity']['Critical'] + counts['by_severity']['High'], gettext('Critical and High'))],
        gettext('This document contains security findings of the named environment. It is intended for the party it '
                'was prepared for.'))
    w.contents_anchor()
    w.document_control([
        (gettext('Scope'), f"{_environment_path(scope)}; {scope.get('scanner') or gettext('all scanners')}; {mode}"),
        (gettext('Findings included'), _findings_included(v)),
        (gettext('Findings grouped by'), gettext('OWASP Top 10 2025 category') if v['group_by'] == 'owasp2025'
         else gettext('Severity'))])

    # 2 · Executive summary
    w.h1('2. ' + gettext('Executive Summary'), page_break=True)
    by_state = counts['by_state']
    sentences = [gettext('This report covers %(total)s findings recorded for environment %(environment)s of project '
                         '%(project)s. Of these, %(open)s are open, %(fixed)s fixed, %(accepted)s risk accepted, '
                         '%(dismissed)s false positives and %(out)s out of scope.', total=counts['total'],
                         project=scope['project'], environment=scope['environment'], open=by_state['open'],
                         fixed=by_state['fixed'], accepted=by_state['risk_accepted'],
                         dismissed=by_state['false_positive'], out=by_state['out_of_scope'])]
    if counts.get('kev_open'):
        sentences.append(gettext('%(kev)s open findings are listed in the CISA Known Exploited Vulnerabilities '
                                 'catalogue.', kev=counts['kev_open']))
    if v.get('last_scan_day'):
        sentences.append(gettext('The latest scan run covered here is dated %(day)s.', day=_d(v['last_scan_day'])))
    if v.get('compliance'):
        sentences.append(gettext('Appendix %(letter)s relates the findings to PCI DSS v4.0.1 and ISO/IEC 27001:2022, '
                                 'for information only.', letter=appendix['compliance']))
    if counts.get('new_in_run') is not None:
        if counts.get('new_runs') == 1:
            sentences.append(gettext('Findings first reported in this run: %(n)s.', n=counts['new_in_run']))
        else:
            sentences.append(gettext('Findings first reported in the latest run of each scanner: %(n)s.',
                                     n=counts['new_in_run']))
    w.callout(gettext('Overall risk level'), v['risk_label'], v['risk_colour'], sentences, rule_text())
    w.kpis([(counts['total'], gettext('Findings'))] + [(by_state[s], labels[s]) for s in
                                                       ('open', 'fixed', 'risk_accepted', 'false_positive')])
    w.h2(gettext('Findings by severity'))
    w.bars(_severity_bar_rows(w, v['bars']))
    w.advice_block(v['advice'], gettext('The recommendations are derived from the counts in this report: open findings '
                                        'by severity, the KEV catalogue, the OWASP Top 10 2025 categories with the '
                                        'most open findings, and risk-acceptance end dates.'))
    w.h2(gettext('Most severe open findings'))
    if v['top_open']:
        w.top_open_table(v['top_open'])
    else:
        w.note(gettext('There are no open findings in this scope.'))

    # 3 · Scope and method
    w.h1('3. ' + gettext('Scope and Method'))
    w.kv([(gettext('Product'), _nr(scope.get('product'))), (gettext('Project'), scope['project']),
          (gettext('Environment'), scope['environment']),
          (gettext('Source repository'), _nr(scope.get('scm_uri')))])
    if not streams:
        w.note(gettext('No scan run is recorded for this environment; the report shows the current state of its '
                       'findings.'))
    for s in streams:
        _stream_block(w, v, s)

    # 4 · OWASP Top 10 2025
    w.h1('4. ' + gettext('OWASP Top 10 2025'), page_break=True)
    w.p(gettext("%(mapped)s of %(total)s findings are placed in an OWASP Top 10 2025 category, by what the finding is (a "
                "third-party component), by the scanner's tag or by the weakness (CWE) it reports; Appendix %(letter)s says how many came from each. A finding with "
                "several categories is counted under the first; all of them are shown in its details. The severity "
                "columns count open findings.", mapped=v['owasp']['mapped'], total=counts['total'],
                letter=appendix['standards']))
    _owasp_table(w, v)
    for c in v['owasp']['categories']:
        if not c['count']:
            continue
        w.h2(gettext('Not mapped to a category') if c['unmapped'] else f"{c['code']} — {c['name']}", toc=True)
        if c['unmapped']:
            w.p(gettext('The scanner gave these findings no OWASP tag and their weakness (CWE) has no place in the '
                        '2025 edition; they are counted here, not dropped.'), size=8, color=SOFT)
        elif c.get('summary'):
            w.p(c['summary'], size=8, color=SOFT)
        note = gettext('%(open)s open of %(total)s findings.', open=c['open_count'], total=c['count'])
        if c['count'] > len(c['top']):
            note += ' ' + gettext('The %(shown)s most important are listed; the finding table has all of them.',
                                  shown=len(c['top']))
        w.note(note)
        w.table((1.1, 1.9, 6.8, 5.4, 2.6), [gettext('No.'), gettext('Severity'), gettext('Title'),
                                             gettext('Location'), gettext('Status')],
                [[f['no'], w.severity_name(f['severity']),
                  [f.get('category') or f.get('title')] + (['\n', _muted(f['cwe'])] if f.get('cwe') else []),
                  w.place(f), labels[f['state']]]
                 for f in c['top']])
    if v['owasp']['api']:
        w.owasp_api_table(v['owasp']['api'], labels['open'],
                          gettext('The scanner tagged these findings with the OWASP API Security Top 10 2023; a '
                                  'finding may also appear in a Top 10 2025 category above.'))

    # 5 · Distribution
    w.h1('5. ' + gettext('Severity and Status Distribution'))
    states = v['states']
    head = [gettext('Severity')] + [enum_label(s, 'finding_state') for s in states] + [gettext('Total')]
    if v['has_fortify']:
        head.append(gettext('Fortify priority'))
    widths = [2.6] + [2.3] * len(states) + [1.9] + ([2.2] if v['has_fortify'] else [])
    widths[0] += WIDTH - sum(widths)
    rows = []
    for name in v['severities']:
        row = [w.severity_name(name)] + [counts['matrix'][name][s] for s in states] + [_bold(counts['by_severity'][name])]
        if v['has_fortify']:
            row.append(counts['fortify_folders'][name])
        rows.append(row)
    total = [gettext('Total')] + [counts['by_state'][s] for s in states] + [counts['total']]
    if v['has_fortify']:
        total.append(sum(counts['fortify_folders'].values()))
    rows.append({'cells': total, 'fill': PANEL, 'bold': True})
    w.table(widths, head, rows, aligns=['l'] + ['r'] * (len(head) - 1))
    table = v.get('category_table')
    if table:
        w.h2(gettext('Issues by category'))
        w.p(gettext('The findings grouped by the category the scanner names, most severe first. The severity columns '
                    'count open findings.'), size=8)
        head = [gettext('Category')] + [enum_label(s, 'severity') for s in v['severities']] + [labels['open'],
                                                                                              gettext('All')]
        widths = (WIDTH - 7 * 1.45,) + (1.45,) * 7
        rows = [{'cells': [[c['name']] + (['\n', _muted(c['cwe'])] if c.get('cwe') else [])] +
                 [c['open'][s] for s in v['severities']] + [_bold(c['open_count']), c['count']],
                 'color': None if c['open_count'] else GREY} for c in table['rows']]
        w.table(widths, head, rows, aligns=['l'] + ['r'] * 7)
        if table.get('more'):
            w.note(gettext('The first %(shown)s of %(total)s categories.', shown=len(table['rows']),
                           total=table['total']))
        if table.get('uncategorised'):
            w.note(gettext('%(n)s findings come from scanners that name no category and are not in this table.',
                           n=table['uncategorised']))

    # 6 · Findings
    w.h1('6. ' + gettext('Findings'), page_break=True)
    if v['findings']:
        w.note(gettext('Grouped by OWASP Top 10 2025 category, most severe first within each group; the numbering runs '
                       'through the whole report.') if v['group_by'] == 'owasp2025' else
               gettext('Ordered by severity, most severe first; the numbering runs through the whole report.'))
        has_fortify = v['has_fortify']
        widths = (0.9, 1.7, 5.0 if has_fortify else 6.6, 1.2, 4.6, 2.8) + ((1.6,) if has_fortify else ())
        head = [gettext('No.'), gettext('Severity'), gettext('Title'), 'OWASP', gettext('Location'), gettext('Status')]
        if has_fortify:
            head.append(gettext('Fortify folder'))
        for g in v['groups']:
            rows = []
            if g['code']:
                label = gettext('Not mapped to a category') if g['unmapped'] else f"{g['code']} — {g['name']}"
                rows.append({'cells': [f"{label} ({len(g['findings'])})"], 'fill': RULE, 'bold': True,
                             'merge': [(0, len(widths) - 1)]})
            for f in g['findings']:
                cells = [f['no'], w.severity_name(f['severity']), w.finding_title(f), w.owasp_code(f),
                         w.location_cell(f), w.state_cell(f, labels)]
                if has_fortify:
                    cells.append(enum_label(f['fortify']['folder'], 'severity') if f.get('fortify') else '')
                rows.append(cells)
            w.table(widths, head, rows, size=7.5)
    else:
        w.note(gettext('No findings match the chosen scope, states and severity.'))

    # 7 · Finding details
    if v['detail_findings']:
        w.h1('7. ' + gettext('Finding Details'), page_break=True)
        detailed = v.get('detailed')
        if detailed and detailed['total'] > detailed['shown']:
            w.note(gettext('Details are given for the %(shown)s most severe of %(total)s findings; the table above '
                           'lists all of them.', shown=detailed['shown'], total=detailed['total']))
        for g in v['groups']:
            if g['code'] and g['details']:
                w.h2(gettext('Not mapped to a category') if g['unmapped'] else f"{g['code']} — {g['name']}")
            for f in g['details']:
                w.detail_block(f, w.common_facts(f, labels, with_compliance=True))

    # Appendices
    w.standards_appendix(appendix['standards'], v['owasp']['sources'], v['standards'],
                         pci=bool(v['standards'].get('pci')) and not v.get('compliance'))
    if v.get('compliance'):
        _compliance_appendix(w, v)
    if appendix.get('hidden'):
        _hidden_appendix(w, v)
    if appendix.get('command'):
        _command_appendix(w, v)
    w.definitions(appendix['definitions'], _definition_rows(v, environment=True))


def _stream_block(w, v, s):
    m, imp = s['meta'], s.get('import') or {}
    manual = s.get('manual_scan') or {}
    heading = gettext('Scan stream: %(tool)s', tool=s['tool'])
    if s.get('test_title') and s['test_title'] != s['tool']:
        heading += f" — {s['test_title']}"
    if s.get('older'):
        heading += f" ({gettext('older stream')})"
    w.h2(heading)
    if s.get('older'):
        w.p(gettext('This stream was last scanned on %(last)s. Its scanner has run since (latest %(newer)s) under '
                    'another title or service, so this is not a current scan. Its findings are still listed in this '
                    'report.', last=_d(s.get('scan_day')), newer=_d(s.get('newer_scan_day'))), size=8, color=MUTED)
    if m.get('scan_host'):
        host = m['scan_host'].get('hostname') or _not_recorded()
        host = [host] + ([f" ({m['scan_host']['platform']})"] if m['scan_host'].get('platform') else [])
    else:
        host = _not_recorded()
    if s.get('started_at'):
        scan_time = f"{_d(s['started_at'], 'yMMMdHm')} ({gettext('start')})"
    elif s.get('report_generated_at'):
        scan_time = f"{_d(s['report_generated_at'], 'yMMMdHm')} ({gettext('report written')})"
    else:
        scan_time = _not_recorded()
    if m.get('tool_version') or manual.get('scanner_version'):
        scanner_version = m.get('tool_version') or manual.get('scanner_version')
    elif s.get('version_not_in_report'):
        scanner_version = gettext('Not recorded (this scanner does not write its version into its report)')
    else:
        scanner_version = _not_recorded()
    rows = [(gettext('Scanner'), _nr(s.get('tool'))), (gettext('Scanner version'), scanner_version)]
    if (s.get('runs') or 0) > 1:
        rows.append((gettext('Runs covered'),
                     gettext('%(n)s runs, %(first)s to %(last)s; this section describes the latest.',
                             n=s['runs'], first=_d(s.get('first_scan_day')), last=_d(s.get('scan_day')))))
    if m.get('ruleset_version') or manual.get('ruleset_version'):
        rows.append((gettext('Rule pack version'), m.get('ruleset_version') or manual.get('ruleset_version')))
    rows += [(gettext('Scan date'), _nr(_d(s.get('scan_day')))), (gettext('Scan time (UTC)'), scan_time),
             (gettext('Scan host'), host)]

    def present(value):
        return value is not None and value != ''
    if present(m.get('scan_duration_s')):
        rows.append((gettext('Scan duration'), gettext('%(seconds)s s', seconds=m['scan_duration_s'])))
    if present(m.get('files_scanned')):
        rows.append((gettext('Files scanned'), m['files_scanned']))
    if present(m.get('loc')):
        rows.append((gettext('Lines of code'), m['loc']))
    if m.get('paths_scanned'):
        rows.append((gettext('Paths scanned'), m['paths_scanned']))
    if m.get('source_base_path'):
        rows.append((gettext('Source root'), m['source_base_path']))
    if m.get('build_label'):
        rows.append((gettext('Build label'), m['build_label']))
    if m.get('scan_policy'):
        policy = m['scan_policy']
        if m.get('filtered_categories'):
            policy += ' · ' + gettext('excludes %(total)s categories (Appendix %(letter)s)',
                                      total=m.get('filtered_categories_total'), letter=v['appendix']['hidden'])
        rows.append((gettext('Scan policy'), policy))
    if m.get('scan_filter'):
        rows.append((gettext('Filter file'), m['scan_filter']))
    if s.get('definition_label'):
        rows.append((gettext('Scan definition'), s['definition_label']))
    if s.get('left_out'):
        rows.append((gettext('Left out'), '\n'.join(s['left_out'])))
    if m.get('artifact_name'):
        rows.append((gettext('Scanned artifact'),
                     m['artifact_name'] + (f" ({m['artifact_type']})" if m.get('artifact_type') else '')))
    if m.get('report_uuid'):
        rows.append((gettext('Report identifier'), {'t': m['report_uuid'], 'size': 7}))
    rows += [(gettext('Branch or tag'), _nr(s.get('branch_tag'))),
             (gettext('Commit'), _nr(s.get('commit_hash') or manual.get('commit_sha'))),
             (gettext('CI build number'), _nr(s.get('build_id')))]
    if s.get('version'):
        rows.append((gettext('Application version'), s['version']))
    status = imp.get('status') if imp.get('status') else _not_recorded()
    status = [status]
    if imp.get('findings_parsed') is not None:
        status.append(' · ' + gettext('%(n)s findings read from the report', n=imp['findings_parsed']))
    importer = imp.get('importer')
    if importer and importer.get('type') == 'api_token':
        imported_by = gettext('API token %(prefix)s', prefix=importer.get('token_prefix') or '')
        if importer.get('name'):
            imported_by += f" ({importer['name']})"
    else:
        imported_by = _nr(importer.get('name') if importer else None)
    rows += [(gettext('Import status'), status), (gettext('Imported by'), imported_by),
             (gettext('Imported at'), [_nr(_d(s.get('imported_at'), 'yMMMdHm')), ' UTC' if s.get('imported_at') else '']),
             (gettext('Uploaded file (SHA-256)'), _nr(imp.get('artifact_sha256')))]
    w.kv(rows)
    if m.get('rulepacks'):
        w.p(gettext('Rule packs'), size=8, bold=True, color=DARK, after=1, keep_next=True)
        w.table((WIDTH * 0.75, WIDTH * 0.25), [gettext('Name'), gettext('Version')],
                [[rp['name'], _nr(rp.get('version'))] for rp in m['rulepacks']])
    if s.get('data_sources'):
        w.p(gettext('Vulnerability data used'), size=8, bold=True, color=DARK, after=1, keep_next=True)
        w.table((WIDTH * 0.6, WIDTH * 0.4), [gettext('Source'), gettext('Updated')],
                [[d['name'], _nr(_d(d.get('when')))] for d in s['data_sources']])


def _compliance_appendix(w, v):
    c, labels, appendix = v['compliance'], v['state_labels'], v['appendix']
    w.h1(gettext('Appendix %(letter)s — Compliance Mapping', letter=appendix['compliance']), page_break=True)
    w.panel(gettext("This appendix is for information only. It relates the findings to the requirements of PCI "
                            "DSS %(pci)s and the controls of %(iso)s through their OWASP Top 10 2025 category and the "
                            "scanner's own tags (mapping version %(version)s, kept by %(site)s). It is not a statement "
                            "that any requirement is or is not met: compliance is assessed by an authorised assessor, "
                            "such as a QSA or a certification body.", site=v['site_name'], version=c['mapping_version'],
                            pci=c['pci_edition'], iso=c['iso_edition']))
    w.h2(gettext('This report as evidence'))
    w.p(gettext('This document can be used as evidence for:'), size=8)
    w.kv([(f"{e['scheme_label']} {e['code']}", e['name'] or '') for e in c['evidence']])

    def tops(items):
        return ', '.join(f"#{f['no']}" for f in items)
    w.h2(f"{gettext('PCI DSS')} {c['pci_edition']}")
    rows = []
    for r in c['pci']:
        basis = []
        if r['by_basis'].get('tag'):
            basis.append(gettext('scanner tag %(n)s', n=r['by_basis']['tag']))
        if r['by_basis'].get('category'):
            basis.append(gettext('category %(n)s', n=r['by_basis']['category']))
        if r['by_basis'].get('cve'):
            basis.append(gettext('CVE rule %(n)s', n=r['by_basis']['cve']))
        rows.append({'cells': [_bold(r['req']), r.get('name') or '', r['open'], r['total'], '\n'.join(basis),
                               tops(r['top'])], 'color': None if r['total'] else GREY})
    rows.append({'cells': [gettext('Not mapped to a requirement'), c['pci_unmapped']['open'],
                           c['pci_unmapped']['total'], ''], 'fill': PANEL, 'bold': True, 'merge': [(0, 1), (4, 5)]})
    w.table((2.0, 4.8, 1.3, 1.3, 4.0, 4.4), [gettext('Requirement'), gettext('Name'), labels['open'],
                                              gettext('Total'), gettext('Basis'), gettext('Most severe findings')],
            rows, aligns=['l', 'l', 'r', 'r', 'l', 'l'])
    w.note(gettext('A finding is counted under every requirement and control it relates to, so the totals can be '
                   'higher than the number of findings. Finding numbers refer to the table of findings.'))
    w.h2(gettext('Requirement 6.2.4: attack classes'))
    w.table((1.6, 8.2, 1.6, 1.6, 4.8), [gettext('Class'), gettext('Name'), labels['open'], gettext('Total'),
                                        gettext('Most severe findings')],
            [{'cells': [_bold(f"({k['cls']})"), k.get('name') or '', k['open'], k['total'], tops(k['top'])],
              'color': None if k['total'] else GREY} for k in c['pci_classes']], aligns=['l', 'l', 'r', 'r', 'l'])
    w.note(gettext('Class (f) holds the open findings with a CVE that are in the CISA KEV catalogue or rated Critical '
                   'or High.'))
    w.h2(f"{c['iso_edition']} — {gettext('Annex A controls')}")
    w.table((1.8, 7.2, 1.6, 1.6, 5.6), [gettext('Control'), gettext('Name'), labels['open'], gettext('Total'),
                                        gettext('Most severe findings')],
            [{'cells': [_bold(r['ctrl']), r.get('name') or '', r['open'], r['total'], tops(r['top'])],
              'color': None if r['total'] else GREY} for r in c['iso']], aligns=['l', 'l', 'r', 'r', 'l'])
    w.note(gettext("General rule: a finding with a CVE is counted under A.8.8 and under PCI DSS 6.3.1 (and 6.3.3 while "
                   "it is open); a finding without a CVE under A.8.28. The OWASP Top 10 2025 category adds its own "
                   "requirements and controls. A requirement named by the scanner's own tag is counted whatever the "
                   "category."))
    if c.get('regulatory_context'):
        w.h2(gettext('Regulatory context (Türkiye)'))
        w.p(gettext('The provisions below ask for the kind of activity this report records: vulnerability scanning, '
                    'source code review and keeping the evidence. This document can be used as a record of that '
                    'activity. It does not assess whether any provision is met, and it relates no finding to a '
                    'provision.'), size=8)
        groups = [
            (gettext('Regulation on Information Systems of Banks and Electronic Banking Services (BDDK)'), [
                gettext('Article 16: vulnerabilities and patch management'),
                gettext('Article 18(7): independent penetration testing'),
                gettext('Article 22(4): security in the software development life cycle'),
                gettext('Article 24(3)(b): reviews with high assurance, source code review included')]),
            (gettext('Communiqué on Information Systems Management (SPK, VII-128.9)'), [
                gettext('Article 8(4): timely information on technical vulnerabilities and vulnerability assessment'),
                gettext('Article 8(5): penetration testing at least once a year'),
                gettext('Article 25(1)(a): written security requirements for development and acquisition')]),
            (gettext('Information and Communication Security Guide (Digital Transformation Office)'), [
                gettext('Section 3.2.6.7: source code security analysis'),
                gettext('Section 3.2.6.8: secure software development')])]
        table = w.table((WIDTH * 0.42, WIDTH * 0.58), [gettext('Regulation'), gettext('Provision')],
                        [[title if n == 0 else '', provision] for title, provisions in groups
                         for n, provision in enumerate(provisions)])
        first = 1
        for _title, provisions in groups:
            if len(provisions) > 1:
                table.cell(first, 0).merge(table.cell(first + len(provisions) - 1, 0))
            first += len(provisions)


def _hidden_appendix(w, v):
    w.h1(gettext('Appendix %(letter)s — Categories Excluded by the Scan Policy', letter=v['appendix']['hidden']))
    for s in v['streams']:
        m = s['meta']
        if not m.get('filtered_categories'):
            continue
        w.h2(s['tool'] + (f" — {m['scan_policy']}" if m.get('scan_policy') else ''))
        text = gettext("The scan policy excludes %(total)s categories from the scanner's own report: these findings are "
                       "not in this document.", total=m.get('filtered_categories_total'))
        if m.get('filtered_categories_total') and m['filtered_categories_total'] > len(m['filtered_categories']):
            text += ' ' + gettext('The first %(n)s are listed.', n=len(m['filtered_categories']))
        w.p(text, size=8)
        names = list(m['filtered_categories'])
        names += [''] * (-len(names) % 3)
        w.table((WIDTH / 3,) * 3, None, [names[i:i + 3] for i in range(0, len(names), 3)], size=7.5)


def _command_appendix(w, v):
    w.h1(gettext('Appendix %(letter)s — Command Line and Warnings', letter=v['appendix']['command']))
    for s in v['streams']:
        m = s['meta']
        w.h2(s['tool'] + (f" — {s['test_title']}" if s.get('test_title') and s['test_title'] != s['tool'] else ''))
        w.p(gettext('Command line'), size=8, bold=True, color=DARK, after=1, keep_next=True)
        if m.get('command_line'):
            w.code([' '.join(str(x) for x in m['command_line'])])
        else:
            w.p(_not_recorded(), size=8)
        w.p(gettext('Warnings'), size=8, bold=True, color=DARK, after=1, keep_next=True)
        if m.get('warnings'):
            if m.get('warnings_count') and m['warnings_count'] > len(m['warnings']):
                w.p(gettext('The first %(shown)s of %(total)s warnings.', shown=len(m['warnings']),
                            total=m['warnings_count']), size=8, color=MUTED)
            for warning in m['warnings']:
                w.p(warning, size=8, after=2)
        elif m.get('warnings_count') is not None and m['warnings_count'] == 0:
            w.p(gettext('None reported'), size=8)
        else:
            w.p(_not_recorded(), size=8)


def _definition_rows(v, *, environment=False, comparison=False, portfolio=False):
    labels = v['state_labels']
    rows = []
    if comparison:
        bl = v['bucket_labels']
        rows += [
            (gettext('Baseline'), gettext('The earlier point of the comparison: a report of the environment or one of '
                                          'its scan runs.')),
            (gettext('Target'), gettext('The later point of the comparison: the latest scan, a later report or a later '
                                        'scan run.')),
            (bl['new'], gettext('Held by the target and not by the baseline. Reopened marks a finding that was fixed '
                                'before, or reactivated by a later scan, and is open again.')),
            (bl['fixed'], gettext('Held by the baseline and fixed at the target. A finding the target scan did not '
                                  'report is fixed only when that scan closed it or it was marked as mitigated.')),
            (bl['changed'], gettext('Held by the baseline with another status at the target: risk accepted, false '
                                    'positive, out of scope, or open again.')),
            (bl['ongoing'], gettext('Held by both points with the same status.')),
            (bl['unseen_open'], gettext('Held by the baseline, not reported by the scan runs of the target and not '
                                        'fixed. A scan that covered only some paths, failed or arrived late closes '
                                        'nothing, so these findings are shown apart and never counted as fixed.')),
            (gettext('Baseline states'), gettext('The status of a finding at the baseline is the one in the data '
                                                 'snapshot of the baseline report. When the baseline has none, it is '
                                                 'worked out from the dates of risk acceptances, false-positive '
                                                 'decisions, lifecycle events and scan runs; a † marks a finding for '
                                                 'which no record dates a decision.')),
            (gettext('Same finding'), gettext("The same record in the dashboard. A scanner's own identifier is matched "
                                              "first, then the identity hash, so a finding that moved in the source "
                                              "code keeps its place. A finding deleted since the baseline is matched "
                                              "only through the baseline snapshot, by its scanner identifier and "
                                              "location."))]
    rows.append((gettext('Severity'), gettext('The rating the scanning tool gave the finding, normalised to Critical, '
                                              'High, Medium, Low and Info. The table is ordered by it.')))
    risk = gettext('Critical when an open Critical finding exists; otherwise High when an open High finding or an open '
                   'finding in the CISA KEV catalogue exists; otherwise Medium when an open Medium finding exists; '
                   'otherwise Low while any finding is open. Only open findings count.')
    if portfolio:
        risk += ' ' + gettext('The level of an environment, a project or a product is worked out in this way from its '
                              'own open findings; the level of the whole is that of its worst environment.')
    rows.append((gettext('Overall risk level'), risk))
    if portfolio:
        rows += [
            (gettext('Order of the riskiest environments'),
             gettext('Environments are ordered by their risk level (Critical first), then by open Critical findings, '
                     'open High findings, open findings in the CISA KEV catalogue, all open findings and the sum of '
                     'their priority scores; a tie is decided by the environment name. Only open findings count.')),
            (gettext('No scan run'), gettext('The environment is in the scope but no scan run is recorded for it. It is '
                                             'listed so that a gap in coverage is visible; it is not counted as free '
                                             'of findings.')),
            (gettext('Highlighted findings'), gettext("The open findings in the CISA KEV catalogue first, then the most "
                                                      "severe, at most ten from one environment and fifty in all. The "
                                                      "rest are in the environments' own reports."))]
    rows.append((gettext('OWASP Top 10 2025'), gettext(
        "The category comes from the scanner's 2025 tag; failing that, from a tag of an earlier edition translated to "
        "its 2025 category; failing that, from the weakness (CWE) the scanner reports. A finding with several "
        "categories is counted under the first; a \"+\" after the code in a table means it has more, listed in its "
        "details. No earlier edition is named in this report.")))
    if environment and v.get('compliance'):
        rows.append((gettext('Compliance mapping'), gettext(
            "An informative relation between findings and the requirements of PCI DSS v4.0.1 and the controls of "
            "ISO/IEC 27001:2022. A requirement is reached through the scanner's own tag, else through the finding's "
            "OWASP Top 10 2025 category, else through the CVE rule. A finding is counted under every requirement and "
            "control it relates to, so totals can exceed the number of findings. It is not a statement of "
            "compliance.")))
    rows += [
        (labels['open'], gettext('Reported by the scanner, and not closed, accepted or dismissed.')),
        (labels['fixed'], gettext('No longer reported by the scanner, or marked as mitigated. The date it was closed is '
                                  'shown.')),
        (labels['risk_accepted'], gettext('A named approver accepted the risk for a limited period. The approver, their '
                                          'role and the end date are shown.')),
        (labels['false_positive'], gettext("Reviewed and judged not to be a real weakness. The reviewer's "
                                           "justification is shown.")),
        (labels['out_of_scope'], gettext('Outside what the scan was meant to cover.')),
        ('KEV', gettext('Listed in the CISA Known Exploited Vulnerabilities catalogue, as of the day the report was '
                        'generated.'))]
    if not portfolio and v.get('has_fortify'):
        rows.append((gettext('Fortify priority'), gettext(
            'Fortify ranks each issue by its impact and likelihood into four folders: Critical, High, Medium and Low. '
            'This report prints that folder as the severity, and the table above counts the findings by folder.')))
    return rows


# -- the comparison report ----------------------------------------------------------------------------------------------------

def _point_text(p):
    """A point of the comparison in one phrase: a report, a scan run, or the latest scan."""
    if p.get('kind') == 'report':
        return gettext('Report %(no)s, %(day)s', no=p.get('report_no'), day=_d(p.get('day')))
    if p.get('kind') == 'import':
        return gettext('Scan run %(id)s, %(day)s', id=p.get('import_id'), day=_d(p.get('day')))
    return gettext('Latest scan, as of %(day)s', day=_d(p.get('day')))


def _undated(code):
    """Why a state was taken as it is now: the record that would date the decision does not exist."""
    return {'false_positive_undated': gettext('false-positive decision not dated'),
            'risk_acceptance_undated': gettext('risk acceptance not dated'),
            'out_of_scope_undated': gettext('out-of-scope decision not dated')}.get(code, gettext('closure not dated'))


def _delta_status(w, f, mode, labels):
    """What a comparison table says about a finding besides where it is: its status, or the change; reopened,
    matched, undated."""
    if mode == 'changed':
        content = [_nr(enum_label(f.get('baseline_state'), 'finding_state')), ' → ',
                   _bold(enum_label(f['state'], 'finding_state'))]
        ra = f.get('risk_acceptance')
        if f.get('state') == 'risk_accepted' and ra:
            text = (gettext('Approved by %(name)s', name=ra['approved_by']) if ra.get('approved_by')
                    else gettext('Approved by an automatic rule'))
            text += ' · ' + (gettext('Until %(date)s', date=_d(f['ra_expires_day'])) if f.get('ra_expires_day')
                             else gettext('No end date'))
            content += ['\n', _muted(text)]
        elif f.get('state') == 'false_positive' and f.get('fp_decided_day'):
            content += ['\n', _muted(gettext('Dismissed %(date)s', date=_d(f['fp_decided_day'])))]
    else:
        content = w.state_cell(f, labels)
    if f.get('reopened'):
        content += ['\n', _coloured(gettext('Reopened'), ORANGE, bold=True)]
    if f.get('matched_by') == 'scanner_id':
        content += ['\n', _muted(gettext('Matched by scanner identifier'))]
    for side, codes in (f.get('uncertain') or {}).items():
        for code in codes:
            where = gettext('At the baseline') if side == 'baseline' else gettext('At the target')
            content += ['\n', _coloured(f'† {where}: {_undated(code)}', AMBER)]
    return content


def _bucket_section(w, v, bucket, number, heading, note, column, page_break):
    w.h1(f'{number}. {heading}', page_break=page_break)
    counts = bucket['counts']
    line = [_bold(gettext('Findings')), f": {counts['total']}"]
    if bucket['severities']:
        line.append(' · ')
        for index, (name, n) in enumerate(bucket['severities']):
            line += [w.severity_name(name), f" {n}" + (', ' if index < len(bucket['severities']) - 1 else '')]
    if bucket['categories']:
        line.append(' · OWASP 2025: ')
        line.append(', '.join(f"{gettext('Not mapped') if code == 'unmapped' else code} ({n})"
                              for code, n in bucket['categories']))
    w.p(line, size=8, color=SOFT)
    w.note(note)
    if bucket['rows']:
        labels = v['state_labels']
        rows = [[f['no'], w.severity_name(f['severity']), w.finding_title(f), w.owasp_code(f), w.location_cell(f),
                 _delta_status(w, f, bucket['key'], labels)] for f in bucket['rows']]
        w.table((0.9, 1.7, 5.6, 1.2, 4.2, 4.2), [gettext('No.'), gettext('Severity'), gettext('Title'), 'OWASP',
                                                   gettext('Location'), column], rows, size=7.5)
    else:
        w.note(gettext('No findings in this group'))


def _delta_report(w, v):
    scope, counts, labels = v['scope'], v['counts'], v['state_labels']
    bl, buckets = v['bucket_labels'], v['buckets']
    baseline, target = v['baseline'], v['target']
    appendix = v['appendix']
    w.cover(_environment_path(scope), [
        (gettext('Baseline'), _point_text(baseline)), (gettext('Target'), _point_text(target)),
        (gettext('Scanner'), _nr(scope.get('scanner'))), (gettext('Product'), _nr(scope.get('product'))),
        (gettext('Project'), scope['project']), (gettext('Environment'), scope['environment'])], [
        (counts['new']['total'], bl['new']), (counts['fixed']['total'], bl['fixed']),
        (counts['ongoing']['total'], bl['ongoing']),
        (_coloured(v['risk_label'], v['risk_colour']), gettext('Overall risk level at the target'))],
        gettext('This document compares the security findings of the named environment at two points in time. It is '
                'intended for the party it was prepared for.'))
    w.contents_anchor()
    source = scope.get('baseline_state_source')
    states = (gettext('Taken from the data snapshot of the baseline report') if source == 'snapshot'
              else gettext('Rebuilt from the dates of decisions and scan runs') if source == 'reconstructed'
              else gettext('As they are now'))
    control = [(gettext('Scope'), f"{_environment_path(scope)}; {scope.get('scanner') or gettext('all scanners')}"),
               (gettext('Baseline'), _point_text(baseline)), (gettext('Baseline states'), states)]
    if baseline.get('snapshot_sha256'):
        control.append((gettext('Baseline data snapshot (SHA-256)'),
                        w.hash_lines([baseline['snapshot_sha256'][:32], baseline['snapshot_sha256'][32:]])))
    control += [(gettext('Target'), _point_text(target)),
                (gettext('Findings included'), gettext('severity %(severity)s and above',
                                                       severity=enum_label(v['options']['min_severity'], 'severity')))]
    w.document_control(control)

    # 2 · Executive summary
    w.h1('2. ' + gettext('Executive Summary'), page_break=True)
    summary = v['summary']
    sentences = [
        gettext('This report compares environment %(environment)s of project %(project)s at two points: the baseline '
                '(%(baseline)s) and the target (%(target)s).', project=scope['project'],
                environment=scope['environment'], baseline=_point_text(baseline), target=_point_text(target)),
        gettext('Since the baseline, %(new)s findings are new, %(fixed)s are fixed, %(changed)s changed status, '
                '%(ongoing)s are ongoing and %(unseen)s were not seen by the target scan but are not closed.',
                new=summary['new'], fixed=summary['fixed'], changed=summary['changed'], ongoing=summary['ongoing'],
                unseen=summary['unseen_open']),
        gettext('Open findings: %(before)s at the baseline, %(after)s at the target.', before=counts['open_b0'],
                after=counts['open_b1'])]
    net = counts['net_open']
    if net < 0:
        sentences.append(gettext('The net change is %(n)s fewer open findings.', n=-net))
    elif net > 0:
        sentences.append(gettext('The net change is %(n)s more open findings.', n=net))
    else:
        sentences.append(gettext('The number of open findings did not change.'))
    if counts.get('reopened'):
        sentences.append(gettext('New findings that were fixed before and are open again: %(n)s.',
                                 n=counts['reopened']))
    if counts.get('kev_open_new'):
        sentences.append(gettext('%(n)s new open findings are listed in the CISA Known Exploited Vulnerabilities '
                                 'catalogue.', n=counts['kev_open_new']))
    w.callout(gettext('Overall risk level at the target'), v['risk_label'], v['risk_colour'], sentences,
              rule_text() + ' ' + gettext('The level is that of the target.'))
    w.kpis([(b['counts']['total'], bl[b['key']]) for b in buckets])
    w.h2(gettext('Findings by group'))
    w.bars([(bl[b['key']], b['count'], b['colour'], f"{b['count']} ({b['share']}%)") for b in v['bars']],
           label_width=4.3, count_width=3.2)
    w.h2(gettext('Severity by group'))
    head = [gettext('Severity')] + [bl[b['key']] for b in buckets]
    rows = [[w.severity_name(name)] + [b['counts']['by_severity'][name] for b in buckets] for name in v['severities']]
    rows.append({'cells': [gettext('Total')] + [b['counts']['total'] for b in buckets], 'fill': PANEL, 'bold': True})
    first = 3.8
    w.table((first,) + ((WIDTH - first) / 5,) * 5, head, rows, aligns=['l'] + ['r'] * 5)
    w.h2(gettext('Most severe new findings'))
    if v['top_new']:
        w.top_open_table(v['top_new'])
    else:
        w.note(gettext('There are no new open findings.'))
    w.advice_block(v['advice'], gettext('The recommendations are derived from the counts in this report: open findings '
                                        'by severity, the KEV catalogue, the OWASP Top 10 2025 categories with the '
                                        'most open findings, and risk-acceptance end dates.') + ' ' +
                   gettext('They concern the findings open at the target.'))

    # 3 · Scope and method
    w.h1('3. ' + gettext('Scope and Method'))
    w.kv([(gettext('Product'), _nr(scope.get('product'))), (gettext('Project'), scope['project']),
          (gettext('Environment'), scope['environment']), (gettext('Source repository'), _nr(scope.get('scm_uri'))),
          (gettext('Baseline'), _point_text(baseline)), (gettext('Target'), _point_text(target))])
    for side, heading in (('baseline', gettext('Scan runs of the baseline')), ('target', gettext('Scan runs of the target'))):
        w.h2(heading)
        runs = v['streams'][side]
        if runs:
            w.table((2.8, 2.3, 3.0, 4.2, 2.2, 3.3), [gettext('Scanner'), gettext('Scan date'),
                                                      gettext('Branch or tag'), gettext('Commit'),
                                                      gettext('Scan run'), gettext('Import status')],
                    [[_nr(st.get('tool')), _nr(_d(st.get('scan_day'))), _nr(st.get('branch_tag')),
                      _nr(st.get('commit_hash')), _nr(st['imp'].get('id')), _nr(st['imp'].get('status'))]
                     for st in runs])
        else:
            w.note(gettext('No scan run is part of this side of the comparison; it compares the current state of the '
                           'environment.'))
    w.h2(gettext('How the two points were compared'))
    w.p(gettext('A finding belongs to a point when a scan run of that point reported it and it was not fixed by then. '
                'A finding is the same finding at both points when it is the same record in the dashboard, which keeps '
                'a finding through later scans of the same scanner, whatever its place in the report. Findings of '
                'different scanners are never matched.'), size=8)
    w.p(gettext('The status of a finding at the target is the status it has on the date of the target. At the baseline '
                'it is the status in the data snapshot of the baseline report when that report has one; the limits '
                'below say where it comes from otherwise.'), size=8)
    if v.get('target_incomplete'):
        w.p(gettext('A scan run of the target was imported as incomplete: findings it did not reach are shown as not '
                    'seen, not as fixed.'), size=8)
    if v.get('limits'):
        w.h2(gettext('Limits of this comparison'))
        limit_texts = {
            'baseline_reconstructed': gettext(
                'The baseline has no stored data snapshot, so the status of each finding at the baseline was rebuilt '
                'from the dates of risk acceptances, false-positive decisions, lifecycle events and scan runs.'),
            'baseline_partly_reconstructed': gettext(
                'The data snapshot of the baseline does not list some findings (they were added or reopened later); '
                'their status at the baseline is worked out from the same dates.'),
            'target_reconstructed': gettext(
                'The target is an earlier point than now, so some statuses at the target are worked out from the '
                'dates of decisions and scan runs.'),
            'deleted_findings_unseen': gettext(
                'Without a stored snapshot a finding record deleted since the baseline cannot be seen; if the scanner '
                'reported it again, it is listed as new.'),
            'undated_decisions': gettext(
                '† marks a finding for which no record dates a decision; its status is taken as it is now.'),
            'current_state_membership': gettext(
                'A point of this comparison is the current state of the environment, not a scan run, so findings are '
                'not checked against scan runs and no finding can be listed as not seen.')}
        for limit in v['limits']:
            if limit in limit_texts:
                w.p(limit_texts[limit], size=8)
    if counts.get('baseline_removed'):
        w.p(gettext('%(n)s findings of the baseline snapshot no longer exist as records (deleted, or merged into '
                    'another finding as duplicates) and are not in the tables.', n=counts['baseline_removed']), size=8)

    # 4 · OWASP Top 10 2025
    w.h1('4. ' + gettext('OWASP Top 10 2025'), page_break=True)
    w.p(gettext('Open findings per OWASP Top 10 2025 category at the baseline and at the target, and the new and fixed '
                'findings of each. A finding with several categories is counted under the first.'))
    rows = [{'cells': ['—' if c['unmapped'] else c['code'], gettext('Not mapped') if c['unmapped'] else c['name'],
                       c['baseline_open'], _bold(c['target_open']), c['new'], c['fixed']],
             'color': None if (c['baseline_open'] or c['target_open'] or c['new'] or c['fixed']) else GREY}
            for c in v['owasp']['rows']]
    total = v['owasp']['total']
    rows.append({'cells': ['', gettext('Total'), total['baseline_open'], total['target_open'], total['new'],
                           total['fixed']], 'fill': PANEL, 'bold': True})
    w.table((1.3, WIDTH - 1.3 - 4 * 2.4, 2.4, 2.4, 2.4, 2.4), [
        gettext('Code'), gettext('Category'), gettext('Open at baseline'), gettext('Open at target'), bl['new'],
        bl['fixed']], rows, aligns=['l', 'l', 'r', 'r', 'r', 'r'])
    if v['owasp']['api']:
        w.owasp_api_table(v['owasp']['api'], labels['open'],
                          gettext('The scanner tagged these findings with the OWASP API Security Top 10 2023; a '
                                  'finding may also appear in a Top 10 2025 category above.') + ' ' +
                          gettext('The counts are those of the target.'))

    _bucket_section(w, v, buckets[0], 5, gettext('New Findings'), gettext(
        'Findings the target holds and the baseline did not. A finding marked Reopened was fixed before and is open '
        'again.'), gettext('Status'), True)
    _bucket_section(w, v, buckets[1], 6, gettext('Fixed Findings'), gettext(
        'Findings the baseline held that are fixed at the target: the scan no longer reports them and closed them, or '
        'they were marked as mitigated. The date a finding was closed is shown.'), gettext('Status'), False)
    _bucket_section(w, v, buckets[2], 7, gettext('Findings with a Changed Status'), gettext(
        'Findings held by both points with another status at the target: a risk acceptance, a false-positive '
        'decision, an out-of-scope decision, or a finding that is open again. The change and the decision are '
        'shown.'), gettext('Status change'), False)
    _bucket_section(w, v, buckets[3], 8, gettext('Ongoing Findings'),
                    gettext('Findings held by both points with the same status.'), gettext('Status'), False)
    _bucket_section(w, v, buckets[4], 9, gettext('Not Seen, Not Closed'), gettext(
        'The scan of the target did not report these findings, but it did not close them either: a manual scan closes '
        'nothing and a narrower scan does not look at everything. They keep the status shown and are not counted as '
        'fixed.'), gettext('Status'), False)

    # 10 · Finding details
    if v['detail_findings']:
        w.h1('10. ' + gettext('Finding Details'), page_break=True)
        detailed = v.get('detailed')
        if detailed and detailed['total'] > detailed['shown']:
            w.note(gettext('Details are given for the first %(shown)s of %(total)s new and changed findings; the '
                           'tables above list all of them.', shown=detailed['shown'], total=detailed['total']))
        else:
            w.note(gettext('Details are given for the new findings and the findings with a changed status.'))
        for f in v['detail_findings']:
            since = bl[f['bucket']]
            if f['bucket'] == 'changed':
                since += (f": {enum_label(f.get('baseline_state'), 'finding_state') or gettext('Not recorded')} → "
                          f"{enum_label(f['state'], 'finding_state')}")
            if f.get('reopened'):
                since += ' · ' + gettext('Reopened')
            w.detail_block(f, [(gettext('Since the baseline'), since)] + w.common_facts(f, labels))

    w.standards_appendix(appendix['standards'], v['owasp']['sources'], v['standards'], pci=False,
                         intro=gettext('The counts of this appendix are those of the findings held by the target.'))
    w.definitions(appendix['definitions'], _definition_rows(v, comparison=True))


# -- the project and portfolio report -----------------------------------------------------------------------------------------

def _project_label(p):
    return p['label'] + (f" ({gettext('removed since')})" if p.get('removed') else '')


def _counts_line(v):
    projects = ngettext('%(count)s project', '%(count)s projects', len(v['projects']), count=len(v['projects']))
    count = v['scope']['environment_count']
    return projects + ' · ' + ngettext('%(count)s environment', '%(count)s environments', count, count=count)


def _portfolio_report(w, v):
    scope, counts, labels, summary = v['scope'], v['counts'], v['state_labels'], v['summary']
    kind = v['kind']
    appendix = v['appendix']
    is_project = kind == 'project'
    subtitle = (_environment_path_project(scope) if is_project else scope.get('product'))
    rows = [(gettext('Report type'), gettext('Project report') if is_project else gettext('Product report')),
            (gettext('Scan date'), _scan_dates(v)), (gettext('Product'), _nr(scope.get('product')))]
    if is_project:
        rows.append((gettext('Project'), scope['project']))
    rows.append((gettext('Covers'), _counts_line(v)))
    w.cover(subtitle, rows, [
        (counts['by_state']['open'], labels['open']),
        (summary['open_critical'] + summary['open_high'], gettext('Open Critical and High')),
        (_coloured(v['risk_label'], v['risk_colour']), gettext('Worst risk level')),
        (f"{scope['scanned_count']} / {scope['environment_count']}", gettext('Environments with a scan run'))],
        gettext('This document summarises the security findings of the named project. It is intended for the party it '
                'was prepared for.') if is_project else
        gettext('This document summarises the security findings of the named product. It is intended for the party it '
                'was prepared for.'))
    w.contents_anchor()
    control = [(gettext('Scope'), f"{subtitle}; {_counts_line(v)} ({gettext('as of the request')})")]
    if kind == 'portfolio':
        control.append((gettext('Projects'), ', '.join(_project_label(p) for p in v['projects'])))
    control += [
        (gettext('Environment types'), v['environment_type_label']),
        (gettext('Scan runs'), gettext('the current state of every environment') if scope.get('mode') == 'current'
         else gettext('the latest scan run of each scanner stream of every environment')),
        (gettext('Findings included'), _findings_included(v))]
    w.document_control(control)

    # 2 · Executive summary
    w.h1('2. ' + gettext('Executive Summary'), page_break=True)
    by_state = counts['by_state']
    sentences = [
        gettext('This report summarises the findings recorded for project %(project)s.', project=scope['project'])
        if is_project else
        gettext('This report summarises the findings recorded for product %(product)s.', product=scope.get('product')),
        gettext('Projects covered: %(projects)s. Environments covered: %(environments)s, %(scanned)s of them with a '
                'scan run.', projects=len(v['projects']), environments=scope['environment_count'],
                scanned=scope['scanned_count']),
        gettext('Findings in all: %(total)s. Of these, %(open)s are open, %(fixed)s fixed, %(accepted)s risk accepted, '
                '%(dismissed)s false positives and %(out)s out of scope.', total=counts['total'],
                open=by_state['open'], fixed=by_state['fixed'], accepted=by_state['risk_accepted'],
                dismissed=by_state['false_positive'], out=by_state['out_of_scope'])]
    if counts.get('kev_open'):
        sentences.append(gettext('%(kev)s open findings are listed in the CISA Known Exploited Vulnerabilities '
                                 'catalogue.', kev=counts['kev_open']))
    if v.get('unscanned'):
        sentences.append(gettext('Environments with no scan run: %(n)s. Nothing is known about them, and they are not '
                                 'counted as safe.', n=v['unscanned']))
    if v.get('last_scan_day'):
        sentences.append(gettext('The latest scan run covered here is dated %(day)s.', day=_d(v['last_scan_day'])))
    w.callout(gettext('Overall risk level'), v['risk_label'], v['risk_colour'], sentences,
              gettext('The overall risk level is that of the worst environment.') + ' ' + rule_text())
    w.kpis([(counts['total'], gettext('Findings'))] + [(by_state[s], labels[s]) for s in
                                                       ('open', 'fixed', 'risk_accepted', 'false_positive')])
    w.h2(gettext('Open findings by severity'))
    w.bars(_severity_bar_rows(w, v['bars']))
    w.h2(gettext('Riskiest environments'))
    if v['riskiest']:
        head = [gettext('No.'), gettext('Project › Environment'), gettext('Risk')] + [
            enum_label(n, 'severity') for n in ('Critical', 'High', 'Medium', 'Low')] + ['KEV', labels['open'],
                                                                                         gettext('Last scan')]
        rows = [[e['rank'], e['label'], _coloured(e['risk_label'], e['risk_colour'], bold=True)] +
                [e['open_by'][n] for n in ('Critical', 'High', 'Medium', 'Low')] +
                [e['kev'], _bold(e['open']), _nr(_d(e.get('last_scan_day'))) if e.get('last_scan_day') else '']
                for e in v['riskiest']]
        w.table((0.8, 5.6, 2.0, 1.2, 1.2, 1.2, 1.2, 1.1, 1.4, 2.1), head, rows, size=7.5,
                aligns=['l', 'l', 'l', 'r', 'r', 'r', 'r', 'r', 'r', 'l'])
        w.note(gettext('Environments are ordered by their risk level (Critical first), then by open Critical findings, '
                       'open High findings, open findings in the CISA KEV catalogue, all open findings and the sum of '
                       'their priority scores; a tie is decided by the environment name. Only open findings count.'))
    else:
        w.note(gettext('No environment has an open finding.'))
    w.advice_block(v['advice'], gettext(
        'The recommendations are derived from the counts in this report: open findings by severity, the KEV '
        'catalogue, the environments with no scan run, the OWASP Top 10 2025 categories with the most open findings, '
        'and risk-acceptance end dates.'))

    # 3 · Environments
    w.h1('3. ' + gettext('Environments'), page_break=True)
    w.p(gettext('One row for every environment in the scope, in the order of project and environment name. The '
                'severity columns count open findings; the OWASP Top 10 2025 categories named under an environment '
                'are those with the most open findings.'))
    head = [gettext('Project › Environment'), gettext('Scanner and last scan'), gettext('Risk')] + [
        enum_label(n, 'severity') for n in ('Critical', 'High', 'Medium', 'Low')] + ['KEV',
                                                                                     gettext('Accepted / dismissed')]
    rows = []
    for e in v['environments']:
        title = [_bold(e['label']), '\n', _muted(e['type_label'])]
        if e['no_run']:
            rows.append({'cells': [title, [_coloured(gettext('No scan run'), e['risk_colour'], bold=True), ' ',
                                           _muted('— ' + gettext('nothing was scanned in this environment, so its risk '
                                                                  'is not known'))]], 'merge': [(1, 8)]})
            continue
        scanners = []
        for index, sc in enumerate(e['scanners']):
            scanners.append(sc['tool'] + (f" {sc['version']}" if sc.get('version') else '') +
                            ('\n' if index < len(e['scanners']) - 1 else ''))
        if e.get('last_scan_day'):
            scanners += ['\n', _muted(_d(e['last_scan_day']))]
        rows.append([title, scanners, _coloured(e['risk_label'], e['risk_colour'], bold=True)] +
                    [e['open_by'][n] for n in ('Critical', 'High', 'Medium', 'Low')] +
                    [e['kev'], f"{e['ra']} / {e['fp']}"])
        if e.get('owasp_top3'):
            rows.append({'cells': [_muted(', '.join(f"{o['code']} ({o['open']})" for o in e['owasp_top3']))],
                         'fill': PANEL, 'merge': [(0, 8)]})
    rows.append({'cells': [gettext('Total'), summary['open_critical'], summary['open_high'],
                           counts['matrix']['Medium']['open'], counts['matrix']['Low']['open'], counts['kev_open'],
                           f"{counts['by_state']['risk_accepted']} / {counts['by_state']['false_positive']}"],
                 'fill': PANEL, 'bold': True, 'merge': [(0, 2)]})
    w.table((4.6, 3.4, 1.9, 1.2, 1.2, 1.2, 1.2, 1.0, 2.1), head, rows, size=7.5,
            aligns=['l', 'l', 'l', 'r', 'r', 'r', 'r', 'r', 'r'])
    if summary.get('ra_first_end'):
        w.note(gettext('The earliest risk acceptance ends on %(day)s.', day=_d(v.get('ra_first_end_day'))))
    if v['projects_removed'] or v['excluded']:
        w.h2(gettext('Not in this report'))
        w.p(gettext('The scope was fixed when the report was requested. What has gone since is not read again:'),
            size=8)
        removed = gettext('removed after the report was requested')
        rows = [[f"{gettext('Project')} {p['label']}", removed] for p in v['projects'] if p.get('removed')]
        reasons = {'removed': removed, 'moved': gettext('moved to another project after the report was requested')}
        rows += [[f"{gettext('Environment')} #{x['environment_id']}",
                  reasons.get(x.get('reason'), x.get('reason'))] for x in v['excluded']]
        w.table((WIDTH * 0.5, WIDTH * 0.5), None, rows)

    # 4 · OWASP Top 10 2025
    w.h1('4. ' + gettext('OWASP Top 10 2025'), page_break=True)
    w.p(gettext("%(mapped)s of %(total)s findings are placed in an OWASP Top 10 2025 category, by what the finding is (a "
                "third-party component), by the scanner's tag or by the weakness (CWE) it reports; Appendix %(letter)s says how many came from each. A finding with "
                "several categories is counted under the first. The severity columns count open findings.",
                mapped=v['owasp']['mapped'], total=counts['total'], letter=appendix['standards']))
    _owasp_table(w, v)
    w.h2(gettext('Most affected environments by category'))
    if v['owasp']['worst']:
        w.p(gettext('For each category with open findings, the environments with the most open findings in it (open '
                    'Critical first, then open High, then all open), at most three.'), size=8)
        w.table((WIDTH * 0.38, WIDTH * 0.62), [gettext('Category'), gettext('Environments (open findings)')],
                [[gettext('Not mapped') if x['unmapped'] else [_bold(x['code']), f" {x['name']}"],
                  '\n'.join(f"{e['label']} ({e['open']})" for e in x['environments'])] for x in v['owasp']['worst']])
    else:
        w.note(gettext('There are no open findings in this scope.'))
    if v['owasp']['api']:
        w.owasp_api_table(v['owasp']['api'], labels['open'],
                          gettext('The scanner tagged these findings with the OWASP API Security Top 10 2023; a '
                                  'finding may also appear in a Top 10 2025 category above.'))

    # 5 · Highlighted findings
    w.h1('5. ' + gettext('Highlighted Findings'), page_break=True)
    if v['findings']:
        w.note(gettext("The %(shown)s most important open findings of the scope: those in the CISA KEV catalogue "
                       "first, then the most severe, at most ten from one environment. The full list of an "
                       "environment's findings is in that environment's own report.", shown=len(v['findings'])))
        w.table((0.9, 1.7, 5.2, 1.2, 4.0, 4.8), [gettext('No.'), gettext('Severity'), gettext('Title'), 'OWASP',
                                                   gettext('Project › Environment'), gettext('Location')],
                [[f['no'], w.severity_name(f['severity']), w.finding_title(f), w.owasp_code(f), f['where'],
                  w.location_cell(f)] for f in v['findings']], size=7.5)
    else:
        w.note(gettext('No open finding matches the chosen scope and severity.'))

    # 6 · Finding details
    if v['detail_findings']:
        w.h1('6. ' + gettext('Finding Details'), page_break=True)
        for f in v['detail_findings']:
            rows = [(gettext('Project › Environment'), f['where'])]
            if f.get('location'):
                rows.append((gettext('Location'), f['location'] + (f":{f['line']}" if f.get('line') else '') + (
                    f" @ {f['component_version']}" if f.get('component_version') else '')))
            if f.get('cwe'):
                rows.append(('CWE', f['cwe']))
            if f.get('cve'):
                rows.append(('CVE', w.cve_fact(f)))
            rows.append((gettext('OWASP Top 10 2025'), w.owasp_fact(f)))
            rows.append((gettext('First seen'), _nr(_d(f.get('first_seen_day')))))
            w.detail_block(f, rows)

    w.standards_appendix(appendix['standards'], v['owasp']['sources'], v['standards'], pci=bool(v['standards'].get('pci')))
    w.note(gettext("The mapping of findings to PCI DSS and ISO/IEC 27001 is part of an environment's own report; this "
                   "summary does not repeat it."))
    w.definitions(appendix['definitions'], _definition_rows(v, portfolio=True))


def _environment_path_project(scope):
    return (f"{scope['product']} › " if scope.get('product') else '') + scope['project']


# -- entry point --------------------------------------------------------------------------------------------------------------

def _default_title_environment():
    return gettext('Application Security Scan Report')


def _default_title_delta():
    return gettext('Comparison Report')


def _default_title_portfolio(kind):
    return (gettext('Product Security Status Report') if kind == 'portfolio'
            else gettext('Project Security Status Report'))


def render(view, kind):
    """The report as DOCX bytes. `view` is what `scan_report_service._view*` returns for `kind`, built in the report's
    language; the caller holds `force_locale(language)` for the whole call."""
    if kind == NativeScanReport.KIND_ENVIRONMENT:
        build, title = _environment_report, _default_title_environment()
    elif kind == NativeScanReport.KIND_DELTA:
        build, title = _delta_report, _default_title_delta()
    elif kind in (NativeScanReport.KIND_PROJECT, NativeScanReport.KIND_PORTFOLIO):
        build, title = _portfolio_report, _default_title_portfolio(view.get('kind') or kind)
    else:
        raise DocxRenderError(f'No DOCX layout for a {kind!r} report.')
    writer = _Writer(view, view.get('language') or 'en', title)
    build(writer, view)
    writer.header_footer()
    return writer.finish()
