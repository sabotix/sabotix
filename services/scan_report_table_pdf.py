"""RPT-02-F2: Appendix D, the bounded ReportLab table for large environment PDFs.

The body stays on xhtml2pdf. This module takes its already formatted view,
never queries the database and never interprets finding text as HTML.
"""
from io import BytesIO
import os
from xml.sax.saxutils import escape

from flask_babel import gettext
from reportlab.lib import colors
from reportlab.lib.enums import TA_RIGHT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import cm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen.canvas import Canvas
from reportlab.platypus import BaseDocTemplate, Frame, LongTable, PageTemplate, Paragraph, Spacer, TableStyle

from services.locale_service import enum_label, format_ldate

# Same gutters and main-page frame as _scan_report_base.html.
LEFT = RIGHT = 1.6 * cm
TOP, BOTTOM = 2.45 * cm, 2.1 * cm


def _text(value):
    return escape(str(value if value not in (None, '') else gettext('Not recorded')))


def _fonts(directory):
    for name, filename in (
        ('DejaVuSans', 'DejaVuSans.ttf'), ('DejaVuSans-Bold', 'DejaVuSans-Bold.ttf'),
        ('DejaVuSans-Oblique', 'DejaVuSans-Oblique.ttf'),
        ('DejaVuSans-BoldOblique', 'DejaVuSans-BoldOblique.ttf'), ('DejaVuMono', 'DejaVuSansMono.ttf'),
    ):
        if name not in pdfmetrics.getRegisteredFontNames():
            pdfmetrics.registerFont(TTFont(name, os.path.join(directory, filename)))
    pdfmetrics.registerFontFamily('DejaVuSans', normal='DejaVuSans', bold='DejaVuSans-Bold',
                                  italic='DejaVuSans-Oblique', boldItalic='DejaVuSans-BoldOblique')


class _NumberedCanvas(Canvas):
    """Replay appendix pages once the appendix total is known; never redraw the body."""

    def __init__(self, *args, footer=None, **kwargs):
        super().__init__(*args, **kwargs)
        self._saved_pages = []
        self._footer = footer

    def showPage(self):
        self._saved_pages.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        total = len(self._saved_pages)
        for state in self._saved_pages:
            self.__dict__.update(state)
            self._footer(self, total)
            super().showPage()
        super().save()


def _state(finding):
    result = _text(enum_label(finding['state'], 'finding_state'))
    date = label = None
    if finding['state'] == 'fixed' and finding.get('closed_day'):
        date, label = finding['closed_day'], 'closed'
    elif finding['state'] == 'risk_accepted' and finding.get('ra_expires_day'):
        date, label = finding['ra_expires_day'], 'until'
    elif finding.get('first_seen_day'):
        date, label = finding['first_seen_day'], 'seen'
    if date:
        day = format_ldate(date, 'yMMMd')
        detail = (gettext('Closed %(date)s', date=day) if label == 'closed' else
                  gettext('Until %(date)s', date=day) if label == 'until' else gettext('Seen %(date)s', date=day))
        result += '<br/><font color="#64748b">' + _text(detail) + '</font>'
    return result


def render_appendix(view):
    """Return Appendix D PDF bytes in the caller's force_locale, using the body's row order and numbering."""
    _fonts(view['fonts_dir'])
    out = BytesIO()
    width, height = A4
    available = width - LEFT - RIGHT
    cell = ParagraphStyle('finding', fontName='DejaVuSans', fontSize=7.5, leading=10, splitLongWords=True)
    header = ParagraphStyle('heading', parent=cell, fontName='DejaVuSans-Bold', textColor=colors.white)
    title_style = ParagraphStyle('title', parent=cell, fontName='DejaVuSans-Bold', fontSize=14, leading=18,
                                 spaceAfter=10)
    small = ParagraphStyle('small', parent=cell, fontSize=7, leading=9)
    right = ParagraphStyle('right', parent=small, alignment=TA_RIGHT)
    doc = view['doc']
    report_no = str(doc.get('report_no') or '')
    title = doc.get('title') or gettext('Application Security Scan Report')
    classification = view.get('classification') or gettext('Confidential')

    def paint(canvas, document):
        canvas.saveState()
        logo = view.get('logo')
        if logo:
            from reportlab.lib.utils import ImageReader
            canvas.drawImage(ImageReader(logo['uri']), LEFT, height - 1.85 * cm,
                             width=logo['small_width'], height=logo['small_height'], preserveAspectRatio=True,
                             mask='auto')
        else:
            p = Paragraph(_text(view['site_name']), small)
            p.wrap(available * .45, cm)
            p.drawOn(canvas, LEFT, height - 1.65 * cm)
        p = Paragraph(_text(title) + (' · ' + _text(report_no) if report_no else ''), right)
        _, ph = p.wrap(available * .52, 1.2 * cm)
        p.drawOn(canvas, LEFT + available * .48, height - .9 * cm - ph)
        canvas.restoreState()

    def footer(canvas, total):
        canvas.saveState()
        text = f"{view['site_name']} · {classification}" + (f' · {report_no}' if report_no else '')
        p = Paragraph(_text(text), small)
        _, ph = p.wrap(available * .6, cm)
        p.drawOn(canvas, LEFT, .8 * cm)
        text = gettext('Appendix D page %(page)s of %(total)s', page=canvas.getPageNumber(), total=total)
        p = Paragraph(_text(text), right)
        p.wrap(available * .4, cm)
        p.drawOn(canvas, LEFT + available * .6, .8 * cm)
        canvas.restoreState()

    document = BaseDocTemplate(out, pagesize=A4, leftMargin=LEFT, rightMargin=RIGHT, topMargin=TOP,
                               bottomMargin=BOTTOM, title=title, author=view['site_name'])
    document.addPageTemplates(PageTemplate('appendix', [Frame(LEFT, BOTTOM, available, height - TOP - BOTTOM,
                                                             leftPadding=0, rightPadding=0, topPadding=0,
                                                             bottomPadding=0)], onPage=paint))
    story = [Paragraph(_text(gettext('Appendix D — Findings')), title_style)]
    widths = [20, 40, 142 if view['has_fortify'] else 182, 30, 114, 74]
    headings = [gettext('No.'), gettext('Severity'), gettext('Title'), 'OWASP', gettext('Location'), gettext('Status')]
    if view['has_fortify']:
        widths.append(40)
        headings.append(gettext('Fortify folder'))
    widths = [available * w / sum(widths) for w in widths]
    groups = view['groups']
    if view.get('group_by') == 'severity':
        groups = []
        for severity in view['severities']:
            members = [f for group in view['groups'] for f in group['findings'] if f['severity'] == severity]
            if members:
                groups.append({'code': None, 'heading': enum_label(severity, 'severity'),
                               'findings': members, 'unmapped': False})
    def tables():
        # Only one batch of Paragraphs is resident while the canvas retains the lightweight page commands.
        for group in groups:
            for offset in range(0, len(group['findings']), 250):
                rows = [[Paragraph(_text(h), header) for h in headings]]
                style = [('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#0f172a')),
                         ('VALIGN', (0, 0), (-1, -1), 'TOP'), ('LEFTPADDING', (0, 0), (-1, -1), 2),
                         ('RIGHTPADDING', (0, 0), (-1, -1), 2), ('TOPPADDING', (0, 0), (-1, -1), 4),
                         ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
                         ('LINEBELOW', (0, 1), (-1, -1), .3, colors.HexColor('#e2e8f0'))]
                if group['code'] or group.get('heading'):
                    label = group.get('heading') or (gettext('Not mapped to a category') if group['unmapped'] else
                             f"{group['code']} — {group['name']}")
                    rows.append([Paragraph(_text(f"{label} ({len(group['findings'])})"), cell)] + [''] * (len(widths) - 1))
                    style.extend([('SPAN', (0, 1), (-1, 1)), ('BACKGROUND', (0, 1), (-1, 1), colors.HexColor('#e2e8f0'))])
                for f in group['findings'][offset:offset + 250]:
                    severity = '<font color="%s"><b>%s</b></font>' % (view['severity_colours'][f['severity']],
                                                                      _text(enum_label(f['severity'], 'severity')))
                    name = _text(f.get('category') or f['title'])
                    identifiers = ' · '.join(str(f[k]) for k in ('cwe', 'cve') if f.get(k))
                    if identifiers:
                        name += '<br/><font color="#64748b">' + _text(identifiers) + '</font>'
                        if f.get('kev'):
                            name += ' <font color="#a51c2c"><b>KEV</b></font>'
                    owasp = f.get('owasp') or []
                    code = (owasp[0]['code'] + ('+' if len(owasp) > 1 else '')) if owasp else '—'
                    location = _text(f.get('location'))
                    if f.get('line'):
                        location += ':' + _text(f['line'])
                    elif f.get('component_version'):
                        location += '@' + _text(f['component_version'])
                    values = [_text(f['no']), severity, name, _text(code), location, _state(f)]
                    if view['has_fortify']:
                        values.append(_text(enum_label(f['fortify']['folder'], 'severity')) if f.get('fortify') else '')
                    rows.append([Paragraph(value, cell) for value in values])
                yield LongTable(rows, colWidths=widths, repeatRows=1, splitByRow=1, style=TableStyle(style))

    class MoreRows(Spacer):
        pass

    batches = tables()

    def next_batch(flowable):
        if isinstance(flowable, MoreRows):
            table = next(batches, None)
            if table is not None:
                story.extend([table, MoreRows(0, 0)])

    document.afterFlowable = next_batch
    story.append(MoreRows(0, 0))
    document.build(story, canvasmaker=lambda *a, **kw: _NumberedCanvas(*a, footer=footer, **kw))
    return out.getvalue()
