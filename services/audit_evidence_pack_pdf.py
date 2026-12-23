"""AUD-01 part 5: the two PDFs of an audit evidence pack, drawn plainly with ReportLab (no template, no xhtml2pdf).

* `control_mapping_pdf(language)`: what each file of the pack records and the controls the pack can be used as evidence
  for, read from `compliance_mapping.EVIDENCE` (the one list the reports print too). Informative; it says in so many
  words that it is no statement that a requirement is met.
* `manifest_pdf(manifest, manifest_json, language, ...)`: the pack's manifest as a document: number, who asked, scope,
  period, every file with its size and SHA-256 (the `manifest.json` row carries the hash of the machine-readable copy),
  the reports, the personal-data note and what the pack shows and does not show. `scan_report_jobs` seals it with the
  report seal (RPT-03), whose visible box sits in the foot of page 1 (`scan_report_signing.SEAL_BOX`): every page keeps
  that strip clear.

Text is drawn in DejaVu Sans (`scan_report_signing.pdf_fonts`), so Turkish letters are vector text. Every string is
marked for translation and read in `language` (`force_locale`); names that came from the data are escaped, never
interpreted as markup.
"""
import hashlib
import io
from xml.sax.saxutils import escape

from flask_babel import force_locale, gettext

from services import compliance_mapping

#: A4, points. The bottom margin keeps the seal box (y 52 to 118) free on every page.
_MARGIN = 50
_BOTTOM = 130
_FOOTER_Y = 30

_INK = (0.12, 0.14, 0.18)
_MUTED = (0.38, 0.41, 0.46)
_RULE = (0.80, 0.82, 0.85)
_HEAD = (0.93, 0.94, 0.96)


def _styles():
    from reportlab.lib.colors import Color
    from reportlab.lib.styles import ParagraphStyle
    from services.scan_report_signing import pdf_fonts
    regular, bold = pdf_fonts()
    ink = Color(*_INK)
    return {
        'title': ParagraphStyle('t', fontName=bold, fontSize=16, leading=20, textColor=ink, spaceAfter=6),
        'h2': ParagraphStyle('h2', fontName=bold, fontSize=11, leading=14, textColor=ink, spaceBefore=12, spaceAfter=4),
        'p': ParagraphStyle('p', fontName=regular, fontSize=9, leading=12.5, textColor=ink, spaceAfter=4),
        'cell': ParagraphStyle('c', fontName=regular, fontSize=8, leading=10.5, textColor=ink),
        'cellb': ParagraphStyle('cb', fontName=bold, fontSize=8, leading=10.5, textColor=ink),
        'hash': ParagraphStyle('h', fontName=regular, fontSize=6.3, leading=9, textColor=ink),
        'note': ParagraphStyle('n', fontName=regular, fontSize=8, leading=11, textColor=Color(*_MUTED)),
    }


def _p(text, style):
    from reportlab.platypus import Paragraph
    return Paragraph(escape(str(text if text is not None else '')), style)


def _table(rows, widths, styles, *, header=True, hash_column=None):
    """A grid of strings: the first row is the header when `header`; `hash_column` is drawn small."""
    from reportlab.lib.colors import Color
    from reportlab.platypus import Table, TableStyle
    data = []
    for index, row in enumerate(rows):
        cells = []
        for column, value in enumerate(row):
            if header and index == 0:
                style = styles['cellb']
            elif column == hash_column:
                style = styles['hash']
            else:
                style = styles['cell']
            cells.append(_p(value, style))
        data.append(cells)
    table = Table(data, colWidths=widths, repeatRows=1 if header else 0)
    commands = [('VALIGN', (0, 0), (-1, -1), 'TOP'),
                ('LINEBELOW', (0, 0), (-1, -1), 0.4, Color(*_RULE)),
                ('LEFTPADDING', (0, 0), (-1, -1), 4), ('RIGHTPADDING', (0, 0), (-1, -1), 4),
                ('TOPPADDING', (0, 0), (-1, -1), 3), ('BOTTOMPADDING', (0, 0), (-1, -1), 3)]
    if header:
        commands.append(('BACKGROUND', (0, 0), (-1, 0), Color(*_HEAD)))
    table.setStyle(TableStyle(commands))
    return table


def _build(story, title, footer):
    """The document's bytes: A4, the seal strip clear, `footer` and the page number at the foot of every page."""
    from reportlab.lib.colors import Color
    from reportlab.lib.pagesizes import A4
    from reportlab.platypus import SimpleDocTemplate
    from services.scan_report_signing import pdf_fonts
    regular, _bold = pdf_fonts()
    out = io.BytesIO()
    document = SimpleDocTemplate(out, pagesize=A4, leftMargin=_MARGIN, rightMargin=_MARGIN, topMargin=_MARGIN,
                                 bottomMargin=_BOTTOM, title=title, author='', pageCompression=1, invariant=1)

    def page(canvas, doc):
        canvas.saveState()
        canvas.setFont(regular, 7)
        canvas.setFillColor(Color(*_MUTED))
        canvas.drawString(_MARGIN, _FOOTER_Y, footer)
        canvas.drawRightString(A4[0] - _MARGIN, _FOOTER_Y, gettext('Page %(n)s', n=doc.page))
        canvas.restoreState()

    document.build(story, onFirstPage=page, onLaterPages=page)
    return out.getvalue()


# -- the files of a pack and what they record ----------------------------------------------------------------------

def _file_meanings():
    """(name, what it records) for each file of the pack, in the order of the zip's documentation."""
    return [
        ('reports/', gettext('The scan reports of the scope generated in the period, as they were issued (sealed when '
                             'the installation had a signing key). The manifest lists each one with its SHA-256.')),
        ('coverage.csv', gettext('For each environment and scan category: the successful runs in the period, the first '
                                 'and the last, the state at the end of the period and why a category is not current.')),
        ('sla.csv', gettext('By severity: findings opened and closed in the period, closed within the SLA, and overdue '
                            'at the end of the period.')),
        ('risk_acceptances.csv', gettext('The risk acceptances decided in the period or in force at its end: who asked '
                                         'and who approved, origin, status, expiry and the number of findings.')),
        ('false_positives.csv', gettext('The false positive decisions given or withdrawn in the period, with the '
                                        'justification and who decided.')),
        ('audit_log.csv', gettext('The audit trail of risk acceptance, false positive, finding status, report and SBOM '
                                  'events in the period, with the name and role of the actor.')),
        ('manifest.json', gettext('Every file with its size and SHA-256, the scope, the period and the basis of the '
                                  'figures, in a form a program can read.')),
        ('manifest.pdf', gettext('The same list as a document. It is electronically sealed when the installation has a '
                                 'signing key.')),
    ]


def control_mapping_pdf(language):
    """`control_mapping.pdf` as bytes, in `language`."""
    with force_locale(language or 'en'):
        styles = _styles()
        story = [_p(gettext('Control mapping of the audit evidence pack'), styles['title']),
                 _p(gettext('This pack holds records of vulnerability scanning and of how findings were handled. This '
                            'document lists what each file records and the controls the pack can be used as evidence '
                            'for. It is informative: it is not a statement that a requirement or a control is met, and '
                            'it is not an audit result.'), styles['p']),
                 _p(gettext('What the files record'), styles['h2']),
                 _table([[gettext('File'), gettext('What it records')]] + [list(row) for row in _file_meanings()],
                        [120, 345], styles),
                 _p(gettext('Controls this pack can be used as evidence for'), styles['h2'])]
        rows = [[gettext('Standard'), gettext('Control'), gettext('Name')]]
        for scheme, code in compliance_mapping.EVIDENCE:
            names = compliance_mapping.EVIDENCE_NAMES.get(scheme, {})
            rows.append([gettext(compliance_mapping.EVIDENCE_SCHEME_LABELS.get(scheme, scheme)), code,
                         gettext(names[code]) if code in names else ''])
        story += [_table(rows, [150, 55, 260], styles),
                  _p(gettext('Mapping version: %(version)s.', version=compliance_mapping.MAPPING_VERSION),
                     styles['note']),
                  _p(gettext('The text of each standard is the authority; this table only names the controls the '
                             'records are relevant to.'), styles['note'])]
        return _build(story, gettext('Control mapping of the audit evidence pack'),
                      gettext('Control mapping, mapping version %(version)s', version=compliance_mapping.MAPPING_VERSION))


# -- the manifest ---------------------------------------------------------------------------------------------------

def _basis_texts():
    """The manifest's `basis` sentences by key, in the active language. The English wording is the manifest's own."""
    return {
        'period': gettext('Calendar days in UTC, both ends included. A report is in the period by the time its file '
                          'was generated.'),
        'coverage': gettext('Reconstructed from the scan imports up to the end of the period.'),
        'sla_overdue_at_end': gettext('Findings open when the pack was made (the dashboard definition of active) under '
                                      'an enabled SLA policy whose deadline is before the last day of the period; a '
                                      'finding closed after the period is not counted.'),
        'in_force_at_period_end': gettext('Decisions approved by the end of the period, not expired by its last day '
                                          'and still approved when the pack was made.'),
    }


def _size(value):
    return f'{int(value):,}'.replace(',', ' ')


def manifest_pdf(manifest, manifest_json, language, *, sealed=False, site_name=None):
    """`manifest.pdf` as bytes: the manifest dict (`audit_evidence_pack.manifest`) as a document, with the SHA-256 of
    `manifest_json` (the bytes of `manifest.json`) in its file table. `sealed` says whether the caller is about to seal
    it, which changes one sentence; the seal itself is not drawn here."""
    with force_locale(language or 'en'):
        styles = _styles()
        scope = manifest.get('scope') or {}
        period = manifest.get('period') or {}
        requested_by = manifest.get('requested_by') or {}
        who = ', '.join(part for part in (requested_by.get('name'), requested_by.get('role')) if part) or '—'
        projects = [p['name'] for p in scope.get('projects') or []]
        environments = [f"{e['project']} › {e['name']}" for e in scope.get('environments') or []]
        portfolio = (scope.get('product_type') or {}).get('name')
        title = gettext('Audit evidence pack manifest')
        story = [_p(title, styles['title'])]
        if site_name:
            story.append(_p(site_name, styles['note']))
        details = [
            (gettext('Pack number'), manifest.get('pack_no') or '—'),
            (gettext('Prepared for'), manifest.get('prepared_for') or '—'),
            (gettext('Requested by'), who),
            (gettext('Generated (UTC)'), (manifest.get('generated_at') or '—').replace('T', ' ').rstrip('Z')),
            (gettext('Period'), gettext('%(first)s to %(last)s (%(days)s days, both included)',
                                        first=period.get('from'), last=period.get('to'), days=period.get('days'))),
            (gettext('Mapping version'), manifest.get('mapping_version') or '—'),
        ]
        if portfolio:
            details.append((gettext('Product'), portfolio))
        details.append((gettext('Projects (%(n)s)', n=len(projects)), ', '.join(projects) or '—'))
        details.append((gettext('Environments (%(n)s)', n=len(environments)), '; '.join(environments) or '—'))
        story.append(_table([[a, b] for a, b in details], [110, 355], styles, header=False))

        story.append(_p(gettext('Files'), styles['h2']))
        files = [[gettext('File'), gettext('Size (bytes)'), 'SHA-256']]
        listed = list(manifest.get('files') or [])
        listed.append({'name': 'manifest.json', 'size': len(manifest_json),
                       'sha256': hashlib.sha256(manifest_json).hexdigest()})
        for entry in sorted(listed, key=lambda e: e['name']):
            files.append([entry['name'], _size(entry['size']), entry['sha256']])
        story.append(_table(files, [110, 60, 295], styles, hash_column=2))
        story.append(_p(gettext('The SHA-256 of the whole zip file is stored with the pack number. Check a copy on the '
                                'verification page of the reports.'), styles['note']))

        story.append(_p(gettext('Scan reports in the pack'), styles['h2']))
        reports = manifest.get('reports') or []
        if reports:
            rows = [[gettext('Report'), gettext('Kind'), gettext('Scope'), gettext('Generated'), 'SHA-256']]
            for r in reports:
                where = ' › '.join(part for part in (r.get('project'), r.get('environment')) if part) or '—'
                rows.append([f"{r.get('report_no')} r{r.get('revision')}", r.get('kind') or '', where,
                             (r.get('generated_at') or '')[:16].replace('T', ' '), r.get('sha256') or ''])
                if r.get('removed'):
                    rows[-1][0] += ' ' + gettext('(file removed under the retention policy)')
            story.append(_table(rows, [85, 50, 100, 65, 165], styles, hash_column=4))
        else:
            story.append(_p(gettext('No scan report of the scope was generated in the period.'), styles['p']))
        without = manifest.get('environments_without_report') or []
        if without:
            story.append(_p(gettext('Environments with no scan report in the period'), styles['h2']))
            story.append(_p('; '.join(f"{e.get('project')} › {e.get('name')}" if isinstance(e, dict) else str(e)
                                      for e in without), styles['p']))

        story.append(_p(gettext('Personal data'), styles['h2']))
        story.append(_p(gettext('The pack names people by name and role only: the requester, those who approved or '
                                'decided, and the actors of the audit trail. It holds no e-mail address, IP address, '
                                'user id, API token prefix or identity number, and free text is masked for them. The '
                                'names are there so that an auditor can see who decided what. The basis is KVKK (Law '
                                'No. 6698) Article 5(2)(ç) and (f). Keep the pack as you keep other records of '
                                'personal data.'), styles['p']))

        story.append(_p(gettext('Basis of the figures'), styles['h2']))
        basis = _basis_texts()
        for key, text in sorted((manifest.get('basis') or {}).items()):
            story.append(_p(basis.get(key, text), styles['p']))

        story.append(_p(gettext('What this pack shows'), styles['h2']))
        story.append(_p(gettext('The pack records the vulnerability scanning done in the scope and the period, the '
                                'scan reports issued, and how findings were handled: risk acceptances, false positives '
                                'and the audit trail. It is evidence, not an audit result. See the control mapping in '
                                'this pack.'), styles['p']))
        story.append(_p(gettext('What this pack does not show'), styles['h2']))
        for text in (
                gettext('A certification or an audit opinion. It does not show that an information security '
                        'management system or any standard is met.'),
                gettext('An ASV external scan (PCI DSS 11.3.2).'),
                gettext('A penetration test (PCI DSS 11.4) or an independent test a regulator requires.'),
                gettext('A qualified electronic seal. This pack carries none.')):
            story.append(_p(text, styles['p']))
        story.append(_p(gettext('Seal'), styles['h2']))
        if sealed:
            story.append(_p(gettext('This manifest is electronically sealed on behalf of the installation (the box at '
                                    'the foot of the first page). The seal shows that the installation issued the '
                                    'manifest and that it has not changed since. It is not a qualified electronic '
                                    'seal. The files of the pack are checked through the SHA-256 values above.'),
                            styles['p']))
        else:
            story.append(_p(gettext('This manifest is not sealed: no signing key is installed. The files of the pack '
                                    'are checked through the SHA-256 values above.'), styles['p']))
        return _build(story, title, f"{manifest.get('pack_no') or ''}  ·  {title}")
