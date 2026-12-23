"""The one CSV formula-injection defence (RPT-02 part 1; first written for the audit log export).

A spreadsheet treats a cell that starts with `=`, `+`, `-`, `@`, a tab or a carriage return as a formula, and text
that came from a scanner, a CI upload or a person (a finding title, a file path, a justification) can start with any
of them. `safe_cell` puts a single quote in front of such text, which Excel and LibreOffice show as plain text.
Numbers are not text: an `int`, `float` or `Decimal` is passed through untouched (a negative number is still a
number), so a column of scores stays numeric. `None` is the empty cell.

Every CSV the application writes from stored text goes through this function: the audit log export and the scan
reports' CSV (`services/scan_report_csv.py`).
"""
from decimal import Decimal

#: A cell starting with one of these is read as a formula by Excel, LibreOffice and Google Sheets.
FORMULA_PREFIXES = ('=', '+', '-', '@', '\t', '\r')


def safe_cell(value):
    """`value` as a CSV cell: '' for None, numbers (and booleans) unchanged, any other value as text with a leading
    `'` when it starts with a formula character."""
    if value is None:
        return ''
    if isinstance(value, (bool, int, float, Decimal)):
        return value
    text = str(value)
    if text and text[0] in FORMULA_PREFIXES:
        return "'" + text
    return text
