"""I18N-06 part 4: the remaining label dictionaries.

- Priority breakdown (finding page, "This finding"): labels in the viewer's language. The criticality and data
  classification words come from ENUM_LABELS, the one source; priority_service keeps no copy. The labels are plain
  `str`: a flask_babel LazyString has `__html__`, so Jinja would print one with parameters unescaped, and a
  finding's severity comes from a scanner. Bulk scoring (`compute_priority`) builds no labels.
- Review case types: lazy labels, English outside a request.
- Parser health: the snapshot is stored in `system_setting` and cached, so each reason holds a code and raw values;
  the sentence is made when the page is rendered (`parser_reason` filter). The English sentence stays in the
  snapshot as `text` (a page from before the codes reads it) and is English whatever the request's language.
"""
import json
from collections import Counter
from datetime import datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

ROOT = Path(__file__).resolve().parent.parent


# -- priority breakdown -----------------------------------------------------------------------------------------------

def _breakdown(**finding):
    from services.priority_service import compute_priority_breakdown
    finding = {'severity': 'High', 'cvssv3_score': None, 'cve': None, **finding}
    product = {'criticality': 'high', 'data_classification': 'confidential', 'internet_accessible': True}
    engine = SimpleNamespace(weights={})
    with patch('services.priority_service._resolve_epss_kev', return_value=(0.031, True, 'vuln_intel')):
        return {c['key']: c for c in compute_priority_breakdown(finding, product, engine)[1]}


def test_priority_service_keeps_no_copy_of_the_enum_labels():
    from services import priority_service
    assert not hasattr(priority_service, 'CRITICALITY_LABELS')
    assert not hasattr(priority_service, 'DATA_CLASS_LABELS')


def test_breakdown_english_is_unchanged():
    by_key = _breakdown()
    assert by_key['severity']['label'] == 'Severity — High'
    assert by_key['criticality']['label'] == 'Business Criticality — High'
    assert by_key['data_classification']['label'] == 'Data Classification — Confidential'
    assert by_key['exploitability']['detail'] == 'EPSS 3.1% + CISA KEV (vuln intel lookup)'
    assert [by_key[k]['label'] for k in ('exploitability', 'compliance', 'environment', 'has_auth',
                                         'external_audience', 'internet_accessible')] == [
        'Exploitability', 'Compliance Scope', 'Environment Tier', 'Handles Auth', 'External Audience',
        'Internet Accessible']
    assert _breakdown(severity='Medium')['severity']['detail'] == 'Severity — Medium'


def test_breakdown_follows_the_request_language():
    from flask import Flask
    from flask_babel import Babel, force_locale
    app = Flask(__name__)
    Babel(app, default_translation_directories=str(ROOT / 'translations'))
    with app.test_request_context(), force_locale('tr'):
        by_key = _breakdown()
    assert 'Yüksek' in by_key['severity']['label']
    assert 'Yüksek' in by_key['criticality']['label']
    assert by_key['exploitability']['label'] == 'İstismar edilebilirlik'


def test_breakdown_labels_are_plain_strings_that_jinja_escapes():
    from jinja2 import Environment
    by_key = _breakdown(severity='<b>x</b>')
    for c in by_key.values():
        assert c['label'] is None or type(c['label']) is str, c['key']
        assert c['detail'] is None or type(c['detail']) is str, c['key']
    html = Environment(autoescape=True).from_string('{{ l }}').render(l=by_key['severity']['label'])
    assert '&lt;b&gt;' in html


def test_bulk_scoring_builds_no_labels():
    from services import priority_service
    with patch.object(priority_service, 'gettext', side_effect=AssertionError('label built'), create=True), \
         patch.object(priority_service, 'enum_label', side_effect=AssertionError('label built'), create=True), \
         patch('services.priority_service._resolve_epss_kev', return_value=(0.0, False, None)):
        total = priority_service.compute_priority({'severity': 'High'}, {'criticality': 'high'},
                                                  SimpleNamespace(weights={}))
    assert total > 0


# -- review case types ------------------------------------------------------------------------------------------------

def test_case_type_labels_are_lazy_and_english_outside_a_request():
    from services.review_case_service import CASE_TYPE_LABELS, CASE_TYPES
    assert set(CASE_TYPES) <= set(CASE_TYPE_LABELS)
    assert all(type(v).__name__ == 'LazyString' for v in CASE_TYPE_LABELS.values())
    assert str(CASE_TYPE_LABELS['ai_needs_review']) == 'AI could not decide'


# -- parser health ----------------------------------------------------------------------------------------------------

NOW = datetime(2026, 9, 30, 12, 0, 0)


def _all_reasons():
    """Every reason code, from the signal functions themselves."""
    from services import parser_health_service as ph
    reasons = []
    reasons += ph._severity_signals({'open': Counter({'Medium': 40}), 'recent': Counter({'Medium': 35})}, fixed=True)
    reasons += ph._severity_signals({'open': Counter({'Medium': 40}), 'recent': Counter({'High': 35})}, fixed=False)
    reasons += ph._severity_signals({'open': Counter({'Low': 398, 'High': 2}),
                                     'recent': Counter({'Low': 398, 'Info': 2})}, fixed=False)
    # sca: 40 open, all without component and CVE; the last 7 days 40 with 30 missing, the 60 before 40 with none
    reasons += ph._field_signals([
        ('sca', 'older', True, 40, 40, 0, 0, 40),
        ('sca', 'last', False, 40, 30, 0, 0, 0),
        ('sca', 'prior', False, 40, 0, 0, 0, 0),
    ])
    imports = [(NOW - timedelta(days=1), 3, {'Severe': 2, '': 1}, 10, 4, 1, 0),
               (NOW - timedelta(days=2), 0, {}, 5, 5, 0, 0)]
    reasons += ph._import_signals(imports, fixed=False, now=NOW)[0]
    reasons += ph._import_signals([(NOW, None, None, 0, 0, 0, 0)], fixed=False, now=NOW)[0]
    reasons += ph._invariant_signals((1, 2, 3, 4))
    return reasons


#: The English each code made before the codes (PARSE-06's f-strings), byte for byte.
EXPECTED_ENGLISH = [
    'All 40 open findings are Medium: this parser sets one severity by rule.',
    'All 35 findings of the last 30 days are Medium: this parser sets one severity by rule.',
    'All 40 open findings are Medium.',
    'All 35 findings of the last 30 days are High.',
    '99.5% of 400 open findings are Low.',
    '99.5% of 400 findings of the last 30 days are Low.',
    '100.0% of 40 open dependency findings have no component.',
    '100.0% of open dependency findings have no CVE.',
    'Component missing on 75.0% of dependency findings in the last 7 days, 0.0% in the 60 days before.',
    "3 findings in 1 of the last 2 imports had a severity word no mapping knows: 'Severe' ×2, (empty) ×1.",
    '66.7% of 15 parsed findings were stored as distinct findings in the last 2 imports.',
    'Severity words are not counted for this parser.',
    '1 findings of the last 30 days have a CVE that is not a CVE id.',
    '2 findings of the last 30 days have a CWE that is not a number.',
    '3 findings of the last 30 days have a severity outside the five.',
    '4 findings of the last 30 days have a line number below 1.',
]


def test_every_reason_keeps_its_english():
    from services.parser_health_service import reason_text
    reasons = _all_reasons()
    assert [r['text'] for r in reasons] == EXPECTED_ENGLISH
    assert [reason_text(r) for r in reasons] == EXPECTED_ENGLISH


def test_the_snapshot_holds_codes_and_raw_values():
    from services.parser_health_service import _REASON_TEXTS
    reasons = _all_reasons()
    assert len({r['code'] for r in reasons}) == len(reasons) == len(_REASON_TEXTS)
    json.dumps(reasons)                     # stored as JSON: no lazy or translated object inside
    by_code = {r['code']: r for r in reasons}
    assert by_code['missing_primary']['params']['cls'] == 'sca'
    assert by_code['missing_primary']['params']['field'] == 'component_name'
    assert by_code['single_open']['params']['severity'] == 'Medium'


def _marker():
    """gettext/pgettext stand-ins that mark their output only when the active locale is Turkish."""
    from flask_babel import get_locale

    def mark(s):
        return '«' + s + '»' if str(get_locale()) == 'tr' else s
    return (lambda s, **kw: mark(s % kw if kw else s)), (lambda ctx, s, **kw: mark(s % kw if kw else s))


@pytest.fixture
def babel_app():
    from flask import Flask
    from flask_babel import Babel
    app = Flask(__name__)
    Babel(app, default_translation_directories=str(ROOT / 'translations'))
    return app


def test_the_page_text_is_translated_and_the_stored_text_is_not(babel_app):
    from flask_babel import force_locale
    from services import parser_health_service as ph
    gettext, pgettext = _marker()
    with patch.object(ph, 'gettext', gettext), patch.object(ph, 'pgettext', pgettext), \
         babel_app.test_request_context(), force_locale('tr'):
        reasons = _all_reasons()                    # computed during a Turkish request (health() on a cache miss)
        shown = [ph.reason_text(r) for r in reasons]
        fragment = ph.reason_text({'code': 'missing_primary', 'params': {
            'share': 1.0, 'n': 30, 'cls': 'sca', 'field': 'component_name'}})
    assert [r['text'] for r in reasons] == EXPECTED_ENGLISH
    assert all(s.startswith('«') for s in shown), shown
    assert '«dependency»' in fragment and '«component»' in fragment


def test_a_snapshot_from_before_the_codes_still_shows():
    from services.parser_health_service import reason_text
    assert reason_text({'level': 'check', 'signal': 'a', 'text': 'All 40 open findings are Medium.'}) == \
        'All 40 open findings are Medium.'


def test_the_pages_show_reasons_through_the_filter():
    parsers = (ROOT / 'templates/config/parsers.html').read_text(encoding='utf-8')
    operations = (ROOT / 'templates/metrics_operations.html').read_text(encoding='utf-8')
    assert '{{ r|parser_reason }}' in parsers and '{{ r.text }}' not in parsers
    assert "map('parser_reason')" in operations and "map(attribute='text')" not in operations
    app_source = (ROOT / 'app.py').read_text(encoding='utf-8')
    assert "'parser_reason'" in app_source
