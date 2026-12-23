"""Three project-page messages put a raw code in a translated sentence (63's finding, I18N-09 side item).

"Finding classified as sast.", "A note is required for bulk false p.", "Successfully applied 'false_p' to 3
findings." A Turkish sentence cannot inflect around an English code. The classification now reads through the
`source_type` enum label; the bulk messages are one whole sentence per action.
"""
import re
from unittest.mock import patch

import pytest

#: The form's codes, raw or with '_' printed as a space ("bulk false p").
RAW = re.compile(r"false_p|risk_accepted|\bfalse p\b|'mitigated'")


@pytest.fixture
def marked():
    """gettext/ngettext stand-ins marking what they translate, so each message shows it went through the catalog."""
    from routes import projects

    def gettext(s, **kw):
        return '«' + (s % kw if kw else s) + '»'

    def ngettext(s, p, n, **kw):
        return '«' + ((s if n == 1 else p) % dict(kw, num=n)) + '»'

    with patch.object(projects, 'gettext', gettext), patch.object(projects, 'ngettext', ngettext):
        yield projects


def test_the_classification_names_the_kind_by_its_label(marked):
    assert marked._classified_message('sast') == '«Finding classified as SAST.»'
    assert marked._classified_message('package') == '«Finding classified as Package.»'
    assert marked._classified_message('os') == '«Finding classified as OS.»'


@pytest.mark.parametrize('action, english', [
    ('false_p', 'A note is required to mark findings as false positives.'),
    ('risk_accepted', 'A note is required to request risk acceptance.'),
])
def test_a_missing_note_is_one_sentence_per_action(marked, action, english):
    assert marked._bulk_note_required_message(action) == '«' + english + '»'


@pytest.mark.parametrize('action, one, many', [
    ('mitigated', 'Marked 1 finding as mitigated.', 'Marked 3 findings as mitigated.'),
    ('false_p', 'Marked 1 finding as a false positive.', 'Marked 3 findings as false positives.'),
    ('risk_accepted', 'Requested risk acceptance for 1 finding.', 'Requested risk acceptance for 3 findings.'),
])
def test_the_bulk_result_is_one_sentence_per_action(marked, action, one, many):
    assert marked._bulk_applied_message(action, 1) == '«' + one + '»'
    assert marked._bulk_applied_message(action, 3) == '«' + many + '»'


def test_no_message_carries_a_raw_code():
    from routes import projects
    texts = [projects._bulk_note_required_message(a) for a in ('false_p', 'risk_accepted')]
    texts += [projects._bulk_applied_message(a, 2) for a in ('mitigated', 'false_p', 'risk_accepted')]
    assert [t for t in texts if RAW.search(t)] == []


def test_every_source_type_has_a_label():
    from services.findings_service import FindingsService
    from services.locale_service import ENUM_LABELS
    assert set(FindingsService.SOURCE_TYPES) <= set(ENUM_LABELS['source_type'])
