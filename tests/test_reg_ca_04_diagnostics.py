"""REG-CA-01 part 4: the three sentences a person reads when the registry CA cannot be used in the build sandbox.

Plan: internal plan REG-CA-01, Part 4.

- `ca_file_missing` and `ca_file_invalid` (the sandbox's new refusal codes) each have a fixed sentence that sends the
  person to the registry profile's Corporate CA field; the CA is PEM certificates, never a private key.
- A Job whose snapshot names a registry CA Secret and whose sandbox refused with `invalid_arguments` ran on an image
  that predates `--ca-file`: it gets its own sentence. A Job without a CA keeps `invalid_arguments` without a sentence.
- The sentences are in the Turkish catalogue, and none of them carries text from the sandbox's detail.
"""
import gettext
import json
from pathlib import Path
from types import SimpleNamespace

from routes.manual_scans import _build_resolution_of
from services import scan_diagnostics_service as diagnostics
from tests.manual_scan_test_utils import ManualScanTestBase

CATALOGUE = Path(__file__).resolve().parent.parent / 'translations' / 'tr' / 'LC_MESSAGES' / 'messages.mo'


def _refused(reason):
    return json.dumps({'schema': 1, 'status': 'refused', 'reason': reason, 'modules': []})


def _page_text(reason, config_snapshot):
    """The refusal sentence `_build_resolution_of` hands the Job page for a refused workspace."""
    task = SimpleNamespace(expected_report_kinds=['build_resolution'], attempt=1, scanner='Dependency-Check')
    receipt = SimpleNamespace(report_kind='build_resolution', attempt=1, artifact_data=_refused(reason))
    job = SimpleNamespace(config_snapshot=config_snapshot, scope_snapshot=None)
    return _build_resolution_of(task, [receipt], job)['refusal_text']


class RegistryCaSentenceTests(ManualScanTestBase):

    def test_each_new_code_has_a_fixed_sentence_that_names_the_ca_field(self):
        for code in ('ca_file_missing', 'ca_file_invalid'):
            self.assertIn(code, diagnostics.BUILD_REASON_SENTENCES)
            text = str(diagnostics.build_reason_message(code))
            self.assertIn('Corporate CA (PEM)', text)
            self.assertIn('registry profile', text)
        self.assertIn('never a private key', str(diagnostics.build_reason_message('ca_file_invalid')))
        self.assertNotIn('private key', str(diagnostics.build_reason_message('ca_file_missing')))

    def test_the_page_shows_the_sentence_for_each_new_code_with_or_without_a_ca_marker(self):
        for code in ('ca_file_missing', 'ca_file_invalid'):
            expected = str(diagnostics.build_reason_message(code))
            for snapshot in ({}, {'registry_ca_secret': 'secops-registry-ca-41-2'}):
                self.assertEqual(_page_text(f'{code}: the tool said /etc/passwd', snapshot), expected)
        self.assertNotIn('passwd', _page_text('ca_file_invalid: the tool said /etc/passwd', {}))

    def test_invalid_arguments_with_a_ca_is_the_old_image_sentence(self):
        text = _page_text('invalid_arguments', {'registry_ca_secret': 'secops-registry-ca-41-2'})
        self.assertEqual(text, str(diagnostics.BUILD_REASON_OLD_IMAGE_CA))
        for needle in ('predates registry CA support', 'MANUAL_SCAN_BUILD_IMAGE', 'remove the CA'):
            self.assertIn(needle, text)

    def test_invalid_arguments_without_a_ca_keeps_the_plain_reading(self):
        for snapshot in ({}, None, {'registry_ca_secret': ''}, {'images': {}}):
            self.assertEqual(_page_text('invalid_arguments', snapshot), '')
        self.assertIsNone(diagnostics.build_reason_message('invalid_arguments'))
        self.assertIsNone(diagnostics.build_reason_message('invalid_arguments', registry_ca=False))

    def test_the_old_image_sentence_is_for_invalid_arguments_only(self):
        self.assertIsNone(diagnostics.build_reason_message('tls_verification_disabled', registry_ca=True))
        self.assertEqual(str(diagnostics.build_reason_message('ca_file_invalid', registry_ca=True)),
                         str(diagnostics.build_reason_message('ca_file_invalid')))


def test_the_sentences_are_in_the_turkish_catalogue():
    with CATALOGUE.open('rb') as handle:
        catalogue = gettext.GNUTranslations(handle)
    for msgid in (diagnostics.BUILD_REASON_SENTENCES['ca_file_missing'],
                  diagnostics.BUILD_REASON_SENTENCES['ca_file_invalid'], diagnostics.BUILD_REASON_OLD_IMAGE_CA):
        turkish = catalogue.gettext(msgid)
        assert turkish != msgid and 'korumalı alan' in turkish
    assert 'özel anahtar' in catalogue.gettext(diagnostics.BUILD_REASON_SENTENCES['ca_file_invalid'])
    assert 'MANUAL_SCAN_BUILD_IMAGE' in catalogue.gettext(diagnostics.BUILD_REASON_OLD_IMAGE_CA)
