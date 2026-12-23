import json
import logging
import re
from services.parsers import ParseError, scan_meta
from services.parsers.base import (BaseScanParser, ParsedFinding, load_json_report_counted, note_unreadable,
                                   read_text_counted, report_line_number, undecodable_diagnostic,
                                   without_wrong_types)

logger = logging.getLogger(__name__)

#: Keys a Gitleaks finding object carries; an object with none of them is not one.
_GITLEAKS_KEYS = frozenset({'RuleID', 'Description', 'Secret', 'Match', 'File'})

#: FREV-01 (owner decision K1): Gitleaks' severity comes from its rule, a constant and not a setting. The generic rule
#: matches any `key = "value"` shape and is the noisy one (the 2026-10-23 review found three false positives of it);
#: every provider-specific rule (`aws-access-token`, `gitlab-pat`, `private-key`, ...) names a real credential format.
#: Critical is never Gitleaks': it verifies nothing, and Trufflehog keeps Critical for a verified secret.
GITLEAKS_GENERIC_RULES = frozenset({'generic-api-key'})
GITLEAKS_GENERIC_SEVERITY = 'Medium'
GITLEAKS_SPECIFIC_SEVERITY = 'High'

#: What `gitleaks --redact` writes in `Secret`, and inside `Match` in place of the value.
_GITLEAKS_REDACTED = 'REDACTED'
#: How much of the redacted `Match` goes into the description.
GITLEAKS_MATCH_MAX_CHARS = 200
_GITLEAKS_COMMIT = re.compile(r'[0-9a-fA-F]{7,64}')


def gitleaks_severity(rule_id) -> str:
    """The severity of a Gitleaks rule (FREV-01, K1): Medium for the generic rule, High for every other."""
    if (rule_id or '').strip().lower() in GITLEAKS_GENERIC_RULES:
        return GITLEAKS_GENERIC_SEVERITY
    return GITLEAKS_SPECIFIC_SEVERITY


def _redacted_match(secret: str, match: str) -> str:
    """The `Match` line that holds the redaction, with no secret in it, or '' when nothing proves there is none.

    Shown only when the redaction is provable: the report's `Secret` is `REDACTED` (`--redact` was used, and `Match`
    must carry that word too), or `Secret` is the real value, which is then replaced by its mask. A report with
    neither (no `Secret`, or a `Secret` that is not in `Match`) says nothing about what `Match` holds, so none of it
    is kept. Gitleaks redacts only the secret: a `Match` that spans lines carries its neighbours as written in the
    repository, and one of them could itself be a value, so only the line(s) with the redaction marker are kept
    (FREV-01, organizer decision). Whitespace is collapsed, and the text is cut at `GITLEAKS_MATCH_MAX_CHARS`.
    """
    if not match:
        return ''
    if secret == _GITLEAKS_REDACTED:
        marker = _GITLEAKS_REDACTED
        if marker not in match:
            return ''
    elif secret:
        if secret not in match:
            return ''
        match = match.replace(secret, redact_secret(secret))
        marker = redact_secret(secret)
    else:
        return ''
    kept = [' '.join(line.split()) for line in match.splitlines() if marker in line]
    return ' '.join(line for line in kept if line)[:GITLEAKS_MATCH_MAX_CHARS]


def _gitleaks_commit_line(item: dict) -> str:
    """`Commit: <short sha> (<date>)` from the report, or '' (never the author or e-mail: personal data)."""
    commit = (item.get('Commit') or '').strip()
    commit = commit[:8] if _GITLEAKS_COMMIT.fullmatch(commit) else ''
    date = ' '.join((item.get('Date') or '').split())[:40]
    if commit and date:
        return f"Commit: {commit} ({date})"
    if commit:
        return f"Commit: {commit}"
    return f"Date: {date}" if date else ''


def redact_secret(val: str) -> str:
    """Masks secret strings to prevent leaking plain-text secrets into DB/logs."""
    if not val:
        return "[REDACTED_SECRET]"
    val_str = str(val).strip()
    if len(val_str) <= 6:
        return "***"
    return f"{val_str[:2]}***{val_str[-2:]}"

class GitleaksParser(BaseScanParser):
    def _load(self, file_obj):
        """(report, replaced), read the one way `describe_report` and `parse` share, or `ParseError`.

        PARSE-09 part 0: `parse` used to decode strictly and swallow the error, while `describe_report` read
        the same bytes with `load_json_report`. One byte that is not UTF-8 inside a string then read as a
        complete scan with no secrets, and a reimport closed every open finding in the stream. Both read here
        now: such a byte is U+FFFD and counted in `replaced` (decision K3 (c)), and what this refuses,
        `describe_report` calls format-invalid and `parse` refuses too.
        """
        data, diagnostics, replaced = load_json_report_counted(file_obj)
        if data is None:
            raise ParseError('; '.join(diagnostics) or 'the report is JSON null')
        if not isinstance(data, list):
            raise ParseError(f'Gitleaks output is a JSON array; got {type(data).__name__}')
        if data and not any(isinstance(item, dict) for item in data):
            raise ParseError('array contains no finding objects')
        for index, item in enumerate(data):
            # PARSE-09 part 1: an item that is not an object used to be skipped, so the report read as complete
            # with one secret fewer. It is refused, as CycloneDX refuses such a vulnerability (part 0).
            if not isinstance(item, dict):
                raise ParseError(f'array item {index} is not an object')
            if not (_GITLEAKS_KEYS & set(item)):
                raise ParseError('array items carry no Gitleaks fields')
        return data, replaced

    def describe_report(self, file_obj, filename: str):
        """Gitleaks writes a JSON array — `[]` when it found no secrets, which is
        the common and entirely valid clean result. Anything that is not an array
        of finding objects is not a Gitleaks report."""
        try:
            data, replaced = self._load(file_obj)
        except ParseError as exc:
            return False, None, [str(exc)], {}
        # K3 (c): replaced bytes may have been a key or an identity; the findings are read, nothing is closed.
        diagnostics = [undecodable_diagnostic(replaced)] if replaced else []
        if not data:
            # `[]` is genuinely what a clean Gitleaks run writes — and also what
            # a truncated write, a wrong tool or a failed job produces. There is
            # no envelope, tool name or run metadata anywhere in this format to
            # tell them apart, so the format is accepted and completeness stays
            # unknown: a secrets scan may report new findings, but an empty one
            # may not close what an earlier scan found.
            #
            # GITLEAKS-CLEAN-01: the one thing that does tell them apart is a runner that says the scanner ran to
            # the end (exit code 0, which is a scan that finished: `--exit-code 0` makes a finding exit 0 as well,
            # and a crash, a bad configuration or a cut-off run is not 0). Only the manual scan callback says so
            # (`scan_meta.scanner_ran_to_end`); a bare `[]` from CI never does, and stays unknown.
            if not replaced and scan_meta.run_proven_to_end():
                return True, True, diagnostics, {'secrets': 0}
            return True, None, ['empty Gitleaks array carries no run metadata'] + diagnostics, {'secrets': 0}
        return True, (None if replaced else True), diagnostics, {'secrets': len(data)}

    def parse(self, file_obj, filename: str) -> list[ParsedFinding]:
        try:
            data, _replaced = self._load(file_obj)
        except ParseError as exc:
            raise ParseError(f'{filename}: {exc}') from exc

        findings, seen = [], set()
        for index, item in enumerate(data):
            if not isinstance(item, dict):
                continue
            # PARSE-09 part 1: a value of a type Gitleaks never writes there is noted and read as absent
            # (base.note_unreadable), which makes the report not complete.
            item = without_wrong_types(item, f'[{index}]', text=('RuleID', 'Description', 'File', 'Secret', 'Match', 'Commit', 'Date'))
            if isinstance(item.get('StartLine'), (bool, dict, list)):
                note_unreadable(f'[{index}].StartLine', item['StartLine'], 'an integer')
                item = {k: v for k, v in item.items() if k != 'StartLine'}

            rule_id = item.get('RuleID') or item.get('Description') or "Hardcoded Secret"
            file_path = item.get('File') or ""
            line = item.get('StartLine')
            secret = (item.get('Secret') or '').strip()
            if secret == _GITLEAKS_REDACTED:
                secret_line = "Secret: redacted by the scanner"
            elif secret:
                secret_line = f"Masked Secret Match: {redact_secret(secret)}"
            else:
                secret_line = "Secret: not included in the report"
            match = _redacted_match(secret, item.get('Match') or '')
            if match in (redact_secret(secret), _GITLEAKS_REDACTED):
                match = ''   # the match is the value alone: the line above already says it
            rule_name = ' '.join((item.get('Description') or '').split())[:100]

            title = f"Hardcoded Secret: {rule_id}"
            lines = ["Potentially exposed secret detected by Gitleaks.", f"Rule ID: {rule_id}"]
            if rule_name and rule_name != rule_id:
                lines.append(f"Rule: {rule_name}")
            lines.append(f"File: {file_path}:{line or 'N/A'}")
            commit_line = _gitleaks_commit_line(item)
            if commit_line:
                lines.append(commit_line)
            lines.append(secret_line)
            if match:
                lines.append(f"Match (redacted): {match}")
            description = "\n".join(lines)

            pf = ParsedFinding(
                title=title,
                severity=gitleaks_severity(item.get('RuleID')),
                description=description,
                mitigation="Revoke the exposed secret immediately, rotate credentials, and purge from Git history.",
                file_path=file_path,
                line=report_line_number(line),
                # rule_id alone would match ANY secret caught by the same rule,
                # anywhere in the repo — the second distinct secret in a
                # different file would look like a duplicate of the first and
                # never get created. File + line make each instance distinct.
                unique_id_from_tool=f"{rule_id}|{file_path}|{line}"
            )
            # The same secret at the same place in two commits is one secret
            # to rotate (PARSE-04).
            if pf.unique_id_from_tool in seen:
                continue
            seen.add(pf.unique_id_from_tool)
            findings.append(pf)

        return findings


#: Keys every Trufflehog v3 `--json` result line carries; a line with none of
#: them is not a Trufflehog finding (PARSE-01).
_TRUFFLEHOG_KEYS = frozenset({'DetectorName', 'DetectorType', 'SourceMetadata'})


def _trufflehog_lines(content: str):
    """(finding objects, count of other non-blank lines) in Trufflehog's NDJSON."""
    items, other = [], 0
    for line_str in content.splitlines():
        line_str = line_str.strip()
        if not line_str:
            continue
        try:
            item = json.loads(line_str)
        except Exception:
            other += 1
            continue
        if isinstance(item, dict) and _TRUFFLEHOG_KEYS & set(item):
            items.append(item)
        else:
            other += 1
    return items, other


def _trufflehog_location(item):
    """(file, line) of a Trufflehog result, from whichever source it scanned.

    Trufflehog nests them under the source's own key: SourceMetadata.Data.
    Filesystem, .Git, .Github, .Gitlab, ... Only Filesystem used to be read, so
    every git or GitHub secret had no location, and secrets one detector found
    in different files shared an identity (PARSE-04).
    """
    source_meta = item.get('SourceMetadata')
    data_meta = source_meta.get('Data') if isinstance(source_meta, dict) else None
    if not isinstance(data_meta, dict):
        return '', None
    # Filesystem first, as before; then any other source in a stable order.
    for name in ['Filesystem'] + sorted(k for k in data_meta if k != 'Filesystem'):
        meta = data_meta.get(name)
        if isinstance(meta, dict) and meta.get('file'):
            return str(meta.get('file')), meta.get('line')
    return '', None


class TrufflehogParser(BaseScanParser):
    def _read(self, file_obj):
        """(content, result objects, other non-blank lines, replaced), read the one way `describe_report` and
        `parse` share, or `ParseError` for output that is not blank and holds no Trufflehog line.

        PARSE-09 part 0: `parse` used to decode strictly and return [] on a byte that is not UTF-8, while
        `describe_report` read the report with `read_text`; the findings were lost (a Trufflehog report never
        closes, so nothing was closed). Such a byte is U+FFFD in both now and counted in `replaced`
        (decision K3 (c)).
        """
        content, replaced = read_text_counted(file_obj)
        if not content.strip():
            return content, [], 0, replaced
        items, other = _trufflehog_lines(content)
        if not items:
            raise ParseError(f'no Trufflehog result line (DetectorName/SourceMetadata) in '
                             f'{other} non-blank line{"s" if other != 1 else ""}')
        return content, items, other, replaced

    def describe_report(self, file_obj, filename: str):
        """Trufflehog writes one JSON object per secret and nothing at all when it
        finds none — which is also what a crashed or misconfigured run writes.
        So empty output is accepted as a clean run that proves nothing, and no
        Trufflehog report is ever complete: none may close findings (unchanged).
        Output that is not empty but holds no Trufflehog line is not Trufflehog's.
        """
        try:
            content, items, other, replaced = self._read(file_obj)
        except ParseError as exc:
            return False, None, [str(exc)], {}
        if not content.strip():
            return True, None, ['empty Trufflehog output carries no run metadata'], {'secrets': 0}
        diagnostics = ['Trufflehog output carries no run metadata']
        if other:
            diagnostics.append(f'{other} line{"s" if other != 1 else ""} that are not Trufflehog results '
                               f'were ignored')
        if replaced:
            diagnostics.append(undecodable_diagnostic(replaced))
        return True, None, diagnostics, {'secrets': len(items), 'ignored_lines': other}

    def parse(self, file_obj, filename: str) -> list[ParsedFinding]:
        try:
            _content, items, _other, _replaced = self._read(file_obj)
        except ParseError as exc:
            raise ParseError(f'{filename}: {exc}') from exc

        findings, seen = [], set()
        for index, item in enumerate(items):
            # PARSE-09 part 1: a name of another type is noted and read as absent (`DetectorType` is Trufflehog's
            # number for the detector, and stays as it was read).
            item = without_wrong_types(item, f'result {index}', text=('DetectorName',))
            detector = item.get('DetectorName') or item.get('DetectorType') or "Secret"
            verified = item.get('Verified', False)
            severity = "Critical" if verified else "High"

            file_path, line_no = _trufflehog_location(item)

            raw_secret = item.get('Raw') or item.get('Redacted') or ""
            masked_secret = redact_secret(raw_secret)

            title = f"Exposed Secret: {detector}"
            description = (
                f"Hardcoded secret credential detected by Trufflehog.\n"
                f"Detector: {detector}\n"
                f"Verified: {verified}\n"
                f"File: {file_path}:{line_no or 'N/A'}\n"
                f"Masked Secret: {masked_secret}"
            )

            pf = ParsedFinding(
                title=title,
                severity=severity,
                description=description,
                mitigation="Revoke and rotate the exposed credential, and remove it from commit history.",
                file_path=file_path,
                line=report_line_number(line_no),
                # Same reasoning as GitleaksParser above: detector name alone
                # would merge distinct secrets caught by the same detector in
                # different files.
                unique_id_from_tool=f"{detector}|{file_path}|{line_no}",
                verified=True if verified is True else None,
            )
            # Trufflehog can write the same result twice (same detector, file
            # and line); that is one secret to rotate.
            if pf.unique_id_from_tool in seen:
                continue
            seen.add(pf.unique_id_from_tool)
            findings.append(pf)

        return findings
