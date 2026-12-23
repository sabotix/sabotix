import io
import json
from services.parsers.secrets import GitleaksParser, TrufflehogParser

RAW_SECRET_1 = "AKIAIOSFODNN7EXAMPLESECRET"
RAW_SECRET_2 = "ghp_1234567890abcdefghijklmnopqrstuvwxyz"

SAMPLE_GITLEAKS = json.dumps([
    {
        "RuleID": "aws-access-token",
        "Description": "AWS Access Key",
        "File": "config/aws.py",
        "StartLine": 14,
        "Secret": RAW_SECRET_1
    }
])

SAMPLE_TRUFFLEHOG = f"""{json.dumps({
    "DetectorName": "GithubAppToken",
    "Verified": True,
    "Raw": RAW_SECRET_2,
    "SourceMetadata": {
        "Data": {
            "Filesystem": {
                "file": "keys/github.pem",
                "line": 42
            }
        }
    }
})}\n"""

def test_gitleaks_parser_and_redaction():
    parser = GitleaksParser()
    f_obj = io.BytesIO(SAMPLE_GITLEAKS.encode('utf-8'))
    findings = parser.parse(f_obj, "gitleaks.json")

    assert len(findings) == 1
    f = findings[0]
    assert f.severity == "High"   # a provider-specific rule; Critical is never Gitleaks' (FREV-01)
    assert f.file_path == "config/aws.py"
    assert f.line == 14

    # Strict Security Check: Verify RAW_SECRET_1 is NEVER present in plain text in any field
    assert RAW_SECRET_1 not in f.title
    assert RAW_SECRET_1 not in f.description
    assert RAW_SECRET_1 not in f.mitigation

def test_trufflehog_parser_and_redaction():
    parser = TrufflehogParser()
    f_obj = io.BytesIO(SAMPLE_TRUFFLEHOG.encode('utf-8'))
    findings = parser.parse(f_obj, "trufflehog.json")

    assert len(findings) == 1
    f = findings[0]
    assert f.severity == "Critical"
    assert f.file_path == "keys/github.pem"
    assert f.line == 42

    # Strict Security Check: Verify RAW_SECRET_2 is NEVER present in plain text in any field
    assert RAW_SECRET_2 not in f.title
    assert RAW_SECRET_2 not in f.description
    assert RAW_SECRET_2 not in f.mitigation


def test_gitleaks_unique_id_distinguishes_same_rule_in_different_files():
    """Regression: unique_id_from_tool used to be just the rule ID, with no
    file/line — DedupService.find_duplicate() checks it as an exact match
    BEFORE falling back to hash_code, so two distinct secrets caught by the
    same rule in different files would look like duplicates and the second
    one would never get created as its own finding."""
    data = json.dumps([
        {"RuleID": "generic-api-key", "File": "config/a.py", "StartLine": 5, "Secret": RAW_SECRET_1},
        {"RuleID": "generic-api-key", "File": "config/b.py", "StartLine": 9, "Secret": RAW_SECRET_2},
    ])
    parser = GitleaksParser()
    findings = parser.parse(io.BytesIO(data.encode('utf-8')), "gitleaks.json")

    assert len(findings) == 2
    ids = {f.unique_id_from_tool for f in findings}
    assert len(ids) == 2


def test_trufflehog_unique_id_distinguishes_same_detector_in_different_files():
    data = "\n".join([
        json.dumps({
            "DetectorName": "GithubAppToken", "Verified": True, "Raw": RAW_SECRET_1,
            "SourceMetadata": {"Data": {"Filesystem": {"file": "keys/a.pem", "line": 1}}}
        }),
        json.dumps({
            "DetectorName": "GithubAppToken", "Verified": True, "Raw": RAW_SECRET_2,
            "SourceMetadata": {"Data": {"Filesystem": {"file": "keys/b.pem", "line": 2}}}
        }),
    ])
    parser = TrufflehogParser()
    findings = parser.parse(io.BytesIO(data.encode('utf-8')), "trufflehog.json")

    assert len(findings) == 2
    ids = {f.unique_id_from_tool for f in findings}
    assert len(ids) == 2


# ---------------------------------------------------------------------------
# FREV-01: severity per rule, and the redacted `Match` context (review 2026-10-23, B3-a and B3-b)
# ---------------------------------------------------------------------------

FAKE_VALUE = "FAKEVALUE-not-a-real-secret-0000"


def _gitleaks(*items):
    return GitleaksParser().parse(io.BytesIO(json.dumps(list(items)).encode('utf-8')), "gitleaks.json")


def _item(**overrides):
    item = {"RuleID": "generic-api-key", "Description": "Generic API Key", "File": "src/pay.js", "StartLine": 1,
            "Secret": "REDACTED", "Match": 'export const PAYMENT_TOKEN_KEY = "REDACTED"',
            "Commit": "0123456789abcdef0123456789abcdef01234567", "Date": "2026-10-01T10:00:00Z",
            "Author": "Jane Doe", "Email": "jane.doe@example.com"}
    item.update(overrides)
    return item


def test_gitleaks_severity_follows_the_rule():
    findings = _gitleaks(
        _item(RuleID="generic-api-key", StartLine=1), _item(RuleID="aws-access-token", StartLine=2),
        _item(RuleID="gitlab-pat", StartLine=3), _item(RuleID="private-key", StartLine=4),
        _item(RuleID="Generic-API-Key", StartLine=5), _item(RuleID="", Description="Some rule", StartLine=6))
    assert [f.severity for f in findings] == ["Medium", "High", "High", "High", "Medium", "High"]
    assert "Critical" not in {f.severity for f in findings}


def test_trufflehog_keeps_critical_for_a_verified_secret():
    line = json.dumps({"DetectorName": "Github", "Verified": True, "Raw": FAKE_VALUE,
                       "SourceMetadata": {"Data": {"Filesystem": {"file": "k.pem", "line": 1}}}})
    assert TrufflehogParser().parse(io.BytesIO(line.encode()), "t.json")[0].severity == "Critical"


def test_gitleaks_redact_output_shows_the_redacted_context_and_no_masked_word():
    f = _gitleaks(_item())[0]
    assert 'Match (redacted): export const PAYMENT_TOKEN_KEY = "REDACTED"' in f.description
    assert "RE***ED" not in f.description
    assert "Secret: redacted by the scanner" in f.description
    assert "Rule: Generic API Key" in f.description
    assert "Commit: 01234567 (2026-10-01T10:00:00Z)" in f.description
    # no author or e-mail, and the full commit hash is not needed
    for private in ("Jane Doe", "jane.doe", "example.com", "0123456789abcdef0123456789abcdef01234567"):
        assert private not in f.description


def test_gitleaks_output_without_redact_never_carries_the_raw_value():
    f = _gitleaks(_item(Secret=FAKE_VALUE, Match=f'const API_KEY = "{FAKE_VALUE}"'))[0]
    assert FAKE_VALUE not in f.description
    assert FAKE_VALUE not in f.title
    assert FAKE_VALUE not in f.mitigation
    masked = "FA***00"
    assert f'Match (redacted): const API_KEY = "{masked}"' in f.description
    assert f"Masked Secret Match: {masked}" in f.description


def test_gitleaks_match_is_dropped_when_nothing_proves_it_redacted():
    for secret in ("", None):
        f = _gitleaks(_item(Secret=secret, Match=f'const API_KEY = "{FAKE_VALUE}"'))[0]
        assert "Match (redacted)" not in f.description
        assert FAKE_VALUE not in f.description
        assert "Secret: not included in the report" in f.description
    # a Secret that is not inside Match proves nothing either
    f = _gitleaks(_item(Secret=FAKE_VALUE, Match='const API_KEY = "another-fake-value-1234"'))[0]
    assert "Match (redacted)" not in f.description
    assert "another-fake-value-1234" not in f.description
    # `Secret` says REDACTED but Match carries no such word: it was not redacted the way it claims
    f = _gitleaks(_item(Match='const API_KEY = "another-fake-value-1234"'))[0]
    assert "another-fake-value-1234" not in f.description


def test_gitleaks_match_is_one_line_and_capped():
    f = _gitleaks(_item(Match='  B_KEY   =   "REDACTED",  ' + 'x' * 400))[0]
    line = next(row for row in f.description.splitlines() if row.startswith("Match (redacted): "))
    assert line.startswith('Match (redacted): B_KEY = "REDACTED", xxx')
    assert len(line) - len("Match (redacted): ") == 200


def test_gitleaks_match_keeps_only_the_redacted_line_of_a_multi_line_match():
    neighbour = 'OTHER_TOKEN = "fake-neighbour-value-9999"'
    match = f'import {{\n  A_KEY,\n  B_KEY = "REDACTED",\n  {neighbour}\n}}'
    f = _gitleaks(_item(Match=match))[0]
    assert 'Match (redacted): B_KEY = "REDACTED",' in f.description
    for dropped in ("fake-neighbour-value-9999", "OTHER_TOKEN", "A_KEY", "import {"):
        assert dropped not in f.description
    # the same when the report was not redacted and the value is masked by us
    f = _gitleaks(_item(Secret=FAKE_VALUE, Match=f'KEY = "{FAKE_VALUE}"\n{neighbour}'))[0]
    assert 'Match (redacted): KEY = "FA***00"' in f.description
    assert "fake-neighbour-value-9999" not in f.description
    assert FAKE_VALUE not in f.description


def test_gitleaks_identity_does_not_read_the_new_fields():
    base = _gitleaks(_item())[0]
    other = _gitleaks(_item(Commit="fedcba98", Date="2020-01-01", Match="REDACTED"))[0]
    assert base.unique_id_from_tool == other.unique_id_from_tool == "generic-api-key|src/pay.js|1"
    assert base.title == other.title == "Hardcoded Secret: generic-api-key"


def test_gitleaks_ignores_an_unreadable_commit_and_date():
    f = _gitleaks(_item(Commit="not a commit; xyz", Date=""))[0]
    assert "Commit:" not in f.description and "Date:" not in f.description
