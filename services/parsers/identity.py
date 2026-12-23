"""One finding per identity: how a parser collapses the rows of one report that share a `unique_id_from_tool`.

Two rows with one identity in one import would both be matched to the same stored finding, and whichever came last
would win its severity (the BUG-06 shape), so a parser hands the import one row per identity. The parsers choose that
row in three ways, and the three differ on purpose. PARSE-10 part 3 moved them here from `base.py` and
`report_reading.py` with their names and behaviour unchanged; the identity lock and `tests/test_parse_10_helper_grid.py`
(which pins all three and `zap.collapse_same_identity` on the same rows) hold them to it.

`one_per_identity` (PARSE-04, D9/D10): bandit, sarif (so Semgrep SARIF and CodeQL), snyk, sonarqube; and through
`one_per_identity_keeping_suppressed` (PARSE-08 part 2) gosec and semgrep_json.
    Report order. The first row of an identity stays where it is and is replaced there only by a MORE severe repeat:
    of equally severe rows the first one is kept. A tool that reports one issue twice at one place (a rule twice on
    one line at other columns, a secret in two commits) gives one finding, the one it reported first. Rows without an
    identity are all kept, and so is every row `keep_all` names (a SARIF result with neither a location nor a
    fingerprint names no place).

`collapse_same_identity` (PARSE-03): burp, checkov (its skipped checks), nuclei, snyk_code, and
`report_reading.disambiguate` (checkov, kics, nessus, openvas).
    Independent of report order: the most severe row, then the greatest by title, description, path and line. For
    DAST and network scanners, which may fire one check at one place twice with another payload. Rows without an
    identity are one group like any other, and collapse to one. Each kept row stays where it was in the report.

`merge_same_identity` (PARSE-02): gitlab, grype, npm_audit, pip_audit.
    Independent of report order: the most severe row, then the greatest by title, description, version, path, line,
    mitigation and refs. These identities leave the package version out on purpose, so when the merged rows name
    different versions the kept finding says which ones it covers ("Reported at versions"), and the merge is logged.
    Returned sorted by identity.

Where they disagree, on the grid's rows: equally severe rows (the first one, or the greatest by content); rows without
an identity (all kept, or merged); a severity word none of them knows (below Info for the first two, equal to Info for
`merge_same_identity`); the order they come out in; and the version note. Moving a parser from one to another changes
which row a reimport stores (its title, severity, description) and, for rows without an identity, how many findings
there are. That is an identity change: a task of its own with a production check, not a clean-up.

`zap.collapse_same_identity` is a fourth, ZAP's own: the greatest row by severity, title, description and evidence,
with the count of instances written into its description. It stays in `zap.py`.
"""
import logging

from .severity_words import SEVERITIES

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# one_per_identity: report order, the first row kept unless a repeat is more severe
# ---------------------------------------------------------------------------

#: Lower is more severe; a word that is no severity ranks below Info (5).
_ONE_PER_IDENTITY_RANK = {'Critical': 0, 'High': 1, 'Medium': 2, 'Low': 3, 'Info': 4}


def one_per_identity(findings, keep_all=None):
    """One finding per `unique_id_from_tool`, deterministically (PARSE-04, D9/D10).

    A tool that reports one issue twice at one place (one rule twice on a line
    at different columns; one secret in two commits) gives one finding: the
    first by position, replaced in place by a later repeat only when that one
    is more severe. Import merged same-identity rows anyway; this makes the
    parse result say so. Findings without an identity are all kept, and so is
    any finding `keep_all(finding)` is true for (an identity that does not name
    a place, such as a SARIF result with neither location nor fingerprint).
    """
    kept, index = [], {}
    for finding in findings:
        uid = finding.unique_id_from_tool
        if not uid or (keep_all is not None and keep_all(finding)):
            kept.append(finding)
            continue
        at = index.get(uid)
        if at is None:
            index[uid] = len(kept)
            kept.append(finding)
        elif _ONE_PER_IDENTITY_RANK.get(finding.severity, 5) < _ONE_PER_IDENTITY_RANK.get(kept[at].severity, 5):
            kept[at] = finding
    return kept


def one_per_identity_keeping_suppressed(findings, keep_all=None):
    """`one_per_identity` for a report that also lists the results its tool suppressed (PARSE-08, part 2).

    The rows the tool did not suppress are reduced exactly as `one_per_identity` always reduced them, so they come
    out as they did when the suppressed rows were dropped: same representative, same order, same identity. A
    suppressed row only adds an identity none of them has, which makes a result that is suppressed in one place and
    open in another an open finding, whatever order the report lists them in.
    """
    open_rows = [f for f in findings if f.suppression is None]
    suppressed_rows = [f for f in findings if f.suppression is not None]
    kept = one_per_identity(open_rows, keep_all)
    taken = {f.unique_id_from_tool for f in kept if f.unique_id_from_tool}
    return kept + [f for f in one_per_identity(suppressed_rows, keep_all)
                   if not f.unique_id_from_tool or f.unique_id_from_tool not in taken]


# ---------------------------------------------------------------------------
# collapse_same_identity: the same row whatever the report order
# ---------------------------------------------------------------------------

#: Higher is more severe; a word that is no severity ranks below Info (-1).
_COLLAPSE_RANK = {severity: rank for rank, severity in enumerate(reversed(SEVERITIES))}


def _representative_key(finding):
    """A total order on findings that share an identity, independent of report order."""
    return (_COLLAPSE_RANK.get(finding.severity, -1), finding.title or '', finding.description or '',
            finding.file_path or '', finding.line or 0)


def collapse_same_identity(findings):
    """One finding per `unique_id_from_tool`, the same one whatever the report order.

    For a tool that may report one issue more than once in a run (the same
    template on the same endpoint with another payload): those are one finding.
    The most severe, then the greatest by title/description, is kept.
    """
    chosen = {}
    for finding in findings:
        uid = finding.unique_id_from_tool
        current = chosen.get(uid)
        if current is None or _representative_key(finding) > _representative_key(current):
            chosen[uid] = finding
    return [f for f in findings if chosen.get(f.unique_id_from_tool) is f]


# ---------------------------------------------------------------------------
# merge_same_identity: the same row whatever the report order, with the versions it covers
# ---------------------------------------------------------------------------

#: Higher is more severe; a word that is no severity ranks as Info (0).
_MERGE_RANK = {'Critical': 4, 'High': 3, 'Medium': 2, 'Low': 1, 'Info': 0}


def _tie_break(finding):
    return (finding.title, finding.description, finding.component_version, finding.file_path,
            finding.line if finding.line is not None else -1, finding.mitigation, finding.refs)


def merge_same_identity(findings, scanner, filename):
    """Collapse rows that share a `unique_id_from_tool` into one finding.

    Two rows with one identity in one import would otherwise both be matched to
    the same stored finding, and whichever came last would win its severity
    (the BUG-06 shape). The row kept is the most severe one, ties broken on its
    content rather than its position, so reordering a report changes nothing.
    When the rows differ only in the package version (an identity that leaves
    the version out on purpose), the kept finding says which versions it
    covers. Returned sorted by identity.
    """
    groups = {}
    for finding in findings:
        groups.setdefault(finding.unique_id_from_tool, []).append(finding)

    merged, collapsed = [], 0
    for uid in sorted(groups):
        group = groups[uid]
        kept = max(group, key=lambda f: (_MERGE_RANK.get(f.severity, 0), _tie_break(f)))
        if len(group) > 1:
            collapsed += len(group) - 1
            versions = sorted({f.component_version for f in group if f.component_version})
            if len(versions) > 1:
                kept.description = (f"{kept.description}\n\nReported at versions: "
                                    f"{', '.join(versions)}.").strip()
        merged.append(kept)

    if collapsed:
        # %r: the file name is the uploader's, and a newline in it would forge a log line.
        logger.info("%s: %d row(s) in %r repeated an identity already in the report and were merged "
                    "into it (highest severity kept).", scanner, collapsed, filename)
    return merged
