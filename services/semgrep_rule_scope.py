"""SEMGREP-CLOSE-RULES-01: which Semgrep rules a Run scan had, so its report closes only findings of those rules.

A rule the run did not have says nothing about its findings: a `p/default` finding missing from a scan with the bundled
rules is not fixed. The same idea as FDI-08's scan classes, per rule. Used by repository Run scans only
(`manual_scan_callback_service._import_scan`); a CI upload carries no scope and closes as before.

The source is the report's own `runs[].tool.driver.rules`. Checked with Semgrep 1.177.0 in the scan runner image
(2026-12-22): it lists every rule the run loaded, whatever the languages of the repository and also for an empty one
(bundled rules 77, `p/default` 1074), not only rules with a result. Rules dropped by `--severity` or `--exclude-rule`
are not in it, so a run limited to ERROR rules closes no WARNING finding, and the rules a person excluded are handed in
separately (`excluded`): their findings may close.

Rule ids are compared as `SARIFParser` stores them (the first part of `unique_id_from_tool`, "rule|path|line"). Semgrep
prefixes the id of a rule from a folder with the folder's path. Two spellings of one rule are brought together
(`rule_key`); everything else is compared exactly. In particular the last part of an id alone never decides: the bundled
`run-as-non-root` (elttam) and the Registry's (Semgrep) are different rules that share a name.
"""
import json
import re
from dataclasses import dataclass, field

#: The bundled rules as Semgrep names them: `/opt/scan-runner/rules/bundled/<set>/<folders>/<file>` + the rule's id.
_BUNDLED_PREFIX = 'opt.scan-runner.rules.bundled.'
#: Bundled sets the Registry publishes too, as the pack `p/<set>`: there a rule is `<set>.<folders>.<file>.<id>`, here
#: `opt.scan-runner.rules.bundled.<set>.rules.<folders>.<id>`. The ids themselves hold no dot and are unique in the set.
#: elttam is not here: the Registry has no such pack.
_SETS_IN_BOTH = ('0xdea',)
#: Local rules mounted from a ConfigMap: the kubelet keeps the files in a folder named after the time of the mount
#: (`/rules/semgrep/..2026_12_22_10_11_12.123456789/`), and Semgrep reads each file there and again through its link.
#: The folder's name is in the first copy's id and is another one in every pod.
_CONFIGMAP_FOLDER = re.compile(r'^(rules\.semgrep\.)\.\.\d{4}(?:_\d\d){5}\.\d+\.')


def rule_key(rule_id):
    """`rule_id` in the spelling rules are compared in; '' for a value that is no rule id."""
    text = rule_id.strip() if isinstance(rule_id, str) else ''
    text = _CONFIGMAP_FOLDER.sub(r'\1', text)
    published = text.removeprefix(_BUNDLED_PREFIX)
    name, dot, rest = published.partition('.')
    if dot and name in _SETS_IN_BOTH:
        return f'{name}:{rest.rsplit(".", 1)[-1]}'
    return text


def finding_rule(unique_id_from_tool):
    """The rule id a stored Semgrep finding carries ("rule|path|line"); '' when there is none. A Semgrep fingerprint in
    its place is no rule id either: it matches no rule, so such a finding stays open."""
    return str(unique_id_from_tool or '').split('|', 1)[0].strip()


@dataclass(frozen=True)
class SemgrepRuleScope:
    """The rules one run may speak for, as `rule_key` spells them."""
    loaded: frozenset = field(default_factory=frozenset)
    excluded: frozenset = field(default_factory=frozenset)

    @property
    def names_no_rule(self):
        """The report lists no rule at all: it cannot say what the run looked for, so it closes nothing."""
        return not self.loaded

    def covers(self, finding):
        """Whether the run had this finding's rule, or a person excluded that rule from it."""
        key = rule_key(finding_rule(finding.unique_id_from_tool))
        return bool(key) and (key in self.loaded or key in self.excluded)


def _listed_rules(payload):
    try:
        report = json.loads(payload)
    except (ValueError, TypeError, RecursionError):
        return
    runs = report.get('runs') if isinstance(report, dict) else None
    for run in runs if isinstance(runs, list) else ():
        tool = run.get('tool') if isinstance(run, dict) else None
        driver = tool.get('driver') if isinstance(tool, dict) else None
        rules = driver.get('rules') if isinstance(driver, dict) else None
        for rule in rules if isinstance(rules, list) else ():
            yield rule.get('id') if isinstance(rule, dict) else None


def rule_scope_of(payload, excluded_rules=()):
    """The `SemgrepRuleScope` of a Semgrep SARIF report (bytes). A report that cannot be read names no rule."""
    return SemgrepRuleScope(loaded=frozenset(filter(None, map(rule_key, _listed_rules(payload)))),
                            excluded=frozenset(filter(None, map(rule_key, excluded_rules))))
