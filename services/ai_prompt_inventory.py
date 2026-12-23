"""What an AI review prompt can contain: the inventory of every value that leaves the installation (INT-06 part A).

When the subscription's AI gateway is on (INT-06), a review prompt travels to a third party. The customer is told what in it
(plan section 8.1, `docs/ai-gateway-protocol.md` "What the prompt contains"), and the data processing agreement lists it.
That statement is only true while the prompt builders keep to this list, so the list is locked by
`tests/test_int_06_prompt_fields.py`: it runs each builder with a finding that records every attribute read from it, and
fails when a builder reads a field this inventory does not name, or no longer reads one it does, or when a value this
inventory calls redacted reaches the prompt unredacted (or the other way round).

A change to a prompt builder that adds a field therefore changes this file in the same commit, and that is the point: a new
field is a decision about what leaves the customer, taken in the open.

Not in the inventory because it is not customer data: the instruction text and the output contract (static text), and
today's date.
"""
from dataclasses import dataclass


@dataclass(frozen=True)
class Field:
    #: A finding attribute (dotted for a nested one), or a builder argument.
    name: str
    #: Where the value comes from, in a few words.
    source: str
    #: Whether it passes `_redact_secrets` before the prompt is built (patterns for keys, tokens and passwords: not a
    #: guarantee that no secret is left).
    redacted: bool = False
    #: The registry setting that bounds its length in characters, when there is one.
    bound: str | None = None


@dataclass(frozen=True)
class Builder:
    #: The function in `services/ai_review_service.py`.
    function: str
    #: The application flows it serves, and the gateway flow each is sent as (`ai_gateway_protocol.GATEWAY_FLOW_OF_APP_FLOW`).
    app_flows: tuple[str, ...]
    #: Attributes of the finding the builder reads.
    finding: tuple[Field, ...]
    #: Arguments (values that do not come from the finding row), and keys of the evidence dictionary for the dependency prompt.
    arguments: tuple[Field, ...] = ()
    evidence_keys: tuple[str, ...] = ()


#: Every prompt is cut to this many characters as a whole, after the parts are bounded.
TOTAL_BOUND = 'AI_REVIEW_MAX_PROMPT_CHARS'

_DESCRIPTION = Field('description', 'the scanner report (or an analyst edit)', True, 'AI_REVIEW_MAX_DESCRIPTION_CHARS')
_SEVERITY = Field('severity', 'the scanner report')
_TITLE = Field('title', 'the scanner report')
_TOOL = Field('test.scan_tool.name', 'the scanner that produced the import')
_CWE = Field('cwe', 'the scanner report')
_FILE = Field('file_path', 'the scanner report; a path inside the scanned repository, or an image or manifest name')
_LINE = Field('line', 'the scanner report')
_CODE = Field('code_snippet', 'the repository file at the scanned commit, or the scanner matched fragment', True,
              'AI_REVIEW_MAX_CODE_CHARS')
_SOURCE_REF = Field('source_ref', 'the scan metadata: the commit hash and the branch name (SourceRef.detail)')
_USER_NAME = Field('user_name', 'the dashboard user who made the decision under review')
_USER_NOTE = Field('user_note', 'the justification the user typed', True, 'AI_REVIEW_MAX_NOTE_CHARS')

BUILDERS = {
    'sast_decision': Builder(
        function='_build_prompt',
        app_flows=('false_p', 'risk_accepted', 'risk_accepted_precheck'),
        finding=(Field('id', 'the dashboard row id'), _TITLE, _SEVERITY, _CWE, _FILE, _LINE, _DESCRIPTION, _TOOL),
        arguments=(_CODE, _SOURCE_REF, _USER_NAME, _USER_NOTE),
    ),
    'sast_triage': Builder(
        function='_build_batch_prompt',
        app_flows=('AUTO_TRIAGE',),
        finding=(_TITLE, _SEVERITY, _CWE, _FILE, _LINE, _DESCRIPTION, _TOOL,
                 Field('unique_id_from_tool', 'the scanner rule id'),
                 Field('tags', 'import tags (scanner, source, ecosystem)')),
        arguments=(_CODE, _SOURCE_REF),
    ),
    'dependency': Builder(
        function='_build_dependency_prompt',
        app_flows=('AUTO_TRIAGE', 'false_p', 'risk_accepted', 'risk_accepted_precheck'),
        finding=(_TITLE, _SEVERITY, _DESCRIPTION,
                 Field('component_name', 'the scanner report'), Field('component_version', 'the scanner report'),
                 Field('cve', 'the scanner report'),
                 Field('advisory_id', 'the scanner report; read only when the finding has no CVE'),
                 Field('resolved_cve', 'our advisory table; read only when the finding has no CVE')),
        # The interactive review also sends the decision under review; the automatic triage does not.
        arguments=(_USER_NAME, _USER_NOTE),
        evidence_keys=(
            # `collect_advisory_evidence` (public advisory data and the finding's package identity):
            'source', 'lookup_status', 'cve', 'ecosystem', 'finding_package', 'affected_packages', 'advisory_ids',
            'advisory_urls', 'package_match', 'umbrella_match', 'umbrella_details', 'same_group_different_artifact',
            'machine_verified_package_mismatch', 'fetched_at',
            # an operating system package (`no_advisory_source_evidence`):
            'note', 'operating_system', 'vendor_fix_status',
            # added by `_dependency_identity_and_evidence`:
            'installed_version', 'same_cve_findings',
            # blocks that exist only for a finding with a stored verdict row; their inner keys are locked by
            # tests/test_int_06_prompt_fields_a2.py against section 8.1 of the protocol document:
            'content_check', 'cpe',
            # FREV-01: the merged CVE record with EPSS/KEV, each value labelled by source
            # (`advisory_evidence_service.cve_record_evidence`; its keys are `CVE_RECORD_KEYS` there).
            'cve_record',
        ),
    ),
}

#: The keys of one item of `evidence['same_cve_findings']`: other findings of the same CVE, by this installation. Names the
#: component, its version and the scanner of the sibling; `closed_by` only beside the CPE block.
SIBLING_KEYS = ('finding_id', 'component', 'version', 'scanner', 'false_positive', 'closed_by')

#: The parser builder (flow `parser_builder`, `ai_review_service.raw_completion`) is not a finding prompt. What it sends is the
#: skeleton of an uploaded sample report: the structure and a few example values per key, redacted by the seven rules of
#: `parser_builder_service.skeleton`, never the file (PARSE-14 plan section 2).
PARSER_BUILDER_SENDS = 'the redacted skeleton of a sample report (parser_builder_service.skeleton), never the file'

#: The signature of `raw_completion`, so a new argument that could carry customer data is noticed.
RAW_COMPLETION_PARAMETERS = ('prompt', 'flow', 'max_tokens')


def finding_attributes(name):
    """The dotted finding attributes builder `name` is declared to read."""
    return tuple(sorted(field.name for field in BUILDERS[name].finding))


def argument_names(name):
    return tuple(sorted(field.name for field in BUILDERS[name].arguments))
