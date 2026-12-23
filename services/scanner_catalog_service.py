"""Scanner catalog: which `scan_type` values the v3 import accepts (IAV-01).

The catalog lives on `n_scan_tool` (migration 131 adds the columns). A row is
*configured* when it names a parser, and *importable* when it is also
`import_enabled`. The v3 import resolves every spelling it receives to one
importable row; the only row it may ever create is a built-in default under its
canonical name (`ensure_defaults`), never one named after the request. That is
what keeps a stream's scan_tool_id stable. v2 keeps its own resolution in
`ImportService._process_scan` and is not affected.

The defaults are written on first use rather than by the migration: a migration
that inserted "Trivy Scan" collided with the many test fixtures that create
that row themselves after `run_migrations()`.

Decisions: internal plan IAV-00 (K9, K15, K16).
"""
import difflib
import re
from dataclasses import dataclass, field

from flask_babel import gettext
from sqlalchemy import or_
from sqlalchemy.exc import IntegrityError

from models.native import NativeParserDefinition, NativeScanTool, NativeTest

CATEGORIES = ('sca', 'sast', 'dast', 'secret', 'license', 'iac')

#: `scan_type=SARIF` means "read the scanner from the file", so no catalog row
#: may claim the bare name or it would shadow that rule.
GENERIC_SARIF = 'sarif'

#: Built-in parser keys handled by SARIFParser. Pinned by a test against
#: `services.parsers._predefined_parsers`, so a new SARIF key cannot be missed.
SARIF_PARSER_KEYS = frozenset({'SARIF', 'Semgrep', 'Semgrep Scan', 'Semgrep SARIF', 'Snyk Code Scan'})

#: A clean Gitleaks run is `[]`, which cannot prove the run finished
#: (`GitleaksParser.describe_report`), so only a report with findings closes. That is the upload's rule; a Run Scan
#: delivering the scanner's own exit code 0 is the one exception (GITLEAKS-CLEAN-01,
#: `manual_scan_callback_service.exit_code_proves_run_finished`).
_CLOSES_ONLY_WITH_FINDINGS = frozenset({'Gitleaks Scan'})

#: Parsers that describe their reports but never call one complete (PARSE-01, PARSE-03).
#: Trufflehog writes nothing on a clean run and nothing on a crashed one; Burp's XML
#: export is the issues someone selected; Nuclei's JSON Lines has no run record. Named
#: here because `closing_capability` cannot tell them from the override alone.
_NEVER_CLOSES = frozenset({'Trufflehog Scan', 'Burp Scan', 'Nuclei Scan'})

#: Built-in defaults (IAV-00 K9, K15). The names are the rows production
#: already uses: renaming one would give every stream behind it a new
#: scan_tool_id. Aliases are spellings v2 accepted for the same parser; each
#: group shares one hash-field list (`DedupService.HASH_FIELDS_PER_SCAN_TYPE`),
#: so mapping them onto one row cannot change a finding's identity.
#: (name, parser_key, category, aliases, sarif_drivers)
DEFAULT_SCANNERS = (
    ('Trivy Scan', 'Trivy Scan', 'sca', (), ()),
    ('Dependency Check Scan', 'Dependency Check Scan', 'sca', (), ()),
    ('Fortify Scan', 'Fortify Scan', 'sast', ('Fortify', 'Fortify (FPR)'), ()),
    ('Semgrep', 'Semgrep', 'sast', ('Semgrep Scan', 'Semgrep SARIF'), ('semgrep',)),
    ('Snyk Scan', 'Snyk Scan', 'sca', (), ()),
    ('ZAP Scan', 'ZAP Scan', 'dast', (), ()),
    ('CycloneDX SBOM', 'CycloneDX SBOM', 'sca', (), ()),
    ('OSV Scan', 'OSV Scan', 'sca', ('OSV-Scanner',), ()),
    ('Gitleaks Scan', 'Gitleaks Scan', 'secret', (), ()),
    ('Trufflehog Scan', 'Trufflehog Scan', 'secret', (), ()),
    # PARSE-01 (SAST)
    ('Semgrep JSON Report', 'Semgrep JSON Report', 'sast', (), ()),
    ('Bandit Scan', 'Bandit Scan', 'sast', (), ()),
    ('Gosec Scanner', 'Gosec Scanner', 'sast', (), ()),
    # DefectDojo's "detailed" is one finding per issue, which is what this parser always does.
    ('SonarQube Scan', 'SonarQube Scan', 'sast', ('SonarQube Scan detailed',), ()),
    # PARSE-02. DefectDojo's scan_type names, so production's same-named rows
    # (DefectDojo leftovers without a parser) are configured in place.
    ('Anchore Grype', 'Anchore Grype', 'sca', (), ()),
    ('NPM Audit v7+ Scan', 'NPM Audit v7+ Scan', 'sca', (), ()),
    ('pip-audit Scan', 'pip-audit Scan', 'sca', (), ()),
    ('GitLab SAST Report', 'GitLab SAST Report', 'sast', (), ()),
    ('GitLab Dependency Scanning Report', 'GitLab Dependency Scanning Report', 'sca', (), ()),
    ('GitLab Container Scan', 'GitLab Container Scan', 'sca', (), ()),
    ('GitLab Secret Detection Report', 'GitLab Secret Detection Report', 'secret', (), ()),
    ('GitLab DAST Report', 'GitLab DAST Report', 'dast', (), ()),
    # PARSE-03. Production already holds rows under these DefectDojo names;
    # ensure_defaults configures them in place.
    ('Checkov Scan', 'Checkov Scan', 'iac', (), ()),
    ('KICS Scan', 'KICS Scan', 'iac', (), ()),
    ('Nuclei Scan', 'Nuclei Scan', 'dast', (), ()),
    ('Burp Scan', 'Burp Scan', 'dast', (), ()),
    ('Tenable Scan', 'Tenable Scan', 'dast', (), ()),
    ('OpenVAS Parser', 'OpenVAS Parser', 'dast', ('OpenVAS Parser v2',), ()),
    # PARSE-13. DefectDojo's scan_type name. A SARIF scanner: `scan_type=SARIF` with driver SnykCode resolves here.
    ('Snyk Code Scan', 'Snyk Code Scan', 'sast', (), ('SnykCode',)),
)

CLOSES = 'closes'
CLOSES_UNLESS_EMPTY = 'closes_unless_empty'
NEVER_CLOSES = 'never'


class CatalogError(ValueError):
    """A request named a scanner the catalog cannot resolve."""


@dataclass(eq=False)
class UnknownScanner(CatalogError):
    value: str
    valid: list = field(default_factory=list)
    suggestions: list = field(default_factory=list)

    def __str__(self):
        hint = f" Did you mean {', '.join(repr(s) for s in self.suggestions)}?" if self.suggestions else ''
        return (f"scan_type {self.value!r} is not a registered scanner.{hint} "
                f"Accepted: {', '.join(self.valid)}. An admin can add scanners under "
                f"Settings › Parsers.")


@dataclass(eq=False)
class UnregisteredSarifDriver(CatalogError):
    driver: str
    valid: list = field(default_factory=list)

    def __str__(self):
        shown = repr(self.driver) if self.driver else 'with no name'
        return (f"SARIF driver {shown} is not a registered scanner. An admin can add it under "
                f"Settings › Parsers (parser: SARIF, driver: {self.driver or '<driver name>'}).")


@dataclass(eq=False)
class MixedSarifDrivers(CatalogError):
    drivers: list = field(default_factory=list)

    def __str__(self):
        return (f"This SARIF file contains runs from different scanners ({', '.join(self.drivers)}). "
                f"A stream belongs to one scanner: upload one file per scanner.")


@dataclass(eq=False)
class AliasHasOwnHistory(CatalogError):
    value: str
    legacy_name: str
    canonical: str

    def __str__(self):
        return (f"scan_type {self.value!r} is an alias of {self.canonical!r}, but earlier imports are recorded "
                f"under a separate scanner record {self.legacy_name!r}. Importing it as {self.canonical!r} would "
                f"start new streams and leave those findings unreachable. An admin can keep that history by "
                f"removing {self.value!r} from the aliases of {self.canonical!r} and adding {self.legacy_name!r} "
                f"as its own scanner under Settings › Parsers.")


@dataclass(eq=False)
class ScannerUnavailable(CatalogError):
    name: str

    def __str__(self):
        return (f"Scanner {self.name!r} is registered but its custom parser was removed. "
                f"An admin must re-point or disable it under Settings › Parsers.")


def normalize_scanner_name(value) -> str:
    """Case, spaces, hyphens and underscores do not distinguish scanners."""
    return re.sub(r'[\s\-_]+', '', str(value or '')).lower()


def is_generic_sarif(value) -> bool:
    return normalize_scanner_name(value) == GENERIC_SARIF


def _names(tool):
    return [tool.name] + [a for a in (tool.aliases or []) if isinstance(a, str) and a.strip()]


def name_keys(tool) -> set:
    """Every spelling `resolve_scanner` accepts for `tool`, normalized: its name and aliases."""
    return {normalize_scanner_name(n) for n in _names(tool)}


def _is_unique_violation(exc):
    return getattr(getattr(exc, 'orig', None), 'pgcode', None) == '23505'


def ensure_defaults(session):
    """Write the built-in defaults that are not configured yet. Idempotent; caller commits.

    A default is written only onto a row that names no parser, so an admin who
    disabled a default or changed its aliases keeps that choice. An existing row
    (production's "Trivy Scan", or one a v2 upload created) is configured in
    place and keeps its id, so the streams behind it stay reachable. Returns the
    number of rows written.
    """
    written = 0
    for name, parser_key, category, aliases, drivers in DEFAULT_SCANNERS:
        row = session.query(NativeScanTool).filter_by(name=name).first()
        if row is not None and (row.parser_key is not None or row.parser_definition_id is not None):
            continue
        try:
            with session.begin_nested():
                if row is None:
                    row = NativeScanTool(name=name, static_tool=category != 'dast',
                                         dynamic_tool=category == 'dast')
                    session.add(row)
                row.parser_key = parser_key
                row.category = category
                row.aliases = list(aliases)
                row.sarif_drivers = list(drivers)
                row.import_enabled = True
                row.is_default = True
                session.flush()
            written += 1
        except IntegrityError as exc:
            # Another worker inserted the same default first; theirs is the row.
            if not _is_unique_violation(exc):
                raise
    return written


def _configured_query(session):
    return session.query(NativeScanTool).filter(
        or_(NativeScanTool.parser_key.isnot(None), NativeScanTool.parser_definition_id.isnot(None)))


def list_catalog(session):
    """Every configured row, enabled or not, defaults first. Writes missing defaults."""
    ensure_defaults(session)
    return (_configured_query(session)
            .order_by(NativeScanTool.is_default.desc(), NativeScanTool.name)
            .all())


def importable(session):
    ensure_defaults(session)
    return [t for t in _configured_query(session).filter(NativeScanTool.import_enabled.is_(True))
            .order_by(NativeScanTool.name).all()]


def _check_usable(tool):
    if tool.parser_definition_id is not None:
        definition = tool.parser_definition
        if definition is None or not definition.is_active:
            raise ScannerUnavailable(tool.name)
    return tool


def resolve_scanner(session, raw):
    """The importable row `raw` names, by its name or an alias, spelling-insensitive."""
    key = normalize_scanner_name(raw)
    tools = importable(session)
    for tool in tools:
        if key and key in {normalize_scanner_name(n) for n in _names(tool)}:
            if key != normalize_scanner_name(tool.name):
                _refuse_alias_with_history(session, raw, key, tool)
            return _check_usable(tool)
    valid = [t.name for t in tools]
    by_key = {}
    for tool in tools:
        for n in _names(tool):
            by_key.setdefault(normalize_scanner_name(n), tool.name)
    close = difflib.get_close_matches(key, list(by_key), n=3, cutoff=0.6)
    suggestions = list(dict.fromkeys(by_key[c] for c in close))
    raise UnknownScanner(str(raw or ''), valid=valid, suggestions=suggestions)


def _refuse_alias_with_history(session, raw, key, tool):
    """An alias must not silently move a scanner record's streams onto another record.

    v2 created a row for whatever predefined key it was sent, so a pipeline that
    uploaded as "Fortify" owns streams under a "Fortify" row, not "Fortify Scan".
    """
    for other in session.query(NativeScanTool).filter(NativeScanTool.id != tool.id).all():
        if normalize_scanner_name(other.name) != key:
            continue
        has_history = session.query(NativeTest.id).filter(NativeTest.scan_tool_id == other.id).first()
        if has_history is not None:
            raise AliasHasOwnHistory(str(raw), legacy_name=other.name, canonical=tool.name)


def is_sarif_scanner(tool) -> bool:
    return tool.parser_key in SARIF_PARSER_KEYS


def _driver_match(driver, tools):
    """(tool, matched length) for the longest declared driver `driver` equals or starts with."""
    key = normalize_scanner_name(driver)
    best, best_len, tied = None, 0, False
    if not key:
        return None
    for tool in tools:
        for declared in tool.sarif_drivers or []:
            d = normalize_scanner_name(declared)
            if d and (key == d or key.startswith(d)):
                if len(d) > best_len:
                    best, best_len, tied = tool, len(d), False
                elif len(d) == best_len and tool.id != best.id:
                    tied = True
    if tied:
        return None
    return best


def resolve_sarif_scanner(session, driver_names):
    """The one importable SARIF scanner every run in a file belongs to (K16)."""
    tools = [t for t in importable(session) if is_sarif_scanner(t)]
    names = list(driver_names or [])
    if not names:
        raise UnregisteredSarifDriver('')
    resolved = {}
    for driver in names:
        tool = _driver_match(driver, tools)
        if tool is None:
            raise UnregisteredSarifDriver(driver, valid=[t.name for t in tools])
        resolved[tool.id] = tool
    if len(resolved) > 1:
        raise MixedSarifDrivers(sorted({d for d in names if d}))
    return _check_usable(next(iter(resolved.values())))


def closing_capability(tool, session=None) -> str:
    """Whether imports through this scanner can ever close findings.

    Derived from the parser where the code can say it: a parser that does not
    override `describe_report` never proves a run finished, and neither does a
    custom (universal) parser.
    """
    if tool.parser_definition_id is not None:
        return NEVER_CLOSES
    from services.parsers import _predefined_parsers
    from services.parsers.base import BaseScanParser
    parser = _predefined_parsers().get(tool.parser_key)
    if parser is None or type(parser).describe_report is BaseScanParser.describe_report:
        return NEVER_CLOSES
    if tool.parser_key in _NEVER_CLOSES:
        return NEVER_CLOSES
    if tool.parser_key in _CLOSES_ONLY_WITH_FINDINGS:
        return CLOSES_UNLESS_EMPTY
    return CLOSES


def parser_label(tool) -> str:
    if tool.parser_definition_id is not None:
        definition = tool.parser_definition
        return f"Custom: {definition.name}" if definition is not None else 'Custom (removed)'
    return tool.parser_key or '—'


def _clean_list(values):
    seen, out = set(), []
    for v in values or []:
        v = str(v).strip()
        if v and normalize_scanner_name(v) not in seen:
            seen.add(normalize_scanner_name(v))
            out.append(v)
    return out


def validate_entry(session, *, name, aliases=(), sarif_drivers=(), parser_key=None,
                   parser_definition_id=None, category=None, exclude_id=None):
    """Problems with a catalog entry, as sentences an admin can act on. Empty = valid."""
    from services.parsers import predefined_parser_keys
    errors = []
    name = (name or '').strip()
    aliases, sarif_drivers = _clean_list(aliases), _clean_list(sarif_drivers)
    if not name:
        errors.append(gettext('Name is required.'))
    elif len(name) > 200:
        errors.append(gettext('Name must be at most 200 characters.'))

    if (parser_key is None) == (parser_definition_id is None):
        errors.append(gettext('Choose exactly one parser: a built-in parser or a custom parser.'))
    elif parser_key is not None and parser_key not in predefined_parser_keys():
        errors.append(gettext('Unknown built-in parser %(parser)s.', parser=repr(parser_key)))
    elif parser_definition_id is not None:
        definition = session.get(NativeParserDefinition, parser_definition_id)
        if definition is None or not definition.is_active:
            errors.append(gettext('The selected custom parser does not exist or was removed.'))

    if category is not None and category not in CATEGORIES:
        errors.append(gettext('Category must be one of: %(categories)s.', categories=', '.join(CATEGORIES)))

    sarif = parser_key in SARIF_PARSER_KEYS
    if sarif_drivers and not sarif:
        errors.append(gettext('SARIF driver names apply only to scanners that use a SARIF parser.'))
    if parser_key == 'SARIF' and not sarif_drivers:
        errors.append(gettext('A scanner using the generic SARIF parser needs at least one driver name, '
                              'as written in the file under runs[].tool.driver.name.'))

    own = [n for n in [name] + aliases if n]
    if any(normalize_scanner_name(n) == GENERIC_SARIF for n in own):
        errors.append(gettext("'SARIF' is reserved: scan_type=SARIF reads the scanner from the file."))

    others = [t for t in _configured_query(session).all() if t.id != exclude_id]
    taken = {}
    for tool in others:
        for n in _names(tool):
            taken.setdefault(normalize_scanner_name(n), tool.name)
    for n in own:
        owner = taken.get(normalize_scanner_name(n))
        if owner:
            errors.append(gettext('%(name)s is already used by scanner %(owner)s (spelling differences do not count).',
                                  name=repr(n), owner=repr(owner)))
    if len({normalize_scanner_name(n) for n in own}) < len(own):
        errors.append(gettext('The name and aliases must differ from each other.'))

    declared = {}
    for tool in others:
        if is_sarif_scanner(tool):
            for d in tool.sarif_drivers or []:
                declared.setdefault(normalize_scanner_name(d), tool.name)
    for d in sarif_drivers:
        owner = declared.get(normalize_scanner_name(d))
        if owner:
            errors.append(gettext('SARIF driver %(driver)s is already mapped to scanner %(owner)s.', driver=repr(d),
                                  owner=repr(owner)))
    return errors


def create_entry(session, *, name, parser_key=None, parser_definition_id=None, category=None,
                 aliases=(), sarif_drivers=(), import_enabled=True):
    """Configure a scanner; returns (tool, errors). Caller commits.

    A row that already exists under the same name, spelling-insensitive, but is
    not configured yet (a DefectDojo leftover, or a row a v2 upload created) is
    configured in place and keeps its exact name: streams v2 already wrote under
    it stay reachable from v3.
    """
    ensure_defaults(session)
    errors = validate_entry(session, name=name, aliases=aliases, sarif_drivers=sarif_drivers,
                            parser_key=parser_key, parser_definition_id=parser_definition_id,
                            category=category)
    if errors:
        return None, errors
    key = normalize_scanner_name(name)
    existing = next((t for t in session.query(NativeScanTool).filter(
        NativeScanTool.parser_key.is_(None), NativeScanTool.parser_definition_id.is_(None)).all()
        if normalize_scanner_name(t.name) == key), None)
    tool = existing or NativeScanTool(name=name.strip(), static_tool=category != 'dast',
                                      dynamic_tool=category == 'dast')
    tool.parser_key = parser_key
    tool.parser_definition_id = parser_definition_id
    tool.category = category
    tool.aliases = _clean_list(aliases)
    tool.sarif_drivers = _clean_list(sarif_drivers)
    tool.import_enabled = bool(import_enabled)
    tool.is_default = False
    if existing is None:
        session.add(tool)
    session.flush()
    return tool, []


def update_entry(session, tool, *, category, aliases, sarif_drivers,
                 parser_key=None, parser_definition_id=None):
    """Edit a configured scanner; returns errors. A default keeps its parser. Caller commits."""
    if tool.is_default:
        parser_key, parser_definition_id = tool.parser_key, tool.parser_definition_id
    errors = validate_entry(session, name=tool.name, aliases=aliases, sarif_drivers=sarif_drivers,
                            parser_key=parser_key, parser_definition_id=parser_definition_id,
                            category=category, exclude_id=tool.id)
    if errors:
        return errors
    tool.category = category
    tool.aliases = _clean_list(aliases)
    tool.sarif_drivers = _clean_list(sarif_drivers)
    tool.parser_key = parser_key
    tool.parser_definition_id = parser_definition_id
    session.flush()
    return []


def set_enabled(session, tool, enabled):
    """Enable or disable imports through a scanner. Existing findings are untouched. Caller commits."""
    if enabled:
        errors = validate_entry(session, name=tool.name, aliases=tool.aliases or [],
                                sarif_drivers=tool.sarif_drivers or [], parser_key=tool.parser_key,
                                parser_definition_id=tool.parser_definition_id, category=tool.category,
                                exclude_id=tool.id)
        if errors:
            return errors
    tool.import_enabled = bool(enabled)
    session.flush()
    return []


def scanners_using_definition(session, definition_id):
    return (session.query(NativeScanTool)
            .filter(NativeScanTool.parser_definition_id == definition_id,
                    NativeScanTool.import_enabled.is_(True))
            .order_by(NativeScanTool.name).all())
