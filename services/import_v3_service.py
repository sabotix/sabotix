"""v3 scan import: field contract, hierarchy resolution and response (IAV-02).

`POST /api/v3/import-scan/` names things by what they are: `product_name` is the
Product (portfolio), `project_name` the Project, `environment` the Environment.
Nothing is silently ignored or guessed:

* an unknown field is a 400, with the closest valid field named;
* a malformed value (boolean, severity, build id, commit hash) is a 422;
* an unknown Product is a 422 (never created), a Project that lives under
  another Product is a 409 (never moved), an unknown scanner is a 422 (never
  created);
* the response says whether close-old ran and, when it did not, why.

Decisions: internal plan IAV-00 (K1–K16).
"""
import difflib
import re
from dataclasses import dataclass, field
from typing import Optional

from sqlalchemy import func

from models.native import (
    NativeEnvironment, NativeEnvironmentNameHistory, NativeFinding, NativeProduct,
    NativeProject, NativeProjectNameHistory, NativeTest,
)
from services import name_safety
from services import scanner_catalog_service as catalog
from services.import_field_limits import V3_LIMITS, first_over_limit, too_long_sentence
from services.import_service import ImportTarget
from services.parsers import scan_meta
from services.upload_rejection_service import mark_warning
from utils.safe_links import http_repository_url

REQUIRED_FIELDS = ('product_name', 'project_name', 'environment', 'scan_type',
                   'test_title', 'service', 'close_old_findings')
OPTIONAL_FIELDS = ('build_id', 'commit_hash', 'branch_tag', 'repository_url', 'do_not_reactivate',
                   'minimum_severity', 'scan_scope', 'version', 'tags', 'source_root', 'scanner_version')
KNOWN_FIELDS = frozenset(REQUIRED_FIELDS + OPTIONAL_FIELDS)
#: The multipart uploads v3 reads: the report, (DAST-03) the list of URLs the scan visited and (ADV-15) the file lists
#: of the artifacts the scanned build used.
UPLOAD_FIELDS = ('file', 'visited_urls', 'content_index')

#: v2 fields a v3 caller is likely to send by habit, and what to do instead.
RENAMED_FIELDS = {
    'engagement_name': "v3 has no engagement_name: send the Environment as `environment`.",
    'product_type_name': "v3 has no product_type_name: `product_name` is now the Product (portfolio), "
                         "and `project_name` is the Project.",
    'source_code_management_uri': "Send the repository address as `repository_url`.",
    'verified': "v3 does not accept a blanket `verified` flag; a scanner's own per-finding "
                "confirmation is kept automatically.",
    'scan_date': "The scan date comes from the server; v3 does not accept `scan_date`.",
    'active': "v3 does not accept `active`; findings are opened and closed by the scan itself.",
}

SEVERITIES = ('Info', 'Low', 'Medium', 'High', 'Critical')
_COMMIT_RE = re.compile(r'^[0-9a-fA-F]{7,64}$')

#: Parsers whose one report can mix scan classes (vulnerability, secret, licence,
#: misconfiguration) without saying which scanners ran (IAV-00 P-11, FDI-R6).
SCOPED_PARSERS = frozenset({'Trivy Scan'})
#: The `scan_scope` words v3 accepts: Trivy's `--scanners` words. `rbac` is `trivy k8s`'s own (PARSE-12); it closes
#: misconfigurations, the class its findings belong to.
SCOPE_TOKENS = ('vuln', 'secret', 'license', 'misconfig', 'rbac')
#: What `trivy fs` and `trivy image` take as `--scanners`, and so what a CI recipe may put there (the recipes run
#: `trivy fs`): `rbac` exists only in `trivy k8s`, and a job passing it to `trivy fs` would fail.
TRIVY_FS_SCOPE_TOKENS = tuple(token for token in SCOPE_TOKENS if token != 'rbac')


class V3ImportError(Exception):
    """A request v3 refuses, with the HTTP status and a body to return."""

    def __init__(self, status, detail, **extra):
        super().__init__(detail)
        self.status = status
        self.detail = detail
        self.extra = extra

    def body(self):
        return {'detail': self.detail, 'scan_status': 'rejected', **self.extra}


@dataclass
class V3ImportRequest:
    product_name: str
    project_name: str
    environment: str
    scan_type: str
    test_title: str
    service: str
    close_old_findings: bool
    file: object
    build_id: Optional[str] = None
    commit_hash: Optional[str] = None
    branch_tag: Optional[str] = None
    repository_url: Optional[str] = None
    do_not_reactivate: bool = False
    minimum_severity: Optional[str] = None
    scan_scope: Optional[str] = None
    version: Optional[str] = None
    tags: list = field(default_factory=list)
    visited_urls: object = None     # DAST-03: the optional second upload, the URLs the scan visited
    content_index: object = None    # ADV-15 (c): the optional third upload, the build's artifact file lists
    source_root: Optional[str] = None   # IAV-11: the checkout directory removed from source paths, normalised
    scanner_version: Optional[str] = None   # SCAN-VER: the scanner's own version, for a report that names none


#: The names a generated pipeline writes into code (`services/ci_generator.IDENTITY_FIELDS`).
IDENTITY_NAME_FIELDS = ('product_name', 'project_name', 'environment', 'test_title', 'service')


def _strict_bool(name, raw, default=None):
    if raw is None or str(raw).strip() == '':
        if default is None:
            return None
        return default
    value = str(raw).strip().lower()
    if value in ('true', 'false'):
        return value == 'true'
    raise V3ImportError(422, f"{name} must be 'true' or 'false', not {raw!r}.", field=name)


def _text(form, name):
    value = form.get(name)
    if value is None:
        return None
    value = str(value).strip()
    return value or None


def parse_request(form, files, require_file=True) -> V3ImportRequest:
    """Validate the multipart form. Raises V3ImportError (400 / 422).

    `require_file=False` is the preflight: every other rule is the same.
    """
    if 'file' in form.keys():
        # curl's `-F file=report.json` (no `@`) sends the file name as text.
        raise V3ImportError(400, "file was sent as text, not as an upload. With curl, prefix the path with @: "
                                 "-F file=@report.json", field='file')
    if 'visited_urls' in form.keys():
        raise V3ImportError(400, "visited_urls was sent as text, not as an upload. With curl, prefix the path with "
                                 "@: -F visited_urls=@zap-urls.txt", field='visited_urls')
    if 'content_index' in form.keys():
        raise V3ImportError(400, "content_index was sent as text, not as an upload. With curl, prefix the path with "
                                 "@: -F content_index=@content-index.jsonl.gz", field='content_index')
    unknown_uploads = sorted(k for k in (files.keys() if files else ()) if k not in UPLOAD_FIELDS)
    if unknown_uploads:
        raise V3ImportError(400, f"Upload field(s) {', '.join(unknown_uploads)} are not read: send the report "
                                 f"as `file` (curl: -F file=@report.json).", unknown_fields=unknown_uploads)
    unknown = sorted(k for k in form.keys() if k not in KNOWN_FIELDS)
    if unknown:
        hints = []
        for name in unknown:
            if name in RENAMED_FIELDS:
                hints.append(f"{name}: {RENAMED_FIELDS[name]}")
                continue
            close = difflib.get_close_matches(name, sorted(KNOWN_FIELDS), n=1, cutoff=0.6)
            hints.append(f"{name}: did you mean `{close[0]}`?" if close else f"{name}: not a v3 field.")
        raise V3ImportError(400, f"Unknown field(s): {', '.join(unknown)}. " + ' '.join(hints),
                            unknown_fields=unknown)

    missing = [name for name in REQUIRED_FIELDS if _text(form, name) is None]
    upload = files.get('file') if files else None
    if upload is not None and not getattr(upload, 'filename', None):
        upload = None
    visited_upload = files.get('visited_urls') if files else None
    if visited_upload is not None and not getattr(visited_upload, 'filename', None):
        visited_upload = None
    index_upload = files.get('content_index') if files else None
    if index_upload is not None and not getattr(index_upload, 'filename', None):
        index_upload = None
    if upload is None and require_file:
        missing.append('file')
    if missing:
        raise V3ImportError(400, f"Missing required field(s): {', '.join(missing)}.",
                            missing_fields=missing)

    # CIGEN-04 review F1 and F5: these names become code (CI pipelines, shell, the agent file). A line break or another
    # control character, or a secret-shaped value, is refused here with the field named; old streams are filtered on read.
    for name in IDENTITY_NAME_FIELDS:
        sentence = name_safety.refusal(name, _text(form, name) or '')
        if sentence:
            raise V3ImportError(422, sentence, field=name)

    # IMPORT-FIELD-WIDTHS: a value longer than its column (a branch of 151 characters, a long version) used to reach the
    # flush and answer an opaque 500. The message names the field and the width, never the value. Before any write.
    over = first_over_limit(V3_LIMITS, {
        **{limit.field: _text(form, limit.field) for limit in V3_LIMITS if limit.field != 'repository_url'},
        # Measured on the address that would be stored (credentials, query and fragment removed; an ignored one is None).
        'repository_url': http_repository_url(_text(form, 'repository_url'), field='repository_url')[0],
    })
    if over is not None:
        raise V3ImportError(422, too_long_sentence(*over), field=over[0])

    close_old = _strict_bool('close_old_findings', form.get('close_old_findings'))
    do_not_reactivate = _strict_bool('do_not_reactivate', form.get('do_not_reactivate'), default=False)

    build_id = _text(form, 'build_id')
    # `isdigit()` is also True for superscripts ("²"), which `int()` refuses with a ValueError (a generic 400):
    # `isdecimal()` is the test `int()` agrees with. But `isdecimal()` also takes the decimal digits of other scripts
    # (Arabic-Indic "١٢٣"), which `int()` reads and the build id would store as is; a CI pipeline id is ASCII, so
    # `isascii()` too. The width is already checked, so `int()` never sees a huge string.
    if build_id is not None and not (build_id.isascii() and build_id.isdecimal() and int(build_id) > 0):
        raise V3ImportError(422, "build_id must be a positive integer (e.g. $CI_PIPELINE_ID).", field='build_id')
    commit_hash = _text(form, 'commit_hash')
    if commit_hash is not None and not _COMMIT_RE.match(commit_hash):
        raise V3ImportError(422, f"commit_hash must be 7–64 hexadecimal characters, not {commit_hash!r}.",
                            field='commit_hash')
    minimum_severity = _text(form, 'minimum_severity')
    if minimum_severity is not None:
        match = next((s for s in SEVERITIES if s.lower() == minimum_severity.lower()), None)
        if match is None:
            raise V3ImportError(422, f"minimum_severity must be one of {', '.join(SEVERITIES)}, "
                                     f"not {minimum_severity!r}.", field='minimum_severity')
        minimum_severity = match

    source_root = _text(form, 'source_root')
    if source_root is not None:
        from services.parsers.sast_common import SourceRootError, normalize_source_root
        try:
            source_root = normalize_source_root(source_root)
        except SourceRootError as exc:
            # IAV-11: a malformed value, a 422 naming the field like build_id and commit_hash (organizer, 2026-10-04).
            raise V3ImportError(422, str(exc), field='source_root') from exc

    # SCAN-VER: stored as the scan's `tool_version` only when the report names none (Trivy's JSON does not).
    scanner_version = _text(form, 'scanner_version')
    problem = scan_meta.declared_version_problem(scanner_version)
    if problem:
        raise V3ImportError(422, f'scanner_version {problem}', field='scanner_version')

    tags_raw = _text(form, 'tags')
    return V3ImportRequest(
        product_name=_text(form, 'product_name'),
        project_name=_text(form, 'project_name'),
        environment=_text(form, 'environment'),
        scan_type=_text(form, 'scan_type'),
        test_title=_text(form, 'test_title'),
        service=_text(form, 'service'),
        close_old_findings=close_old,
        file=upload,
        build_id=build_id,
        commit_hash=commit_hash,
        branch_tag=_text(form, 'branch_tag'),
        repository_url=_text(form, 'repository_url'),
        do_not_reactivate=do_not_reactivate,
        minimum_severity=minimum_severity,
        scan_scope=_text(form, 'scan_scope'),
        version=_text(form, 'version'),
        tags=[t.strip() for t in tags_raw.split(',') if t.strip()] if tags_raw else [],
        visited_urls=visited_upload,
        content_index=index_upload,
        source_root=source_root,
        scanner_version=scanner_version,
    )


def _suggest(value, candidates):
    return difflib.get_close_matches(value, candidates, n=3, cutoff=0.6)


def _norm(value):
    return re.sub(r'[\s\-_]+', '', value or '').lower()


def _suggestable_product_names(session, import_project_ids):
    """The Product names an unknown-Product answer may suggest: all of them, or for a token scoped to projects or
    portfolios (`import_project_ids`; None is no restriction) only the Products those projects belong to.

    TOK-01 K7: "did you mean" over every Product let a scoped token probe for the names of Products it has no
    grant on. A 422 here is reachable only for a project the token may import into (the scope check runs first, and
    a new project in an unknown Product is a 403), so its own Product is always among the names offered.
    """
    if import_project_ids is None:
        return [name for (name,) in session.query(NativeProduct.name).all()]
    product_ids = {product_id for (product_id,) in session.query(NativeProject.prod_type_id)
                   .filter(NativeProject.id.in_(list(import_project_ids))).all() if product_id is not None}
    if not product_ids:
        return []
    return [name for (name,) in session.query(NativeProduct.name).filter(NativeProduct.id.in_(product_ids)).all()]


def resolve_target(session, req: V3ImportRequest, import_project_ids=None) -> ImportTarget:
    """Resolve Product → Project → Environment → scanner without writing anything.

    `import_project_ids`: the Projects the caller's token may import into (None: no restriction); it limits which
    Product names an unknown-Product answer suggests (TOK-01 K7).
    """
    from services.product_service import find_product_by_name       # letter case ignored (PRODUCT-NAME-CI-01)
    portfolio = find_product_by_name(session, req.product_name)
    if portfolio is None:
        names = _suggestable_product_names(session, import_project_ids)
        hint = _suggest(req.product_name, names)
        raise V3ImportError(
            422, f"Product {req.product_name!r} does not exist. v3 does not create Products; create it in "
                 f"the UI first, under Project management > New Product." + (f" Did you mean {', '.join(repr(h) for h in hint)}?" if hint else ''),
            field='product_name', suggestions=hint)

    project = session.query(NativeProject).filter_by(name=req.project_name).first()
    if project is None:
        hist = (session.query(NativeProjectNameHistory).filter_by(old_name=req.project_name)
                .order_by(NativeProjectNameHistory.changed_at.desc()).first())
        if hist is not None:
            project = session.get(NativeProject, hist.product_id)
    if project is not None and project.prod_type_id != portfolio.id:
        current = session.get(NativeProduct, project.prod_type_id) if project.prod_type_id else None
        where = f"is in Product {current.name!r}" if current else "is not in any Product"
        raise V3ImportError(
            409, f"Project {project.name!r} {where}, but this request sent Product {portfolio.name!r}. "
                 f"v3 does not move projects between Products. Move it in the UI "
                 f"(Projects → {project.name} → Settings), then re-run this pipeline.",
            field='product_name', current_product=current.name if current else None)

    environment = None
    warnings = []
    if project is not None:
        environment = (session.query(NativeEnvironment)
                       .filter(NativeEnvironment.product_id == project.id,
                               NativeEnvironment.name == req.environment).first())
        if environment is None:
            hist = (session.query(NativeEnvironmentNameHistory)
                    .join(NativeEnvironment, NativeEnvironmentNameHistory.environment_id == NativeEnvironment.id)
                    .filter(NativeEnvironmentNameHistory.old_name == req.environment,
                            NativeEnvironment.product_id == project.id)
                    .order_by(NativeEnvironmentNameHistory.changed_at.desc()).first())
            if hist is not None:
                environment = session.get(NativeEnvironment, hist.environment_id)
        if environment is None:
            existing = [n for (n,) in session.query(NativeEnvironment.name)
                        .filter(NativeEnvironment.product_id == project.id).all()]
            similar = [n for n in existing if _norm(n) == _norm(req.environment)] \
                or _suggest(req.environment, existing)
            if similar:
                # K4: environments are free text; a near-miss is worth saying, not refusing.
                mark_warning('environment_similar')
                warnings.append(
                    f"Environment {req.environment!r} is new in project {project.name!r}; existing "
                    f"environment(s) with a similar name: {', '.join(repr(n) for n in similar)}. "
                    f"If that is a typo, the findings of this upload are in a separate stream.")

    # ADV-14: the derived findings' stream is the application's own (its scan tool is never importable either).
    from services.derived_finding_service import reserved_stream_refusal
    refusal = reserved_stream_refusal(req.scan_type, req.test_title)
    if refusal:
        raise V3ImportError(422, refusal, field='test_title' if 'test_title' in refusal else 'scan_type')
    tool = _resolve_scanner(session, req)
    parser_name = tool.parser_key or tool.parser_definition.name
    _check_scan_scope(req, tool, parser_name)
    source_root_warning = _source_root_warning(session, req, tool, parser_name)
    if source_root_warning:
        mark_warning('source_root')
        warnings.append(source_root_warning)
    # SEC-04: a non-http(s) address is not stored (it reaches href attributes).
    repository_url, repository_warning = http_repository_url(req.repository_url, field='repository_url')
    if repository_warning:
        mark_warning('repository_url')
        warnings.append(repository_warning)
    return ImportTarget(
        portfolio=portfolio, project=project, project_name=req.project_name,
        environment=environment, environment_name=req.environment,
        scan_tool=tool, parser_name=parser_name, repository_url=repository_url,
        allow_arrival_order=True, warnings=warnings,
    )


def _resolve_scanner(session, req):
    from services.parsers.sarif import SARIFParser
    try:
        if catalog.is_generic_sarif(req.scan_type):
            if req.file is None:
                raise V3ImportError(
                    422, "scan_type=SARIF reads the scanner from the file, and a preflight has no file. "
                         "Send the scanner's own name (e.g. Semgrep) as scan_type.", field='scan_type')
            return catalog.resolve_sarif_scanner(session, SARIFParser.driver_names(req.file.stream))
        tool = catalog.resolve_scanner(session, req.scan_type)
        if req.file is not None and catalog.is_sarif_scanner(tool) and tool.sarif_drivers:
            drivers = SARIFParser.driver_names(req.file.stream)
            if drivers:
                found = catalog.resolve_sarif_scanner(session, drivers)
                if found.id != tool.id:
                    raise V3ImportError(
                        422, f"scan_type is {tool.name!r} but the SARIF file comes from {found.name!r}. "
                             f"Send scan_type={found.name!r} (or SARIF).", field='scan_type')
        return tool
    except catalog.CatalogError as exc:
        raise V3ImportError(422, str(exc), field='scan_type') from exc


def _source_root_warning(session, req, tool, parser_name):
    """IAV-11: `source_root` sent for a scanner whose parser reads no source paths changes nothing; say so rather
    than ignore it silently. Not a refusal: unlike `scan_scope`, the field cannot narrow what is closed."""
    if req.source_root is None:
        return None
    from services.parsers import get_parser
    try:
        reads = bool(getattr(get_parser(parser_name, session), 'reads_source_paths', False))
    except Exception:
        reads = False
    if reads:
        return None
    return (f"source_root has no effect on {tool.name}: its parser does not read source file paths, so they are "
            f"stored as the report writes them.")


def _check_scan_scope(req, tool, parser_name):
    """P-11: a Trivy close needs the run's declared scanners; elsewhere the field is refused.

    A Trivy report cannot show which scanners ran (empty finding arrays are
    omitted), so v3 does not infer it the way v2 does: the job says it.
    """
    from services.parsers.base import scan_scope_from_declaration
    accepted = ', '.join(SCOPE_TOKENS)
    if parser_name not in SCOPED_PARSERS:
        if req.scan_scope is not None:
            raise V3ImportError(
                422, f"scan_scope applies only to Trivy; {tool.name} reports one kind of finding, so a scope "
                     f"could only narrow what is closed. Leave it out.", field='scan_scope')
        return
    if req.scan_scope is None:
        if req.close_old_findings:
            raise V3ImportError(
                422, f"{tool.name} with close_old_findings=true needs scan_scope: the scanners this run enabled, "
                     f"as in `trivy --scanners` (e.g. scan_scope=vuln,secret). Accepted: {accepted}. A Trivy "
                     f"report does not show which scanners ran, so without it a clean report could close "
                     f"findings of a scanner that did not run.", field='scan_scope', accepted=list(SCOPE_TOKENS))
        return
    tokens = [token for token in re.split(r'[,\s]+', req.scan_scope) if token]
    unknown = [token for token in tokens if not scan_scope_from_declaration(token)]
    if unknown or not tokens:
        raise V3ImportError(
            422, f"scan_scope has unknown value(s) {', '.join(repr(t) for t in unknown) or repr(req.scan_scope)}. "
                 f"Accepted: {accepted}.",
            field='scan_scope', accepted=list(SCOPE_TOKENS))


def _robust_active_counts(session, project_id):
    counts = {k: 0 for k in ('total', 'critical', 'high', 'medium', 'low', 'info')}
    if project_id is None:
        return counts
    from services.findings_service import FindingsService
    rows = (session.query(func.lower(NativeFinding.severity), func.count(NativeFinding.id))
            .join(NativeTest, NativeFinding.test_id == NativeTest.id)
            .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)
            .filter(NativeEnvironment.product_id == project_id, FindingsService._robust_active_filter())
            .group_by(func.lower(NativeFinding.severity)).all())
    for severity, n in rows:
        counts['total'] += n
        if severity in counts:
            counts[severity] += n
    return counts


def run_import(session, req: V3ImportRequest, provenance):
    """Resolve, import and build the v3 response. Returns (payload, http_status)."""
    from services.import_service import ImportService
    target = resolve_target(session, req, provenance.import_project_ids)
    visited = _visited_lines(req)
    content_index = read_content_index_upload(req)
    before = _robust_active_counts(session, target.project.id if target.project else None)

    with scan_meta.declared_tool_version(req.scanner_version):
        test_import = ImportService(session).reimport_scan(
            product_name=req.project_name,
            project_name=req.environment,
            environment_name=req.environment,
            scan_type=target.scan_tool.name,
            file_obj=req.file.stream,
            filename=req.file.filename,
            tags=req.tags,
            branch_tag=req.branch_tag,
            commit_hash=req.commit_hash,
            build_id=req.build_id,
            service=req.service,
            product_type_name=req.product_name,
            minimum_severity=req.minimum_severity,
            verified=False,
            test_title=req.test_title,
            version=req.version,
            close_old_findings=req.close_old_findings,
            do_not_reactivate=req.do_not_reactivate,
            provenance=provenance,
            scan_scope=req.scan_scope,
            target=target,
            visited_urls=visited,
            content_index=content_index,
            source_root=req.source_root,
        )
    return build_response(session, test_import, target, req, before, provenance.import_project_ids,
                          content_index=content_index)


def _visited_lines(req):
    """The lines of the `visited_urls` upload, or None when none was sent. Bounded like the report."""
    if req.visited_urls is None:
        return None
    from services.dast_route_service import read_visited_urls
    from services.import_service import ImportService
    max_bytes = ImportService._max_report_bytes()
    size = ImportService._report_size_bytes(req.visited_urls.stream)
    if max_bytes and size is not None and size > max_bytes:
        raise V3ImportError(422, f"visited_urls is {size} bytes, above the configured limit of {max_bytes} "
                                 f"(SCAN_IMPORT_MAX_BYTES).", field='visited_urls')
    return read_visited_urls(req.visited_urls.stream)


def read_content_index_upload(req):
    """The `content_index` upload, read and checked (ADV-15 step c), or None when none was sent.

    Bounded like the report (`SCAN_IMPORT_MAX_BYTES`, a 422 naming the field), then read by
    `scan_content_index_service.read_content_index`: a file that is not a content index is a 422 naming the field and,
    where there is one, the line, before anything is imported. A file whose artifacts mostly list no code is read, and
    set aside by the import; `ScanContentIndex.warnings` says so in the response.
    """
    if req.content_index is None:
        return None
    from services.import_service import ImportService
    from services.scan_content_index_service import ContentIndexError, read_content_index
    max_bytes = ImportService._max_report_bytes()
    size = ImportService._report_size_bytes(req.content_index.stream)
    if max_bytes and size is not None and size > max_bytes:
        raise V3ImportError(422, f"content_index is {size} bytes, above the configured limit of {max_bytes} "
                                 f"(SCAN_IMPORT_MAX_BYTES).", field='content_index')
    try:
        return read_content_index(req.content_index.stream)
    except ContentIndexError as exc:
        raise V3ImportError(422, exc.detail, field='content_index') from exc


def build_response(session, test_import, target, req, before, import_project_ids=None, content_index=None):
    """The v3 response. `import_project_ids`: the Projects the caller's token may import into (None: no restriction);
    the routing summary names no other Project (TOK-01 K7). `content_index`: the read upload, whose warnings the
    response carries (ADV-15 step c)."""
    test = session.get(NativeTest, test_import.test_id)
    env = session.get(NativeEnvironment, test.environment_id)
    after = _robust_active_counts(session, env.product_id)

    prior = (session.query(NativeTest.id)
             .filter(NativeTest.environment_id == env.id, NativeTest.scan_tool_id == test.scan_tool_id,
                     NativeTest.title == test.title if test.title is not None else NativeTest.title.is_(None),
                     NativeTest.service == test.service if test.service is not None else NativeTest.service.is_(None),
                     NativeTest.id != test.id)
             .first())
    from services.scan_stream_service import StreamKey
    stream_label = StreamKey(environment_id=env.id, scan_tool_id=test.scan_tool_id, test_title=test.title,
                             service=test.service, branch_tag=test.branch_tag).label
    skipped = getattr(test_import, 'close_skip_reason', None)
    replay = bool(getattr(test_import, '_idempotent_replay', False))
    # A replay returns the earlier import and changes nothing (IAV-09), so it
    # created nothing. Resolved now, `project`/`environment` read false while the
    # stream check, which skips the replayed test, read a stream's first upload
    # as a new stream: a retried CI job then looked like a drifted stream field.
    # `first_stream_in_environment`: this upload started a stream and no earlier test of any stream exists in the
    # Environment. A Project and Environment that repository discovery just created get their streams one upload at a
    # time, and each of those is expected, not a drifted stream field. One indexed probe (n_test.environment_id), in
    # the import's own transaction; a replay created nothing, so it is false.
    # `first_stream_of_scan_type`: the same, for the scanner: the Environment had no test of this scan tool before. A
    # template that adds a scanner makes every project's first upload of it a new stream in an existing Environment,
    # which is expected too; a drifted Trivy stream (a new `test_title`) is not, because Trivy already has a stream
    # there. True whenever `first_stream_in_environment` is. Same probe, same transaction, one more filter.
    first_stream = False
    first_scan_type = False
    if not replay and prior is None:
        first_stream = session.query(NativeTest.id).filter(
            NativeTest.environment_id == env.id, NativeTest.id < test.id).first() is None
        first_scan_type = first_stream or session.query(NativeTest.id).filter(
            NativeTest.environment_id == env.id, NativeTest.scan_tool_id == test.scan_tool_id,
            NativeTest.id < test.id).first() is None
    created = ({'project': False, 'environment': False, 'stream': False, 'first_stream_in_environment': False,
                'first_stream_of_scan_type': False}
               if replay else
               {'project': bool(target.created.get('project')),
                'environment': bool(target.created.get('environment')),
                'stream': prior is None,
                'first_stream_in_environment': first_stream,
                'first_stream_of_scan_type': first_scan_type})
    from services.dast_route_service import evidence_warnings, routing_for_token
    # The stored summary is whole, and a replay returns the first upload's whoever asks: narrow a copy to the token
    # that is asking now, so a scoped token is told a count of the Projects outside its scope and no name or id.
    routing = routing_for_token(test_import.routing or {'applied': False}, import_project_ids)
    payload = {
        'import_id': test_import.id,
        'test_id': test.id,
        'product_id': target.portfolio.id,
        'project_id': env.product_id,
        'environment_id': env.id,
        'scanner': target.scan_tool.name,
        'stream': {'label': stream_label, 'test_title': test.title, 'service': test.service,
                   'branch_tag': test.branch_tag},
        'created': created,
        'scan_status': test_import.status,
        'diagnostics': test_import.diagnostics,
        'run_ordering': 'build_id' if test.build_id else 'arrival',
        'close': {
            'requested': req.close_old_findings,
            'performed': req.close_old_findings and skipped is None,
            'closed': test_import.findings_closed or 0,
            'skipped_reason': skipped,
        },
        'statistics': {
            'new': test_import.findings_new or 0,
            'reactivated': test_import.findings_reactivated or 0,
            'untouched': test_import.findings_untouched or 0,
            'before': before,
            'after': after,
        },
        'idempotent_replay': replay,
        'warnings': (list(target.warnings)
                     + _marked('visited_urls', evidence_warnings(req.visited_urls is not None, routing))
                     + (_marked('content_index', content_index.warnings()) if content_index is not None else [])),
        # DAST-01: where the report's findings went. The fields above describe the uploaded Project's import only.
        'routing': routing,
    }
    if test_import.status == 'format_invalid':
        payload['detail'] = (f"Uploaded file is not a valid {target.scan_tool.name} report; nothing was imported "
                             f"and no existing finding was closed. {test_import.diagnostics or ''}").strip()
        return payload, 422
    return payload, 201


def _marked(kind, warnings):
    """`warnings` unchanged; a non-empty list marks `kind` for the upload health page (CIH-01 K2 b, kind only)."""
    if warnings:
        mark_warning(kind)
    return warnings


def preflight(session, req: V3ImportRequest, import_project_ids=None):
    """Resolve an import without writing anything (IAV-03). Returns the response body.

    Runs the same validation, exclusion gate and resolution as a real import and
    reports what that import would create. Every write it might trigger (the
    catalog's lazily written defaults) is rolled back before returning.
    `import_project_ids`: the Projects the caller's token may import into (None:
    no restriction), so the routing it reports is the import's (DAST-01/TOK-01), and
    names no Project outside them (K7: a count, `outside_token_scope`).
    """
    from services.findings_service import FindingsService
    from services.project_policy_service import ProjectExcludedError, ProjectPolicyService
    from models.native import NativeTestImport
    try:
        verdict = ProjectPolicyService.resolve_and_evaluate(
            session=session, product_name=req.project_name, product_type_name=req.product_name)
        if verdict.is_excluded:
            raise ProjectExcludedError(verdict)
        target = resolve_target(session, req, import_project_ids)
        content_index = read_content_index_upload(req)      # ADV-15 (c): refused here as the import would refuse it
        project, environment, tool = target.project, target.environment, target.scan_tool
        stream = None
        if environment is not None:
            test_ids = [tid for (tid,) in session.query(NativeTest.id).filter(
                NativeTest.environment_id == environment.id, NativeTest.scan_tool_id == tool.id,
                NativeTest.title == req.test_title, NativeTest.service == req.service).all()]
            if test_ids:
                # The stream's last import: a DAST-02 move's twin row is not one.
                last = (session.query(func.max(NativeTestImport.created))
                        .filter(NativeTestImport.test_id.in_(test_ids), NativeTestImport.is_scan()).scalar())
                open_count = (session.query(func.count(NativeFinding.id))
                              .filter(NativeFinding.test_id.in_(test_ids),
                                      FindingsService._robust_active_filter()).scalar())
                stream = {'last_import_at': last.isoformat() if last else None,
                          'open_findings': int(open_count or 0)}
        # IAV-03 follow-up: the first stream of an Environment is expected, not drift (see `build_response`).
        first_stream = stream is None and (environment is None or session.query(NativeTest.id).filter(
            NativeTest.environment_id == environment.id).first() is None)
        # The same for the scanner: the stream would be created and the Environment has no test of this scan tool.
        first_scan_type = stream is None and (
            environment is None or first_stream or session.query(NativeTest.id).filter(
                NativeTest.environment_id == environment.id, NativeTest.scan_tool_id == tool.id).first() is None)
        warnings = list(target.warnings)
        from services.repository_address_service import same_address
        if (environment is not None and target.repository_url and environment.source_code_management_uri
                and not same_address(environment.source_code_management_uri, target.repository_url)):
            # SEC-14: the import keeps the environment's address and records the sent one as a proposal.
            mark_warning('repository_url')
            warnings.append(f"repository_url {target.repository_url!r} differs from the environment's "
                            f"{environment.source_code_management_uri!r}; an import would not change it, and "
                            f"would record it as a proposal for the Project's owner.")
        routing = _preflight_routing(session, req, target, warnings, import_project_ids)
        if content_index is not None:
            warnings.extend(_marked('content_index', content_index.warnings()))   # last, as in the import's response
        return {
            'product_id': target.portfolio.id,
            'project_id': project.id if project else None,
            'environment_id': environment.id if environment else None,
            'scanner': tool.name,
            'closing_capability': catalog.closing_capability(tool),
            'stream': {'test_title': req.test_title, 'service': req.service, 'existing': stream},
            'would_create': {'project': project is None, 'environment': environment is None,
                             'stream': stream is None, 'first_stream_in_environment': first_stream,
                             'first_stream_of_scan_type': first_scan_type},
            'warnings': warnings,
            'routing': routing,
        }
    finally:
        session.rollback()


def _preflight_routing(session, req, target, warnings, import_project_ids=None):
    """The DAST-01 routing an upload with these fields would do (K7), without writing.

    Without a report it lists the rule targets: where their findings would go and whether that environment exists.
    With one (the preflight takes an optional `file`), it also counts the findings each target would get and the ones
    that would stay in the uploaded Project, by reason. The file is read only when routing applies.

    DAST-03: with the report and visit evidence (its own list, or `visited_urls`), a target without findings gets the
    import's own decision (`ImportService.evidence_only_target`), so preflight and import agree (review note 5).
    DAST-01/TOK-01: a target outside the token's `import_project_ids` is skipped as 'token_scope', as the import
    skips it. TOK-01 K7: the summary that leaves is narrowed like the import's (`routing_for_token`): those targets are
    counted in `outside_token_scope`, not listed, so the token learns no name or id of a Project it has no grant on.
    """
    from collections import defaultdict
    from services import dast_route_service as routing
    from services.import_service import ImportService, ScanValidationError
    from services.parsers import ParseError
    from services.project_policy_service import ProjectPolicyService
    lines = _visited_lines(req)
    routes = (routing.routes_for_product(session, target.portfolio.id)
              if routing.is_routed_scanner(target.scan_tool) else [])
    if not routes:
        warnings.extend(_marked('visited_urls', routing.evidence_warnings(lines is not None, {'applied': False})))
        return {'applied': False}
    origin_id = target.project.id if target.project else None

    plan = visits = None
    if req.file is not None:
        try:
            parse_result, _unrecognised = ImportService(session)._parse_report(
                target.parser_name, req.file.stream, req.file.filename, req.source_root)
        except (ScanValidationError, ParseError) as exc:
            mark_warning('not_counted')
            warnings.append(f"The report was not counted: {exc}")
        else:
            if parse_result.format_valid is False:
                mark_warning('format_invalid')
                warnings.append(f"The report is not a valid {target.scan_tool.name} report; its findings were not "
                                f"counted, and an upload of it would be rejected.")
            else:
                host_only = routing.is_host_only_scanner(target.scan_tool)   # DAST-18: host rules, no visit evidence
                plan = routing.plan_routing(session, routes, parse_result.findings, origin_id,
                                            allowed_project_ids=import_project_ids, host_only=host_only)
                evidence = None if host_only else routing.visit_evidence(parse_result, lines)
                visits = routing.assign_visits(routes, evidence, origin_id) if evidence is not None else None
    elif lines is not None:
        mark_warning('visited_urls')
        warnings.append('visited_urls was not counted: send the report as `file` too; the evidence counts only '
                        'with a report of a finished run.')
    importer = ImportService(session)
    closing = bool(req.close_old_findings)

    by_target = defaultdict(list)
    for route in routes:
        if route.target_project_id != origin_id:
            by_target[route.target_project_id].append(route)
    targets = []
    for project_id in sorted(by_target):
        project = session.get(NativeProject, project_id)
        environment = (session.query(NativeEnvironment.id)
                       .filter(NativeEnvironment.product_id == project_id,
                               NativeEnvironment.name == req.environment).scalar())
        entry = {'project': project.name, 'project_id': project_id, 'environment': req.environment,
                 'environment_id': environment,
                 'rules': [{'host': r.host, 'path_prefix': r.path_prefix}
                           for r in sorted(by_target[project_id], key=lambda r: (r.host, r.path_prefix))],
                 'would_create': {'environment': environment is None}}
        allowed = import_project_ids is None or project_id in import_project_ids
        excluded = allowed and (plan.excluded[project_id] if plan is not None and project_id in plan.excluded else
                                ProjectPolicyService.evaluate_project_id(session, project_id).is_excluded)
        if plan is not None:
            entry['findings'] = len(plan.targets.get(project_id, []))
        if visits is not None:
            entry['visit_evidence'] = {'urls': len(visits.keys_for(project_id))}
        if not allowed:
            entry['skipped'] = 'token_scope'
        elif excluded:
            entry['skipped'] = 'target_excluded'
        elif plan is not None and not entry['findings']:
            if visits is not None and closing:
                reason, _environment = importer.evidence_only_target(
                    project_id, visits, plan, req.environment, target.scan_tool.id, req.test_title, req.service,
                    req.branch_tag)
            else:
                reason = 'no_findings_under_prefix'
            if reason is not None:
                entry['skipped'] = reason
        targets.append(entry)
    summary = {'applied': True, 'counted': plan is not None, 'targets': targets}
    if plan is not None:
        summary['unrouted'] = routing.unrouted_summary(plan)
    if visits is not None:
        summary['visit_evidence'] = visits.summary()
    if plan is not None:
        warnings.extend(_marked('visited_urls', routing.evidence_warnings(lines is not None, summary)))
    return routing.routing_for_token(summary, import_project_ids)
