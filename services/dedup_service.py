import hashlib
from typing import Tuple, Optional
from services.parsers.base import ParsedFinding
from models import NativeFinding, NativeProject, NativeTest, NativeEnvironment, NativeParserDefinition

class DedupService:
    HASH_FIELDS_PER_SCAN_TYPE: dict[str, list[str]] = {
        "Trivy Scan":            ["unique_id_from_tool"],
        "Snyk Scan":             ["unique_id_from_tool"],
        "SARIF":                 ["unique_id_from_tool", "title", "cwe", "file_path"],
        "Semgrep":               ["unique_id_from_tool", "title", "cwe", "file_path"],
        "Semgrep Scan":          ["unique_id_from_tool", "title", "cwe", "file_path"],
        "Semgrep SARIF":         ["unique_id_from_tool", "title", "cwe", "file_path"],
        "OSV Scan":              ["unique_id_from_tool", "component_name", "component_version", "file_path"],
        "OSV-Scanner":           ["unique_id_from_tool", "component_name", "component_version", "file_path"],
        # A DAST alert's identity is the REQUEST it fired on, not the rule.
        # DAST-08 (2026-10-25): the parser's uid is alert key | URL without
        # query | METHOD | param, so the hash is the uid alone, like every other
        # DAST scanner. It was title|cwe|severity|file_path|method|param: a
        # severity re-rating or a changed query string made another hash.
        "ZAP Scan":              ["unique_id_from_tool"],
        "Fortify Scan":          ["unique_id_from_tool"],
        "Fortify":               ["unique_id_from_tool"],
        "Fortify (FPR)":         ["unique_id_from_tool"],
        "Dependency Check Scan": ["component_name", "component_version", "cve"],
        # PARSE-04 D11: `cve` holds only CVE ids now, so a GHSA or OSS Index id
        # is the identity (production held no CycloneDX findings to re-key).
        "CycloneDX SBOM":        ["unique_id_from_tool", "component_name", "component_version"],
        "Gitleaks Scan":         ["file_path", "line", "unique_id_from_tool"],
        "Trufflehog Scan":       ["file_path", "line", "unique_id_from_tool"],
        # PARSE-01 (SAST): the parser puts rule and location (or Semgrep's own
        # fingerprint) into unique_id_from_tool. Title and CWE stay out, so a
        # rule whose metadata is reworded keeps its findings.
        "Semgrep JSON Report":   ["unique_id_from_tool"],
        "Bandit Scan":           ["unique_id_from_tool"],
        "Gosec Scanner":         ["unique_id_from_tool"],
        "SonarQube Scan":        ["unique_id_from_tool"],
        "SonarQube Scan detailed": ["unique_id_from_tool"],
        # PARSE-02: each parser builds the whole identity into the uid (advisory
        # or rule, plus package / file:line / image / request), so the hash is
        # the uid alone, as for Trivy. An advisory without a CVE keeps its own
        # id there, so it never collapses onto another (BUG-06).
        "Anchore Grype":                     ["unique_id_from_tool"],
        "NPM Audit v7+ Scan":                ["unique_id_from_tool"],
        "pip-audit Scan":                    ["unique_id_from_tool"],
        "GitLab SAST Report":                ["unique_id_from_tool"],
        "GitLab Dependency Scanning Report": ["unique_id_from_tool"],
        "GitLab Container Scan":             ["unique_id_from_tool"],
        "GitLab Secret Detection Report":    ["unique_id_from_tool"],
        "GitLab DAST Report":                ["unique_id_from_tool"],
        # PARSE-03: each identity already holds the tool's id and the
        # location (file+resource, or host:port+path), so it is the hash.
        "Checkov Scan":          ["unique_id_from_tool"],
        "KICS Scan":             ["unique_id_from_tool"],
        "Nuclei Scan":           ["unique_id_from_tool"],
        "Burp Scan":             ["unique_id_from_tool"],
        "Tenable Scan":          ["unique_id_from_tool"],
        "OpenVAS Parser":        ["unique_id_from_tool"],
        "OpenVAS Parser v2":     ["unique_id_from_tool"],
        # PARSE-13: Snyk's own id (asset, identity or fingerprint "0"), else rule|file|line. Title and line stay out,
        # so a moved line or a reworded rule keeps its findings.
        "Snyk Code Scan":        ["unique_id_from_tool"],
    }
    DEFAULT_HASH_FIELDS = ["title", "cwe", "file_path", "line", "severity"]

    # Fields whose VALUE is case-sensitive. compute_hash() used to lowercase
    # every field, so `src/Main.java` and `src/main.java` — different files on
    # every case-sensitive filesystem — hashed the same, as did `/Admin` and
    # `/admin`, and `@Scope/Pkg` and `@scope/pkg`.
    CASE_SENSITIVE_FIELDS = frozenset({
        "file_path", "unique_id_from_tool", "component_name",
        "purl_namespace", "endpoint_param",
    })

    # Bumped whenever the identity computation changes in a way that moves
    # existing hashes. Stored per finding so a rescan can tell "this row was
    # hashed by an older rule" from "this is a different finding", instead of
    # silently creating a duplicate for everything already imported.
    HASH_ALGORITHM_VERSION = 2

    
    # The v1 field lists, frozen. Only entries that actually CHANGED need to be
    # here; everything else reuses the current list under the v1 computation.
    LEGACY_HASH_FIELDS_PER_SCAN_TYPE: dict[str, list[str]] = {
        "ZAP Scan": ["title", "cwe", "severity"],
    }

    # Scan types whose `cve` identity slot holds the ADVISORY (BUG-06). Their
    # parser fills `cve` only for names starting "CVE-", so a GHSA id or a
    # RetireJS "jquery issue: 11974" left it blank and every such advisory on one
    # package version hashed alike: one finding carried the first row's title and
    # the last row's severity, and the others had no finding at all.
    ADVISORY_KEYED_SCAN_TYPES = frozenset({"Dependency Check Scan"})

    def __init__(self, db_session):
        self.db = db_session

    @staticmethod
    def dependency_check_advisory(cve, unique_id_from_tool) -> str:
        """The advisory a Dependency-Check row is about: its CVE, else its name.

        The name is read from the uid (`<file path>|<name>`), because a stored
        row has no other column holding it, and the import, migration 093 and
        the stream repair must all compute the same identity. The LAST separator
        is the one: npm lockfile paths can contain '|' themselves.
        """
        cve = (cve or '').strip()
        if cve:
            return cve
        _, separator, name = (unique_id_from_tool or '').rpartition('|')
        return name.strip() if separator else ''

    def identity_value(self, finding, field: str, scan_type: str):
        """One field's input to the identity hash, before normalisation."""
        if field == "cve" and scan_type in self.ADVISORY_KEYED_SCAN_TYPES:
            return self.dependency_check_advisory(
                getattr(finding, 'cve', None), getattr(finding, 'unique_id_from_tool', None))
        return getattr(finding, field, None)

    def get_hash_fields(self, scan_type: str) -> list[str]:
        fields = self.HASH_FIELDS_PER_SCAN_TYPE.get(scan_type)
        if not fields:
            # Query universal parser definition
            parser_def = self.db.query(NativeParserDefinition).filter_by(name=scan_type, is_active=True).first()
            if parser_def and parser_def.dedup_fields:
                fields = parser_def.dedup_fields
            else:
                fields = self.DEFAULT_HASH_FIELDS
        return fields

    def normalize_field(self, field: str, value) -> str:
        """One field's contribution to the identity hash.

        Case is folded only where the value is genuinely case-insensitive. URIs
        get their authority folded but their path and query left alone, because
        `/Admin` and `/admin` may be different resources.
        """
        if value is None or value == "":
            return "__null__"
        raw = str(value).strip()
        if not raw:
            return "__null__"
        if field == "file_path":
            from services.parsers.zap import normalize_uri
            return normalize_uri(raw) if "://" in raw else raw
        if field in self.CASE_SENSITIVE_FIELDS:
            return raw
        return raw.lower()

    def compute_hash(self, finding: ParsedFinding, scan_type: str, fields: list[str] | None = None,
                     algorithm_version: int | None = None) -> str:
        if fields is None:
            fields = self.get_hash_fields(scan_type)
        version = self.HASH_ALGORITHM_VERSION if algorithm_version is None else algorithm_version

        if version < 2:
            # The pre-v2 computation, kept verbatim so a stored hash can be
            # recognised rather than guessed at during the transition.
            parts = [str(getattr(finding, f, None)).strip().lower()
                     if getattr(finding, f, None) else "__null__" for f in fields]
            return hashlib.sha256("|".join(parts).encode()).hexdigest()

        # BUG-06 changed only what Dependency-Check's `cve` slot holds for a row
        # with no CVE, so every CVE row keeps its hash and the version stays 2:
        # bumping it would move every hash of every scanner.
        parts = [self.normalize_field(f, self.identity_value(finding, f, scan_type)) for f in fields]
        # The version is part of the input, so a v1 and a v2 hash of the same
        # finding can never collide by accident.
        return hashlib.sha256(("v%d|" % version + "|".join(parts)).encode()).hexdigest()

    def legacy_hash_fields(self, scan_type: str) -> list[str]:
        """The v1 field list for `scan_type`, for recognising older rows."""
        return self.LEGACY_HASH_FIELDS_PER_SCAN_TYPE.get(scan_type) or self.get_hash_fields(scan_type)

    def compute_legacy_hash(self, finding: ParsedFinding, scan_type: str) -> str:
        return self.compute_hash(finding, scan_type,
                                 fields=self.legacy_hash_fields(scan_type),
                                 algorithm_version=1)

    @staticmethod
    def scan_stream_filters(
        environment_id: int,
        scan_tool_id: int,
        test_title: str | None,
        service: str | None,
        branch_tag: str | None = None,
        include_branch: bool = False,
    ) -> tuple:
        """Return the stable identity of one reimport stream.

        Native imports create a new NativeTest row for every upload;
        these immutable originating fields define our logical stream boundary.
        Build/commit/branch are excluded because CI has authority
        over environment assignment, and branch_tag is provenance rather than
        a separate finding or stream identity.
        """
        filters = [
            NativeTest.environment_id == environment_id,
            NativeTest.scan_tool_id == scan_tool_id,
            NativeTest.title == test_title if test_title is not None else NativeTest.title.is_(None),
            NativeTest.service == service if service is not None else NativeTest.service.is_(None),
        ]
        if include_branch:
            filters.append(
                NativeTest.branch_tag == branch_tag if branch_tag is not None else NativeTest.branch_tag.is_(None)
            )
        return tuple(filters)

    def build_dedup_cache(
        self,
        product: NativeProject,
        environment_id: int,
        *,
        scan_tool_id: int | None = None,
        test_title: str | None = None,
        service: str | None = None,
        branch_tag: str | None = None,
        restrict_to_scan_stream: bool = False,
    ) -> tuple[dict, dict]:
        """Pre-fetch all existing findings for this dedup scope in 1 query."""
        if restrict_to_scan_stream:
            if scan_tool_id is None:
                raise ValueError("scan_tool_id is required for a reimport stream")
            query = (
                self.db.query(NativeFinding)
                .join(NativeTest, NativeFinding.test_id == NativeTest.id)
                .filter(*self.scan_stream_filters(
                    environment_id, scan_tool_id, test_title, service,
                    branch_tag=branch_tag, include_branch=False
                ))
                .order_by(NativeFinding.active.desc())
            )
        elif not product.dedup_enabled:
            return {}, {}
        elif product.dedup_scope == "environment":
            query = (
                self.db.query(NativeFinding)
                .join(NativeTest, NativeFinding.test_id == NativeTest.id)
                .filter(NativeTest.environment_id == environment_id)
                .order_by(NativeFinding.active.desc())
            )
        else:
            query = (
                self.db.query(NativeFinding)
                .join(NativeTest, NativeFinding.test_id == NativeTest.id)
                .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)
                # NativeEnvironment.product_id alone: production check 2026-10-17, 0 of 143 environments with an
                # engagement differ from it (tests/test_engagement_or_cleanup.py).
                .filter(NativeEnvironment.product_id == product.id)
                .order_by(NativeFinding.active.desc())
            )

        by_uid = {}
        by_hash = {}
        for f in query.all():
            # A tool's unique id is unique WITHIN THAT TOOL. Keying on the bare
            # string let two scanners that both emit e.g. "1" or "CVE-2024-1234"
            # match each other's findings across the whole product scope, and
            # the first one loaded won. The key is now (scan tool, id).
            f_tool_id = f.test.scan_tool_id if f.test else None
            uid_key = self.uid_key(f_tool_id, f.unique_id_from_tool)
            if uid_key is not None and uid_key not in by_uid:
                by_uid[uid_key] = f
            if f.hash_code:
                hash_key = (f_tool_id, f.hash_code)
                if hash_key not in by_hash:
                    by_hash[hash_key] = f

        return by_uid, by_hash

    def stream_findings_by_sast_identity(self, environment_id, scan_tool_id, test_title, service, identities):
        """SAST-05: {sast_identity: [findings]} of one scan stream, for the identities a report carries. One query.

        Always the stream (environment, scanner, test title, service), whatever the project's dedup scope: a
        decision is carried only within the stream it was made in (user decision, 2026-09-29).
        """
        identities = [i for i in set(identities or ()) if i]
        if not identities:
            return {}
        rows = (self.db.query(NativeFinding)
                .join(NativeTest, NativeFinding.test_id == NativeTest.id)
                .filter(*self.scan_stream_filters(environment_id, scan_tool_id, test_title, service),
                        NativeFinding.sast_identity.in_(identities))
                .order_by(NativeFinding.id)
                .all())
        grouped = {}
        for finding in rows:
            grouped.setdefault(finding.sast_identity, []).append(finding)
        return grouped

    @staticmethod
    def plan_sast_relocations(unmatched, matched_ids, stream_findings, *, eligible=None):
        """SAST-05: which report rows are a false-positive finding whose line moved. {row key: finding}.

        `unmatched` maps a sast_identity to the keys of the report rows that carry it and matched nothing by the
        tool's id or the hash; `matched_ids` are the stored findings those two already matched in this report;
        `stream_findings` is `stream_findings_by_sast_identity()`; `eligible(key)` may veto a row as a target.

        A decision is carried only when it cannot land on the wrong finding: exactly one report row and exactly
        one stored finding with that identity are left unmatched, and that finding is a false positive and not a
        risk acceptance (RA is only suggested; user decision). Anything else is left to people:
          - two rows, or two stored findings, with one identity (the same code line twice, in one file and one
            function): which is which cannot be told, so neither is moved;
          - the stored finding was seen in this report too: it did not move, the new row is another finding;
          - the stored finding is open, mitigated, a duplicate or a risk acceptance;
          - a person rejected an earlier move of it under this identity (`sast_relocation_blocked`).
        """
        planned = {}
        for identity, keys in unmatched.items():
            if len(keys) != 1:
                continue
            free = [f for f in stream_findings.get(identity, ()) if f.id not in matched_ids]
            if len(free) != 1:
                continue
            finding = free[0]
            if not finding.false_p or finding.risk_accepted or finding.duplicate:
                continue
            if finding.sast_relocation_blocked == identity:
                continue                # a person rejected a move of this finding under this identity
            if eligible is not None and not eligible(keys[0]):
                continue
            planned[keys[0]] = finding
        return planned

    @staticmethod
    def uid_key(scan_tool_id, unique_id_from_tool):
        """Namespaced key for a scanner-supplied id, or None when there is none."""
        if not unique_id_from_tool:
            return None
        return (scan_tool_id, unique_id_from_tool)

    @staticmethod
    def _is_legacy_match_compatible(existing: NativeFinding, incoming: ParsedFinding) -> bool:
        """Check if an existing finding is compatible with incoming finding for legacy hash match."""
        from services.parsers.zap import normalize_uri
        import re

        # Location / file_path check
        inc_fp = normalize_uri(incoming.file_path) if incoming.file_path and "://" in incoming.file_path else (incoming.file_path or "").strip()
        ext_fp = normalize_uri(existing.file_path) if existing.file_path and "://" in existing.file_path else (existing.file_path or "").strip()
        if inc_fp or ext_fp:
            if inc_fp != ext_fp:
                return False

        # Extract structured context from existing finding (description or unique_id_from_tool)
        ext_desc = existing.description or ""
        ext_uid = existing.unique_id_from_tool or ""

        # Method check:
        # Check if incoming or existing has endpoint_method
        inc_method = (incoming.endpoint_method or "").strip().upper()
        ext_method = None
        m_match = re.search(r"Method:\s*([A-Za-z]+)", ext_desc)
        if m_match:
            ext_method = m_match.group(1).strip().upper()
        elif "|" in ext_uid:
            parts = ext_uid.split("|")
            if len(parts) >= 4 and parts[2].strip().upper() in ("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"):
                ext_method = parts[2].strip().upper()

        if inc_method or ext_method:
            if not inc_method or not ext_method or inc_method != ext_method:
                return False

        # Param check:
        # Check if incoming or existing has endpoint_param
        inc_param = (incoming.endpoint_param or "").strip()
        ext_param = None
        p_match = re.search(r"Parameter:\s*([^\r\n]+)", ext_desc)
        if p_match:
            ext_param = p_match.group(1).strip()
        elif "|" in ext_uid:
            parts = ext_uid.split("|")
            # Format could be rule|uri|param or rule|uri|method|param
            if len(parts) >= 4:
                ext_param = parts[3].strip()
            elif len(parts) == 3:
                ext_param = parts[2].strip()

        if inc_param or ext_param:
            if not inc_param or not ext_param or inc_param != ext_param:
                return False

        return True

    def _is_same_advisory(self, existing: NativeFinding, incoming: ParsedFinding, scan_type: str | None) -> bool:
        """A legacy match must not cross advisories (BUG-06).

        The v1 hash of a Dependency-Check row with no CVE is still component +
        version + blank. Without this check the first advisory to fall back to
        it would take over the old row and rewrite that row's hash to its own
        identity, re-collapsing two advisories for good. A row whose advisory
        cannot be read (no CVE, no uid) matches only another such row.
        """
        if scan_type not in self.ADVISORY_KEYED_SCAN_TYPES:
            return True
        return (self.dependency_check_advisory(existing.cve, existing.unique_id_from_tool).lower()
                == self.dependency_check_advisory(incoming.cve, incoming.unique_id_from_tool).lower())

    def find_duplicate(
        self,
        finding: ParsedFinding,
        hash_code: str,
        product: NativeProject,
        environment_id: int,
        dedup_cache: tuple[dict, dict] | None = None,
        scan_tool_id: int | None = None,
        legacy_hash_code: str | None = None,
        scan_type: str | None = None,
    ) -> Tuple[Optional[NativeFinding], Optional[str]]:
        if dedup_cache is not None:
            by_uid, by_hash = dedup_cache
            uid_key = self.uid_key(scan_tool_id, finding.unique_id_from_tool)
            if uid_key is not None and uid_key in by_uid:
                return by_uid[uid_key], "unique_id"
            if hash_code:
                hash_key = (scan_tool_id, hash_code)
                if hash_key in by_hash:
                    return by_hash[hash_key], "hash"
            # Only after the current identity finds nothing: a row written by
            # the previous hash rule is the SAME finding, and creating a second
            # row for it would turn a parser fix into a duplicate storm across
            # every existing finding.
            if legacy_hash_code:
                legacy_key = (scan_tool_id, legacy_hash_code)
                if legacy_key in by_hash:
                    candidate = by_hash[legacy_key]
                    if (self._is_legacy_match_compatible(candidate, finding)
                            and self._is_same_advisory(candidate, finding, scan_type)):
                        return candidate, "legacy_hash"
            return None, None

        # Product scope: NativeEnvironment.product_id alone (production check 2026-10-17, 0 of 143 environments with
        # an engagement differ from it; tests/test_engagement_or_cleanup.py).
        scope_filter = (
            NativeFinding.test.has(NativeTest.environment_id == environment_id)
            if product.dedup_scope == "environment"
            else NativeFinding.test.has(NativeTest.environment.has(
                NativeEnvironment.product_id == product.id
            ))
        )
        
        # 1. unique_id_from_tool exact match (highest priority), namespaced to
        #    the scanner that issued it.
        if finding.unique_id_from_tool:
            uid_query = self.db.query(NativeFinding).filter(
                scope_filter,
                NativeFinding.unique_id_from_tool == finding.unique_id_from_tool
            )
            if scan_tool_id is not None:
                uid_query = uid_query.filter(
                    NativeFinding.test.has(NativeTest.scan_tool_id == scan_tool_id))
            match = uid_query.order_by(NativeFinding.active.desc()).first()
            if match:
                return match, "unique_id"
                
        # 2. hash_code match (fallback), namespaced to the scanner that issued it.
        hash_query = self.db.query(NativeFinding).filter(
            scope_filter,
            NativeFinding.hash_code == hash_code
        )
        if scan_tool_id is not None:
            hash_query = hash_query.filter(
                NativeFinding.test.has(NativeTest.scan_tool_id == scan_tool_id))
        match = hash_query.order_by(NativeFinding.active.desc()).first()
        
        if match:
            return match, "hash"

        # 3. legacy hash, last — see the cached path above.
        if legacy_hash_code and legacy_hash_code != hash_code:
            legacy_query = self.db.query(NativeFinding).filter(
                scope_filter,
                NativeFinding.hash_code == legacy_hash_code
            )
            if scan_tool_id is not None:
                legacy_query = legacy_query.filter(
                    NativeFinding.test.has(NativeTest.scan_tool_id == scan_tool_id))
            match = legacy_query.order_by(NativeFinding.active.desc()).first()
            if (match and self._is_legacy_match_compatible(match, finding)
                    and self._is_same_advisory(match, finding, scan_type)):
                return match, "legacy_hash"

        return None, None

    @staticmethod
    def auto_detect_dedup_fields(field_mappings: dict) -> tuple[list[str], str]:
        """Returns (dedup_fields, strategy_label) based on which fields are mapped."""
        mapped = set(field_mappings.keys())
        if "unique_id" in mapped:
            return (["unique_id_from_tool"], "unique_id")
        if {"file_path", "cwe"} <= mapped:
            fields = ["title", "cwe", "file_path"]
            if "line" in mapped: fields.append("line")
            return (fields, "sast")
        if {"component_name", "cve"} <= mapped:
            fields = ["component_name", "cve"]
            if "component_version" in mapped: fields.append("component_version")
            return (fields, "sca")
            
        # weakest fallback
        return (["title", "severity"], "generic")
