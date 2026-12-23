"""Taxonomy Service — In-memory cached lookup for security standards (OWASP, CWE, etc.).

Follows Method A: Loads taxonomies from the `n_taxonomy` database table into an in-memory
index for sub-millisecond, zero-network, zero-database overhead lookups during page renders.
Supports cache invalidation whenever records are added or updated in the database without
requiring application restarts or new code deployments.
"""

from __future__ import annotations

import logging
import re
import threading
from typing import Any, Dict, List, Optional

from flask_babel import gettext

logger = logging.getLogger(__name__)


class TaxonomyService:
    _lock = threading.Lock()
    _cache: Optional[Dict[str, Dict[str, Any]]] = None

    @classmethod
    def invalidate_cache(cls) -> None:
        """Clear in-memory cache to force a fresh reload from the database on next access."""
        with cls._lock:
            cls._cache = None
            logger.info("[TaxonomyService] In-memory taxonomy cache invalidated.")

    @classmethod
    def _ensure_cache_loaded(cls) -> Dict[str, Dict[str, Any]]:
        """Load all taxonomies from the database into the memory index if not already loaded.

        A load that fails is NOT cached. Caching the empty result would turn one
        transient database error — or a single request that arrived before
        migration 103 — into a process that renders every finding without its
        OWASP category until it is restarted.
        """
        if cls._cache is not None:
            return cls._cache

        with cls._lock:
            if cls._cache is not None:
                return cls._cache

            index: Dict[str, Dict[str, Any]] = {}
            try:
                from models.native import NativeTaxonomy
                items = NativeTaxonomy.query.all()
                from services.standards_data import (
                    get_canonical_owasp_code,
                    get_owasp_edition_equivalents,
                )

                for item in items:
                    std_up = (item.standard or "").upper()
                    ver_up = (item.version or "").upper()
                    code_up = (item.code or "").upper()

                    if std_up == "OWASP":
                        canonical_code = get_canonical_owasp_code(ver_up, code_up)
                        canonical_key = f"OWASP:{canonical_code}"
                        canonical_tag = f"OWASP-{canonical_code}:2025"
                        edition_equivalents = get_owasp_edition_equivalents(canonical_code)
                    else:
                        canonical_code = code_up
                        canonical_key = f"{std_up}:{code_up}"
                        canonical_tag = f"{std_up}-{code_up}:{ver_up}" if ver_up else f"{std_up}-{code_up}"
                        edition_equivalents = []

                    data = {
                        "id": item.id,
                        "standard": item.standard,
                        "version": item.version,
                        "code": item.code,
                        "canonical_code": canonical_code,
                        "canonical_key": canonical_key,
                        "canonical_tag": canonical_tag,
                        "edition_equivalents": edition_equivalents,
                        "name": item.name,
                        "description": item.description or "",
                        "url": item.reference_url or "",
                    }

                    # Exact full key: e.g. 'OWASP-A01:2025'
                    if ver_up:
                        full_key = f"{std_up}-{code_up}:{ver_up}"
                        index[full_key] = data

                    # Tuple-based key: e.g. ('OWASP', '2025', 'A01')
                    index[f"{std_up}|{ver_up}|{code_up}"] = data

                    # Short standard+code: e.g. 'OWASP|A01', 'CWE|79', 'CWE-79'
                    index[f"{std_up}|{code_up}"] = data
                    index[f"{std_up}-{code_up}"] = data

                    # Fallback key by code only: e.g. 'A01', 'CWE-79'
                    if code_up not in index or ver_up == "2025":
                        index[code_up] = data

                cls._cache = index
                logger.info("[TaxonomyService] Loaded %d taxonomy records into memory cache.", len(items))
                return cls._cache
            except Exception as exc:
                logger.warning(
                    "[TaxonomyService] Could not load taxonomies from DB (%s); "
                    "resolving to nothing for this call and retrying on the next one.", exc)
                return {}

    @classmethod
    def resolve(cls, tag_or_code: str) -> Optional[Dict[str, Any]]:
        """Resolve an OWASP tag, CWE code, or standard identifier to its taxonomy metadata.
        
        Examples of supported inputs:
          - 'OWASP-A01:2025'
          - 'OWASP-A01:2021'
          - 'A01'
          - 'CWE-79' or '79'
        """
        if not tag_or_code:
            return None

        clean = str(tag_or_code).strip().upper()
        cache = cls._ensure_cache_loaded()

        # 1. Direct match in cache
        if clean in cache:
            return cache[clean]

        # 2. Extract OWASP pattern: e.g. 'OWASP-A01:2025' or 'OWASP-A01'
        m_owasp = re.search(r"OWASP-([A-Z0-9]+)(?::(\d{4}))?", clean)
        if m_owasp:
            cat_code = m_owasp.group(1).upper()
            year = m_owasp.group(2)
            if year:
                k = f"OWASP-{cat_code}:{year}"
                if k in cache:
                    return cache[k]
                k_pipe = f"OWASP|{year}|{cat_code}"
                if k_pipe in cache:
                    return cache[k_pipe]
            if year:
                # The edition was stated and we do not have it. The categories
                # are renumbered between editions — 2017's A01 is Injection,
                # 2021's and 2025's A01 is Broken Access Control; 2017's A07 is
                # XSS where 2025's A07 is Authentication Failures — so falling
                # back to another year does not degrade the answer, it labels
                # the finding with a different vulnerability class. Semgrep
                # emits OWASP-A01:2017 and OWASP-A07:2017 freely, so this is
                # the common case, not the edge case.
                logger.debug(
                    "[TaxonomyService] No entry for OWASP-%s:%s; refusing to substitute "
                    "another edition.", cat_code, year)
                return None
            # No edition stated: answer from the current one.
            for y in ("2025", "2021", "2023"):
                k = f"OWASP-{cat_code}:{y}"
                if k in cache:
                    return cache[k]
            if cat_code in cache:
                return cache[cat_code]

        # 3. Extract CWE pattern: e.g. 'CWE-79' or '79'
        m_cwe = re.search(r"(?:CWE-)?(\d+)", clean)
        if m_cwe:
            cwe_id = m_cwe.group(1)
            for k in (f"CWE-{cwe_id}", f"CWE|{cwe_id}", cwe_id):
                if k in cache:
                    return cache[k]

            # Fallback: resolve CWE to its corresponding OWASP category if available
            try:
                from services.standards_data import get_owasp_tags_for_cwe
                owasp_tags = get_owasp_tags_for_cwe(cwe_id)
                for ot in owasp_tags:
                    res = cls.resolve(ot)
                    if res:
                        return res
            except Exception:
                pass

        return None

    @classmethod
    def get_all(cls, standard: Optional[str] = None, version: Optional[str] = None) -> List[Dict[str, Any]]:
        """Return list of distinct taxonomy items, optionally filtered by standard or version."""
        cache = cls._ensure_cache_loaded()
        seen = set()
        results = []
        if cache:
            for item in cache.values():
                item_id = item.get("id")
                if item_id in seen:
                    continue
                seen.add(item_id)

                if standard and item.get("standard", "").upper() != standard.upper():
                    continue
                if version and item.get("version", "").upper() != version.upper():
                    continue
                results.append(item)
        return results

    @classmethod
    def get_owasp_catalog(cls, version: str = "2025") -> Dict[str, Dict[str, Any]]:
        """Return all OWASP Top 10 categories with enriched guidance for the specified version."""
        from services.standards_data import get_owasp_catalog
        return get_owasp_catalog(version)

    @classmethod
    def get_guide(cls, standard: str = "OWASP", version: str = "2025", code: str = "A01") -> Optional[Dict[str, Any]]:
        """Return rich offline guidance data for a specific security standard category."""
        clean_std = (standard or "").strip().upper()
        if clean_std == "OWASP":
            from services.standards_data import get_owasp_category
            guide = get_owasp_category(version, code)
            if guide:
                return guide

        # Fallback to general resolve
        return cls.resolve(f"{standard}-{code}:{version}" if version else f"{standard}-{code}")

    @classmethod
    def verify_claim(cls, cwe_val: Any, tag_or_code: str) -> Dict[str, Any]:
        """Verify whether an OWASP category claim is corroborated by curated CWE mapping.

        Returns a dictionary with:
          - status: 'verified' | 'unverified' | 'conflict'
          - label: short human-readable badge label, in the request's language
          - badge_cls: CSS badge class string
          - tooltip: descriptive explanatory text, in the request's language

        Only the finding page shows label and tooltip, so they are translated here;
        status stays raw.
        """
        from services.standards_data import get_owasp_tags_for_cwe, get_canonical_owasp_code
        if not cwe_val:
            return {
                "status": "unverified",
                "label": gettext("Scanner claim"),
                "badge_cls": "badge bg-secondary-subtle text-muted border border-secondary-subtle",
                "tooltip": gettext("The finding has no CWE, so the OWASP category cannot be checked against the official mapping; it is the scanner's claim."),
            }

        curated_tags = get_owasp_tags_for_cwe(cwe_val)
        if not curated_tags:
            return {
                "status": "unverified",
                "label": gettext("Scanner claim"),
                "badge_cls": "badge bg-secondary-subtle text-muted border border-secondary-subtle",
                "tooltip": gettext("CWE-%(cwe)s is not in the official OWASP Top 10 mapping; the category is the scanner's own classification.", cwe=cwe_val),
            }

        # Extract code and year from the claimed tag/code
        m = re.search(r"OWASP-([A-Z0-9]+)(?::(\d{4}))?", str(tag_or_code or "").strip().upper())
        claimed_code = m.group(1) if m else str(tag_or_code or "").strip().upper()
        claimed_version = m.group(2) if (m and m.group(2)) else "2025"
        claimed_canonical = get_canonical_owasp_code(claimed_version, claimed_code)

        curated_canonicals = set()
        for ct in curated_tags:
            cm = re.search(r"OWASP-([A-Z0-9]+):(\d{4})", ct)
            if cm:
                curated_canonicals.add(get_canonical_owasp_code(cm.group(2), cm.group(1)))

        if claimed_canonical in curated_canonicals:
            return {
                "status": "verified",
                "label": gettext("Verified"),
                "badge_cls": "badge bg-success-subtle text-success border border-success-subtle",
                "tooltip": gettext("Confirmed by the official OWASP mapping for CWE-%(cwe)s.", cwe=cwe_val),
            }
        else:
            return {
                "status": "conflict",
                "label": gettext("Category conflict"),
                "badge_cls": "badge bg-warning-subtle text-warning-emphasis border border-warning-subtle",
                "tooltip": gettext("The scanner claims %(code)s; the official mapping for CWE-%(cwe)s points to a different category.", code=claimed_code, cwe=cwe_val),
            }

