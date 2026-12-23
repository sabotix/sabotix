"""CPE-02 part 14 (K3 = a): administrator-approved package-to-CPE-product mappings.

Plan: internal plan CPE-02, §2 (6) and Parça 14. A mapping says "package P is the CPE
product V:X" and carries the URL where an administrator saw that claim. The CPE check (`cpe_check_service`) reads the
active rows:

- a mapping whose product NVD names among the CVE's application products is a package-level claim for the match, and
  its package is a candidate for the positive control of other findings of the same product;
- a mapping whose product NVD does not name is the B1 refutation (`reviewed_mapping_disjoint`). It needs a
  corroborating signal and nothing supporting the match, and it never closes a finding on its own.

This module is the one writer of `n_cpe_package_mapping` (validation, uniqueness, the audit row staged into the same
transaction as the change) and the reader the check uses. Matching is by the package identity the finding resolves
to, never by comparing a package name with a CPE vendor or product.
"""
import logging
import re
from urllib.parse import urlsplit

from sqlalchemy.exc import IntegrityError

from models.native import NativeCpePackageMapping
from utils.audit import log_action
from utils.errors import LocalizedError, N_

logger = logging.getLogger(__name__)

ECOSYSTEMS = ('maven', 'pypi', 'npm')
#: A limit nobody tunes: the check reads the whole table once per run.
MAX_MAPPINGS = 1000
MAX_URL = 1000
MAX_NOTE = 500
MAX_PATTERN = 300
MAX_CPE_PART = 100
MAX_ACTOR = 100

#: Vendor spellings NVD uses interchangeably for one vendor, canonical on the right. Fixed and short: an alias makes a
#: mapping's product count as named by NVD, which can only withdraw a refutation, never create one.
VENDOR_ALIASES = {
    'elasticsearch': 'elastic',
    'apache_software_foundation': 'apache',
    'the_apache_software_foundation': 'apache',
}

_NAME = re.compile(r'^[a-z0-9][a-z0-9_.\-]*$')
_NPM = re.compile(r'^(?:@[a-z0-9][a-z0-9_.\-]*/)?[a-z0-9][a-z0-9_.\-]*$')
_CPE_PART = re.compile(r'^[a-z0-9][a-z0-9_.\-]*$')
_CONTROL = re.compile(r'[\x00-\x08\x0b-\x1f\x7f]')


class MappingError(LocalizedError, ValueError):
    """A mapping the form cannot accept, in words for the administrator (`user_message()`)."""


def canonical_product(vendor, product):
    """`vendor:product` of an NVD CPE or a mapping, lower case, the vendor through VENDOR_ALIASES."""
    vendor = (vendor or '').strip().lower()
    return f"{VENDOR_ALIASES.get(vendor, vendor)}:{(product or '').strip().lower()}"


# -- validation -------------------------------------------------------------------------------------------------------

def clean_ecosystem(value):
    ecosystem = (value or '').strip().lower()
    if ecosystem not in ECOSYSTEMS:
        raise MappingError(N_('Choose an ecosystem: Maven, PyPI or npm.'))
    return ecosystem


def clean_pattern(ecosystem, value):
    """The stored form of a package pattern: Maven `groupId:artifactId` or `groupId:*` (the group's every artifact),
    lower case; a PyPI or npm package name, exactly (PyPI in its normalised spelling). Nothing else is a pattern: no
    other wildcard, no prefix, no regular expression."""
    raw = (value or '').strip().lower()
    if not raw or len(raw) > MAX_PATTERN:
        raise MappingError(N_('The package pattern is required (at most %(max)s characters).'), max=MAX_PATTERN)
    if ecosystem == 'maven':
        group, sep, artifact = raw.partition(':')
        if not sep or not _NAME.match(group) or not (artifact == '*' or _NAME.match(artifact)):
            raise MappingError(N_('A Maven pattern is groupId:artifactId or groupId:* (for example '
                                  'org.apache.thrift:libfb303 or org.apache.thrift:*).'))
        return raw
    if ecosystem == 'pypi':
        name = raw.replace('_', '-').replace('.', '-')
        if not _NAME.match(name):
            raise MappingError(N_('A PyPI pattern is one exact package name.'))
        return name
    if not _NPM.match(raw):
        raise MappingError(N_('An npm pattern is one exact package name, with its scope when it has one.'))
    return raw


def clean_cpe_part(value, label):
    """A CPE vendor or product as NVD writes it: lower case letters, digits, `_`, `-` and `.`; no wildcard. `label` is
    `vendor` or `product`."""
    raw = (value or '').strip().lower()
    if not raw or len(raw) > MAX_CPE_PART or not _CPE_PART.match(raw):
        if label == 'vendor':
            raise MappingError(N_('The CPE vendor is required: lower case letters, digits, "_", "-" and "." only.'))
        raise MappingError(N_('The CPE product is required: lower case letters, digits, "_", "-" and "." only.'))
    return raw


def clean_evidence_url(value):
    """The evidence URL as given, when it is a plain http or https address: no spaces or control characters, a host,
    no credentials, a valid port. Required: a mapping nobody can check is not accepted."""
    url = (value or '').strip()
    if not url:
        raise MappingError(N_('An evidence URL is required: where did you see that this package is that product?'))
    if len(url) > MAX_URL:
        raise MappingError(N_('The evidence URL is longer than %(max)s characters.'), max=MAX_URL)
    if any(ord(ch) <= 32 or ord(ch) == 127 for ch in url):
        raise MappingError(N_('The evidence URL must not contain spaces or control characters.'))
    try:
        parts = urlsplit(url)
        host, _port = parts.hostname, parts.port      # reading the port raises for an invalid one
    except ValueError:
        raise MappingError(N_('The evidence URL is not a valid address.')) from None
    if parts.scheme.lower() not in ('http', 'https') or not host:
        raise MappingError(N_('The evidence URL must be an http or https address.'))
    if parts.username is not None or parts.password is not None:
        raise MappingError(N_('The evidence URL must not contain a user name or password.'))
    return url


def clean_note(value):
    note = _CONTROL.sub(' ', (value or '')).strip()
    if len(note) > MAX_NOTE:
        raise MappingError(N_('The note is longer than %(max)s characters.'), max=MAX_NOTE)
    return note or None


def _actor_label(actor):
    return ((getattr(actor, 'email', None) or getattr(actor, 'name', None) or 'unknown')[:MAX_ACTOR])


# -- reading ----------------------------------------------------------------------------------------------------------

def list_mappings(session):
    """Every mapping, for the settings page."""
    return (session.query(NativeCpePackageMapping)
            .order_by(NativeCpePackageMapping.ecosystem, NativeCpePackageMapping.package_pattern,
                      NativeCpePackageMapping.id).all())


def active_mappings(session):
    """The mappings the CPE check applies, as plain dicts (one read per run): id, ecosystem, pattern, vendor, product
    the evidence URL and the canonical `vendor:product`."""
    rows = (session.query(NativeCpePackageMapping).filter(NativeCpePackageMapping.active.is_(True))
            .order_by(NativeCpePackageMapping.id).all())
    return [{'id': row.id, 'ecosystem': row.ecosystem, 'pattern': row.package_pattern, 'vendor': row.cpe_vendor,
             'product': row.cpe_product, 'evidence_url': row.evidence_url,
             'canonical': canonical_product(row.cpe_vendor, row.cpe_product)}
            for row in rows]


def pattern_matches(mapping, ecosystem, package):
    """Whether a mapping (a dict of `active_mappings`) applies to the package a finding resolved to. An exact pattern
    is equal after the ecosystem's normalisation; `group:*` is every artifact of exactly that Maven group."""
    if mapping['ecosystem'] != ecosystem:
        return False
    name = (package or '').strip().lower()
    if ecosystem == 'pypi':
        name = name.replace('_', '-').replace('.', '-')
    pattern = mapping['pattern']
    if pattern.endswith(':*'):
        return ecosystem == 'maven' and ':' in name and name.split(':', 1)[0] == pattern[:-2]
    return name == pattern


def is_exact(mapping):
    """A mapping that names one package (a positive-control candidate must be a package a registry can be asked for)."""
    return not mapping['pattern'].endswith('*')


# -- writing (one transaction with its audit row) ---------------------------------------------------------------------

def _detail(row, what):
    return (f"{what}: {row.ecosystem} {row.package_pattern} is {row.cpe_vendor}:{row.cpe_product}; "
            f"evidence {row.evidence_url}; {'active' if row.active else 'disabled'}")[:1900]


def _audit(session, action, row, what, actor):
    log_action(action, target_type='cpe_package_mapping', target_id=row.id, detail=_detail(row, what),
               session=session, commit=False, actor=actor)


def _get(session, mapping_id):
    row = session.get(NativeCpePackageMapping, mapping_id) if isinstance(mapping_id, int) else None
    if row is None:
        raise MappingError(N_('That mapping no longer exists.'))
    return row


def create_mapping(session, *, ecosystem, package_pattern, cpe_vendor, cpe_product, evidence_url, note, actor):
    """Validate and store a new mapping, active, approved by `actor` (a dashboard user); audit `cpe_mapping_create`
    in the same transaction. Raises MappingError (nothing written) for an invalid or a duplicate mapping."""
    ecosystem = clean_ecosystem(ecosystem)
    fields = dict(ecosystem=ecosystem,
                  package_pattern=clean_pattern(ecosystem, package_pattern),
                  cpe_vendor=clean_cpe_part(cpe_vendor, 'vendor'),
                  cpe_product=clean_cpe_part(cpe_product, 'product'),
                  evidence_url=clean_evidence_url(evidence_url), note=clean_note(note))
    if session.query(NativeCpePackageMapping).count() >= MAX_MAPPINGS:
        raise MappingError(N_('There are already %(max)s mappings; remove one first.'), max=MAX_MAPPINGS)
    label = _actor_label(actor)
    now = _now()
    row = NativeCpePackageMapping(active=True, created_by=label, created_at=now, reviewed_by=label, reviewed_at=now,
                                  **fields)
    try:
        with session.begin_nested():
            session.add(row)
            session.flush()
    except IntegrityError:
        raise MappingError(N_('This package is already mapped to that product.')) from None
    _audit(session, 'cpe_mapping_create', row, 'added', actor)
    session.commit()
    return row


def update_mapping(session, mapping_id, *, evidence_url, note, actor):
    """Change a mapping's evidence URL and note (what package and product it names is not editable: remove it and
    add the right one). Re-approves it as `actor`; audit `cpe_mapping_update`."""
    row = _get(session, mapping_id)
    row.evidence_url = clean_evidence_url(evidence_url)
    row.note = clean_note(note)
    row.reviewed_by = _actor_label(actor)
    row.reviewed_at = _now()
    _audit(session, 'cpe_mapping_update', row, 'changed', actor)
    session.commit()
    return row


def set_active(session, mapping_id, active, *, actor):
    """Switch a mapping on or off without losing it; re-approves it as `actor`; audit `cpe_mapping_enable` or
    `cpe_mapping_disable`. A disabled mapping is not read by the check."""
    row = _get(session, mapping_id)
    row.active = bool(active)
    row.reviewed_by = _actor_label(actor)
    row.reviewed_at = _now()
    _audit(session, 'cpe_mapping_enable' if active else 'cpe_mapping_disable', row,
           'enabled' if active else 'disabled', actor)
    session.commit()
    return row


def delete_mapping(session, mapping_id, *, actor):
    """Remove a mapping; audit `cpe_mapping_delete` (its content stays in the audit detail)."""
    row = _get(session, mapping_id)
    _audit(session, 'cpe_mapping_delete', row, 'removed', actor)
    session.delete(row)
    session.commit()


def _now():
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).replace(tzinfo=None)
