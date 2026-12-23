"""INT-02 test helpers: a feed key made in the test, a minisign-compatible signer and a feed package builder.

No private key is stored anywhere: every `FeedSigner` generates its own. The signer writes the format
docs/intel-feed-format.md describes -- minisign's `ED`: Ed25519 over the BLAKE2b-512 of the file, then the global
signature over signature || trusted comment -- which is what the producer's signing step (INT-02 part 5) writes.
`FeedBuilder` lays a package out as the producer will: content-addressed blobs, `manifest.json`, `attribution.json`,
and a bundle zip of the three.

INT-03 part 1: `LicenceBuilder` makes a licence the way INT-05's issuer will (docs/intel-licence-format.md):
`licence.json`, its signature from a `FeedSigner` (a licence key has the same shape), and the licence file around the
two (`licence_file`: what the licence tool's `wrap` command of the feed producer writes).
"""
import base64
import gzip
import hashlib
import io
import json
import os
import zipfile
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from services.intel_feed_keys import FeedKey, key_id_hex


def rfc3339(value):
    return value.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


class FeedSigner:
    """A throwaway feed key and a signer that writes minisign's signature file."""

    def __init__(self, *, valid_from=date(2020, 1, 1), valid_to=None, note='test key', key_id_bytes=None):
        self._private = Ed25519PrivateKey.generate()
        self.key_id_bytes = key_id_bytes or os.urandom(8)
        self._public = self._private.public_key().public_bytes(serialization.Encoding.Raw,
                                                               serialization.PublicFormat.Raw)
        self.key = FeedKey(key_id=key_id_hex(self.key_id_bytes), public_key=base64.b64encode(self._public).decode(),
                           valid_from=valid_from, valid_to=valid_to, note=note)

    @property
    def key_id(self):
        return self.key.key_id

    def sign(self, data, trusted_comment, *, algorithm='ED', untrusted_comment='signature from minisign secret key'):
        message = hashlib.blake2b(data, digest_size=64).digest() if algorithm == 'ED' else data
        signature = self._private.sign(message)
        global_signature = self._private.sign(signature + trusted_comment.encode('utf-8'))
        return (f'untrusted comment: {untrusted_comment}\n'
                + base64.b64encode(algorithm.encode('ascii') + self.key_id_bytes + signature).decode() + '\n'
                + f'trusted comment: {trusted_comment}\n'
                + base64.b64encode(global_signature).decode() + '\n').encode('utf-8')

    def public_key_file(self):
        """The `.pub` file `minisign -G` writes: the key id in the comment (no leading zeros), then the key."""
        return (f'untrusted comment: minisign public key {int.from_bytes(self.key_id_bytes, "little"):X}\n'
                + base64.b64encode(b'Ed' + self.key_id_bytes + self._public).decode() + '\n')


# ---------------------------------------------------------------------------
# Source files, shaped like the real ones
# ---------------------------------------------------------------------------

def kev_catalog(cves, *, version='2026.09.29'):
    """CISA's KEV JSON with these CVEs."""
    return json.dumps({
        'title': 'CISA Catalog of Known Exploited Vulnerabilities', 'catalogVersion': version,
        'dateReleased': '2026-09-29T13:51:33.000Z', 'count': len(cves),
        'vulnerabilities': [{
            'cveID': cve, 'vendorProject': 'Acme', 'product': 'Widget', 'vulnerabilityName': f'{cve} in Widget',
            'dateAdded': '2026-09-01', 'shortDescription': 'A test entry.', 'requiredAction': 'Apply the update.',
            'dueDate': '2026-09-22', 'knownRansomwareCampaignUse': 'Unknown', 'notes': '', 'cwes': []}
            for cve in cves],
    }).encode()


def osv_record(advisory_id, cve, ecosystem, package, fixed, *, modified='2026-09-29T00:00:00Z'):
    return {'id': advisory_id, 'modified': modified, 'aliases': [cve] if cve else [],
            'summary': f'{package} is vulnerable',
            'affected': [{'package': {'name': package, 'ecosystem': ecosystem},
                          'ranges': [{'type': 'ECOSYSTEM', 'events': [{'introduced': '0'}, {'fixed': fixed}]}]}]}


#: A fixed member time, so the same records always make the same zip (and digest), as the producer's output does.
_ZIP_TIME = (2026, 9, 30, 0, 0, 0)


def osv_zip(records, *, prefix=''):
    """An OSV dump: one `<id>.json` member per record (GHSA keeps its repository paths as the prefix)."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, 'w', zipfile.ZIP_DEFLATED) as archive:
        for record in records:
            archive.writestr(zipfile.ZipInfo(f'{prefix}{record["id"]}.json', _ZIP_TIME), json.dumps(record),
                             compress_type=zipfile.ZIP_DEFLATED)
    return buffer.getvalue()


def epss_csv(scores, *, score_date='2026-09-29', gz=True):
    text = (f'#model_version:v2025.03.14,score_date:{score_date}T00:00:00+0000\ncve,epss,percentile\n'
            + ''.join(f'{cve},{score},0.5\n' for cve, score in scores))
    return gzip.compress(text.encode(), mtime=0) if gz else text.encode()   # mtime=0: same input, same digest


# ---------------------------------------------------------------------------
# A package
# ---------------------------------------------------------------------------

#: The sections that need an attribution entry (docs/intel-feed-format.md, section 8): all but osv-scanner, and
#: osv per ecosystem.
_ATTRIBUTED = ('kev', 'ghsa', 'content-index', 'epss', 'nvd-cve', 'release-digest', 'trivy-db', 'runner-image',
               'nvd-datafeed', 'retirejs', 'dc-suppressions', 'advisory-enrichment')


def package_versions_file(lines, *, as_of='2026-10-09T03:00:00Z'):
    """The bytes of one `package-versions/<ecosystem>.jsonl.gz` file: `lines` is [(package, [versions])] (or
    [(package, versions, as_of)]), written the way the producer does (this helper does not import it)."""
    text = ''.join(json.dumps({'package': line[0], 'versions': line[1], 'as_of': line[2] if len(line) > 2 else as_of})
                   + '\n' for line in lines)
    return gzip.compress(text.encode(), mtime=0)


class FeedBuilder:
    """One feed package: blobs by digest, the manifest, the attribution file, the signature and the bundle zip."""

    def __init__(self, *, sequence=1, kind='snapshot', base_sequence=None, created_at=None,
                 lifetime=timedelta(days=60)):
        self.sequence, self.kind, self.base_sequence = sequence, kind, base_sequence
        self.created_at = created_at or (datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=5))
        self.not_after = self.created_at + lifetime
        self.blobs = {}
        self.files = []
        self.sections = {}
        self.attribution_sources = None      # None: one entry for every section that needs one
        self.overrides = {}                  # manifest fields to set (or, with value `None`, to drop)

    # -- files and sections ---------------------------------------------------

    def add_file(self, path, data, media_type='application/octet-stream'):
        digest = hashlib.sha256(data).hexdigest()
        self.blobs[digest] = data
        self.files = [entry for entry in self.files if entry['path'] != path]
        self.files.append({'path': path, 'sha256': digest, 'size': len(data), 'media_type': media_type})
        return path

    def _data_kind(self, kind):
        return kind or ('full' if self.kind == 'snapshot' else 'delta')

    def kev(self, data, *, source_version='2026.09.29'):
        path = self.add_file('kev/known_exploited_vulnerabilities.json', data, 'application/json')
        self.sections['kev'] = {'kind': 'full', 'files': [path], 'source_version': source_version,
                                'as_of': '2026-09-29T13:51:33Z'}
        return self

    def osv(self, ecosystem, data, *, kind=None, records=None):
        kind = self._data_kind(kind)
        name = 'all.zip' if kind == 'full' else f'modified-since-{self.base_sequence}.zip'
        path = self.add_file(f'osv/{ecosystem}/{name}', data, 'application/zip')
        section = self.sections.setdefault('osv', {'kind': kind, 'ecosystems': {}})
        section['ecosystems'][ecosystem] = {'files': [path], 'as_of': rfc3339(self.created_at),
                                            'source_version': f'etag-{ecosystem}', 'records': records}
        return self

    def ghsa(self, data, *, kind=None, source_version='a1b2c3d4'):
        kind = self._data_kind(kind)
        name = 'github-reviewed.zip' if kind == 'full' else f'github-reviewed-since-{self.base_sequence}.zip'
        path = self.add_file(f'ghsa/{name}', data, 'application/zip')
        self.sections['ghsa'] = {'kind': kind, 'files': [path], 'source_version': source_version,
                                 'as_of': rfc3339(self.created_at)}
        return self

    def content_index(self, data, *, kind=None):
        path = self.add_file('content-index/content-index.zip', data, 'application/zip')
        self.sections['content-index'] = {'kind': self._data_kind(kind), 'files': [path],
                                          'snapshot': f'feed-{self.sequence}', 'as_of': rfc3339(self.created_at)}
        return self

    def package_versions(self, files, *, as_of='2026-10-09T03:00:00Z'):
        """The `package-versions` section: `files` is {ecosystem: bytes} (see `package_versions_file`)."""
        paths = [self.add_file(f'package-versions/{ecosystem}.jsonl.gz', data, 'application/gzip')
                 for ecosystem, data in files.items()]
        self.sections['package-versions'] = {'kind': 'full', 'files': paths, 'source_version': as_of[:10],
                                             'as_of': as_of}
        return self

    def epss(self, data, *, source_version='v2025.03.14/2026-09-29'):
        path = self.add_file('epss/epss_scores.csv.gz', data, 'application/gzip')
        self.sections['epss'] = {'kind': 'full', 'files': [path], 'source_version': source_version,
                                 'as_of': '2026-09-29T00:00:00Z'}
        return self

    def nvd_cve(self, data, *, kind=None, as_of=None, records=None):
        """The `nvd-cve` section (CPE-02 part 13): `data` is the gzipped JSON lines."""
        kind = self._data_kind(kind)
        name = 'nvd-cve.jsonl.gz' if kind == 'full' else f'nvd-cve-since-{self.base_sequence}.jsonl.gz'
        path = self.add_file(f'nvd-cve/{name}', data, 'application/gzip')
        self.sections['nvd-cve'] = {'kind': kind, 'files': [path], 'source_version': f'sha256:{self.sequence:012d}',
                                   'as_of': as_of or rfc3339(self.created_at), 'records': records}
        return self

    def release_digest(self, data, *, kind=None, as_of=None, records=None):
        """The `release-digest` section (CPE-02 part 13): `data` is the gzipped JSON lines."""
        kind = self._data_kind(kind)
        name = 'release-digest.jsonl.gz' if kind == 'full' else f'release-digest-since-{self.base_sequence}.jsonl.gz'
        path = self.add_file(f'release-digest/{name}', data, 'application/gzip')
        self.sections['release-digest'] = {'kind': kind, 'files': [path], 'source_version': f'sha256:{self.sequence:012d}',
                                           'as_of': as_of or rfc3339(self.created_at), 'records': records}
        return self

    def advisory_enrichment(self, data, *, kind=None, records=None):
        """FEED-ENRICH-01 part 3: the `advisory-enrichment` section; `data` is the (gzipped) JSON lines."""
        kind = self._data_kind(kind)
        name = ('advisory-enrichment.jsonl.gz' if kind == 'full'
                else f'advisory-enrichment-since-{self.base_sequence}.jsonl.gz')
        path = self.add_file(f'advisory-enrichment/{name}', data, 'application/gzip')
        self.sections['advisory-enrichment'] = {'kind': kind, 'files': [path], 'source_version': 'sha256:abc',
                                                'as_of': rfc3339(self.created_at), 'records': records}
        return self

    def osv_scanner(self, layout=None, *, as_of=None):
        """The `osv-scanner` section; `as_of` (part 7) is the newest date of the dumps the layout points at."""
        if layout is None:
            layout = {f'osv/osv-scalibr/{ecosystem}/all.zip': entry['files'][0]
                      for ecosystem, entry in self.sections.get('osv', {}).get('ecosystems', {}).items()}
        self.sections['osv-scanner'] = {'kind': 'ref', 'layout': layout}
        if as_of is not None:
            self.sections['osv-scanner']['as_of'] = as_of
        return self

    def trivy_db(self, digest='sha256:' + '1' * 64):
        self.sections['trivy-db'] = {
            'kind': 'oci', 'repository': 'feed.example/aquasecurity/trivy-db', 'tag': '2', 'digest': digest,
            'created': '2026-09-30T07:18:12Z',
            'java': {'repository': 'feed.example/aquasecurity/trivy-java-db', 'tag': '1',
                     'digest': 'sha256:' + '2' * 64, 'created': '2026-09-30T01:00:38Z'}}
        return self

    def runner_image(self, digest='sha256:' + '3' * 64, *, repository='secops-center/scan-runner', tag='1.4.0',
                     created='2026-10-08T06:30:00Z', **extra):
        """INT-09 part 7: the scan runner image the package offers (no blob)."""
        self.sections['runner-image'] = {'kind': 'oci', 'repository': repository, 'tag': tag, 'digest': digest,
                                         'created': created, **extra}
        return self

    def nvd_datafeed(self, files, *, kind=None, as_of='2026-10-09T22:00:06Z', years=None, **extra):
        """INT-09 part 9: the `nvd-datafeed` section. `files` is {file name: bytes} (`nvdcve-2.0-2002.json.gz`,
        `nvdcve-2.0-2002.meta`, `nvdcve-2.0-modified.json.gz`, `cache.properties`...), stored under `nvd-datafeed/`.
        `years` defaults to the years `files` carries a .json.gz for."""
        kind = self._data_kind(kind)
        paths = [self.add_file(f'nvd-datafeed/{name}', data,
                               'application/gzip' if name.endswith('.gz') else 'text/plain')
                 for name, data in files.items()]
        if years is None:
            years = {name.split('-')[2].split('.')[0]: '2026-08-28T07:04:38Z' for name in files
                     if name.endswith('.json.gz') and 'modified' not in name}
        self.sections['nvd-datafeed'] = {'kind': kind, 'files': sorted(paths), 'source_version': 'sha256:0123456789ab',
                                        'as_of': as_of, 'years': dict(years), **extra}
        return self

    def retirejs(self, data, *, as_of='2026-10-10T03:00:00Z'):
        path = self.add_file('retirejs/jsrepository.json', data, 'application/json')
        self.sections['retirejs'] = {'kind': 'full', 'files': [path], 'source_version': 'sha256:abc', 'as_of': as_of}
        return self

    def dc_suppressions(self, data, *, as_of='2026-10-10T03:00:00Z'):
        path = self.add_file('dc-suppressions/publishedSuppressions.xml', data, 'application/xml')
        self.sections['dc-suppressions'] = {'kind': 'full', 'files': [path], 'source_version': 'sha256:def',
                                            'as_of': as_of}
        return self

    def section(self, name, value):
        self.sections[name] = value
        return self

    # -- the manifest and its signature --------------------------------------

    def required_attribution(self):
        required = []
        for name, entry in self.sections.items():
            if name == 'osv':
                required.extend(f'osv/{ecosystem}' for ecosystem in sorted(entry.get('ecosystems', {})))
            elif name == 'package-versions':
                required.extend(f'package-versions/{Path(path).name.split(".", 1)[0]}' for path in entry['files'])
            elif name in _ATTRIBUTED:
                required.append(name)
        return required

    def attribution(self):
        sources = self.attribution_sources
        if sources is None:
            sources = [{'section': name, 'name': f'{name} source', 'publisher': 'Test publisher',
                        'license': 'CC0 1.0 Universal', 'url': 'https://example.invalid/', 'modified': False,
                        'modification_note': 'As published.'} for name in self.required_attribution()]
        return json.dumps({'generated_at': rfc3339(self.created_at), 'sources': sources}).encode()

    def manifest(self):
        self.add_file('attribution.json', self.attribution(), 'application/json')
        data = {'format_version': 1, 'feed': 'secops-intel', 'sequence': self.sequence, 'kind': self.kind,
                'created_at': rfc3339(self.created_at), 'not_after': rfc3339(self.not_after),
                'producer': {'name': 'secops-intel-feed-test', 'version': 'test'},
                'sections': self.sections, 'files': list(self.files), 'attribution': 'attribution.json'}
        if self.kind == 'delta':
            data['base_sequence'] = self.base_sequence
        for key, value in self.overrides.items():
            if value is None:
                data.pop(key, None)
            else:
                data[key] = value
        return data

    @staticmethod
    def encode(data):
        return json.dumps(data, indent=1, sort_keys=True).encode()

    @staticmethod
    def trusted_comment(data):
        return f"feed={data['feed']} sequence={data['sequence']} kind={data['kind']} created={data['created_at']}"

    def signed(self, signer, *, data=None, comment=None, algorithm='ED'):
        """(manifest bytes, signature bytes)."""
        data = data if data is not None else self.manifest()
        raw = self.encode(data)
        return raw, signer.sign(raw, comment if comment is not None else self.trusted_comment(data),
                                algorithm=algorithm)

    def bundle(self, signer, *, manifest=None, signature=None, include_signature=True, omit=(), replace=None):
        """The bundle zip (an open BytesIO). `omit` leaves blobs out by path; `replace` swaps a blob's bytes by
        path while the manifest keeps the old digest."""
        if manifest is None:
            manifest, default_signature = self.signed(signer)
            signature = default_signature if signature is None else signature
        paths = {entry['sha256']: entry['path'] for entry in self.files}
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, 'w', zipfile.ZIP_DEFLATED) as archive:
            archive.writestr('manifest.json', manifest)
            if include_signature:
                archive.writestr('manifest.json.minisig', signature)
            for digest, data in self.blobs.items():
                path = paths.get(digest)
                if path is None or path in omit:
                    continue
                archive.writestr(f'blobs/sha256/{digest}', (replace or {}).get(path, data))
        buffer.seek(0)
        return buffer


# ---------------------------------------------------------------------------
# A licence (INT-03 part 1, docs/intel-licence-format.md)
# ---------------------------------------------------------------------------

def licence_file(raw, signature, *, overrides=None):
    """The licence file for licence.json's bytes and its signature file: the JSON envelope `licence.py wrap` writes.
    `overrides` sets envelope fields (or, with value `None`, drops them)."""
    envelope = {'format': 'secops-licence-file', 'format_version': 1,
                'licence': base64.b64encode(raw).decode('ascii'),
                'signature': signature.decode('utf-8') if isinstance(signature, bytes) else signature}
    for key, value in (overrides or {}).items():
        if value is None:
            envelope.pop(key, None)
        else:
            envelope[key] = value
    return (json.dumps(envelope, indent=1, sort_keys=True) + '\n').encode('ascii')


class LicenceBuilder:
    """One licence: `licence.json`, its minisign signature and the licence file, as INT-05's issuer makes them.

    By default it was issued an hour ago, counts from midnight of that day and runs a year, and grants both rights.
    `overrides` sets fields of `licence.json` (or, with value `None`, drops them).
    """

    def __init__(self, *, licence_id='LIC-2026-0007', customer_id='acme', customer_name='ACME A.Ş.', issued_at=None,
                 not_before=None, not_after=None, rights=('intel_feed', 'ai_review'), kind=None, limits=None):
        self.licence_id, self.customer_id, self.customer_name = licence_id, customer_id, customer_name
        #: PROD-05: `kind` and `limits` of licence.json; None leaves the field out, as every licence before them.
        self.kind, self.limits = kind, limits
        self.issued_at = issued_at or (datetime.now(timezone.utc).replace(microsecond=0) - timedelta(hours=1))
        self.not_before = not_before or self.issued_at.replace(hour=0, minute=0, second=0)
        self.not_after = not_after or self.not_before + timedelta(days=365)
        self.rights = list(rights)
        self.overrides = {}

    def licence(self):
        data = {'format': 'secops-licence', 'format_version': 1, 'licence_id': self.licence_id,
                'customer_id': self.customer_id, 'customer_name': self.customer_name,
                'issued_at': rfc3339(self.issued_at), 'not_before': rfc3339(self.not_before),
                'not_after': rfc3339(self.not_after), 'rights': list(self.rights)}
        if self.kind is not None:
            data['kind'] = self.kind
        if self.limits is not None:
            data['limits'] = self.limits
        for key, value in self.overrides.items():
            if value is None:
                data.pop(key, None)
            else:
                data[key] = value
        return data

    @staticmethod
    def encode(data):
        """licence.json's bytes: UTF-8, not ASCII-escaped, so a customer name keeps its letters."""
        return json.dumps(data, indent=1, sort_keys=True, ensure_ascii=False).encode('utf-8')

    @staticmethod
    def trusted_comment(data):
        return f"licence={data.get('licence_id')} customer={data.get('customer_id')} not_after={data.get('not_after')}"

    def signed(self, signer, *, data=None, comment=None, algorithm='ED'):
        """(licence.json bytes, signature bytes)."""
        data = data if data is not None else self.licence()
        raw = self.encode(data)
        return raw, signer.sign(raw, comment if comment is not None else self.trusted_comment(data),
                                algorithm=algorithm)

    def file(self, signer, *, envelope=None, **kwargs):
        """The licence file (bytes). `envelope` overrides fields of the envelope; the rest goes to `signed`."""
        return licence_file(*self.signed(signer, **kwargs), overrides=envelope)
