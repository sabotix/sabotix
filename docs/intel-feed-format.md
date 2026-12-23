# Intel feed format, version 1

This is the contract between the feed's producer (INT-02 part 5; not part of this repository), its distribution (the
Worker, INT-05, and the OCI front, INT-08) and the application (`services/intel_feed_service.py`: the upload path of
INT-02 and the download client of INT-03). INT-07's data sources page reads the attribution it carries. Plan and
decisions: the INT-02 plan. Section numbers follow the plan; sections 10 and 11 (upload
route, card, rollback form) are the application's pages and live in the plan. Section 13, the download over HTTP, is
the contract between INT-05's Worker and INT-03's client.

One signed package carries KEV, OSV advisories, the GitHub Advisory Database, the package content index (ADV-15),
EPSS, NVD's CVE records and the Maven release digests the CPE check compares (section 14), and the data
Dependency-Check reads on the scanner database volume (section 15). An installation verifies it, hands each section to the ingest function a manual upload already uses, and shows
how fresh it is. A package whose signature does not verify, whose lifetime has passed, or that would go backwards
changes no table.

## 1. Package layout

```
manifest.json            the only signed file: every section, and the SHA-256 and size of every file
manifest.json.minisig    its minisign signature (section 5)
blobs/sha256/<hex>       each file the manifest lists, named by its SHA-256 (lower-case hex); never changes
```

- **Over HTTP** (INT-03, INT-05), relative to the feed's base address: `latest/manifest.json`,
  `latest/manifest.json.minisig`, `snapshots/<sequence>/manifest.json` (and its `.minisig`), and
  `blobs/sha256/<hex>` (`Cache-Control: immutable`). A client fetches only the blobs of the sections it applies: an
  installation that does not sync npm never downloads npm's 217 MB. Section 13 has the requests and answers.
- **As an upload (a bundle):** a zip holding the same three paths at its root. Because the blobs are content-addressed,
  a bundle is a copy of the HTTP layout: the manifest, its signature and the blobs it lists, zipped. A bundle may
  carry a subset of the ecosystems (the producer's `--ecosystems`); a blob the bundle lacks fails its own section only.
- A file's **logical path** (`files[].path`, e.g. `osv/npm/all.zip`) says what it is; `blobs/sha256/<hex>` is where it
  is. Several sections may point at one blob (`osv-scanner`, section 3). A logical path is relative and `/`-separated;
  each segment starts with a letter, a digit or `_` and holds only letters, digits, `.`, `_` and `-`; at most 300
  characters. So no `..`, no leading `/`.

## 2. `manifest.json`

A UTF-8 JSON object of at most 1 MiB. A key appears once; `NaN` and `Infinity` are not JSON.

| Field | Type | Rule |
|---|---|---|
| `format_version` | integer | `1`. Any other value refuses the package (`format_version`). Additive changes (a new field, a new section) keep the version: an unknown field is ignored, an unknown section is skipped with a warning. |
| `feed` | string | `secops-intel`; anything else is refused (`wrong_feed`). |
| `sequence` | integer ≥ 1 | Strictly increasing across the feed. A package not above the applied one is refused (`not_newer`) unless an admin forces it (a rollback, section 9). |
| `kind` | `snapshot` or `delta` | A delta is cumulative since its base snapshot (section 4). |
| `base_sequence` | integer | Deltas only, `1 ≤ base_sequence < sequence`. A snapshot has none. |
| `created_at` | RFC 3339 UTC | `YYYY-MM-DDTHH:MM:SS[.ffffff]` then `Z` or `+00:00`. At most 24 hours ahead of the verifying server's clock (`from_future`). |
| `not_after` | RFC 3339 UTC | The producer writes `created_at + 60 days`. It is later than `created_at` and at most 60 days after it; once it has passed the package is refused (`expired`). |
| `producer` | object | `{name, version}`, informational; `version` is the producer's git sha. |
| `sections` | object | Section name → object (section 3). |
| `files` | array | `{path, sha256, size, media_type}`: a logical path (unique), the SHA-256 as 64 lower-case hex digits, the size in bytes, and the media type (optional). A reader reads at most `size` + 1 bytes of a blob and then compares the digest. |
| `attribution` | string | The logical path of `attribution.json`; it must be in `files` (`attribution`, section 8). |

Any other problem with a field refuses the package as `bad_manifest`, naming the field.

Example, a delta:

```json
{"format_version": 1, "feed": "secops-intel", "sequence": 1042, "kind": "delta", "base_sequence": 1030,
 "created_at": "2026-09-30T08:00:00Z", "not_after": "2026-11-29T08:00:00Z",
 "producer": {"name": "secops-intel-feed", "version": "3f2a9c1"},
 "sections": {
   "kev": {"kind": "full", "files": ["kev/known_exploited_vulnerabilities.json"],
           "source_version": "2026.09.29", "as_of": "2026-09-29T13:51:33Z", "records": 1729},
   "osv": {"kind": "delta", "ecosystems": {
       "Maven": {"files": ["osv/Maven/modified-since-1030.zip"], "as_of": "2026-09-29T21:48:17Z", "records": 412},
       "npm":   {"files": ["osv/npm/modified-since-1030.zip"],   "as_of": "2026-09-30T10:02:55Z", "records": 1880}}},
   "ghsa": {"kind": "delta", "files": ["ghsa/github-reviewed-since-1030.zip"],
            "source_version": "a1b2c3d4", "as_of": "2026-09-30T06:00:00Z", "records": 640},
   "content-index": {"kind": "delta", "files": ["content-index/content-index.zip"], "snapshot": "feed-1042"},
   "epss": {"kind": "full", "files": ["epss/epss_scores-2026-09-29.csv.gz"],
            "source_version": "v2025.03.14/2026-09-29", "as_of": "2026-09-29T00:00:00Z"},
   "osv-scanner": {"kind": "ref", "as_of": "2026-09-29T21:48:17Z",
                   "layout": {"osv/osv-scalibr/Maven/all.zip": "osv/Maven/all.zip"}}
 },
 "files": [{"path": "kev/known_exploited_vulnerabilities.json", "sha256": "…", "size": 1758918,
            "media_type": "application/json"}, "…"],
 "attribution": "attribution.json"}
```

A delta's `files` may name the blobs of its base snapshot too (here `osv/Maven/all.zip`, which `osv-scanner` points
at): the blob is content-addressed, so a client either has it already or fetches it from `blobs/`.

## 3. Sections

Every section is an object with a `kind`. Data sections name their files in `files` (logical paths, every one in the
manifest's `files`) and may carry `source_version`, `as_of` (RFC 3339) and `records` (a count), which the application
records and shows but does not trust for anything. `osv` has `ecosystems` instead of `files`: the OSV ecosystem name
(`npm`, `PyPI`, `Maven`, `NuGet`, `Go`, `crates.io`, `RubyGems`, `Packagist`) → `{files, as_of, source_version, records}`.

| Section | Blob(s) and format | `kind` in a snapshot | `kind` in a delta (cumulative since the base) | What the application does | Source version |
|---|---|---|---|---|---|
| `kev` | CISA's KEV JSON, as published | `full` | `full` (never a delta) | `ingest_kev_file(mode='feed')` | `catalogVersion` |
| `osv` | per ecosystem: OSV's `all.zip` as published (`<ID>.json` members); a delta holds the records with `modified` after the base's `as_of`, same member format | `full` | `delta` or `full` | `ingest_advisory_file(mode='feed')` for each ecosystem the installation syncs (`VULN_INTEL_ADVISORY_ECOSYSTEMS`); the others are skipped (`not_selected`) | dump `Last-Modified`/etag, `as_of` |
| `ghsa` | a zip of `advisories/github-reviewed/**/*.json` from `github/advisory-database`, repository paths kept; all GHSA ecosystems | `full` | `delta` (files added or changed since the base commit) or `full` | `ingest_advisory_file(mode='feed')` | commit sha, `as_of` |
| `content-index` | ADV-15's package **unchanged** (`content-index/manifest.json`, `versions/`, `paths/`); the producer writes its inner `snapshot` as `feed-<sequence>` | `full` | `delta` (by ADV-15's rule) or `full` | `ingest_content_index(mode='feed')`; rows are `source='feed:feed-<sequence>'` | `as_of` |
| `package-versions` | INT-09 part 3: per registry, `package-versions/<npm\|pypi\|maven\|nuget>.jsonl.gz`, gzipped JSON lines `{"package", "versions": [...], "as_of"}` (the content index's own version line), the released versions of every package of those ecosystems that an `osv` or `ghsa` record of the package names | `full` | `full` (never a delta: the list is whole for every package, and the package set is the advisory source's, not the delta's records) | `ingest_package_versions(mode='feed')`; a package's list replaces the stored one, a package the file lacks keeps its row; rows are `source='feed:<sequence>'`, which the No-Fix check reads in feed mode (it contacts no registry) | `as_of` (the time of the newest read) |
| `advisory-enrichment` | FEED-ENRICH-01 part 3: `advisory-enrichment/advisory-enrichment.jsonl.gz` (a delta: `advisory-enrichment/advisory-enrichment-since-<base sequence>.jsonl.gz`): one JSON line per fact about an advisory, a CVE or a package (section 16) | `full` | `delta` (the rows of the CVEs its `nvd-cve` section carries, and every reviewed model row) | `advisory_enrichment_service.apply_rows`: upserted per fact as `feed:<sequence>`; a `full` part then drops the feed rows the apply did not write; an import's rows are never dropped by the feed | `as_of` = the package's `created_at` |
| `epss` | FIRST's scores file (`epss_scores-<date>.csv.gz`, about 2.7 MB) as published | `full` | `full` (every package carries the whole file) | `ingest_epss_file(mode='feed')`, after a check that it is an EPSS file | `model_version` / `score_date` |
| `nvd-cve` | `nvd-cve/nvd-cve.jsonl.gz` (a delta: `nvd-cve/nvd-cve-since-<base sequence>.jsonl.gz`): one JSON line per CVE, `{"cve": <NVD's cve object, reduced>, "cna_packages": [...]}` (section 14) | `full` | `delta` (the CVEs whose NVD `lastModified`, or the CNA record's `dateUpdated`, is after the base's `as_of`), always present, empty when nothing changed | `nvd_cve_service.ingest_feed_file`: replaces per CVE under `source='feed:<sequence>'`, for the CVEs the CPE check looks at (`feed_scope`); marks the rows it wrote current; then the CPE check sweep runs | `as_of` = newest modification time |
| `release-digest` | `release-digest/release-digest.jsonl.gz` (a delta: `release-digest/release-digest-since-<base sequence>.jsonl.gz`): one JSON line per Maven release, and per package its version list (section 14) | `full` | `delta` (lines whose content changed after the base's `as_of`), always present | `cpe_artifact_service.ingest_feed_file`, through `ReleaseStore._write`, under `source='feed:<sequence>'`; a release held as `ok` is kept; then the CPE check sweep runs when a row was written | `as_of` = newest change |
| `osv-scanner` | no blob: `layout` maps a path on the scanner database volume to an `osv` logical path; `as_of` (optional) is the date of a volume filled from this package: the newest date of the dumps the layout points at, and for a delta also of its own `osv` entries (the volume with the delta merged in, section 12); a delta also has `base_as_of`, the date of its base snapshot's dumps alone | `ref` | `ref` (to the snapshot's `all.zip` files) | recorded with its `as_of`, not ingested (section 12); readiness compares `as_of` with the database the last OSV-Scanner scan used; the application also records `dumps` (`{<Ecosystem>: <time>}`, each dump's own date, INT-02-F6) and compares the scan runner's date, the volume's OLDEST dump, with the oldest of them | as `osv` |
| `trivy-db` | no blob: `{repository, tag, digest, created, java: {repository, tag, digest, created}}`, `digest` = `sha256:<64 hex>` | `oci` | `oci` | recorded, not ingested (section 12) | `created` |
| `nvd-datafeed` | INT-09 part 9: NVD's own JSON 2.0 feed files, unrenamed and byte for byte (`nvd-datafeed/nvdcve-2.0-<year>.json.gz` for 2002 to the current year, `nvdcve-2.0-modified.json.gz`, a `.meta` for each) and a generated `nvd-datafeed/cache.properties`; `years` maps each year to its file's UTC time (section 15) | `full` | `delta`: the `modified` file, its `.meta` and `cache.properties` only | recorded with its `as_of`, `sequence` and files, not ingested; the scanner reads the files from the volume (sections 12 and 15) | `as_of` = the `modified` file's `lastModifiedDate` |
| `retirejs` | INT-09 part 9: `retirejs/jsrepository.json`, Retire.js's repository file as published | `full` | `full` (never a delta) | recorded, not ingested (section 15) | `as_of` = when the producer read it |
| `dc-suppressions` | INT-09 part 9: `dc-suppressions/publishedSuppressions.xml`, Dependency-Check's published suppressions file as published | `full` | `full` (never a delta) | recorded, not ingested (section 15) | `as_of` = when the producer read it |
| `runner-image` | no blob: `{repository, tag, digest, created, notes}`, `digest` = `sha256:<64 hex>`, `repository` a lowercase path on the feed's own OCI front (no host: a first component with a dot is refused), `notes` optional text of at most 500 characters | `oci` | `oci` | recorded as an **offer**, not ingested and not applied: an administrator approves it on the Intel feed card, which then writes `MANUAL_SCAN_AGENT_IMAGE` (`<feed host>/<repository>:<tag>`) and `MANUAL_SCAN_AGENT_IMAGE_DIGEST` (section 12) | `created` |

- **`package-versions` lines.** `package` is the canonical name: PyPI by PEP 503, npm and NuGet lower case, Maven
  `group:artifact`. `versions` is a list of 1 to 100 character version strings in registry order, at most 20,000. `as_of`
  is when the producer read the registry. The producer leaves out what the application treats as "not an installable
  target": npm versions marked deprecated and PyPI releases with no file or only yanked files. A malformed line is
  rejected and counted (`rejected`); a file that breaks off fails the section, with the batches already committed kept.
  A registry the producer could not read as a whole (`MIN_SUCCESS_SHARE`) has no file that day, and the application
  keeps its rows and stops trusting them after 7 days. Malicious-package (`MAL-`) and withdrawn records name no
  package of the set.
- **`content-index` path records.** Each line of `content-index/paths/<ecosystem>.jsonl.gz` is
  `{"package", "version", "sha256", "paths", "resources"}`. `resources` is optional and new with ADV-16 (round three):
  a boolean, read for Maven only, and only when `paths` is empty. It says whether the jar, which has no `.class`
  entry, carries web resources, scripts or native libraries (`META-INF/resources/webjars/`, `.js`, `.so`, `.dll`,
  `.dylib`, `.jnilib`). `false` lets the content check take the empty list as "no code"; `true` is stored as a
  `resources` row and is never "no code". When the field is absent the state is unknown: the empty list is stored,
  but the content check gives no answer for that artifact (`unavailable`), and an installation with a registry route reads the jar once
  more itself. A producer that indexes Maven jars should always write it for an empty list. Any other type for
  `resources` rejects the line.
- **`pom_kind`** (optional, new with INT-09 part 4): a string, read for Maven only, and only when `paths` is empty and
  `resources` is absent. For a coordinate whose jar is not published it says what the POM is, so an installation on the
  feed (which downloads nothing else) can tell a coordinate that carries no code from one that could not be read. The
  values: `distribution` (a `packaging=pom` POM with no modules, dependencies, dependency management or relocation,
  whose `.zip` or `.tar.gz` of the same version the producer saw published; stored as `aggregate`) and `parent`, `bom`,
  `alias`, `relocation`, `other` (the same classification the application makes when it reads the POM itself;
  stored as `not_found` with the kind in its note, which the content check's evidence repeats). A producer writes
  `distribution` only after it saw the archive. The field is ignored next to a list with paths and for PyPI and npm;
  `resources` together with `pom_kind` (a jar and no jar), or any other value, rejects the line. A line never
  replaces a row the application read itself from a jar (`ok`, `resources`): that counts as a conflict. A package
  without the field is read as before, so an older producer's index still loads and the coordinate stays
  `unavailable` until its POM is known.
- **Who writes `content-index` (ADV-15-F1), and when.** A separate script of the feed producer (not part of this repository) produces the zip
  that the producer's `--content-index` step packages. It runs in the application's environment and uses its rules: the advisory rows
  of the OSV (Maven, PyPI) and GHSA records grouped by CVE and by advisory id, the version the content check compares
  with for a finding outside the package's version family (K2 = V1), and the check's own path normalization and POM
  reading. A `paths` line carries `sha256` for a file it read, `resources` for a jar with no class and `pom_kind` for a
  coordinate with no jar; the `versions` lines name each package as the advisory spells it. A snapshot carries every
  line the producer has read, a delta the lines read after its base, and both carry the version lists whole. **The
  daily package does not carry the section until the user decides ADV-15 K6** (distribution of file lists,
  INT-07-F3): the producer downloads no artifact and writes no zip without `--publish-path-lists`, and a package
  without the section changes nothing on an installation.
- **While the feed is on, the content and CPE checks download nothing else** (INT-09 part 4). The public downloads
  of the package content check (`ADV_CONTENT_PUBLIC_DOWNLOAD_ENABLED`) and of the CPE check's releases are closed
  whatever that switch holds; the checks read this section, the feed's version lists and release digests, and the
  customer's own registry profiles. An artifact none of them has stays `undecided` with the reason `no_index`.
- Sections are independent. One that fails (a blob missing, the wrong size or digest, a malformed entry, an ingest
  that refuses its file) does not stop the others; the run is then `partial`.
- A `full` KEV or EPSS file whose SHA-256 is the one last applied is skipped (`unchanged`), unless the apply is forced.
- KEV is always the full catalog: its ingest unlists every CVE a catalog omits, and refuses a catalog that would
  unlist more than 25 CVEs or 10% of them at once (fail-closed). A refused catalog fails the `kev` section.
- Order: `kev`, `osv` (ecosystems in name order), `ghsa`, `content-index`, `package-versions`, `advisory-enrichment`, `epss`, `nvd-cve`,
  `release-digest`, `osv-scanner`, `trivy-db`, `nvd-datafeed`, `retirejs`, `dc-suppressions`, `runner-image`, then
  unknown sections (skipped; an installation older than INT-09 part 3 skips `package-versions` so, and one older than
  part 9 the three Dependency-Check sections, whose blobs it never downloads, and one older than FEED-ENRICH-01 part 3
  `advisory-enrichment`). The advisory verdict and content sweeps run once the advisory
  sections (`osv`, `ghsa`, `content-index`, `package-versions`, `advisory-enrichment`) are in, as they run after the daily advisory sync; each
  keeps its own daily claim. The CPE check
  sweep (`cpe_check_service.run_cpe_check_sweep`, which returns at once while `CPE_CHECK_ENABLED` is off) runs last,
  after an apply in which `nvd-cve` applied, or `release-digest` wrote a row: it reads the name verdicts the advisory
  sweeps write. A failure of that sweep is logged and undoes nothing.
- **The format version stays 1 through INT-09** (INT-09 plan, scope). `package-versions`,
  `runner-image`, `nvd-cve`, `release-digest` and the optional `pom_kind` are additive: an installation older than the
  change skips an unknown section with a warning and ignores an unknown field, and a package that lacks a section
  changes nothing for it. The opening release (INT-09 part 8) changes no format field; it removes the GitHub live
  lookup from the application, whose data the `ghsa` and `osv` sections already carry.

## 4. Snapshot and cumulative delta; catching up

- The producer publishes a **snapshot** weekly (Monday), or when the cumulative delta passes 50% of the snapshot's
  advisory bytes, and a **cumulative delta** every day (base = the latest snapshot). Fixed rules of the producer, not
  settings.
- Every manifest stands alone: KEV and EPSS are always full, and a delta's sections carry everything since its base.
  There is no chain of deltas, so there is no such thing as a missed delta.
- Client algorithm (the application decides in `apply_feed`; INT-03 fetches, an admin uploads):
  1. Verify the `latest` manifest.
  2. If nothing is applied, or the applied snapshot is not `latest.base_sequence`: apply
     `snapshots/<latest.base_sequence>` first (or `latest` itself when it is a snapshot), then `latest`.
  3. Otherwise apply `latest` if its sequence is above the applied one.
  4. At most two packages, from any state. The ingest functions are idempotent, so records both packages carry are
     harmless.
- A delta whose base is not the applied snapshot is refused (`snapshot_needed`, naming the base): "apply snapshot
  `<n>` first".
- The applied snapshot is the newest `success` or `partial` run's own sequence (a snapshot) or base (a delta). A
  section that failed in the snapshot is not restored by the deltas after it, which carry only what changed since,
  and neither is an OSV ecosystem selected after the snapshot was applied. An upload leaves it to the next snapshot,
  or the admin applies the snapshot again with "allow older"; the download fills it (below).
- **Filling a missing section (INT-03 K20).** When a delta on the applied snapshot is applied, every data section
  (`kev`, `osv` per ecosystem, `ghsa`, `content-index`, `advisory-enrichment`, `epss`, `nvd-cve`, `release-digest`) that the snapshot carries, that this installation
  applies (an OSV ecosystem it syncs), that it does not hold whole, and that the delta does not carry in `full`
  itself is filled from the snapshot: the section takes the snapshot's file(s) first, then the delta's own, in the
  delta's run and its one row, and its entry says `filled_from: <snapshot sequence>` (a section the delta does not
  carry at all is filled alone). A section is held whole when a run of a package at or after the snapshot applied
  its full file (the snapshot's, a delta's `full` dump, or the KEV catalog and EPSS file every package carries), found
  that file unchanged, or filled it; a delta's own `delta` entry adds only what changed and does not count. KEV and
  EPSS are therefore filled only when the delta lacks them. The fill's blobs are fetched and checked with the
  delta's before either is ingested, so a fill that fails fails the whole section (the delta's own records wait
  with it), and the next delta's apply fills it again. The applied package stays the delta: the fill adds no row
  and never makes the snapshot the applied package again. The download fetches the snapshot's manifest again for
  it (section 13); `apply_feed(..., fill_from=<the verified snapshot manifest>)` takes it.
- **What `as_of` and "after" mean (the producer's rule).** The producer writes an OSV ecosystem's and the GHSA section's
  `as_of` as the newest `modified` time any record of its source carries (a record's `withdrawn` time counts when it is
  later), to the microsecond, cut and never rounded; a time more than a day after the package's own `created_at` is a
  bad date and does not count. A delta holds the records whose time is strictly after the base's `as_of`, and keeps a
  record whose time it cannot read. An ecosystem with no such record is left out of the delta.

## 5. Signature: minisign-compatible Ed25519

- What is signed is **the bytes of `manifest.json`**, with no canonicalisation: the signature is checked on the raw
  bytes before the JSON is parsed. Blobs are not signed; the manifest binds them by SHA-256.
- The signature file is minisign's format (jedisct1.github.io/minisign), four lines, UTF-8, `\n` or `\r\n` line ends,
  at most 16 KiB:

  ```
  untrusted comment: <free text>
  base64(<signature_algorithm> || <key_id> || <signature>)     "ED" (2 bytes) + key id (8 bytes) + 64 bytes
  trusted comment: <text>
  base64(<global_signature>)                                   ed25519(<signature> || <trusted comment>), 64 bytes
  ```

  `ED` is the prehashed form: `signature = ed25519(BLAKE2b-512(manifest.json))`. Only `ED` is accepted; the legacy
  `Ed` (a signature over the file itself) is refused (`legacy_signature`), an unknown algorithm too
  (`unsupported_algorithm`). The public key file is `base64("Ed" || key_id || 32 bytes)` under its comment line.
- **Trusted comment:** the producer writes `feed=secops-intel sequence=<n> kind=<k> created=<created_at>`
  (space-separated `name=value`, `created` exactly as the manifest's `created_at` string; more tokens may follow and
  are ignored). The verifier requires `feed`, `sequence`, `kind` and `created` to match the manifest
  (`comment_mismatch`). The comment is covered by the global signature and is what `minisign -V` prints.
- Signing with the reference tool:
  `minisign -S -H -s feed.key -m manifest.json -t "feed=secops-intel sequence=1042 kind=delta created=2026-09-30T08:00:00Z"`.
- Why minisign rather than a bare signature or JWS: a standard tool on the producer's side, a key id that carries
  rotation naturally, and about forty lines on the application's side with `cryptography`. JWS needs
  canonicalisation; a bare signature carries no key id. TUF's roles and thresholds are more than one producer and one
  consumer need: `sequence`, `not_after` and the embedded key list give its rollback and freeze protection.

## 6. Keys: embedded list, rotation, revocation (K5 = A, K6 = A)

- The application trusts the public keys in `services/intel_feed_keys.py` (`TRUSTED_KEYS`), each with a key id,
  the 32-byte public key (base64), `valid_from`, `valid_to` (or none) and a note. A key id is written the way minisign
  prints it: the 8 key-id bytes read as a little-endian integer, 16 upper-case hex digits (minisign drops leading
  zeros; the application pads). `key_from_minisign_public_key()` turns a `.pub` file into an entry.
- `TRUSTED_KEYS` is **empty until the production key exists**. With no trusted key every manifest is refused as signed
  by an unknown key: the feed fails closed.
- The verifier refuses a key id it does not know (`unknown_key`: "update the application"), one in `REVOKED_KEY_IDS`
  (`revoked_key`), and a known key on a day (UTC, the verifier's clock) outside its dates (`key_not_yet_valid`,
  `key_expired`).
- **Rotation:** release R adds the new key (`valid_from` = R's date) and gives the old one `valid_to` = R + 180 days.
  The producer keeps signing with the old key until the Worker's logs show every active licence on R or later
  (INT-03 puts the version in its `User-Agent`), or 60 days at most, then switches. An installation left on an older
  release says "unknown key: update the application" and keeps its data. A later release deletes the old key.
- **Revocation:** an emergency release adds the key id to `REVOKED_KEY_IDS`; the Worker stops serving anything signed
  with it (INT-05). Applied data is not undone; the admin applies a snapshot signed with the new key.
- The feed key is **not** the licence-signing key: a leak of one leaves the other standing. The private keys never
  enter this repository or the application; they are the producer's pipeline secrets (INT-05). The licence's own
  format, keys and rules are [`docs/intel-licence-format.md`](intel-licence-format.md); its signature is checked by
  the same code as a manifest's (`services/minisign_core.py`).

## 7. Verification order, and a bad or missing signature (K7, K8)

`verify_manifest(manifest_bytes, minisig_bytes, *, keys=TRUSTED_KEYS, now=None)`:

1. Parse the `.minisig`: four lines, the base64 lengths (74 and 64 bytes), the algorithm (`ED`), the key id. A missing
   or empty `.minisig` is a missing signature (`missing_signature`); anything else wrong is `malformed_signature`.
2. Find the key and check that it may be used (section 6).
3. `Ed25519.verify(signature, BLAKE2b-512(manifest bytes))`, then `Ed25519.verify(global_signature, signature ||
   trusted comment)` (`bad_signature` for either).
4. Only now parse the JSON and check the fields (section 2) and the trusted comment.
5. Any failure refuses the package: **no blob is read and no table changes**; the last good data stays. The refusal
   is recorded (a `failed` run with its reason, the card's "last failed attempt"), audited as `intel_feed_rejected`,
   and its text is written for Job Health ("The feed manifest signature did not verify (key 0123…)"). INT-03's band
   reads the same record.
6. Blobs: at most `size` + 1 bytes are read; a blob of another size or digest fails **its section**, the others are
   applied, and the run is `partial`.

Reasons a whole package is refused (`FeedRejected.reason`):

| Reason | When |
|---|---|
| `missing_signature` | no `manifest.json.minisig`, or it is empty |
| `malformed_signature` | the signature file is not minisign's four-line format |
| `unsupported_algorithm` | the signature's algorithm is neither `ED` nor `Ed` |
| `legacy_signature` | the signature is minisign's legacy `Ed` |
| `unknown_key` | the key id is not in the trusted list (or the embedded key is not a key) |
| `revoked_key` | the key id is revoked |
| `key_not_yet_valid` / `key_expired` | a known key used outside its dates |
| `bad_signature` | the signature, or the global signature over the trusted comment, does not verify |
| `bad_manifest` | no manifest, over 1 MiB, not JSON, or a field missing or invalid (the field is named) |
| `format_version` | a format version other than 1 |
| `wrong_feed` | `feed` is not `secops-intel` |
| `from_future` | `created_at` more than 24 hours ahead of the server's clock |
| `expired` | `not_after` has passed |
| `comment_mismatch` | the trusted comment names another feed, sequence, kind or creation time |
| `attribution` | no attribution file, or it is missing, damaged, not JSON, or lacks a section's entry (section 8) |
| `not_a_bundle` | an upload that is not a zip holding the package |
| `not_newer` | the sequence is not above the applied one, and the apply is not forced |
| `snapshot_needed` | a delta whose base is not the applied snapshot |

Another apply that holds the lock is not a refusal: `FeedBusy` (reason `busy`), and nothing is recorded.

## 8. Attribution: `attribution.json` (K20)

The manifest's `attribution` file, JSON, at most 1 MiB. Every data section has an entry; a package without one is
refused (`attribution`). The entries required: `kev`, `ghsa`, `content-index`, `epss`, `nvd-cve`, `release-digest`, `advisory-enrichment`,
`trivy-db`, `runner-image`, `nvd-datafeed`, `retirejs` and `dc-suppressions` when present, one per OSV ecosystem as `osv/<Ecosystem>`, and one per registry file as
`package-versions/<ecosystem>` (the entry names the registry and its terms; the producer's text says only version
numbers are copied). `osv-scanner` needs none of its own (it points at the `osv` blobs), and
unknown sections are not checked. An entry counts when it has `section`, a non-empty `name` and a non-empty
`license`. INT-07's data sources page reads it from `feed_status()['attribution']`; every package carries it (CC BY
4.0 section 3(a): attribution and a note of changes).

```json
{"generated_at": "2026-09-30T08:00:00Z",
 "sources": [
  {"section": "kev", "name": "CISA Known Exploited Vulnerabilities Catalog",
   "publisher": "Cybersecurity and Infrastructure Security Agency (CISA)",
   "license": "CC0 1.0 Universal", "license_url": "https://creativecommons.org/publicdomain/zero/1.0/",
   "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
   "retrieved_at": "2026-09-30T07:55:00Z", "source_version": "2026.09.29",
   "modified": false, "modification_note": "As published; the application turns it into CVE flags and records."},
  {"section": "ghsa", "name": "GitHub Advisory Database", "publisher": "GitHub, Inc.",
   "license": "CC BY 4.0", "license_url": "https://creativecommons.org/licenses/by/4.0/",
   "url": "https://github.com/github/advisory-database", "retrieved_at": "…", "source_version": "a1b2c3d4",
   "modified": true, "modification_note": "The github-reviewed subset, records packaged unchanged; the application normalises them into package and range rows."},
  {"section": "osv/Maven", "name": "OSV.dev (Maven)", "publisher": "Google LLC and the OSV sources",
   "license": "per record: GHSA-* CC BY 4.0, …", "record_prefixes": {"GHSA-": 8123, "…": 0},
   "url": "https://osv.dev", "retrieved_at": "…", "source_version": "<etag>", "modified": true,
   "modification_note": "The ecosystem dump as published (a delta: the records modified since the base)."},
  {"section": "epss", "name": "Exploit Prediction Scoring System (EPSS)", "publisher": "FIRST",
   "license": "EPSS usage agreement (attribution requested)", "url": "https://www.first.org/epss",
   "retrieved_at": "…", "source_version": "v2025.03.14/2026-09-29", "modified": false,
   "modification_note": "EPSS data provided by FIRST (https://www.first.org/epss); the file as published."},
  {"section": "content-index", "name": "Package content index", "publisher": "<us>",
   "license": "<INT-07>", "modified": true,
   "modification_note": "File name lists of published artifacts (Maven Central, PyPI, npm); no code."}
 ]}
```

Fixed fields plus a free `record_prefixes` count: INT-07 maps each prefix to its licence, the producer writes the
counts.

## 9. Applying a package

`apply_feed(manifest, blobs, session, *, source, actor, ecosystems, force, uploaded_by_id, fill_from)` is the one
ingest path, for an uploaded bundle (`BundleBlobSource`) and for INT-03's download (`HttpBlobSource`, `GET
blobs/sha256/<hex>`). `fill_from` is the delta's base snapshot, for the download's fill (section 4).

- One apply at a time across every pod: `pg_try_advisory_lock(hashtext(current_schema() || ':intel_feed_apply'))`
  on a connection of its own, held to the end (keyed by the schema the feed tables are in: one lock in production).
  A second apply gets `FeedBusy` and changes nothing. A run left `running` by a process that died is closed
  `failed` by the next apply.
- Order rules (section 4), then the attribution file (section 8), before anything is applied; a refusal is recorded
  and audited. Only an uploaded package may be forced past `not_newer` (the admin's "allow older"); the download
  never goes backwards.
- Each run is a row of `n_intel_feed_apply`: the sequence, kind, base, the manifest's `created_at` and `not_after`,
  the key id, `source` (`upload` or `download`), `forced`, start and end, `status` (`running`, `success`, `partial`,
  `failed`), the manifest, the attribution file, and per section `{status, sequence, kind, source_version, as_of,
  records, processed, sha256, error, filled_from}`. Section statuses: `applied`, `skipped` (with `reason`:
  `unchanged`, `not_selected`, `unknown_section`), `failed` (with `error`), `recorded` (`osv-scanner`, `trivy-db`,
  `nvd-datafeed`, `retirejs`, `dc-suppressions`, `runner-image`).
  `sequence` is always the row's package; `filled_from` is set when the section was filled from the delta's base
  snapshot (section 4), also on a fill that failed, and then `sha256` lists the snapshot's files before the delta's.
- Every ingest leaves its usual `n_vuln_intel_ingest_log` row, with `mode='feed'`. Audit, named for the outcome:
  `intel_feed_applied` (`success` or `partial`), `intel_feed_rollback` (a forced package older than the applied one,
  "from <old> to <new>"), `intel_feed_failed` (a run that applied nothing), `intel_feed_rejected` (a refused
  package).
- `feed_status()` gives the applied package, a running apply, the last failed attempt, each section's newest applied
  entry and last outcome, the applied package's attribution and the scanner database references.

## 12. Scanner database artefacts (K16 = A, K17)

**Phase 1: OSV-Scanner, no copy.** OSV-Scanner's offline layout (`<dir>/osv-scalibr/<Ecosystem>/all.zip`, with
`OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY`; the source is the same public zips) is the feed's `osv/<Ecosystem>/all.zip`
blobs themselves. The `osv-scanner` section (named for the tool) only carries the `layout` mapping, from the path on
the scanner database volume (`osv/osv-scalibr/<Ecosystem>/all.zip`) to an `osv` logical path. **The directory is
`osv-scalibr`, not the `osv-scanner` of OSV-Scanner's documentation and of AIR-06's first layout:** the runner image's
OSV-Scanner 2.6.0, run offline with no network on a real Go dump, loads a database from `<dir>/osv-scalibr/Go/all.zip`
(and finds 7 vulnerabilities in `golang.org/x/text` 0.3.0) and answers "no offline version of the OSV database is
available" for the same file under `<dir>/osv-scanner/Go/`; its own `--download-offline-databases` writes
`osv-scalibr/`. The producer, the export script and the runner's date reader each name it once
(`common.OSV_SCANNER_DB_DIRECTORY`, `scan-runner/runner.py`). The application pod cannot write the runner's volume, so
the installation fills it:

- (A, now) `scan-runner/vendor/scripts/intel_feed/export_scanner_db.py <bundle|package directory> <volume>` writes that layout
  (`<volume>/osv/osv-scalibr/<Ecosystem>/all.zip`, the volume being the root of the claim). Every file is checked
  against the manifest's size and SHA-256, and as a zip, before the first is moved into place (staging directory on the
  volume, atomic renames), so a bad or missing blob leaves the volume as it was; `--pub` is required and checks the manifest's
  signature first (`--unsigned-test-only` is for tests). Each file's modification time is set to the section's `as_of`: OSV's own dumps carry no time on their
  members (every one reads month 0 in the zip, checked on four real dumps), so the runner dates the database by the
  file. A delta points at its snapshot's dumps and does not carry them, so a volume filled from a package alone is as
  current as the newest snapshot (a delta's `base_as_of`). `--delta <package>` (open item 12, option a) merges the
  snapshot's newest cumulative delta into the dumps: both packages are verified, the delta must name that snapshot as its
  base, and in each ecosystem the delta has records for the member `<id>.json` of the delta replaces the dump's, a record
  with a non-empty `withdrawn` is removed, the others are added; the result is written member by member to a temporary file
  and renamed over the destination, so memory stays bounded (review 087c: the temporary file is in the staging
  directory on the same volume, outside `osv/`; archives it unpacks are capped in members, size and compression ratio; a
  delta record must carry its member's id and its ecosystem; files and directories are fsynced). A dump the delta touched
  is as new as the newer of its own date and the delta's (the records it wrote get the same zip time), one it did not
  touch keeps the snapshot's date for it, so the volume is a day old at most when the tool runs daily, and the date the
  tool reports for it is its oldest dump's. It refuses a package with no plausible `as_of`, an expired one and one older
  than what the volume holds, unless `--allow-undated`, `--allow-expired` or `--allow-older` says so. The merged
  file's SHA-256 is in no manifest: it follows from the two signed packages and the deterministic merge.
  `docs/deployment-network.md` has the step. A download by feed URL is INT-03's (the licence key).
  **Readiness:** the `scanner_db` row says "The intel feed has newer OSV data than that database (as of ..., package
  ...)" when the newest applied package's `osv-scanner.as_of` is later, to the second, than the database the last
  OSV-Scanner scan used; only for an offline volume and an enabled OSV-Scanner. It is advice: the row's status and the
  overall answer do not change.
- (A, Dependency-Check, INT-09 part 9) `export_scanner_db.py <package> <volume> --depcheck [--no-osv]` also writes
  `<volume>/depcheck/feed/` from the `nvd-datafeed`, `retirejs` and `dc-suppressions` sections and the `kev` blob
  (section 15). It is opt-in, because a snapshot's NVD files are about 240 MB.
- (B, later) a CronJob the installation owns pulls from the feed with the licence key and writes the
  volume. The runner Jobs' read-only volume rule does not change.
- (C) a writer Job the application starts would need a writable volume and a looser admission policy; not
  recommended.

**Phase 2: Trivy DB, after INT-07's licence decision.** Its blobs do not pass through the feed (124 MB and 975 MB):
the runner pulls them from INT-08's OCI front with `--db-repository <front>/aquasecurity/trivy-db` (and the Java
database repository derived from it); the `trivy-db` section carries only `digest` and `created`. The front pins the
digest behind the tag (Trivy does not document a digest in that flag). The application compares the last scan's
`UpdatedAt` with the manifest's `created` in readiness. Trivy DB is built every 6 hours with `NextUpdate` at 24 hours;
a daily feed is enough.

**The runner image (INT-09 part 7, K4 = 1).** The `runner-image` section names the scan runner image the OCI front
serves (`secops-center/scan-runner:<tag>`), pinned by its manifest digest. An older application skips the section
(`unknown_section`). Applying a package only records the offer in `n_intel_feed_apply` (`feed_status()['scanner_refs']
['runner-image']`, `image` holds `{repository, tag, digest, created}`); `agent_image()` still reads only the two
settings, so an offer no one approved never reaches a Job. While the download is on (`feed_enabled`) the Intel feed card
shows the offer with its digest and date and, for an administrator, an Approve button: it posts the digest the card
showed, refuses a different one (a newer package arrived meanwhile), and writes both settings through the settings
registry as the person (`settings_update` rows, then `manual_scan_runner_image_approved`). The image is
`<host of INTEL_FEED_URL>/<repository>:<tag>` and the digest pins it, so an offer cannot name another host. The scan
readiness page's Runner image row warns while the offered digest is not the one in use. The producer takes the section
from `build.py --runner-image <file>`; its attribution entry is required.

## 13. Download over HTTP (INT-03, INT-05)

The feed service (INT-05's Worker) serves the layout of section 1 over HTTPS, and the application's download client
(`services/intel_feed_client.py`, INT-03) reads it. This section is what the service implements and what the client
relies on. Until a real service exists the client is tested against a local server that follows it
(`tests/intel_feed_http_support.py`).

**Paths**, relative to the feed's base address (the `INTEL_FEED_URL` setting, e.g. `https://feed.example/v1/`; a
missing trailing `/` is added). `<sequence>` is the decimal number, without padding.

| Path | What | Client's limit | Caching |
|---|---|---|---|
| `latest/manifest.json`, `latest/manifest.json.minisig` | the newest package, snapshot or delta | 1 MiB, 16 KiB | none: the client sends `Cache-Control: no-cache` |
| `snapshots/<sequence>/manifest.json`, `.minisig` | a snapshot, served while any delta builds on it | 1 MiB, 16 KiB | never changes |
| `blobs/sha256/<hex>` | a file a manifest lists, named by its SHA-256 | the manifest's `size` | never changes: `immutable` |
| `licence` | the newest signed licence file of the key's customer (if INT-03's K5 adopts the renewal); 404 when there is none | 64 KiB | none: `no-cache` |

**Requests.** `GET` only, one range at most. Every request carries:

- `Authorization: Bearer <licence key>`. The key is an RFC 6750 `b64token` (letters, digits, `-._~+/`, then any `=`),
  at most 512 characters. The service keeps only its hash.
- `User-Agent: secops-center/<application version> intel-feed/1`. The service logs it: the versions tell when every
  installation has the release that carries a new feed key (section 6).
- `X-Customer-Id: <customer id>`, when a licence is installed: its `customer_id`, for logs and support. It never
  authenticates anything.
- `Accept-Encoding: identity`. Bodies are sent as stored, never with a `Content-Encoding`: the digest and `Range`
  offsets are over those bytes. A transformed body fails its digest.

and, where it applies, `Cache-Control: no-cache` (`latest/` and `licence`) and `Range: bytes=<n>-` (to resume a blob).

**Answers** (INT-03 K6):

| Status | Means | The client |
|---|---|---|
| 200 | the file | reads at most the limit above |
| 206 | a blob from byte `<n>` on, for `Range: bytes=<n>-`, with `Content-Range: bytes <n>-<last>/<size>` | continues where the body broke off |
| 401 | the key is unknown or revoked | "the key was not accepted": no further request in this run |
| 402 | a contract state: unpaid, expired, suspended or revoked (body below) | "the licence is not active": no further request in this run |
| 403 | never a licence state: Cloudflare's own refusals (a WAF rule's block) answer 403 | refused, not tried again |
| 404, 410 | no such file | a missing blob fails its section |
| 3xx | never sent (below) | refused; nothing goes to the `Location` |
| 408, 429, 5xx | transient | tried again (below) |
| anything else | | refused, not tried again |

The 402 body is a JSON object of at most 4 KiB (`Content-Type: application/json`):

```json
{"status": "inactive", "reason": "unpaid", "since": "2026-09-01"}
```

`reason` is `unpaid`, `expired`, `suspended` or `revoked`; `since` is the date (`YYYY-MM-DD`) the state began. The client
keeps a known `reason` and a valid `since` and nothing else: other fields and free text are never stored or shown. A
402 whose body is not a JSON object is not read as a licence state, though it stops the run's requests too.

**No redirects.** The service answers every path itself; every byte comes from the feed's own address (INT-08 holds
the same for the OCI front). The client does not follow a redirect, does not read its body, and never sends the key to
a second address.

**Tried again.** A connection, TLS or proxy error, a timeout, a body that breaks off (a small file), 408, 429 and 5xx
(Cloudflare's 52x included): three attempts, 5 s and 20 s (±20 %) apart. A `Retry-After` (seconds or an HTTP date) is
waited for instead when it is longer, up to 120 s; a longer one gives the request up until the next run. Send 429 or
503 with a `Retry-After` when the service is busy.

**Resuming a blob.** Blobs answer a single range `bytes=<n>-` with 206, `Content-Range` and `Accept-Ranges: bytes`. A
blob whose body breaks off is resumed from the byte it reached, three times at most; an answer that ignores the range
(200) starts again at byte 0 and the client skips what it has; a 206 that starts elsewhere is refused. The client keeps
nothing between runs: the next run fetches the blob from byte 0.

**Sizes and time.** A `Content-Length` over the client's limit is refused before the body is read (a blob's limit is the
manifest's `size`). Connecting may take 10 s, and 60 s may pass between two bytes. A small file has 60 s per attempt; a
blob, with its retries and resumes, 120 s + size ÷ 256 KiB/s (npm's 217 MB: about 16 minutes). After 100 minutes a
run starts no new request.

**Caching.** Snapshot files and blobs never change: `Cache-Control: immutable` with a long `max-age`. The licence is
checked before any cache answers: a shared cache must not hand a blob to a key whose licence is inactive (`private`,
or authentication before the cache: INT-05's choice). `latest/` and `licence` are not cached (`no-cache`).

**Publication.** The application downloads as the first step of its nightly threat intel chain, 05:15
Europe/Istanbul (02:15 UTC; `intel_chain_job` in `services/schedule.py`), so that the advisory sweeps, the No-Fix
check and the automatic risk acceptance rules that follow in the same chain read the package's data that morning.
The daily package is therefore in place by 01:45 UTC. The blobs go up first, then the snapshot's files, then `latest/`: its
two files change together, from one pointer, so a client never gets a manifest and another package's signature. A
delta's base snapshot (manifest, signature and blobs) stays downloadable while any delta built on it is served; a
snapshot older than 60 days need not be kept, as its manifest has expired (section 2). `snapshots/<n>/` holds
snapshot `n` itself: a client that finds another package there refuses it (`not_the_base`) and applies nothing.

**The daily run** (INT-03 part 4, `services/intel_feed_client.py: _run_fetch`; recorded on `n_intel_feed_fetch`).
One run a day, under a lock, asks in this order: `licence` first (a 200 installs the file when it is newer than the
installed one, a 404 is passed over; the request is made whatever the installed licence's state, since this is how a
renewal arrives), then `latest/`. An installation whose applied package is at or past `latest` stops there, asking
for no blob. Otherwise it applies at most two packages: the base snapshot from `snapshots/<base>/` when the applied
snapshot is not the delta's base, then the delta; a base the service no longer serves ends the run
(`snapshot_missing`), and the next run starts over. When the delta builds on the applied snapshot and a section of
that snapshot is missing here (section 4, "Filling a missing section"), the run fetches `snapshots/<base>/` again,
verifies it, and the delta's apply fills the section from the snapshot's blobs; it asks for nothing more on a day
nothing is missing, and the run that has just applied the snapshot leaves a section that failed there to the next
day. If that snapshot cannot be had (404, another failure, a manifest that does not verify), the delta is applied
without the fill and the run is `partial` with the reason; the next run tries again. When `latest/`'s manifest and
signature do not belong together (`bad_signature`, `comment_mismatch`) the run waits 30 s and fetches `latest/` once
more before recording a refusal.
A 401 or 402 anywhere ends the run and nothing more is asked that day; a licence the application holds that is not
active stops the run before `latest/` is asked, so an installation whose licence lapsed makes one request a day.

**TLS and proxies.** HTTPS only, and the client always verifies the certificate. An installation behind a proxy sets
`HTTPS_PROXY` in the pod's environment (and `NO_PROXY` for the cluster's own addresses), and a TLS-inspecting proxy's
CA with `REQUESTS_CA_BUNDLE`; the client takes both from the environment and never reads a `.netrc`. `http` is
accepted only for the local machine, for tests.

## 14. `nvd-cve` and `release-digest` (CPE-02 part 13)

Two sections for the CPE check (`services/cpe_check_service.py`), so that an installation that takes its data from the
feed does not ask NVD or Maven Central for it. An installation that does not know them skips them
(`unknown_section`) without downloading their blobs. The producer is the NVD and release-digest steps of the feed producer, which is not part of this repository
(its `--nvd`, `--cvelist`, `--release-digest` and `--release-cache` options).

### `nvd-cve`

- **Line.** `{"cve": {...}, "cna_packages": [...]}`, JSON, one per line, the file gzipped (the application reads gzip
  by its magic bytes), at most 4 MiB a line. `cve` is NVD's CVE object (the same one the CVE API 2.0 and NVD's JSON 2.0
  files carry) reduced to what the application reads: `id`, `vulnStatus`, `published`, `lastModified`;
  `configurations` with each node's `operator` and `negate` and only its vulnerable `cpeMatch` entries (`criteria` and
  the four version bounds), every node kept in place, so a configuration and node index means what NVD's does;
  `references` only for URLs that name a source repository, with their tags. The application reduces the line with the
  function it uses for an API answer or an upload (`reduce_nvd_record`).
- **`cna_packages`.** The CNA's `affected[]` entries of the CVE Program's CVE List V5 that name a package or a
  repository: `collectionURL`, `packageName`, `repo`, `vendor`, `product`, `defaultStatus` and `versions`
  (`version`, `lessThan`, `lessThanOrEqual`, `status`, `versionType`), at most 50 entries of 50 versions. Empty when the
  producer was not given `--cvelist`.
- **Snapshot and delta.** A snapshot holds every CVE of the producer's NVD sources. A delta holds the CVEs whose
  effective modification time (NVD's `lastModified`, or the CNA record's `dateUpdated` when later) is strictly after
  the base's `as_of`, and is always present, empty when nothing changed: the application then knows its NVD rows are
  current as of the package. A producer given only NVD's `modified` file refuses a delta whose base is older than the
  file reaches (eight days).
- **Applying.** `nvd_cve_service.ingest_feed_file` writes under `source='feed:<sequence>'`, replacing the held record
  per CVE with the precedence `write_rows` already has (a scanner row gives way; the newer `lastModified` wins; an
  upload that is newer stays). Only the CVEs in `feed_scope()` are stored: those the CPE check looks at, those already
  held, and those of open Dependency-Check findings; a CVE outside gets a row with the next snapshot after a finding
  needs it. A line that is not JSON, not that shape, over 8 MiB or without a CVE id is counted (`skipped_lines`); a
  file that cannot be unpacked or exceeds 4 GiB / 2,000,000 lines fails the section and writes nothing. While the
  package carries this section, the direct NVD API path is off (Connected features: `nvd_cve_api` OFF).
- **The product map (CPE-02-F4).** The format does not change. Every line of the section, in `feed_scope()` or not, is
  also reduced to the application products it names and the ecosystems of its `cna_packages` `collectionURL`s, and
  stored in `n_nvd_product_cve` (`nvd_product_map`; `source='feed:<sequence>'`, `as_of` the section's). A delta
  replaces the map per CVE; a file of kind `full` removes the `feed:` rows of other sequences it did not write (an
  uploaded NVD file's rows stay). The history signal on the finding's CPE card reads the map; nothing is sent and no
  decision reads it.
- **Attribution.** Required. It carries NVD's notice ("This product uses the NVD API but is not endorsed or
  certified by the NVD."), says the data is reduced and not NVD's own record (NVD's terms do not allow modified content
  to be attributed to NVD), and, when `--cvelist` was used, credits the CVE List with the MITRE copyright designation.

### `release-digest`

- **Line.** One JSON object per Maven release, the fields of `n_artifact_release_digest` (`cpe_artifact_service`):
  `ecosystem` (`maven`), `artifact` (`group:artifact`), `version`, `fetched_at`, `status` (`ok`), `artifact_sha1`,
  `artifact_sha256`, `entries` (`[{p, k, s, m, h, v}]`: path, kind, size, mode, CRC32, and the digest of a non-code
  entry after the release's own version string was replaced), `manifest` (the `MANIFEST.MF` attributes or null),
  `dependencies` (`{pom: [...], module: [...] | null}`), `deps_observable`, `deps_reason`, `source_repos`, `payload`;
  and per package one line with `version: ""` and `versions: [...]`, the published versions in the registry's order.
  No artifact, POM or manifest text is carried. Lines of other ecosystems are counted and ignored.
- **Scope (the producer's choice).** Maven only. Of the CVEs of the `nvd-cve` section, those that name a Maven package
  (the CNA's `affected[]` with a Maven `collectionURL`, or a package an operator maps to an NVD product); per package
  the releases the check compares: for each of at most six NVD version ranges the fix release and the release before
  it, and, for the positive control, the same boundaries aligned in up to two other packages of the CVE. The selection
  is the application's code, copied (`release_digest.py`); at most 3,000 CVEs and 20,000 releases per build, and 3,000
  releases read per build. Not carried: the release a finding itself runs, PyPI and npm releases, and a release the
  producer could not read; the application then reports the boundary as unobservable or reads it from the registry
  itself where its content check is allowed to.
- **Snapshot and delta.** The producer keeps a cache of every release it has read (a Maven release is immutable) and the
  time each line's content last changed. A snapshot carries every line; a delta the lines changed strictly after the
  base's `as_of`, and is always present. A delta evaluates only the CVEs its `nvd-cve` section carries: a fix release
  published after its CVE last changed is found by the next snapshot.
- **Applying.** `cpe_artifact_service.ingest_feed_file` writes through the writer the nightly sweep uses
  (`ReleaseStore._write`), under `source='feed:<sequence>'`. Every type and length is checked (a line that fails is
  counted in `skipped_lines`). A release this installation already holds as `ok` is kept; a row that is not `ok` is
  replaced; a version list is replaced only when the feed's `fetched_at` is later than the held one's. A file over
  8 GiB / 500,000 lines, or one that cannot be unpacked, fails the section and writes nothing.
- **Attribution.** Required: derived values computed by the producer from the public Maven Central repository, not
  Maven Central's own data; no artifact is redistributed. Maven Central's terms for such derived data are to be
  confirmed (INT-07).

## 15. Dependency-Check's data: `nvd-datafeed`, `retirejs`, `dc-suppressions` (INT-09 part 9)

Three sections for the scan runner's Dependency-Check (OWASP DC 12.2.2, `scan-runner/Dockerfile`), so that an installation
on the feed lets DC read NVD, Retire.js and its hosted suppressions from the scanner database volume instead of asking
`services.nvd.nist.gov`, `raw.githubusercontent.com` and `dependency-check.github.io`. **The application ingests none of
them**: it records each section as it records `osv-scanner` (`feed_status()['scanner_refs']`: `kind`, `sequence`,
`as_of`, `records`, and `files`, the logical path of each file with its SHA-256), and
`scan-runner/vendor/scripts/intel_feed/export_scanner_db.py --depcheck` puts the files on the volume (section 12). An installation older than
this part skips the sections as `unknown_section` and downloads none of their blobs. The KEV file DC needs is the existing
`kev` blob, written a second time under DC's name. The scan runner's updater, the Job arguments and the readiness row are
later parts (INT-09 part 9, P9-3 and P9-4); the sections below say what the
producer and the export tool refuse, and `feed-manifest.json` says what the volume holds.

### What DC 12.2.2 reads (checked 2026-10-10)

Read in the `v12.2.2` sources of `dependency-check/DependencyCheck`, and in `open-vulnerability-clients` 9.0.5 (the
library DC 12.2.2 declares) from Maven Central's `-sources.jar`:

| Question | Answer | Where |
|---|---|---|
| Does `--nvdDatafeed` read NVD's own files? | Yes. It takes a base address (or an address ending in `…{0}.json.gz`), fetches `cache.properties`, then `<prefix><year>.json.gz` for each year from 2002 and `<prefix>modified.json.gz` last. The temporary file is named `nvd-datafeed-….json.gz`, which `NvdApiProcessor` reads with `CveApiJson20CveItemSource`: the `vulnerabilities` list of `{"cve": {...}}`, which is what NVD's JSON 2.0 feed files are (verified on the real `nvdcve-2.0-2003.json.gz`: `format: NVD_CVE`, `version: 2.0`, `vulnerabilities`). `CveItem` ignores unknown fields; the nested model classes mostly do not, which is the one thing only a real DC run closes (P9-3). | `NvdApiDataSource.processDatafeed`, `DownloadTask.call`, `NvdApiProcessor.call`, `CveApiJson20CveItemSource` |
| Does DC read `file:` addresses? | Yes, for every download of the four data files: `Downloader.fetchFile` and `fetchContent` take `Files.copy` / `Files.readString` when the protocol is `file`, and the credential code returns for `file`. | `Downloader.java` |
| File names | `<prefix>{0}.json.gz` with `{0}` the year or `modified`. The prefix is the `prefix` key of `cache.properties`, default `nvdcve-` (the name in DC's own vulnz mirror); an address that ends in `….json.gz` gives the whole pattern instead. **NVD's files are `nvdcve-2.0-<year>.json.gz`**, so the package keeps NVD's names and `cache.properties` says `prefix=nvdcve-2.0-`. | `FeedUrl`, `processDatafeed` |
| `cache.properties` | NVD publishes none; the producer writes it. DC reads `prefix`, `lastModifiedDate` and `lastModifiedDate.modified` (equal, the `modified` file's time) and `lastModifiedDate.<year>` for each year. A year without its key is silently not downloaded. All times are parsed with `uuuu-MM-dd'T'HH:mm:ssX`: whole seconds and `Z` (NVD's `.meta` times, `2026-10-09T18:00:06-04:00`, are converted to UTC). Without `cache.properties` DC falls back to the `.meta` files, assuming the names `nvdcve-{0}.meta` unless the address gives a pattern; with it, the `.meta` files are not read. | `getRemoteDataFeedCacheProperties`, `generateRemoteDataFeedCachePropertiesFromMetadata`, `DatabaseProperties.getTimestamp` / `getIsoTimestamp` |
| What triggers a download | `modified` is fetched every run the cache's `lastModifiedDate` differs from the database's. A yearly file is fetched when the database has no date for a mandatory year, or when the database is more than 7 days old (`nvd.api.datafeed.validfordays`) and the cache's date for that year is later than the database's. `modified` is always processed last. An address containing the word `modified` is treated as the modified file (keep the volume path free of it). | `getUpdatesNeeded`, `DownloadTask.isModified` |
| `.meta` | NVD's: CRLF `key:value` lines `lastModifiedDate`, `size`, `zipSize`, `gzSize`, `sha256`. Verified on the real files: `size` and `sha256` are those of the **unpacked** JSON, `gzSize` is the `.json.gz` file's size. The producer checks every download against them. | measured |
| RetireJS | `--retireJsUrl <url>` (`file:` works); the file is saved as `<data>/<last segment of the address>`, so the name must stay `jsrepository.json`; `--retireJsForceUpdate` downloads even under `--noupdate`. | `RetireJSDataSource.update` |
| Hosted suppressions | `--hostedSuppressionsUrl <url>`; saved as `<data>/publishedSuppressions.xml`; `--hostedSuppressionsForceUpdate`; a failed download is only a warning ("results may contain false positives"). | `HostedSuppressionsDataSource.update` |
| KEV | `--kevURL <url>` (`file:` works). The catalog is parsed from CISA's JSON as published and stored in the database, so a scan with `--noupdate` reads it from there. There is no force flag, and the update is skipped within `kev.check.validforhours` (24) of the last one. | `KnownExploitedDataSource.update` |

What is **not** verified by reading: that a real DC run loads a 2026 NVD file (P9-3's first measurement on the
`mscan` cluster), how long the first load takes, and the size of the H2 database.

### The files

```
nvd-datafeed/nvdcve-2.0-<year>.json.gz   2002 .. the current year: NVD's file, byte for byte      snapshot only
nvd-datafeed/nvdcve-2.0-<year>.meta      NVD's, byte for byte                                       snapshot only
nvd-datafeed/nvdcve-2.0-modified.json.gz NVD's file of the CVEs changed in the last eight days     snapshot and delta
nvd-datafeed/nvdcve-2.0-modified.meta    NVD's                                                      snapshot and delta
nvd-datafeed/cache.properties            generated: prefix, lastModifiedDate, lastModifiedDate.modified, lastModifiedDate.<year>
retirejs/jsrepository.json               Retire.js's repository file, as published                  every package
dc-suppressions/publishedSuppressions.xml  Dependency-Check's published suppressions, as published   every package
```

On the volume (`export_scanner_db.py --depcheck`): `<volume>/depcheck/feed/<file name>` for each, plus
`known_exploited_vulnerabilities.json` from the `kev` blob. The updater is given
`file:///db/depcheck/feed/nvdcve-2.0-{0}.json.gz` (or the directory, with `prefix` doing the rest), `--kevURL`,
`--retireJsUrl` and `--hostedSuppressionsUrl`.

### The `nvd-datafeed` section

`{"kind": "full" | "delta", "files": [...], "source_version": "sha256:<12 hex of the modified file>", "as_of": <the
modified file's lastModifiedDate, UTC>, "records": <sum of the yearly files' totalResults; a delta: the modified
file's>, "years": {"2002": <UTC time of that year's file>, ...}}`.

- **Snapshot:** every yearly file from 2002 to the current year (in the first week of January the previous year may be
  the newest: NVD may not have published the new one), with its `.meta`, the `modified` pair and `cache.properties`. A
  gap in the years is refused: Dependency-Check would never know the CVEs of that year.
- **Delta:** the `modified` file, its `.meta` and `cache.properties`, and nothing else. NVD's `modified` file lists the
  CVEs changed in the last eight days, so on top of the snapshot's data it is everything; the producer refuses a delta
  whose `modified` file is dated more than seven days after the base's `as_of` (build a snapshot), and one dated before
  it. The delta's `cache.properties` and `years` repeat the **base's** year dates, not NVD's newer ones: the yearly files
  on the volume are the snapshot's, and a newer date would make DC load an old file under a new date.
- **`retirejs` and `dc-suppressions`** are whole in every package (579,097 and 85,562 bytes on 2026-10-10); a delta
  repeats them.
- **Bounds (the producer's, repeated by the export tool).** A `.meta` is at most 4 KiB; a yearly `.json.gz` at most 1 GiB
  and exactly its `.meta`'s `gzSize`; it unpacks to exactly its `.meta`'s `size` (never over 8 GiB) with its `sha256`, has
  no line over 4 MiB, and starts with an NVD 2.0 header (`"format": "NVD_CVE"`, `"version": "2.0"`, `totalResults`, a
  `vulnerabilities` list). `jsrepository.json` is at most 64 MiB and a JSON object of libraries each with a
  `vulnerabilities` list; the suppressions file at most 32 MiB, well-formed XML with a `suppressions` root, at least one
  `suppress` rule, and no document type declaration or entity; neither has a line over 1 MiB. The export tool refuses a
  file by the same kinds of check (a complete gzip stream, JSON, XML, `.meta` lines, `cache.properties`' keys and times)
  before writing the first byte.

### What is checked beyond the bounds (review of P9-1 and P9-2, 2026-10-09)

The same rules are written once (`common.py` of the feed producer, with an unchanged copy under `scan-runner/vendor/scripts/intel_feed/`) and hold in the producer, in the export tool and, for the
files it reads, in the scan runner's updater.

- **`cache.properties` is read for what it says.** It is printable ASCII and line ends only: Java's `Properties.load` ends
  a line at `\n`, `\r` and `\r\n` and nowhere else, while Python's `splitlines()` also splits at `\x0b`, `\x0c`, `\x1c` to
  `\x1e`, so a file with such a character would show one reader a key the other takes for a comment. Every line is blank,
  a `#` comment from column 0, or `name=value` with one of our names, no name twice. It must hold: `prefix=nvdcve-2.0-`;
  `lastModifiedDate` and `lastModifiedDate.modified` equal to the section's `as_of`; exactly one `lastModifiedDate.<year>`
  per year of the section's `years`, equal to it and to that year's `.meta` (UTC), and no other year; and every date
  between 2002-01-01 and the package's creation (the export: now) plus one day. A delta's year dates are compared with
  the `.meta` files already on the volume.
- **The years run from 2002 to the newest without a hole**, and the newest is the year of `as_of` or the year before (a
  package made in the first days of January may lack the new year's file), and not a year that has not begun.
- **`.meta` files** are ASCII, `size`, `gzSize` and the date are whole numbers or a time, `sha256` is 64 hex digits, the
  date is between 2002 and tomorrow; the producer and the export check each NVD file against its `.meta` (packed size,
  unpacked size, SHA-256, line length, NVD 2.0 header). The producer refuses a `modified` file more than eight days older
  than the package (`--created-at` still dates a rebuild).
- **File names** are matched whole, with ASCII digits (`nvdcve-2.0-2003.meta\n` and `nvdcve-2.0-٢٠٢٠.json.gz` are not
  names of ours).
- **The suppressions file** must be UTF-8 text with no byte order mark and no NUL (a UTF-16 document slips past a text
  search for `<!DOCTYPE`, while expat detects its encoding and expands the entity), is parsed by expat with document types
  and entities refused, and every `suppress` rule must narrow something (`filePath`, `sha1`, `gav`, `packageUrl`, `cpe`,
  `cve`, `cwe`, `vulnerabilityName` or `cvssBelow`); a rule whose only filter is `cvssBelow` of 10 or more suppresses every
  finding of every scan and is refused. Deeply nested JSON or XML is a refusal, not a traceback.
- **A file is verified where it is kept.** The producer copies a local file into the package first and checks the copy, so
  a source that changes between its check and its copy cannot enter the package.
- **Integrity, not authenticity.** An NVD file is checked against the `.meta` that comes from the same server over the same
  connection. That catches damage and half-published files; it does not catch a server that substitutes both. The
  producer therefore follows a redirect of NVD's base address only to the same scheme, host and port (`https` to `http`
  or to another host is refused), and trusts a directory source as much as the directory. The authenticity of the package
  is the manifest's signature (`--pub`), checked from the moment the files are in it.

### On the volume: `depcheck/feed/feed-manifest.json`

`export_scanner_db.py --depcheck` writes, last, `{"schema": 1, "sequence": <package sequence>, "kind": "snapshot" |
"delta", "snapshot_sequence": <the snapshot whose yearly files the volume holds: the package's own, or a delta's
`base_sequence`>, "as_of": <the NVD date>, "files": {<file name>: <SHA-256>, ...}}`, one entry for every file of the
directory. The export and the updater use it so that old data can never sit under newer dates:

- a **delta** is exported only when the volume's `snapshot_sequence` is the delta's `base_sequence`, and the files it leaves
  in place (the yearly files and their `.meta`) are first hashed against the volume's manifest: yearly files of another
  snapshot, or files changed since the export, refuse it. A volume with no readable manifest takes a snapshot, not a delta;
- a package whose sequence is lower than the volume's, or whose NVD date is earlier, is **refused as older** unless
  `--allow-older` (the flag and the rule of the OSV export, INT-02-F4); the same sequence again is a rerun;
- the **updater** requires the manifest and reads only files it lists, with the digest it lists, so the KEV, Retire.js and
  suppressions files (which no `.meta` covers) are the package's; it records `sequence` as `feed_sequence` in
  `updated.json`.

### Attribution (required for each section)

| Section | Source | Licence, checked 2026-10-10 |
|---|---|---|
| `nvd-datafeed` | NVD, NIST | Public domain as a work of the U.S. government. NVD asks for its notice, carried in the entry's `notice`: "This product uses the NVD API but is not endorsed or certified by the NVD." (the wording of the `nvd-cve` entry; the sentence of the NVD API Terms of Use, read 2026-10-16 and chosen by the owner on 2026-10-17: before that the entries said "uses data from the NVD API", the wording of NVD's "Getting Started" page). The entry says the files are NVD's, unmodified, and that `cache.properties` is generated. |
| `retirejs` | Retire.js project, `RetireJS/retire.js` | Apache License 2.0: the repository's `LICENSE.md` and GitHub's licence field both say Apache-2.0; the `repository/` directory carries no licence of its own. The entry names the licence and the project. |
| `dc-suppressions` | OWASP Dependency-Check contributors | Apache License 2.0: the `dependency-check/DependencyCheck` `LICENSE.txt` and README ("Permission to modify and redistribute is granted under the terms of the Apache 2.0 license"). The hosted file states no licence of its own; the entry says the licence is the repository's. |

## 16. `advisory-enrichment` (FEED-ENRICH-01 part 3)

Facts the advisory records do not carry, derived once by the producer (its enrichment step, and the reviewed
output of its LLM enrichment step); no installation computes them, and none calls a model.

- **Line.** `{"advisory_id", "cve", "ecosystem", "package", "kind", "value", "source", "source_url", "evidence",
  "derived_by", "model", "derived_at", "confidence", "reviewed"}`, plus a model row's `custom_id`, `batch_id`,
  `source_sha256`, `cpe`, `original_custom_id`, kept as provenance. `kind` is one of `cpe_product`, `cpe_package`,
  `alias`, `artifact_file_name`, `fixed_version_derived`, `vendor_component`, `affected_classes`, `depends_on`,
  `starter_of`, `range_completion`; `derived_by` one of `rule`, `curated`, `llm`. A line names an advisory or a CVE; a
  model's answer about a CPE product (neither) is stored once per CVE of its `evidence.cves` (at most 20), and its
  `cpe_package` range only on the CVE it was quoted for (`evidence.range_cve`, else the CVE whose OSV record
  `source_url` is, else the one CVE of a one-CVE line; every other CVE gets `range: null`); a `cpe_package` range is
  one interval (`>= 1.0.0, < 1.4.2`, `<= 7.2.0`, `== 1.2.3`, or `*`/null for none), several intervals are several
  rows, read as "or", and a text outside that grammar is read as not comparable (the bridge holds); a package-level
  `alias` (a curated pair, a Maven relocation, two npm packages of one repository) names its `ecosystem` and `package`
  instead. Producer rows of parts 2b and 2d: an `alias` has its own `ecosystem` + `package` as one side and `value` =
  `{ecosystem, package, relation}` as the other (`relation`: `relocation`, `fork`, `rename`, `module_of`, `umbrella`; a
  pair is written once and read both ways), and may name the advisory whose record listed it (`osv_related`);
  `depends_on` / `starter_of` name the advisory that names the module (`ecosystem` + `package` = the module) and carry
  `value` = `{ecosystem, package: <starter or bundle>, relation, depth, via}`; `artifact_file_name` names an advisory and
  carries `value` = `{ecosystem, package, file_stem, file_name, version}` (Maven jars only, `confidence` `medium`).
  A `fixed_version_derived` row of part 2c (`--enrich-fixed-versions`, `derived_by` `rule`, `source` `github_tags`) names
  the advisory and carries `value` = `{ecosystem, package, version}`: for a record with only a last affected version and a
  fix commit on GitHub, the first plain release tag that contains the commit (`evidence`: `repo`, `commits`, `tag`,
  `tag_commit`, `last_affected`, `method`; `confidence` `high` for one commit, `medium` for several). No row where the
  answer is ambiguous (a commit in no tag, an older release line without a fix of its own, a version the registry does not
  list, a monorepo's tags).
- **Applying.** `advisory_enrichment_service.apply_rows`, the writer an import uses too
  (`scripts/import_advisory_enrichment.py`, origin `import:<label>`, for an installation without the feed). Every row is
  upserted by the SHA-256 of its fact (ids, package, kind, value, source, `derived_by`), so the same file twice changes
  nothing. Skipped and counted (`skipped` in the section entry): an unknown `kind` (a newer producer's) or `derived_by`,
  a malformed line, a line with no identity, and **a model's row (`derived_by: llm`) whose `reviewed` is neither `true`
  nor a review record with a non-empty `by`**. The producer refuses to package such a row in the first place. A file
  that cannot be unpacked, or has more than 2,000,000 lines, fails the section and writes nothing; a line over 256 KiB
  is counted as malformed.
- **Reading.** Only in the conservative direction (FEED-ENRICH-01 rule 4; `tests/test_feed_enrich_01_safety.py` pins the
  readers): a `cpe_package` or `alias` naming the finding's package can move a name verdict from `mismatch` towards
  `match` and confirms the package (a refusal for ADV-13 and the AI automatic false positive); a
  `fixed_version_derived` value widens a `<= last affected` range beside the record's own, so more versions count as
  affected and none as patched. Nothing derived closes, dismisses or suggests a false positive.
- **Attribution.** Required: the producer's entry names NVD's CPE configurations, the CVE Program's records and the
  registries it asked, and says the derived values are this project's contribution; a package with model rows says so in
  its modification note.
