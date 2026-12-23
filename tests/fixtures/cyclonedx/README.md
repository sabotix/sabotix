# CycloneDX 1.6 JSON schema (vendored, offline)

Used by `tests/test_inv_02_f1_cyclonedx_schema.py` (INV-02-F1). Source: the official CycloneDX specification repository,
release tag `1.6.2`, directory `schema/`, e.g.
https://raw.githubusercontent.com/CycloneDX/specification/1.6.2/schema/bom-1.6.schema.json
(downloaded 2026-10-24, unmodified; `bom-1.6.schema.json` references only the other two files).

| File | Bytes | SHA-256 |
|---|---|---|
| bom-1.6.schema.json | 262666 | 18f57f7482593bad9f21b4feed09084640cbeff419d62ad5090c5ceccca5b37d |
| spdx.schema.json | 14830 | c41917196639055e9f9670811bac23ef777732144f3ff5a2f39686f61580dbe6 |
| jsf-0.82.schema.json | 8058 | 8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae |

## Licence and attribution

All three files come unmodified from the CycloneDX specification repository
(https://github.com/CycloneDX/specification), tag `1.6.2`, directory `schema/`. Their bytes were compared with the
files at that tag on 2026-12-20 and are identical. The repository's README says: "CycloneDX Specification is
Copyright (c) OWASP Foundation. All Rights Reserved. Permission to modify and redistribute is granted under the
terms of the Apache License 2.0", and that "the CycloneDX schemas in this repository ... are available under the
Apache 2.0 license". The repository's `LICENSE` at tag `1.6.2` (Apache License 2.0, "Copyright OWASP Foundation") is
[LICENSE-Apache-2.0.txt](LICENSE-Apache-2.0.txt) in this directory, byte for byte. The repository has no `NOTICE` file
at that tag.

| File | Origin | Licence |
|---|---|---|
| bom-1.6.schema.json | CycloneDX specification, `schema/bom-1.6.schema.json`; its own `$comment` says "published under the terms of the Apache License 2.0" | Apache-2.0, Copyright OWASP Foundation |
| jsf-0.82.schema.json | the same repository, `schema/jsf-0.82.schema.json`; its `$comment` says it "is published under the terms of the Apache License 2.0" and that JSF "was developed by Anders Rundgren ... as a part of the OpenKeyStore project" | Apache-2.0 (as stated in the file) |
| spdx.schema.json | the same repository, `schema/spdx.schema.json`; an enumeration of SPDX licence identifiers (`$comment` "v1.0-3.24.0", i.e. generated from SPDX License List 3.24.0) | distributed by the CycloneDX repository under Apache-2.0; the licence of the SPDX License List itself was **not established** from a first-party statement (no licence file in the `spdx/license-list-data` or `spdx/license-list-XML` repositories, read 2026-12-20); the file holds short identifiers only |
