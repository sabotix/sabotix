# Dependency-Check schema fixture

`dependency-suppression.1.3.xsd` is the unmodified upstream schema downloaded
2026-09-25 (Europe/Istanbul) from:
https://dependency-check.github.io/DependencyCheck/dependency-suppression.1.3.xsd

Upstream: OWASP Dependency-Check (Apache-2.0).
https://github.com/dependency-check/DependencyCheck/blob/main/LICENSE.txt

Tests use this local copy rather than downloading schemas at runtime. Version
1.3 was also accepted by the pinned 12.1.8 Java suppression engine probe
(ADV-05; the probe's evidence is internal and not part of this repository).

## Licence and attribution

The file is byte for byte the one served at the URL above (compared 2026-12-20). OWASP Dependency-Check is licensed
under the Apache License 2.0: [LICENSE-Apache-2.0.txt](LICENSE-Apache-2.0.txt) in this directory is the project's
`LICENSE.txt` (`main`, read 2026-12-20). The project's `NOTICE.txt` gives "Copyright (c) 2012-2026 OWASP
Dependency-Check Contributors. All Rights Reserved." The schema is not modified, so no change notice applies.
