# ADV-13 content check fixtures

The ADV-06 research's hand-checked examples (organizer, 2026-09-29), locked for `tests/test_adv_13_content_check.py`.

- `examples.json`: 18 pairs, the 13 hand-verified examples plus 5 instructive cases from the research. Each has the
  finding's artifact and version, the advisory package, its vulnerable ranges, the advisory version compared, and the
  research's outcome and numbers (shared, coverage, relocated). Production finding ids are left out.
- `<ecosystem>__<group>__<artifact>__<version>.paths.gz`: an artifact's code paths, one per line, gzipped. That is
  exactly what `n_artifact_content_index` stores. They were produced by `advisory_content_service.maven_paths` and
  `pypi_wheel_paths` from the published artifacts (Maven Central, PyPI). No jar or wheel is committed.
- `*.versions.json`: the published version lists (`maven-metadata.xml`, PyPI JSON) the version choice reads, as they
  were on 2026-09-29.

**`litellm` version.** The research compared `litellm-proxy-extras` 0.1.0 and `litellm-enterprise` 0.1.1 with
`litellm` 0.1.0 and 0.1.1, because the numbers coincided. The organizer's rule prefers the finding's own version only
within one version family; across packages it takes the highest vulnerable version. `advisory_version_chosen` is
therefore 1.83.14, and the research's pick is kept as `research_version_chosen`. The outcome is unchanged: `disjoint`.

The artifacts are the projects' own (Apache-2.0, MIT and similar). Only file paths inside them are kept here.
