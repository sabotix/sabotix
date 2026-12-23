"""Display-only shortening of a CI runner's checkout prefix (FREV-01, review C1).

Dependency-Check reports the file of a finding with the runner's working directory in front
(`/builds/<group>/<project>/package-lock.json?/uri-js:4.4.1`), and its title starts with the same text. The stored
`file_path`, `title` and `unique_id_from_tool` keep that prefix, because the identity of a finding reads it; only the
text a person sees is shortened, by `ci_path`. A title or path that does not start with `/builds/<a>/<b>/` is returned
as it is, and the full value stays in the tooltip.

GitLab runners check a project out at `/builds/<namespace>/<project>/`; a nested group has more segments, and
only the first two are dropped, so such a path still shows what is left of the namespace.
"""
import re

_CI_BUILDS_PREFIX = re.compile(r'^/builds/[^/\s]+/[^/\s]+/')


def ci_path(value):
    """`value` without a leading `/builds/<group>/<project>/`; anything else (or a non-string) unchanged."""
    if not isinstance(value, str):
        return value
    return _CI_BUILDS_PREFIX.sub('', value, count=1)
