"""The old name of `services.scm_discovery_service` (INTG-04 part B, D18).

Discovery became provider-neutral (GitLab and GitHub) and moved; this module re-exports it so existing imports and
DISC-01's tests keep working. New code imports `services.scm_discovery_service`.
"""
from services.scm_discovery_service import *  # noqa: F401,F403 -- the old module's names
from services.scm_discovery_service import __all__  # noqa: F401
