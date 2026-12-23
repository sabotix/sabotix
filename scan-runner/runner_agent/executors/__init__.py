"""Executors by name. Part 2.2 adds `in-process` (design 6.3); the `kubernetes` executor is added to AVAILABLE by a
later part."""
import importlib

#: executor name -> (module under runner_agent.executors, class name).
AVAILABLE = {
    'in-process': ('in_process', 'InProcessExecutor'),
    # RUNNER-01 part 4.2b: the scan Job, rendered in the runner (design 6.4).
    'kubernetes': ('kubernetes', 'KubernetesExecutor'),
}


class ExecutorUnavailable(Exception):
    """The configured executor is not part of this runner; the message is a fixed sentence."""


def load(name, options=None, runner=None):
    """The executor `name`, built from its `[runners.<name>]` options and the runner's own configuration (its
    dashboard address, CA file and output limit). Raises ExecutorUnavailable, or config.ConfigError for bad options."""
    entry = AVAILABLE.get(name)
    if entry is None:
        raise ExecutorUnavailable(f'The "{name}" executor is not available in this version of the runner.')
    module_name, class_name = entry
    module = importlib.import_module(f'{__name__}.{module_name}')
    return getattr(module, class_name)(dict(options or {}), runner=runner)
