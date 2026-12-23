"""The `kubernetes` executor (RUNNER-01 part 4.2b, design 6.4): a leased job runs as the scan Job the dashboard's direct
path creates, rendered in the runner from the job answer's `pod` and the runner's own cluster configuration.

- `render.py`: the pure Job renderer and its isolation rules, a byte-for-byte copy of the dashboard's
  `services/k8s_job_render.py` (the runner image is built from `scan-runner/` alone and cannot import `services/`).
  Edit the dashboard's file and copy it here (`cp services/k8s_job_render.py
  scan-runner/runner_agent/executors/kubernetes/render.py`); `tests/test_runner_01_render_parity.py` fails while the two
  differ. Part 4.5 deletes the dashboard's file and this copy becomes the only one.
- `cluster.py`: the `[runners.kubernetes]` settings (or their environment variables, `runner_agent.config`).
- `admission.py`: the runner's own rules on the answer, then the renderer's on the Job it is about to create.
- `api.py`: the in-cluster Kubernetes API client (standard library only).
- `lease.py`: the runner lock, a Lease per runner id (part 4.4a, finding F1).
- `executor.py`: `KubernetesExecutor`.
"""
from .executor import CancelUnconfirmed, KubernetesExecutor

__all__ = ('CancelUnconfirmed', 'KubernetesExecutor')
