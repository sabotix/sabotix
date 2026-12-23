"""The runner agent: a process that asks the dashboard for scan jobs and runs them with an executor.

Standard library only. Importable without `runner.py`: `runner.py register|run|reset-token` loads this package lazily,
and the scan Job path (`checkout`, `run-scanner`, `upload-report`) never imports it.

Modules:
- `protocol`: every wire detail (paths, headers, status codes, field names, the contract number) in one place.
- `config`: the runner's configuration (`config.toml` or the environment), validated with fixed sentences.
- `client`: one HTTP client over `urllib` for the five runner calls.
- `trace`: the per-stage log sender (byte offsets, `Content-Range`, resume after `416`, size limits, masking).
- `loop`: the polling loop (back-off, one job at a time, keepalive, cancel, graceful shutdown).
- `executors.base`: the executor interface the loop drives.
- `cli`: the three subcommands.
"""
