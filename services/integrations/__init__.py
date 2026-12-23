"""services/integrations -- the provider-neutral core of the SCM and issue tracker integrations (INTG-03).

Part A (this package's first delivery) is infrastructure with no production caller yet:

- `errors`: the failure classes every provider call is sorted into (moved here from `services/issue_tracker/errors.py`,
  which re-exports them under their old names) and `IntegrationResult` for a connection test;
- `http`: `IntegrationHttp`, one `requests.Session` per connection with fixed timeouts, the pod's proxy and CA bundle,
  the connection's own CA bundle, retries (off until part C2 decides, D6) and no credential in any log or sentence;
- `netcheck`: the address check an administrator's connection address passes before it is saved (D7);
- `urls`: reading a repository address into host and path;
- `providers`: the provider table (only GitLab is enabled in INTG-03, D2);
- `scm.base`: the `ScmProvider` interface. The issue tracker interface stays `services/issue_tracker/base.py` (D1).

Part B adds the connection records and the page, part C2 moves the GitLab paths onto this package. The plan is
`internal plan INTG-03`.
"""
