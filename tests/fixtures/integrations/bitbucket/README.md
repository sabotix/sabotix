# Bitbucket answers for the INTG-08 tests

Bodies `tests/integrations/fake_bitbucket.py` answers with (plan §3.14):

- Bitbucket Cloud (REST 2.0, `api.bitbucket.org/2.0`): `GET /user` (`cloud_user.json`), `GET /workspaces/{workspace}`
  (`cloud_workspace.json`), `GET /repositories/{workspace}?pagelen=1` (`cloud_repositories.json`: a paged answer with
  `size`, `next` and one repository, whose `links.clone` carries a user name as the "Clone" box does), and the error
  body Bitbucket Cloud sends (`cloud_error_401.json`, `cloud_error_403.json`, `cloud_error_404.json`).
- Bitbucket Data Center (REST 1.0, `<address>/rest/api/latest`): `GET /application-properties`, which needs no
  credential (`dc_application_properties.json`), `GET /projects?limit=1` (`dc_projects.json`), `GET /repos?limit=1`
  (`dc_repos.json`), each a page object (`size`, `limit`, `isLastPage`, `start`, `nextPageStart`, `values`), and the
  error body of a refused token (`dc_error_401.json`).

Their shapes follow the published OpenAPI definitions (`api.bitbucket.org/swagger.json`, Data Center
`10.5.swagger.v3.json`; read 2026-10-04, plan section 9). Every value is made up (`octo-corp`, `PAY`, the UUIDs,
dates, the version). The fake server rewrites `next` onto its own origin. No real token is in these files. After the
live acceptance (plan K29), sanitised real answers go to `live/` with UUIDs, `account_id`, e-mail addresses and
`links` removed.
