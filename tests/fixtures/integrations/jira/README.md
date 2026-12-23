# Jira Cloud answers for the INTG-05 part C tests

Bodies `tests/integrations/fake_jira.py` answers with. Their shapes follow Atlassian's Jira Cloud REST v3
documentation (example bodies, read 2026-10-04; plan §9 [J1]-[J7]); every value is made up (`acme`, ids, account ids,
e-mail addresses). No answer here came from a real Jira site, and none carries a token.

| File | Answer to |
|---|---|
| `project.json` | `GET /rest/api/3/project/{key}` |
| `createmeta_issuetypes.json` | `GET /rest/api/3/issue/createmeta/{key}/issuetypes` (Cloud's `issueTypes` page) |
| `createmeta_fields_bug.json` | `GET /rest/api/3/issue/createmeta/{key}/issuetypes/{id}` for Bug: priority and security with `allowedValues` |
| `createmeta_fields_incident.json` | the same for Incident: a required custom field without a default |
| `project_statuses.json` | `GET /rest/api/3/project/{key}/statuses` (statuses per issue type, with their category) |
| `myself.json` | `GET /rest/api/3/myself` (the e-mail hidden, as by default [J4]) |
| `server_info.json` | `GET /rest/api/3/serverInfo` |
| `transitions_simple.json` | `GET /rest/api/3/issue/{key}/transitions?expand=transitions.fields`, a workflow whose Done transition needs nothing |
| `transitions_resolution.json` | the same, a workflow whose Done transition requires `resolution` (no default) |
| `user_visible.json` / `user_hidden.json` | one `GET /rest/api/3/user/assignable/search` result, the e-mail visible / hidden |
| `create_issue.json` | `POST /rest/api/3/issue`'s `201` |
| `remote_link.json` | `POST /rest/api/3/issue/{key}/remotelink`'s answer |

`search/jql` pages (`issues`, `nextPageToken`, `isLast`; no `total`) are built by the fake server from its issues.
