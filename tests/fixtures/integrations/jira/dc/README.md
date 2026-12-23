# Jira Data Center answers for the INTG-06 part B tests

Bodies `tests/integrations/fake_jira.py` answers with in its Data Center mode (`mode='data_center'`). Their shapes
follow Atlassian's Jira Data Center REST API v2 reference, version 9.17.0 (example bodies, read 2026-10-04; INTG-06
plan §9 [J14], [J15], [J16]); every value is made up (`jira.corp.example`, the `/jira` context path, ids, user names,
e-mail addresses). No answer here came from a real Jira, and none carries a token.

**Corrected on purpose (plan D16):** the 9.17 reference's example bodies show the old status category keys
`in-flight` and `completed`. Jira answers `new`, `indeterminate` and `done` (the same keys as Cloud, [J25]), and these
files use those. Copying the old keys would test the workflow engine against answers Jira does not give.

| File | Answer to |
|---|---|
| `server_info.json` | `GET /rest/api/2/serverInfo` (`deploymentType: DataCenter`, `versionNumbers`; answered without a credential) |
| `myself.json` | `GET /rest/api/2/myself` (`name` and `key`; no `accountId`) |
| `project.json` | `GET /rest/api/2/project/{key}` |
| `project_list.json` | `GET /rest/api/2/project` (a list, not a page) |
| `createmeta_issuetypes.json` | `GET /rest/api/2/issue/createmeta/{key}/issuetypes` (8.4+: `values`, `startAt`, `total`, `isLast`) |
| `createmeta_fields_bug.json` | `GET /rest/api/2/issue/createmeta/{key}/issuetypes/{id}` for Bug: priority and security with `allowedValues` |
| `transitions_resolution.json` | `GET /rest/api/2/issue/{key}/transitions?expand=transitions.fields` (`opsbarSequence`; no `isAvailable`); its Resolve transition requires `resolution`, with Data Center's default resolutions |
| `user.json` | one `GET /rest/api/2/user/assignable/search?username=` result (`name`, `key`, `emailAddress`) |
| `create_issue.json` | `POST /rest/api/2/issue`'s `201` |
| `search.json` | `POST /rest/api/2/search` (`startAt`, `maxResults`, `total`, `issues`; the description is wiki text) |

The status documents per issue type (`GET /project/{key}/statuses`) have the same shape on both editions; the fake
server answers the Cloud file's for both. The rate-limit headers (`X-RateLimit-Limit`, `-Remaining`,
`-Interval-Seconds`, `-FillRate`, `retry-after`; [J16]) are set by the fake server, not stored here.
