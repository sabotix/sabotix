# Azure DevOps answers for the INTG-07 tests

Bodies `tests/integrations/fake_azure_devops.py` answers with:

- `GET {organization or collection}/_apis/projects?$top=1` (`projects.json`, Projects - List [A12]);
- `GET {organization or collection}/_apis/git/repositories` (`repositories.json`, Repositories - List [A1]): one
  repository named after its project (`Payments/_git/Payments`) and one disabled repository (`isDisabled: true`, no
  `defaultBranch`), which part B leaves out of discovery;
- the Microsoft Entra token endpoint's answers (`token_success.json`, `token_error_invalid_client.json`, the OAuth 2.0
  client credentials flow [A26]); the fake server mints the `access_token` itself;
- an Azure DevOps Server that does not know the requested `api-version` (`server_api_version_out_of_range.json`).

Their shapes follow Microsoft Learn (read 2026-10-04, plan section 9); every value is made up (`fabrikam`, the GUIDs,
dates). After the live acceptance (plan K22), sanitised real answers go to `live/` with GUIDs, e-mail addresses and
descriptors removed.
