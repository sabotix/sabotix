# GitHub answers for the INTG-04 tests

Bodies `tests/integrations/fake_github.py` answers with: `GET /app` (`app.json`),
`GET /installation/repositories` (`installation_repositories.json`), `GET /user` (`user.json`) and `GET /user/repos`
(`user_repos.json`); `repository.json` is one `GET /repos/{owner}/{repo}` answer, the shape part B's discovery tests
build their repositories from. Their shapes follow GitHub's REST documentation (read 2026-10-04); every value is made up
(`octo-corp`, ids, dates). After the live acceptance (plan §5), sanitised real answers go to `live/` with tokens,
e-mail addresses, `node_id`s and user ids removed.
