<p align="center"><img src="site/landing/assets/logo.svg" alt="" width="88"></p>

# Sabotix

Self-hosted vulnerability management. Sabotix collects the reports of your security scanners, merges the findings, scores them from 0 to 1000 with the context of the project and public threat intelligence, and keeps the decisions with people.

[Website](https://sabotix.app) · [User guide](https://docs.sabotix.app/en/) · [Türkçe rehber](https://docs.sabotix.app/tr/) · [Changelog](CHANGELOG.md)

![The triage queue: findings of a sample project ordered by risk score, with severity, SLA status and age](userdocs/content/en/img/findings/triage.png)

## Try it

You need Docker with Compose, a clone of this repository and about 10 GB of disk.

```sh
git clone https://github.com/sabotix/sabotix.git
cd sabotix/deploy/compose
docker compose -f compose.yml -f build.compose.yml up -d --wait --build
docker compose run --rm init show
```

The first start builds the images from source. The last command prints the temporary password of the user `admin`. Open <http://localhost:8080> and select **Continue**.

This is a trial installation: one machine, plain http on `127.0.0.1`, no backup. The [Docker Compose guide](userdocs/content/en/install/try-with-docker-compose.md) has the requirements; [its second page](userdocs/content/en/install/maintain-docker-compose.md) covers upgrade, backup and removal. For Kubernetes there are Helm charts in [charts/](charts/README.md); they are new and have not run with the released image yet.

## What it does

- **Collects.** Reads the reports of more than twenty scanners (Trivy, Semgrep, Snyk, SARIF, ZAP, Gitleaks, CycloneDX and others) from CI, an API or an upload, and runs scans itself. A parser builder covers the formats that are not built in.
- **Prioritises.** Combines severity, the project's context, EPSS and the CISA KEV catalogue into one score, with SLA deadlines.
- **Decides.** False-positive and risk-acceptance requests go through approval, and nobody approves their own. AI review is optional, off by default, and uses a provider you choose.
- **Connects.** GitLab, GitHub, Azure DevOps, Bitbucket, Jira, e-mail, Slack, Microsoft Teams and SIEM.
- **Reports.** Posture and flow analytics, scan reports, scheduled reports and an audit log.

![A project list with grades, severity mix and mitigation](userdocs/content/en/img/start/overview.png)

## Good to know

- Everything is open source. There is no enterprise edition and no licence key. The code still has a licence page and an intel feed client from an earlier plan; both are inactive, leave them off.
- No default setting contacts a host of this project. **Integrations › Connected features** lists every outbound connection and whether it is on.
- It is a Flask application on Python 3.13 and PostgreSQL 18, with Keycloak for sign-in.

## Taking part

- Questions, bugs and ideas: [open an issue](https://github.com/sabotix/sabotix/issues). See [SUPPORT.md](SUPPORT.md).
- Vulnerabilities: report them privately, as [SECURITY.md](SECURITY.md) describes.
- Code: pull requests are not merged yet; [CONTRIBUTING.md](CONTRIBUTING.md) says why and what comes first. A new version appears about once a month. The [Code of Conduct](CODE_OF_CONDUCT.md) applies.

## Licence

[AGPL-3.0-only](LICENSE). The name and logo are covered by [TRADEMARKS.md](TRADEMARKS.md). Third-party components are listed in [NOTICE](NOTICE) and [third_party/](third_party/).
