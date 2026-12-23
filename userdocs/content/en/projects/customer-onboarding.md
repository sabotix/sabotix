---
title: Add a Project step by step
type: how-to
audience:
  - sec_admin
  - admin
verified: 0.9.9
updated: 2026-12-22
endpoints:
  - onboarding.index
  - onboarding.product
  - onboarding.repository
  - onboarding.result
  - onboarding.definitions
  - onboarding.token
  - onboarding.ci
  - onboarding.ci_file
settings:
  - MANUAL_SCAN_PUBLIC_CLONE_ENABLED
enabled_by:
---

# Add a Project step by step {#onboard-a-customer}

Add a Project in one guided flow: a Product, a Project with its repository, starter scan definitions, a scan token and the GitLab CI snippet that starts the scans.

## Before you start {#before-you-start}

- You need the `admin` or `sec_admin` role. Anyone else, a Project owner included, gets an access error.
- The wizard has to be able to read the repository. For a private repository, or one on your own server, add the GitLab, GitHub, Azure DevOps or Bitbucket connection first (see [Integrations overview](../integrations/overview.md)).
- A public repository on github.com or gitlab.com needs no connection while Run scan and **Scan public repositories without a token** (`MANUAL_SCAN_PUBLIC_CLONE_ENABLED`, **Settings › Scans › Runner**) are on and its host has no connection, a disabled one included (see [Scanning a public repository without a token](../scans/manual-scans.md#public-repository)).
- Manual scans should be switched on, or the platform refuses the scans your pipeline asks for. You can still finish the wizard without them.

## Steps {#steps}

Open **Inventory › Project management** and select **Add a Project step by step**. The page that opens, with the same name, also lists the Projects you have not finished (see [Resuming](#resuming)). Five steps follow, and the strip at the top shows where you are. Each step writes only when you save it.

### 1. Product {#product}

Choose an existing **Product**, or keep **New product…** and type a **New product name**, then select **Continue**. A new Product follows the same name rules as on [Project management](project-management.md#creating-a-product), and you become its owner.

### 2. Project and repository {#repository}

1. Type the repository's path, such as `group/project`, or its address on the connection's own host, into **Repository**. If you have more than one connection, pick it under **Connection**. For a public repository that needs no connection, type its full address, such as `https://github.com/owner/repository`; the wizard reads it without a token. Any other address is refused.
2. Select **Look up**. The review shows the **Project name** and **Environment name** the wizard would write, and says whether each already exists. An existing Project or Environment is extended, never duplicated.
3. Check the names, then select **Save Project and repository**.

The Environment name defaults to `Development`, the name the CI templates send. If the Environment already has another repository address, it stays unless you tick the box that offers the host's address. To continue with a Project the Product already has, use the chips under **Or continue with a Project this Product already has**.

### 3. Scan definitions {#definitions}

The step offers three presets: `gitleaks-default`, `trivy-default` and `semgrep-default`. Their options are empty, so each runs with this installation's own defaults, and no report says the Project skips something nobody chose. Select **Create the ticked definitions**.

A preset the Project already has is marked **Exists** and is never made twice. A preset whose scanner this installation cannot run is greyed, with the reason. Edit a definition afterwards on its own page. **Skip to the token** leaves the step.

### 4. Scan token {#token}

Check the **Token name**, which starts as `onb-` and the Project's name, and select **Create the token**. The token has the `scan` scope and covers only this Project. It starts scans and does nothing else.

The value appears once, on the page that answers the button. Select **Copy** and store it in your CI as a masked CI/CD variable named `$SECOPS_SCAN_TOKEN`. The dashboard cannot show it again, and the API tokens page cannot either. A name that is already taken makes no second token. Live `scan` tokens that already cover the Project are listed, so you can skip the step if your CI has one.

### 5. CI snippet {#ci}

The step writes a GitLab CI job that asks the platform to run each chosen definition on the default branch. Pick the **Environment** and the **Scan definitions to start**, and select **Update the snippet** to rewrite it.

1. Add the masked variable `$SECOPS_SCAN_TOKEN` to the GitLab project and give it the token from step 4.
2. Add the job to `.gitlab-ci.yml` and push.

If the repository is on a host that does not run GitLab CI jobs, such as github.com, the step says so. You can leave the step and select **Run a scan now** on the result page.

The snippet never holds a token. When the platform refuses a call, the job prints the reason and ends with exit code 75, which GitLab shows as a warning, not a failed pipeline. Select **Done: show the result** when you finish.

## Start the saved scans from the CI wizard {#platform-mode}

The **Scans › CI integration** wizard has a third mode that writes the same job as step 5. Use it when the Project and its saved scan definitions already exist and you want the platform, not your runner, to run the scanners. The job runs no scanner and uploads no report. Choose an upload mode when a scanner has to run in your pipeline or the report comes from elsewhere. In this version the mode is for GitLab only.

1. In step 2, under **Or start a saved scan on the platform**, select **Start a saved scan definition**. In step 3 you can instead choose **Start a saved scan definition on the platform**.
2. Pick the Product, Project and Environment. If the Project does not exist yet, the page says to create it and its definitions first. Administrators and security administrators also get a link to this wizard.
3. Tick the definitions under **Scan definitions to start**, then select **Generate the pipeline**.
4. Copy the code. The wizard is open to every signed-in role; to get a token, select **Create a scan token for this Project**. Only administrators and security administrators see that button, and everyone else asks one of them. The token has the `scan` scope, covers only that Project and is shown once.

The job runs on your default branch only. Each scan writes its own scan stream and closes no finding.

## What happens next {#what-happens-next}

The result page lists each step as **Done**, **Missing** or **Blocked**. **Continue** at the top leads to the first step that is not done, and **Run a scan now** opens Run scan for the Project's repository. **Where to go next** links to the Project page, its scan definitions, API tokens, a scan run, schedules and [CI upload health](../scans/ci-upload-health.md).

The snippet only starts scans on the platform. To run a scanner in your own CI and upload its report, open the CI wizard from the same page (see [Getting scans in](../scans/getting-scans-in.md#ci)).

Each step you finish writes an `onboarding_step` row to the audit log, so one filter shows the whole setup.

### Resuming {#resuming}

The wizard stores no progress. **Not finished yet** lists the Projects that have a repository address but no scan definition, or no live token that covers them. It reads this from the data. Select **Continue** on a row to go to the first missing step.

## See also {#see-also}

- [Project management, access, and repository discovery](project-management.md)
- [Getting scans in](../scans/getting-scans-in.md)
- [Manage API tokens](../administration/api-tokens.md)
