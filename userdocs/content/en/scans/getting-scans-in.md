---
title: Getting scans in
type: how-to
audience: [developer, maintainer, owner]
verified: 0.9.13
updated: 2026-12-22
endpoints: [integration.wizard, integration.scanner_index, integration.ci_index]
settings: [CI_RECIPE_IMAGE_OVERRIDES, MANUAL_SCAN_ENABLED]
enabled_by:
---

# Getting scans in

Import security assessment reports into the dashboard using the CI integration wizard, Import API v3, or manual scans.

## Before you start

- You need an account with a grant on the project (direct, team or Product) to pick it in the wizard; the upload itself uses the API token only.
- You need an API token with the `import` scope covering the target product or project.

## Ingestion methods

The dashboard supports three primary ways to ingest security scan data:

1. **CI integration wizard**: Generate copy-paste pipeline snippets that run security tools and upload reports automatically (**Scans › CI integration**).
2. **Import API v3**: Upload reports programmatically over HTTP via [Import API](app:/help/api/v3).
3. **Manual scans**: Execute containerized scan jobs on demand from the dashboard (**Scans › Run scan**). They run only when an administrator has turned on `MANUAL_SCAN_ENABLED`, and need Maintainer access.

An administrator can set up a Project from the start (Product, Project, scan definitions, scan token) with [Add a Project step by step](../projects/customer-onboarding.md).

## CI tools and pipelines {#ci}

The wizard provides automated pipeline configurations for major CI platforms, including GitLab CI, GitHub Actions, Azure DevOps, Bitbucket Pipelines and Jenkins, plus a shell script and a plain curl upload.

Review execution architectures and tool-specific requirements under [How it works](app:/integration/ci). In air-gapped or restricted network environments, an administrator can set container image mirror locations under **Settings › Scans** in the **CI recipes** section, **Recipe images (mirror)** (`CI_RECIPE_IMAGE_OVERRIDES`).

### Dependency-Check and Sonatype OSS Index {#dependency-check-oss-index}

The pipeline the wizard generates for the `Dependency Check Scan` scanner carries two comment lines that start with `Note:`, near the top of the file. They are in every CI tool, in the shell script and in the curl upload.

- The first says that Dependency-Check needs an NVD API key for a timely update of its database: pass `--nvdApiKey "$NVD_API_KEY"`.
- The second says that for Java libraries Dependency-Check can also match by package through Sonatype OSS Index, which needs an account. Keep its credentials in masked CI variables, `$OSS_INDEX_USERNAME` and `$OSS_INDEX_TOKEN`, and add `--ossIndexUsername "$OSS_INDEX_USERNAME" --ossIndexPassword "$OSS_INDEX_TOKEN" --ossIndexRemoteErrorWarnOnly true` to the scanner command. Without them that matching stays off.

The generated command does not contain these options and the dashboard stores no credential: you add the options to the pipeline and the variables to your CI settings yourself. The scanner's page under [Scanner documentation](app:/integration/scanners) says the same in one sentence.

### Shared CI templates {#shared-ci-templates}

Pipelines built from the shared CI templates run these steps:

- **Dependency-Check 12.2.2** runs from one shared template in every flow. When the GitLab variable OSS_INDEX_TOKEN is set, it also asks Sonatype OSS Index, which finds library vulnerabilities by package name and not only by NVD's CPE matching. The Java jar flow no longer runs a Trivy image scan; its Java libraries come from Dependency-Check and OSS Index.
- **Secret scanning**: every flow runs gitleaks over the repository history and uploads the report as **Gitleaks Scan**. Secrets it finds are redacted in the job log, and the job never blocks the pipeline. Each finding is rated by its rule: a generic API key is Medium, every other rule is High, none is Critical. A finding shows the matching line with the secret redacted, so no secret value reaches it.
- SBOM: every flow produces a CycloneDX SBOM with Syft, of the built image for flows that build one, otherwise of the source. It is uploaded as **CycloneDX SBOM** and kept as a job artifact for 30 days. In the dashboard the SBOM fills the component inventory; it opens no findings by itself.
- **SAST for Go and .NET**: these flows ask Sabotix to run a Semgrep scan of the pipeline's commit in its own scan runner, through `POST /api/v3/scans/`. They need the GitLab variable SECOPS_SCAN_TOKEN, a token with the `scan` scope and the Products or Projects it may scan (see [Manage API tokens](../administration/api-tokens.md#generate-an-api-token)). Without the variable, the job logs a skip and ends green. Any other answer ends the job orange (exit code 75, allowed failure), including "a scan is already running".
- **First uploads**: when [repository discovery](../projects/project-management.md#repository-discovery) has just created a Project and an Environment, the first uploads into them are no longer flagged as a problem. This works once the dashboard release that sends `first_stream_in_environment` is live; on an earlier release the first upload is flagged as before.
- **A new scanner**: when the CI template adds a scanner, each Project's first upload of it creates a new stream in an Environment that already exists. It is no longer flagged as a problem either, because the dashboard sends `first_stream_of_scan_type`. A changed stream field (a new title, service or branch) of a scanner the Environment already had is still flagged.

## Supported scanners {#scanners}

The dashboard accepts output from a wide variety of SCA, SAST, DAST, secret, licence and infrastructure-as-code scanners.

The full catalog of supported tools, formats, and parameter options is available in the dashboard under [Scanner documentation](app:/integration/scanners).

## Using the CI wizard

Generate a pipeline configuration for your repository:

1. Open **Scans › CI integration** from the navigation sidebar.
2. Select your CI tool, then pick your scanner (each shows its command, image and report; **Full documentation** opens its page).

    ![Step 1 of the CI integration page, where you choose the CI tool](../img/scans/wizard-step1.png#only-light)
    ![Step 1 of the CI integration page, where you choose the CI tool](../img/scans/wizard-step1-dark.png#only-dark)
3. Define where the findings go:
    - Select a **Product** in the picker (the product must already exist); type to search.
    - Choose an existing **Project** or type a new project name. New projects are created automatically upon the first upload.
    - Choose an existing **Environment** or type a new environment name. Environments separate findings across lifecycle stages, whereas branches do not.
    - If the Environment already has streams for that scanner, the **Scan stream** section appears: choose to **Continue the existing stream** or select **Start a new stream**.
    - A line under **Project** and under **Environment** says, as you type, whether the name exists (**Existing project**, **Existing environment**) or is new and created at the first upload. Names match as the import matches them: spaces around a name are ignored but case counts, so `Monarch-api` is new next to `monarch-api`. A close name gets **Did you mean** and a **Use it** button. A former name of a Project or Environment reads **Former name of** the current one: the import reaches it through the rename history.
    - **Advanced: name of the stream** stays closed unless a value differs from its default; a line under it shows the stream. **Stream name** is sent as `test_title`; an empty **Service** becomes the Project's name without the Product prefix.
    - For GitLab, **Runner tags** are optional, comma-separated (at most ten). They are written as `tags:` into every job. Leave the field empty if your runners take untagged jobs; a job without the tag a runner asks for waits for one in vain.
    - For ZAP on GitLab, step 3 also offers **Ask Sabotix to run the saved definition**: the job calls the platform to run a saved ZAP definition and uploads nothing. See [DAST from CI](dast-from-ci.md#wizard).
    - **Never block the pipeline** is on by default (below). Turn it off to let a failed scan or upload stop the pipeline.

    ![CI integration step 3: where the findings go](../img/scans/wizard-options.png#only-light)
    ![CI integration step 3: where the findings go](../img/scans/wizard-options-dark.png#only-dark)
4. Generate and store the pipeline code:
    - Copy the generated code or select download to save the pipeline file.
    - Store your API token as a CI secret variable in your repository. The generated code contains no secret tokens.
    - Administrators and security administrators can generate a dedicated token directly on this step by selecting **Create a token for this pipeline**. The token has the `import` scope and a row for the Project when the Project exists, so it covers no other Project of the Product. When the Project does not exist yet, the row is for the Product, and the page says which before and after you create it.
    - With [self-service tokens](../administration/api-tokens.md#self-service-tokens) on, a person with developer access or higher on an existing Project gets the button too and chooses **Expires after**. For a Project that does not exist yet the token is for the Product, which needs the `po` role and a grant on it; anyone else is told they cannot create a token for this selection.
    - Select **Add another scanner to this pipeline** to go back to the scanner step with your other choices kept. Add only the new scanner's jobs or steps to the file you already have.
    - Select **CI upload health of this project** to check later that the reports arrive.

    ![The Pipeline code step with the generated GitLab CI file for Trivy](../img/scans/wizard-code.png#only-light)
    ![The Pipeline code step with the generated GitLab CI file for Trivy](../img/scans/wizard-code-dark.png#only-dark)

When a scanner needs credentials of its own, the **What this scanner needs** card lists the CI/CD variable names, for example `$NVD_API_KEY` for Dependency-Check or `$SNYK_TOKEN` for Snyk. Only names appear: store the values as masked variables yourself. A CI tool card whose pipeline runs the scanner in a container carries a chip that says the runner must be able to run containers. If the Project has saved scan definitions, a band says so and adds that this pipeline does not read them. On GitLab, [Start the saved scans from the CI wizard](../projects/customer-onboarding.md#platform-mode) lets the platform run them instead.

### What the generated pipelines do {#generated-pipelines}

- **Secrets stay out of Gitleaks reports.** The Gitleaks job redacts the secret values, so they are neither in the report file the job keeps nor in the upload.
- **History scanners get the full history.** Gitleaks and Trufflehog get a full clone, so a shallow clone cannot make an upload that closes old findings close a secret that lives in an older commit.
- **A scan or upload that fails does not stop the pipeline.** It shows as a warning, and a failed scan's partial report is deleted, so the next step cannot upload it. The step 4 chip says **Never blocks the pipeline** or **A failure stops the pipeline**. The plain curl upload has no switch.

Pipelines you generated before this change keep their old code. Generate them again and replace the file to get the redaction and the full clone.

A name goes into the generated pipeline code, so names are checked: the wizard and the Import API refuse a Product, Project, Environment, test title or service name that holds a line break or another control character, an invisible or direction-changing character (the zero-width characters, the byte order mark, and left-to-right and right-to-left embeddings, overrides and isolates), or that looks like a secret such as a token or an address with credentials. The refusal names the field and never repeats the value. The left-to-right mark and the right-to-left mark stay allowed.

## Closing old findings

When scan reports are reimported into an existing stream, the dashboard evaluates finding lifecycle states:

- **Closing old findings**: Findings of the same stream that a new report no longer contains are closed only when the upload asks for it (`close_old_findings=true`, the wizard's **Close findings the report no longer contains** option). Step 4 tells you whether the generated code closes; some scanners never close.
- **Stream identity consistency**: A scan stream is defined by its environment, scan tool, test title, and service. Keep these identical across pipeline runs so findings stay tracked and close correctly.
- **Trivy Kubernetes reports**: a cluster scan run with `--skip-images` still reports the cluster's own components (control plane and node components). The dashboard no longer reads that as an image scan, so an upload that closes old findings does not close the cluster stream's image vulnerabilities. A secret found in a manifest (a ConfigMap's data or a workload's environment) keeps its identity from one upload to the next, so a new upload updates the finding instead of opening a new one and closing the old.

## CI upload health {#ci-upload-health}

If a pipeline stops sending a scanner's report, that scanner's findings go stale without a warning. The **CI upload health** page under **Operations** shows, for each project and scanner, whether uploads are arriving, and why the last one failed. See [CI upload health](ci-upload-health.md).

## What happens next

- Once the pipeline runs in your repository, imported findings appear immediately on the project page and the findings workbench.
- Review upload status, tool versions, and finding changes under **Detailed Import History** on the project page.

## See also

- [Welcome](../index.md)
