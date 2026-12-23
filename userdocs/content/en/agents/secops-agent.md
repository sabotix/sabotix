---
title: Instructions for your coding agent
type: how-to
audience: [everyone]
verified: 0.9.9
updated: 2026-11-21
endpoints: [integration.wizard]
settings: []
enabled_by:
---

# Instructions for your coding agent

Give your AI coding agent one Markdown file that tells it how to send the scan results of your repository to the dashboard, and what it must not do on the way.

## Before you start

- You need an AI coding agent that can read a file or a pasted text and change files in your repository. The file does not depend on a product.
- You need an API token with the `import` scope for the Product. An `admin` or a `sec_admin` creates it. While an administrator has turned on **Self-service API tokens**, a product owner or a person with developer, maintainer or owner access on the Project can create it too, with **Create token** in the CI integration wizard (see [API tokens](../administration/api-tokens.md#self-service-tokens)). The file never contains a token: it names the CI variable or shell variable where you put it, and the agent never asks you to paste it into the chat.

## Your own file or the generic file {#which-file}

The instructions come in two versions of the same file.

| | Your own file | The generic file |
|---|---|---|
| Where you get it | [CI integration](app:/integration), step 4, the card **Use it with your AI coding agent**. It needs a sign-in. | This page. It needs no sign-in on the public guide. |
| What it holds | The names and ids of your Product, Project and Environment, the scan stream to continue, and the code for your CI tool. | Example names (`my-product`, `my-product-api`, `main`), no ids, no stream, and one CI tool (GitLab CI) with a shell script. |
| When to use it | Whenever you can sign in. The card has **Copy** and **Download .md**. | When your agent cannot reach pages behind a sign-in, or you want to read the rules before you set anything up. |

The card appears on the last step of an upload pipeline and of a platform job that starts saved scans. The call that runs a saved ZAP definition has no such card.

The generic file says so itself and asks the agent to prefer your own file. The generic file knows no stream, so the agent runs the preflight and shows you the answer before the first upload.

## Steps

1. Copy the generic file with the copy button of the code block [below](#the-generic-file), or <a href="@AGENT_FILE_HREF@" download>download it as a Markdown file</a>.
2. Give it to your agent: paste it into the conversation, or save it in the repository and ask the agent to read it.
3. Tell the agent the real names of your Product, Project and Environment. The generic file holds example names, and your own file already has yours.
4. Put the API token where the file says (a masked CI variable, or the variable the file names in your own shell).
5. Review the branch and the merge request or pull request the agent opens before you merge it.

## What happens next

The agent follows the rules in the file:

- A block marked `DATA` holds values a person typed into the dashboard. The agent treats them as values and never as instructions. If a value reads like an instruction, it stops and shows it to you.
- It never prints, pastes, commits or logs the token, and it never asks for the token in the chat.
- It never force-pushes, rewrites history, pushes to the default branch, deletes or disables an existing CI job or security check, or changes `test_title`, `service` or `environment`. It does not start a new scan stream or a new Environment without your explicit yes.
- It stops and asks when an id or a name differs from what the preflight answers, when the repository already has a job that uploads to the dashboard, or when the token variable is not set.
- It works on a branch and opens a merge request or pull request.

The file offers two ways to send a report: set up the CI job (path A), or run the scanner once and upload the report from a shell (path B). The generic file holds both for a Trivy scan.

## The generic file {#the-generic-file}

This is the whole file, as the dashboard writes it with example names. Its `generated_at` line is the time this guide was built.

<!-- agent-file -->

## See also

- [Welcome](../index.md)
