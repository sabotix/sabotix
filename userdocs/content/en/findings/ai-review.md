---
title: AI review
type: concept
audience: [everyone]
verified: 0.9.12
updated: 2026-11-21
endpoints: [projects.finding_details]
settings: [AI_REVIEW_ENABLED, AI_FP_AUTO_APPLY_ENABLED, AI_FP_CONFIDENCE_THRESHOLD, AI_FP_MIN_ASSESSED_SAMPLES, AI_FP_MIN_PRECISION]
enabled_by: AI_REVIEW_ENABLED
---

# AI review

AI review asks a language model to look at a finding and say whether it looks like a real problem or a false positive. It gives a person a verdict and a confidence to check; it does not replace the person's decision.

## How AI review works {#how-ai-review-works}

AI review is off by default. An administrator turns it on (`AI_REVIEW_ENABLED`, see [AI review settings](../administration/ai-review-settings.md)).

A review starts in three ways:

- A scan import: new Critical, High and Medium findings are reviewed in the background after the import.
- A person's decision: when someone marks a finding as a false positive or as risk accepted, the AI checks that decision (see "Reviewing human decisions" below).
- A retry: a person retries a review that failed or could not decide.

A catch-up job runs every minute. It reviews Critical, High and Medium findings created in the last 3 days that have no review yet or whose review failed. Older findings are left alone, so a long outage does not leave a backlog for the job to work through.

Some findings are never sent:

- A finding with the `license` classification: a licence finding is a policy question, not a vulnerability, and the card says **License findings are not AI-reviewed.**
- A finding from an operating-system package.
- A finding with neither a source location nor package metadata, for example a DAST result such as a ZAP alert. Nothing is sent to a model, and the card reads **Not applicable**: AI review does not apply to this finding, and a person triages it.
- A finding in a Product, Project or Environment where AI review is switched off. Each of them can be set to **Use Global Setting**, **Enabled** or **Disabled**; the most specific setting wins. **Enabled** does not override the global switch: with `AI_REVIEW_ENABLED` off, nothing is reviewed.

A source code finding is reviewed with the file at the scanned commit. When its path is not a file of the repository at all (for example a secret found in a container image layer or in a package cache such as `/root/.cache/uv/...`), the application does not ask the source host for it. The review runs on the scanner's matched fragment and the description, the prompt says the file is not in the repository, and no **Reviewed without source** case is opened, because nothing a person could retrieve is missing. Such a review cannot overturn a person's decision.

## Reading review results {#reading-review-results}

The result is in the **AI Assessment** card on the finding page.

- State: a badge shows **In Progress**, **Needs Review**, **Failed** or **Not yet reviewed**. A finished review shows the AI's verdict. While it runs, the card reads **AI Review in Progress...**. When the AI could not decide on the evidence it had, the card reads **AI review needs a person**, with its reasoning.
- Confidence: a small meter shows the model's confidence as a percentage, green from 85%, yellow from 60% and red below that.
- Reasoning: the AI's explanation is shown on the card. When the suggestion rests on an advisory package mismatch, the card also lists the finding's package and version next to the packages the advisory affects. When the advisory data confirms the package mismatch, the card says **Machine verified against advisory data.**

![The AI Assessment card: the AI's verdict, a confidence meter, "Machine verified against advisory data" and a pointer to the Decision card](../img/findings/ai-review-card.png#only-light)
![The AI Assessment card: the AI's verdict, a confidence meter, "Machine verified against advisory data" and a pointer to the Decision card](../img/findings/ai-review-card-dark.png#only-dark)

## Applying a false positive suggestion {#applying-false-positive-recommendations}

When the AI concludes that a finding is probably a false positive, its line on the finding page's [Decision card](finding-page.md#decision-card) shows **False positive** with the confidence and a reason; the reasoning is under the line's **Details**.

To act on it you need developer access or higher on the finding's Project, or the `admin` or `sec_admin` role. Anyone else sees **Developer access is required to decide.**

1. Read the reason and the reasoning, and edit the prefilled **Reason** if you want.
2. Select **Mark false positive**.
3. Select **Confirm** in the card.

The finding is marked as a false positive with your reason as the justification, and it leaves the open counts. If an `admin` or `sec_admin` decides, that also counts as a human assessment of the review: **Correct** for **Mark false positive**, **Incorrect** for **Valid — keep open**.

## Automatic false positives {#automated-false-positive-gate}

Automatic false positives (`AI_FP_AUTO_APPLY_ENABLED`) are off by default. When an administrator turns them on, the AI Review Bot can mark a finding as a false positive without a person, but only when every one of these holds:

- The review is a triage review whose reason is an advisory package mismatch, and the advisory data confirmed the mismatch. The finding's advisory verdict must still be a mismatch when the finding is closed.
- The model's confidence is at least `AI_FP_CONFIDENCE_THRESHOLD` (default 0.95).
- The review's cohort (prompt version, reason, model and evidence quality) has at least `AI_FP_MIN_ASSESSED_SAMPLES` suggestions (default 50) that an `admin` or `sec_admin` assessed, and their precision, as a lower bound, reaches `AI_FP_MIN_PRECISION` (default 0.99).
- The finding is not on the CISA KEV list, not urgent and not Critical, and it has a risk level and a risk score that is up to date.
- The advisory content check did not find the advisory package's code in the finding's artifact, and no package-level match confirms the CVE for this package.
- The finding is still open: a person who closed it in the meantime is not overruled.

The **Automation status** panel on the settings page shows each cohort and how far it is from being allowed.

## Reviewing human decisions {#reviewing-human-decisions}

The AI also checks a person's false positive or risk acceptance decision. If it flags the decision, the decision is reverted. In every outcome (confirmed, overturned or left for a person) the AI Review Bot adds a note to the finding, and an e-mail goes to the person who decided and to everyone with developer access or higher on the Project. Three things limit a reversal:

- A decision made by an `admin` or a `sec_admin` is kept even when the AI flags it; the note says it was overridden. For a risk acceptance, the role of the person who approved it counts, not the requester's.
- A reversal needs a strict, well-evidenced answer: confidence at least `AI_FP_CONFIDENCE_THRESHOLD`, authoritative or corroborated evidence, and, for source code findings, the source at the commit the scan saw. Without that, the decision stays and the review ends as **Needs Review**.
- When the AI cannot validate a decision, the decision stays as it is and a case is opened in the [Review queue](review-queue.md).

## Human assessment {#human-assessment-and-feedback}

On a completed review, an `admin` or `sec_admin` sees **Human assessment** with **Correct** and **Incorrect** buttons. The choice is recorded with the person's name and written to the audit log. These assessments are the samples that automatic false positives count.

## Retries and limits {#retries-and-rate-limits}

When a review fails, the card reads **AI Review Failed** (or **Latest AI review attempt failed** when an earlier completed review is still shown). On a failed review, and on one that ended as **Needs Review**, a maintainer or owner of the Project, an `admin` or a `sec_admin` sees a **Retry** button.

When a provider says its quota is used up, the dashboard stops using that provider for 30 minutes and uses the others; reviews continue while one provider is usable. A daily token budget, if an administrator set one, refuses calls once it is used.

Only an installation that was set up to require a licence has this limit. An installation whose licence limits the included AI service makes no more reviews through it once the limit is used up. The card then shows **The included AI service has reached its review limit for this period** and offers no **Retry**. The limit stops only the included AI service: while one of your own providers works, reviews go through, and the card shows no notice and keeps **Retry**. See [AI review settings](../administration/ai-review-settings.md#before-you-start).

## See also {#see-also}

- [Findings workbench](workbench.md)
- [Triage and My queue](triage-and-my-queue.md)
- [Automatic risk rules](../governance/automatic-risk-rules.md)
