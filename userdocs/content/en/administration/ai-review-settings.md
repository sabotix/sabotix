---
title: AI review settings
type: how-to
audience: [admin, sec_admin]
verified: 0.9.13
updated: 2026-12-22
endpoints:
  - config.settings
  - config.test_ai_review
settings:
  - AI_REVIEW_ENABLED
  - OPENROUTER_ENABLED
  - OPENAI_API_KEY
  - AI_REVIEW_MODEL
  - AI_REVIEW_MODEL_TRIAGE
  - AI_REVIEW_MODEL_DECISION
  - OPENROUTER_MAX_TOKENS
  - AI_REVIEW_MAX_CONCURRENT_JOBS
  - OPENROUTER_PROVIDER_ORDER
  - OPENROUTER_PROVIDER_IGNORE
  - OPENROUTER_PROVIDER_SORT
  - OPENROUTER_PROVIDER_ALLOW_FALLBACKS
  - GOOGLE_AI_STUDIO_API_KEY
  - GOOGLE_AI_STUDIO_MODEL
  - GOOGLE_AI_STUDIO_MODEL_TRIAGE
  - GOOGLE_AI_STUDIO_MODEL_DECISION
  - CUSTOM_OPENAI_ENABLED
  - CUSTOM_OPENAI_ENDPOINT
  - CUSTOM_OPENAI_MODEL
  - CUSTOM_OPENAI_API_KEY
  - CUSTOM_OPENAI_MAX_TOKENS
  - OPENROUTER_PRIORITY
  - GOOGLE_AI_STUDIO_PRIORITY
  - CUSTOM_OPENAI_PRIORITY
  - AI_FP_AUTO_APPLY_ENABLED
  - AI_FP_CONFIDENCE_THRESHOLD
  - AI_FP_MIN_ASSESSED_SAMPLES
  - AI_FP_MIN_PRECISION
  - AI_REVIEW_REQUIRE_SCANNED_COMMIT
  - AI_REVIEW_DAILY_TOKEN_BUDGET
  - AI_REVIEW_PROJECT_DAILY_TOKEN_BUDGET
  - AI_REVIEW_CACHE_TTL_SECONDS
  - AI_REVIEW_SINGLE_FLIGHT_LEASE_SECONDS
  - AI_REVIEW_SINGLE_FLIGHT_WAIT_SECONDS
  - AI_REVIEW_MAX_CODE_CHARS
  - AI_REVIEW_MAX_DESCRIPTION_CHARS
  - AI_REVIEW_MAX_NOTE_CHARS
  - AI_REVIEW_MAX_PROMPT_CHARS
  - AI_REVIEW_LOG_PROMPTS
enabled_by: AI_REVIEW_ENABLED
---

# AI review settings

Turn AI review on, connect the providers it uses, set their order, and limit what it may use.

## Before you start {#before-you-start}

- An `admin` or a security administrator (`sec_admin`) can open **Settings › AI review** and change its settings. A Manager (`manager`) can open the page and change nothing on it; other roles cannot open it. The one exception is **Write prompts to the log** (`AI_REVIEW_LOG_PROMPTS`), which only an `admin` can change.
- AI review is off until you turn it on.
- Every value is applied as soon as you save it.
- AI review needs no licence. It sends findings only to the providers you connect below, with your own keys.
- The included AI service is not offered. This page shows its card only once the intel feed address and key are set; connect one of your own providers instead.
- Only an installation that was set up to require a licence has the licence notices below. Whether an installation requires a licence is decided when the dashboard is installed; no setting on a page turns it on. Without that, none of them appears.
    - If the installation's licence does not include AI review, the page says so and no finding is sent for AI review, whatever these settings say. The settings are kept.
    - A licence can limit how many AI reviews the installation may make.
    - With a limit, the AI review page shows a band such as "Included AI service reviews used: 40 of 100." (your numbers differ) with the period, and when the limit is reached "The included AI service has used its 100 reviews for this period." Over a monthly limit the page gives the day the count starts again; over a limit for the whole licence it says new reviews wait until a licence with a higher limit is installed. Reviews the limit stopped are taken again once it allows, for findings created in the last 3 days.
    - `admin` and `sec_admin` also see **AI review limit reached for this period** in the band above every page, with a link to the licence page.

## Turn AI review on {#general}

1. Open **Settings** › **AI review**.

    ![The AI review settings page with the General tab and the provider tabs](../img/administration/ai-settings.png#only-light)
    ![The AI review settings page with the General tab and the provider tabs](../img/administration/ai-settings-dark.png#only-dark)
2. Under **General**, turn on **AI review** (`AI_REVIEW_ENABLED`, default off).
3. Connect at least one provider as described below, then select **Save changes**.

## Connect the providers {#providers}

The dashboard can use three providers. Each has its own section, and a provider is used only when it is switched on and configured.

- **OpenRouter**: **OpenRouter provider** (`OPENROUTER_ENABLED`, default on) and **OpenRouter API key** (`OPENAI_API_KEY`, write-only). **Triage model** (`AI_REVIEW_MODEL_TRIAGE`) verifies and triages findings after an import, **Decision review model** (`AI_REVIEW_MODEL_DECISION`) reviews a human decision, and **Fallback model** (`AI_REVIEW_MODEL`) is the older single model name. **Maximum output tokens** (`OPENROUTER_MAX_TOKENS`, default 6000, 256 to 65536) caps an answer. **Concurrent review jobs** (`AI_REVIEW_MAX_CONCURRENT_JOBS`, default 6, 1 to 16) is how many review jobs run at the same time across the deployment.
- **Google AI Studio**: **Google AI Studio API key** (`GOOGLE_AI_STUDIO_API_KEY`, write-only), **Triage model** (`GOOGLE_AI_STUDIO_MODEL_TRIAGE`), **Decision review model** (`GOOGLE_AI_STUDIO_MODEL_DECISION`) and **Fallback model** (`GOOGLE_AI_STUDIO_MODEL`).
- **Custom OpenAI-Compatible**: turn on **Custom provider** (`CUSTOM_OPENAI_ENABLED`, default off), then set **Chat-completions endpoint** (`CUSTOM_OPENAI_ENDPOINT`), **Custom provider model** (`CUSTOM_OPENAI_MODEL`), **Custom provider API key** (`CUSTOM_OPENAI_API_KEY`, write-only) and **Maximum output tokens** (`CUSTOM_OPENAI_MAX_TOKENS`, default 6000).

Use **Test Connection** in a provider section to check it before you rely on it.

None of the three is required, and none is preferred: connect the one you can use, or more than one. [Set the order of the providers](#provider-priority) says which is tried first.

### Routing inside OpenRouter {#routing}

Under **OpenRouter Routing**, **Provider order** (`OPENROUTER_PROVIDER_ORDER`), **Ignored providers** (`OPENROUTER_PROVIDER_IGNORE`), **Provider sort** (`OPENROUTER_PROVIDER_SORT`: price, throughput or latency) and **Allow fallbacks** (`OPENROUTER_PROVIDER_ALLOW_FALLBACKS`, default on) steer which upstream providers OpenRouter itself uses. Write each name exactly as OpenRouter spells it: a name it does not recognize is ignored silently, and no error appears anywhere.

## Set the order of the providers {#provider-priority}

Under **Provider Priority**, **OpenRouter priority** (`OPENROUTER_PRIORITY`, default 10), **Google AI Studio priority** (`GOOGLE_AI_STUDIO_PRIORITY`, default 20) and **Custom provider priority** (`CUSTOM_OPENAI_PRIORITY`, default 30) set the order. The lower number is tried first. When a provider cannot be used or its call fails, the next one is tried.

When a provider reports that its quota is exhausted, the dashboard pauses that provider for 30 minutes and uses the others. The pause is per provider, so one provider's pause does not stop the others. AI review runs as long as at least one provider is usable.

## Automate false positives {#false-positive-automation}

Under **False Positive Automation**, **Automatic false positives** (`AI_FP_AUTO_APPLY_ENABLED`, default off) lets the dashboard mark a finding as a false positive without a person, only for an advisory package mismatch that the advisory data confirmed, and only when more checks pass; [AI review](../findings/ai-review.md) lists them. These values decide when it may act:

- **Confidence threshold** (`AI_FP_CONFIDENCE_THRESHOLD`, 0.95 when empty): the minimum confidence of the model for an automatic false positive. The same threshold is the minimum for the AI to overturn a person's false positive or risk acceptance decision.
- **Minimum assessed suggestions** (`AI_FP_MIN_ASSESSED_SAMPLES`, 50 when empty): how many suggestions an `admin` or `sec_admin` must have assessed with **Correct** or **Incorrect** before automation is allowed.
- **Minimum precision** (`AI_FP_MIN_PRECISION`, 0.99 when empty): the precision, as a lower bound, that the assessed suggestions must reach.

**Require the scanned commit** (`AI_REVIEW_REQUIRE_SCANNED_COMMIT`, default on) requires, when a review rests on source code, the exact commit the scan saw before the AI may overturn a human decision. Turn it off only if your scanners do not record commit hashes.

**Automation status** below these settings shows whether automation is on and, for each cohort of assessed suggestions, how far it is from being allowed. The advisory content check and its automatic false positives are on the Advisory tab.

## Limit what AI review uses {#limits}

These settings are in their own section below the others, **Budgets, prompt size and caching**, with its own **Save changes** button. A value you saved shows **Reset**, which deletes it so that the environment or the default applies again; the two single-flight settings are under **Advanced**.

- **Daily token budget** (`AI_REVIEW_DAILY_TOKEN_BUDGET`, default 0) is the tokens all reviews may use per day (UTC); 0 means no limit. **Daily token budget per project** (`AI_REVIEW_PROJECT_DAILY_TOKEN_BUDGET`, default 0) does the same for one project and is at most the daily budget.
- **Answer cache lifetime (seconds)** (`AI_REVIEW_CACHE_TTL_SECONDS`, default 3600): how long an identical review reuses a stored answer; 0 keeps answers without expiry.
- **Single-flight lease (seconds)** (`AI_REVIEW_SINGLE_FLIGHT_LEASE_SECONDS`, default 120) is how long one worker owns an identical review in flight. **Single-flight wait (seconds)** (`AI_REVIEW_SINGLE_FLIGHT_WAIT_SECONDS`, default 60) is how long another worker waits for that answer before it makes its own call, at most the lease.
- **Source code in a prompt (characters)** (`AI_REVIEW_MAX_CODE_CHARS`, default 40000), **Finding description in a prompt (characters)** (`AI_REVIEW_MAX_DESCRIPTION_CHARS`, default 3000), **Analyst note in a prompt (characters)** (`AI_REVIEW_MAX_NOTE_CHARS`, default 4000) and **Whole prompt (characters)** (`AI_REVIEW_MAX_PROMPT_CHARS`, default 60000, the final cap) limit the size of what is sent.
- **Write prompts to the log** (`AI_REVIEW_LOG_PROMPTS`, default off) is for debugging a provider. Only an `admin` can change it, and the page asks you to confirm the change. Prompts contain source code and finding details, which reach wherever the application log is shipped.

## A model you run yourself {#own-model}

A model on a server of your own connects through **Custom OpenAI-Compatible**, as long as the server speaks the chat-completions format. Nothing is sent to any other host.

1. Under **Custom OpenAI-Compatible**, turn on **Custom provider** (`CUSTOM_OPENAI_ENABLED`).
2. Type the full chat-completions URL of your server (for example `https://api.example.com/v1/chat/completions`) in **Chat-completions endpoint** (`CUSTOM_OPENAI_ENDPOINT`).
3. Type the name of the model, as your server knows it, in **Custom provider model** (`CUSTOM_OPENAI_MODEL`).
4. Type a value in **Custom provider API key** (`CUSTOM_OPENAI_API_KEY`). The provider is used only when the address, the model and the key are all set. If your server asks for no key, type any value: the dashboard requires the field, and your server can ignore it.
5. Select **Test Connection**, then **Save changes**.

## Without AI review {#without-ai-review}

AI review is optional, and the rest of the dashboard does not depend on it. While **AI review** (`AI_REVIEW_ENABLED`) is off, or while no provider is usable, the parts that would ask a model are skipped without an error, nothing is marked failed and nothing is sent to any provider. A switch that is on while no provider is set up behaves the same way: no finding is sent. Imports, triage, human decisions, risk acceptance approvals, reports and e-mails work as before.

On **Settings › AI review**, a status band at the top reflects both states: when off it reads "AI review is off. Nothing is sent to a model, and every other part of the dashboard works without it. To use it, connect a provider below, then turn it on.", and when on with no provider connected it warns "AI review is on, but no provider is connected, so nothing is sent. Add a key under a provider tab, then select Test Connection." Under **General**, the **What is sent** card lists the finding fields sent to a connected provider (title, severity, description, CWE and scanner name; source path, line, code snippet, commit and branch for source findings; package name, version, CVE and advisory evidence for dependency findings; and the person's name and note for a decision review), notes that keys and passwords in the description, code snippet and note are masked by pattern first without guaranteeing none is left, and links to [AI review](../findings/ai-review.md). [First setup](../start/first-setup.md#without-ai-review) lists what is skipped and what the other pages say.

## See also {#see-also}

- [AI review](../findings/ai-review.md)
- [Settings reference](settings.md)
