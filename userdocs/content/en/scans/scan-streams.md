---
title: Scan streams
type: how-to
audience: [sec_admin, admin]
verified: 0.9.13
updated: 2026-12-22
endpoints: [config.scan_streams]
settings:
  - SCAN_STREAM_AUTO_ADOPT_ENABLED
  - SCAN_STREAM_AUTO_CLOSE_ENABLED
  - SCAN_STREAM_AUTO_ADOPT_MIN_OVERLAP
  - SCAN_STREAM_AUTO_ADOPT_MIN_ROUNDS
  - STREAM_LATE_ENABLED
enabled_by:
---

# Scan streams

Find scan streams that stopped receiving imports while their findings are still open, and move those findings onto the stream that replaced them.

## Before you start

- You need the `sec_admin` or `admin` role to open **Scan streams** and adopt a stream.
- The automation settings below are changed by an `admin`.

## What a scan stream is {#concepts}

A scan stream is a run of imports from one scanner into one Environment. Its identity is the Environment, the scan tool, the test title and the service. The branch is not part of it.

A [Run scan](manual-scans.md) from the dashboard has its own stream for each scanner, shown as `Manual Scan (<scanner>)` on this page. It is treated like any other stream: if it falls behind another stream of the same scanner in that Environment, it is listed as orphaned and the automation below applies to it.

If a pipeline is renamed, or a title or service changes, imports go to a new stream and the old one stops receiving them. A later import closes old findings only inside the stream it imports into. The findings left in the old stream stay open and no scan can close them. Such a stream is *orphaned*.

## Review orphaned streams {#review-orphans}

1. Open **Operations › Scan streams**.

    ![The Scan streams page with the staleness window and the list of orphaned streams](../img/scans/scan-streams.png#only-light)
    ![The Scan streams page with the staleness window and the list of orphaned streams](../img/scans/scan-streams-dark.png#only-dark)
2. Set the **Staleness window** (days, default 30) and select **Apply**. A stream is listed when it fell behind a sibling under the same Environment and scan tool by that many days.
3. The table has these columns:
    - **Project / Environment** and **Scan tool**.
    - **Orphaned stream**: the stream's label, its number of tests and sample file paths.
    - **Active findings**: the open findings still in it.
    - **Already in default target**: findings whose identity the target stream already holds. They are duplicates the split produced; the next scan keeps one of each and closes the other.
    - **Last import**.
    - **Adopt into**: the streams that could take over, each with its last import and the components it shares. The most likely one is selected.
    - **Behind**: how many days the orphan is behind.

If the list is cut at its limit, the page says it is not a complete inventory.

## Adopt an orphaned stream {#adopt-stream}

Two streams under one scan tool are often two different scans, so pick the stream that scans the same thing.

1. In the row, choose the stream under **Adopt into**.
2. Select **Adopt** and confirm.

Adoption moves the orphan's tests and open findings into the chosen stream. It does not close anything. The next real scan of that stream decides which findings stay open. The audit log records the adoption.

## Automatic adoption and closing {#automation}

A daily job adopts first, then closes. Both are settings in **Settings › Scans**, section **Import and scan stream identity**, and both are on by default.

- **Adopt renamed streams** moves an orphan onto its successor when there is exactly one candidate, it started after the orphan stopped, it has the orphan's service if the orphan has one, and it shares at least the proportion set in **Adoption: minimum finding overlap** (default 0.5) with the orphan. A stream left from the August cutover is closed rather than adopted once a newer stream has run.
- **Close orphaned streams** closes the open findings of an orphan that nobody adopted, with the reason "Scan stream retired". It waits until a newer stream under the same Environment and scan tool has made the number of valid runs set in **Stream presumed stopped after: successor runs** (default 3) since the orphan last imported. A cutover stream closes after one valid run of the stream that replaced it. A finding that threat intelligence now makes urgent is left open. With this switch off, the orphans stay open for a person on the **Scan streams** page.

## Late streams {#late-streams}

A regular stream that misses its usual rhythm is shown as late on **Analytics › Operations metrics**, in the **Late streams** card. It changes no finding. **Late stream detection** in **Settings › Scans** (section **Late streams**) turns the card on and off. It is on by default, and an `admin` or `sec_admin` can change it.

## See also

- [Getting scans in](getting-scans-in.md)
- [Universal parsers](parsers.md)
- [Findings workbench](../findings/workbench.md)
