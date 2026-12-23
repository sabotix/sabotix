---
title: Threat intelligence sources
type: concept
audience:
  - sec_admin
  - admin
verified: 0.9.12
updated: 2026-12-23
endpoints:
  - config.config_vuln_intel
  - data_sources.index
settings:
  - VULN_INTEL_AUTO_FETCH_ENABLED
  - VULN_INTEL_KEV_URL
  - EPSS_THRESHOLD
  - VULN_INTEL_ADVISORY_AUTO_FETCH_ENABLED
  - VULN_INTEL_ADVISORY_ECOSYSTEMS
  - OS_KERNEL_HEADER_AUTO_FP_ENABLED
  - CPE_NVD_FETCH_ENABLED
  - CPE_CHECK_ENABLED
  - NO_FIX_AUTO_RA_ENABLED
  - ADV_DERIVED_FINDINGS_ENABLED
  - INTEL_FEED_URL
  - INTEL_FEED_LICENCE_KEY
enabled_by:
---

# Threat intelligence sources

Enrich findings with exploit prediction scores, the catalog of exploited vulnerabilities and package advisories, online or with files you upload.

## Overview {#overview}

The dashboard adds threat intelligence to the findings it holds:

- **EPSS and KEV**: the probability that a CVE is exploited, and whether it is known to be exploited.
- **Advisory intelligence**: matches software packages against advisory databases for each package ecosystem.
- **Data sources**: a page that lists every upstream publisher, its licence, and the record counts.

## The question on a new installation {#first-run-question}

On a new installation the EPSS, KEV and advisory downloads are off, and until somebody answers, the dashboard downloads none of this data by itself. The card **Threat intelligence downloads** asks an `admin` or `sec_admin` whether to turn them on. It is shown on **Inventory › Projects**, on **Administration › Setup checklist** and on **Settings › Vuln intelligence** until it is answered. One answer counts for the whole installation.

| Source | What is downloaded | From | When |
|---|---|---|---|
| EPSS scores (FIRST) | One file with the score of every CVE, about 3 MB | `epss.empiricalsecurity.com` | At once, then every night at 05:15 |
| CISA KEV catalog | One file with every known exploited CVE, about 2 MB | `www.cisa.gov` | At once, then every night at 05:15 |
| OSV advisories, which include GitHub advisories | One archive per ecosystem (npm, PyPI, Maven, NuGet, Go, crates.io, RubyGems, Packagist), about 310 MB together | `osv-vulnerabilities.storage.googleapis.com` | At once, then every night after EPSS and KEV |

The time is Turkey time (UTC+3). The addresses and ecosystems above are the defaults; the card shows the ones the installation is set to.

- **What is sent**: only the download requests. Each file is public and the same for everyone, so a request says nothing about your projects, packages or findings. The three hosts see the network address of the installation. Each advisory request names its ecosystem, so the OSV host also sees which ecosystems are selected.
- **Not part of the question**: AI review, the NVD lookups and the package registry checks. They send finding text, CVE ids or package names, and each has its own switch.

The two answers:

- **Turn on and download now** switches on both downloads (`VULN_INTEL_AUTO_FETCH_ENABLED` and `VULN_INTEL_ADVISORY_AUTO_FETCH_ENABLED`) and starts the first download at once, in the background. The card then shows for each source whether it is loaded (with the date and the number of records), downloading or failed, and it goes away when both download steps have succeeded. Findings imported before are scored again when the EPSS and KEV data arrives.
- **Keep off** changes no switch and downloads nothing. The card does not come back.

The answer is recorded in the audit log. You change the two switches later under **Settings › Vuln intelligence** and **Settings › Advisory**. Turning a switch on there does not download at once: the data arrives with the next 05:15 run, or when you select the fetch button on that page.

An upgrade changes no setting and starts no download. An upgraded installation on which one of the two switches is off shows the question too, once. The question is not shown when both switches are on or when the intel feed is on.

### When a download fails {#download-fails}

The card names the address that could not be reached. Check that the machine may reach it, then fetch again: **Fetch Now** on **Settings › Vuln intelligence** for EPSS and KEV, **Fetch now** on **Settings › Advisory** for the advisories. The nightly run tries again too. If the dashboard restarts during the first download, the card shows that the download did not finish; fetch again the same way, or wait for the night.

Some networks cannot reach `www.cisa.gov`. CISA also publishes the KEV catalog on GitHub. To use that copy, set **CISA KEV catalog URL** (`VULN_INTEL_KEV_URL`) under **Settings › Vuln intelligence › Feeds and the high-EPSS threshold** to the address below, save, and select **Fetch Now** for KEV:

```
https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json
```

## EPSS and KEV enrichment {#epss-and-kev-enrichment}

Findings read EPSS and KEV from a table of CVE records at the time they are scored, not from the values on the day of the scan import:

![The Vulnerability Intelligence page with the EPSS and KEV feed settings](../img/threat-intel/vuln-intel.png#only-light)
![The Vulnerability Intelligence page with the EPSS and KEV feed settings](../img/threat-intel/vuln-intel-dark.png#only-dark)

- **EPSS (Exploit Prediction Scoring System)**: FIRST.org publishes a daily probability from 0.0 to 1.0 that a vulnerability is exploited within thirty days. Findings with an EPSS score at or above **Settings › Vuln intelligence › Feeds and the high-EPSS threshold › High EPSS threshold** (`EPSS_THRESHOLD`, default 0.1) count as high EPSS in the findings filters, on the finding page and in new metrics snapshots.
- **KEV (Known Exploited Vulnerabilities)**: the US Cybersecurity and Infrastructure Security Agency (CISA) lists vulnerabilities that are exploited in attacks. A finding whose CVE is in KEV gets the risk level Urgent, whatever its score.

With outbound internet access, switch on **Settings › Vuln intelligence › Feeds and the high-EPSS threshold › Fetch EPSS and KEV daily (05:15)** (`VULN_INTEL_AUTO_FETCH_ENABLED`, default off; **Turn on and download now** on the [first-run card](#first-run-question) switches it on) to download both every night. Without it, an `admin` or `sec_admin` uploads the files on **Settings › Vuln intelligence**: **Upload EPSS File** takes the FIRST.org EPSS file (CSV or `.csv.gz`) and **Upload KEV File** takes the CISA KEV catalog (JSON).

## Advisory intelligence {#advisory-intelligence}

Package advisories say which versions of a package are affected:

- The dashboard reads advisories from OSV.dev and GitHub Security Advisories for the ecosystems in **Settings › Advisory › Advisory data › Ecosystems to sync** (`VULN_INTEL_ADVISORY_ECOSYSTEMS`, default all eight: npm, PyPI, Maven, NuGet, Go, crates.io, RubyGems and Packagist).
- **Settings › Advisory › Advisory data › Sync OSV and GitHub advisories daily (after the 05:15 EPSS and KEV download)** (`VULN_INTEL_ADVISORY_AUTO_FETCH_ENABLED`, default off; the [first-run card](#first-run-question) switches it on too) downloads them every night.
- Without outbound access, an `admin` or `sec_admin` selects an OSV all.zip or OSV JSON file under **Advisory file** in the same section and chooses **Upload**.

## Nightly threat intel chain {#nightly-threat-intel-chain}

One job runs these steps in order every night at 05:15 Turkey time (UTC+3). A second pass at 06:15 runs only the steps that a restart kept from starting. Steps with a switch run only while that switch is on. The first download after **Turn on and download now** runs steps 1 and 2 at once, outside this schedule.

1. **EPSS and KEV download**: when **Fetch EPSS and KEV daily** (`VULN_INTEL_AUTO_FETCH_ENABLED`) is on.
2. **Advisories**: downloads new OSV and GitHub advisories when **Sync OSV and GitHub advisories daily** (`VULN_INTEL_ADVISORY_AUTO_FETCH_ENABLED`) is on. Whether or not it downloads, the advisory verdict sweep and the content sweep then check open findings against the stored advisory data. When **Settings › Advisory › Package matching and content check › Open derived findings on the package the advisory names** (`ADV_DERIVED_FINDINGS_ENABLED`, default off, admin only) is on, derived findings are opened in this step too.
3. **Kernel header rule**: when **Settings › Advisory › Package matching and content check › Mark kernel CVEs on linux-libc-dev in container images false positive** (`OS_KERNEL_HEADER_AUTO_FP_ENABLED`, default off, admin only) is on, marks kernel CVEs reported on `linux-libc-dev` in container images as false positives.
4. **NVD records**: when **Settings › Advisory › CPE check › Fetch NVD records of the checked CVEs daily (05:15)** (`CPE_NVD_FETCH_ENABLED`, default off) is on, fetches NVD's records of the CVEs the CPE check looks at.
5. **CPE check**: when **Settings › Advisory › CPE check › Check NVD CPE matches** (`CPE_CHECK_ENABLED`, default off) is on, tests NVD's CPE matches against the package. It only shows a result and closes nothing.
6. **Awaiting-fix sweep**: when **Settings › Vuln intelligence › Awaiting-fix acceptance: rules and limits › Awaiting-fix acceptance** (`NO_FIX_AUTO_RA_ENABLED`, default off, admin only) is on, checks each dependency finding against the advisories and the package registry. It accepts the risk while a fresh advisory covers the installed version and names no patched version and the registry has no newer release, and reopens the finding when a fix the advisory names is published.
7. **Automatic risk acceptance**: evaluates the automatic risk acceptance rules. A finding with the risk level Urgent, which includes every finding in KEV, is never accepted automatically.

Each step keeps its own switch and its own daily claim. If a step fails, the dashboard logs the error and the next step still runs.

## The intel feed {#intel-feed}

Everything above works from the public sources, with the switches on these pages or with files you upload. The intel feed is something else: a client for a signed package of the same data, downloaded from a feed service. No feed service is offered for this dashboard, and this version trusts no feed-signing key, so it refuses every package. **Settings › Vuln intelligence** shows the **Intel feed** card only when the feed address and licence key are both set, a licence is installed or required, or the installed version trusts a licence-signing key or a feed-signing key.

- Leave the feed address and licence key (`INTEL_FEED_URL`, `INTEL_FEED_LICENCE_KEY`) unset. With no address, nothing is sent anywhere. **Connected features** lists the intel feed only where that card is shown, so on an installation set up this way it has no row for it.
- A few data sets exist only in the feed: derived advisory enrichment and package release digests. Without them, the checks that would read them work from the public data alone.
- On other pages, sentences that start with "when the intel feed is on" do not apply to your installation.

## Data sources {#data-sources}

Select **Data sources** in the sidebar footer, beside **What's new**. Every signed-in user can open it:

![The Data sources page](../img/threat-intel/data-sources.png#only-light)
![The Data sources page](../img/threat-intel/data-sources-dark.png#only-dark)

- Lists each source with what the dashboard takes from it, its licence, whether it is connected, its last update and its record count.
- Lists the OSV databases by advisory id prefix (GHSA, PYSEC, GO, RUSTSEC and others) with the licence each one states.
- Lists the reference data that ships with the dashboard, such as Common Weakness Enumeration (CWE) definitions and the OWASP mappings.

## See also {#see-also}

- [Findings workbench](../findings/workbench.md)
