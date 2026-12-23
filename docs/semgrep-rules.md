# Semgrep rules: what the scanner brings, and how to add more

Semgrep finds nothing on its own: every finding comes from a rule. A scan uses up to three sources of rules:

| Source | Where it comes from | Needs the internet | Setting |
|---|---|---|---|
| **Bundled open rules** (the default) | carried by the scan-runner image, `/opt/scan-runner/rules/bundled` | no | nothing to set: they run when `MANUAL_SCAN_SEMGREP_RULESET` is empty |
| **Semgrep Registry packs** (`p/default`, `p/security-audit`, …) | downloaded from semgrep.dev at every scan | yes | off until an administrator turns on **Semgrep Registry rules** (`MANUAL_SCAN_SEMGREP_REGISTRY_ENABLED`, Settings › Scans › Runner); then `MANUAL_SCAN_SEMGREP_RULESET`, which means `p/default` when empty |
| **Your own rules** | a ConfigMap or claim you create, mounted read-only at `/rules/semgrep` | no | `MANUAL_SCAN_SEMGREP_RULES_VOLUME` (Settings › Scans › Runner, advanced) |

- **Every install, by default:** the bundled MIT rules run. The Semgrep Registry's rules are under the Semgrep Rules
  License v1.0 (own internal business purposes only, no redistribution, not as a service to others), so the product does
  not put its users under that licence on its own: an administrator accepts it by turning on *Semgrep Registry rules*.
  The setting shows the licence notice and asks for confirmation.
- **Switch off (the default):** with the switch off only an absolute path in the runner pod (starts with `/`, no `..`)
  is kept as a rule source, and so is an http(s) URL to your own rules host (any host but `semgrep.dev` and its
  subdomains; Semgrep reads it at scan time, so the runner needs a route to that host). Everything else written in
  `MANUAL_SCAN_SEMGREP_RULESET` counts as a Registry config: a pack (`p/…`, `r/…`, `s/…`), a `semgrep.dev` URL in any
  spelling, `auto`, `r2c` and the Semgrep platform names (`code`, `policy`, `secrets`, `supply-chain`). It is not used and no Job carries one; the run form and the API refuse a pack by name. An installation that ran `p/default` before release
  0.8.15 keeps scanning, on the bundled rules, and its pack stays in the setting, unused; the settings page and Scan
  readiness say so. A scan queued before the upgrade with a pack frozen into it is refused when its Job is built:
  run it again.
- **Switch on:** the packs the setting names run, and with the setting empty `p/default` does, as before.
- **With a rules volume:** the volume and the bundled rules run together by default, and the Semgrep Registry is
  not used at all, whatever the switch says.
- **With the intel feed on:** an empty setting still means the bundled rules, even with the switch on; a pack runs only
  when an administrator wrote it in the setting (INT-09 K3).

Scan readiness says which sources a scan will use.

## The bundled open rules are a small set

The bundled rules are 77 rules for C, C++, Go, Java, PHP and YAML (Kubernetes manifests, GitHub Actions). That is
far narrower than `p/default`: a scan that runs on them alone and finds nothing is **not** a clean bill.
- Scan readiness shows a warning for that case.
- The scan page marks such a run "Bundled open rules only: narrow coverage".
- Add rules you are licensed to use (below) before you rely on a Semgrep result.

They need a scan-runner image built from release 0.8.0 or later (AIR-08: `scan-runner/Dockerfile` copies
`rules/bundled/` into the image). With an older image, a scan that selects them fails with Semgrep exit code 7 (its
rules could not be loaded); it does not pass as a clean scan. The scan page then names the path, the image and this
fix; the "Bundled open rules" option says which image it needs; and once such a scan has failed on the configured
image, the run form and Scan readiness warn about it until the image is changed (a warning, never a block).

### What is bundled

Only rule sets whose license lets us redistribute them with no obligation beyond carrying the license text (MIT).
Each set keeps its `LICENSE` unchanged and a `SOURCE` file in the image and in `scan-runner/rules/bundled/`.

| Set | Repository | Commit | License | Rules | Languages |
|---|---|---|---|---|---|
| elttam | <https://github.com/elttam/semgrep-rules>, `rules/` only | `244268562cc92d33f54b8a60a187df5520f91b26` | MIT | 27 | Go, Java, PHP, YAML, generic |
| 0xdea | <https://github.com/0xdea/semgrep-rules>, `rules/` | `dae50da6e6e629750f1daec73a01ef9206a372ab` | MIT | 50 | C, C++ |

- elttam's `rules-audit/` is not bundled: by its README it enumerates entry points to guide a manual review, and
  those would read as findings.
- elttam's LICENSE carries the copyright line "Copyright (c) 2020 Semgrep", the MIT template as copied into that
  repository. The grant is MIT, and it is carried unchanged.
- Left out because Semgrep 1.177 and 1.178 cannot run them (measured 2026-09-30):
  - elttam's `rules/generic/jsp-likely-xss.yaml`: a join-mode rule that crashes Semgrep and fails the whole scan;
  - the `UnsafeHttpInvokerServiceExporter-extends` rule: its Java pattern does not parse. The other two rules of
    that file are kept.

`scan-runner/rules/bundled-rules.json` is the manifest: the commits, the tarball checksums, the counts and a
content version. Scans record that version as `bundled@<version>` in their rule version.

### Updating them

`python scan-runner/update-bundled-rules.py` (with internet access):
- downloads each pinned commit and refuses it unless its sha256 is the pinned one;
- copies the rule files only, never the upstream test fixtures;
- rewrites `LICENSE`, `SOURCE`, `NOTICE` and the manifest.

To move a set, change its `commit` and `sha256` in the script. The diff then shows every rule that changed. Build the
image: its build loads every bundled rule (`semgrep scan --strict` on an empty directory, offline) and fails on one
Semgrep cannot parse. `semgrep --validate` is not used, because it downloads lint rules from semgrep.dev.

## Rule sets you download yourself

These are not bundled: their licenses ask more of whoever redistributes them. An installation may download them for
its own use and mount them as its own rules. Read each license yourself; this list is a pointer, not legal advice.

| Rule set | Where | License, in one line |
|---|---|---|
| GitLab SAST rules, `rules/lgpl/` only (Java, JavaScript, Kotlin, Objective-C, Swift) | <https://gitlab.com/gitlab-org/security-products/sast-rules/-/tree/main/rules/lgpl> | LGPL-3.0 (`rules/lgpl/LICENSE`). The same repository's `rules/lgpl-cc/` adds the Commons Clause and `rules/gitlab/` needs a GitLab subscription: do not take those. |
| Trail of Bits (Go, Python, Rust, C/C++, Solidity, …) | <https://github.com/trailofbits/semgrep-rules> | AGPL-3.0. Modifying the rules and offering them over a network brings source obligations. |
| Semgrep Registry (`p/default` and every other pack, the `semgrep/semgrep-rules` repository) | <https://semgrep.dev/r>, <https://github.com/semgrep/semgrep-rules> | Semgrep Rules License v1.0 (<https://semgrep.dev/legal/rules-license>): only for your own internal business purposes; no distribution, and not as a service to others. |

### Putting them where the scanner reads them

1. Take the rule files only: the `.yaml`/`.yml` files that define `rules:`. Leave out the upstream test fixtures:
   `*.test.yaml` and the source files next to each rule. Semgrep would try to load a fixture as a rule.
2. Check them offline before you mount them. Every rule must load:

   ```sh
   mkdir -p /tmp/empty
   semgrep scan --metrics off --disable-version-check --strict --config ./my-rules /tmp/empty
   ```

3. Put them in the runner namespace (`MANUAL_SCAN_NAMESPACE`):
   - **ConfigMap**, for a small set; a ConfigMap holds at most 1 MiB. The files become keys, so give them unique
     names; `--from-file` with a directory reads only its top level, so move nested rule files up first:

     ```sh
     kubectl -n <runner namespace> create configmap semgrep-rules --from-file=./my-rules/
     ```

   - **PersistentVolumeClaim**, for anything larger (the whole Semgrep Registry repository, for example). Copy the
     files into the claim with a short-lived pod of your own. The scanner mounts it read-only.
4. Set `MANUAL_SCAN_SEMGREP_RULES_VOLUME` to `configmap/semgrep-rules` or `pvc/<claim>`. From the next scan on,
   Semgrep reads these rules and the bundled ones, never the Semgrep Registry; a scan may pick either alone. Scan
   readiness shows the volume.

The application does not create the ConfigMap or the claim, and does not read them; a missing one shows up as a failed
Semgrep scan, not a clean one.

## While the intel feed is on

With the intel feed on, an empty *Semgrep rule set* (`MANUAL_SCAN_SEMGREP_RULESET`) means the bundled open rules
(`/opt/scan-runner/rules/bundled`), plus your rules volume if `MANUAL_SCAN_SEMGREP_RULES_VOLUME` is set. Nothing is
fetched from the Semgrep Registry, and the run form offers no Registry pack. The settings page shows the bundled path
as the default instead of the Registry pack.

Writing a Registry pack (`p/default`, a `semgrep.dev` URL) in that setting is allowed once *Semgrep Registry rules* is
on, as an explicit choice of an administrator who holds the right to use it: that scan fetches the rules from `semgrep.dev`, outside the feed, and
scan readiness warns about it (Semgrep Rules License v1.0). Without a rules volume, a pack typed in the run form or
sent by a caller is refused with a sentence unless the setting already names a Registry pack.
