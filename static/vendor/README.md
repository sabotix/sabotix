# Vendored UI assets

The UI serves every third-party stylesheet, script and font from this directory,
so it works on an air-gapped install (AIR-02). Nothing is loaded from a CDN at runtime.
`tests/test_air_02_local_ui_assets.py` fails if a served template names an asset on another host.

| Directory | Package (npm) | Version | Licence | npm integrity of the tarball |
|---|---|---|---|---|
| `bootstrap-5.3.0/` | `bootstrap` | 5.3.0 | MIT | `sha512-UnBV3E3v4STVNQdms6jSGO2CvOkjUMdDAVR2V5N4uCMdaIkaQjbcEAMqRimDHIs4uqBYzDAKCQwCB+97tJgHQw==` |
| `chart.js-4.5.1/` | `chart.js` | 4.5.1 | MIT | `sha512-GIjfiT9dbmHRiYi6Nl2yFCq7kkwdkp1W/lp2J99rX0yo9tgJGn3lKQATztIjb5tVtevcBtIdICNWqlq5+E8/Pw==` |
| `ibm-plex/` (Sans) | `@fontsource/ibm-plex-sans` | 5.3.0 | SIL OFL 1.1 | `sha512-CbE4CbbEEZJX860XyUiRpsksXIQR8Rp2XDva2VO53NJox9tVNtusrysd2x5YkUEY3ErQ66W1IiiQL8/wihhw5w==` |
| `ibm-plex/` (Mono) | `@fontsource/ibm-plex-mono` | 5.3.0 | SIL OFL 1.1 | `sha512-eTgnZjZEGk1QtD3ZstF+Vclo2HLAni8YMy34/DxllwZvyz1lR/1RF/xTiAquOBO7MvqBx8D2Ig2WCPMVfdZu7Q==` |

## What each directory holds

- **Bootstrap:** the package's `dist/css/bootstrap.min.css` and `dist/js/bootstrap.bundle.min.js`, byte for byte.
  - The version is the one the templates already pinned on the CDN.
  - The source-map comments are left in place. Only DevTools follows them, and it gets a 404, which is harmless.
- **Chart.js:** the package's `dist/chart.umd.min.js`.
  - This is the file the CDN URL `cdn.jsdelivr.net/npm/chart.js` served (the package's `jsdelivr` field).
  - That URL was unpinned. 4.5.1 was the latest release when this was vendored (2026-09-28).
- **IBM Plex:** woff2 files for the weights the replaced Google Fonts request asked for: Sans 400/500/600/700 and Mono 400/500/600.
  - Two subsets: `latin` covers `ı`, and `latin-ext` covers `ğ ş İ`.
  - `ibm-plex.css` is the `latin` and `latin-ext` `@font-face` blocks of fontsource's per-weight CSS, with the `.woff` fallbacks dropped.
- **Not vendored:** animate.css. It was linked from `settings.html`, but no template used any of its classes, so the link was removed.

`checksums.sha256` covers every file here except itself and this README. The test above checks that
nothing is unrecorded and that nothing changed.

## Updating a package

1. `npm pack <package>@<version>` into a scratch directory.
2. Compare the tarball with `npm view <package>@<version> dist.integrity`:
   `openssl dgst -sha512 -binary <file>.tgz | base64`.
3. Copy the same files into a new versioned directory, e.g. `bootstrap-5.3.8/`.
   Point the templates' `asset_url(...)` at the new directory and delete the old one.
4. Regenerate the checksums file:
   `cd static/vendor && find . -type f ! -name checksums.sha256 ! -name README.md | sed 's#^\./##' | sort | xargs shasum -a 256 > checksums.sha256`.
5. Update the table above and add a CHANGELOG entry.
6. A Bootstrap upgrade also needs a look at `static/css/tokens.css`. That file maps Bootstrap's
   variables onto the design tokens, and 5.3 reads the `*-rgb` variants (the design-token rule).

`asset_url()` appends a content hash, so a changed file is never served from a stale browser cache.
