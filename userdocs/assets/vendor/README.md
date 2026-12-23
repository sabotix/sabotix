# Vendored assets of the user guide

The user guide loads nothing from another host (AIR-02, docs-00 §3.1): the two scripts Material for MkDocs would
otherwise fetch from unpkg.com are copied here and listed in `mkdocs.base.yml`. The hook (`tools/hooks.py`) copies
this directory into each language's site, without this README and `checksums.sha256`.

| Directory | Package (npm) | Version | Licence | npm integrity of the tarball |
|---|---|---|---|---|
| `mermaid-11.17.2/` | `mermaid` | 11.17.2 | MIT | `sha512-V6K3C8EBdEsPFZXSKMJe6ppQOENxuHARr9GvHX4hh47lAbhMRD9qf4oEK7LoaRQxULMa80/qt5gHO73aCleBBg==` |
| `iframe-worker-1.0.4/` | `iframe-worker` | 1.0.4 | MIT | `sha512-roeaaI+Lg1LJNfgpCjoRe/+WzEjy9+Z08LoEvu85MCPbBjwm+qXz8Ag5U05lHa6V1CysZyGzE0SOkAtSUA5q7Q==` |

- **Mermaid:** the package's `dist/mermaid.min.js` (one self-contained file, no dynamic imports, no source map) and
  `LICENSE`. 11.17.2 is the last 11.x release (2026-08-25), the major line Material 9.7.7 integrates with; 12.x was
  not taken. `assets/mermaid-init.js` draws the diagrams with it (docs-infra-01 §4).
- **iframe-worker:** the package's `shim/index.js` as `shim.js`, and `LICENSE`. Material's `offline` plugin adds this
  shim from `https://unpkg.com/iframe-worker/shim` unless a polyfill whose address contains `iframe-worker` is already
  listed; `extra.polyfills` lists this copy. The shim only replaces `Worker` when the page is opened from a file
  (the offline zip), so search works there; served over http(s) it does nothing.

## Updating a package

The method is the application's (`static/vendor/README.md`):

1. `npm pack <package>@<version>` into a scratch directory.
2. Compare the tarball with `npm view <package>@<version> dist.integrity`:
   `openssl dgst -sha512 -binary <file>.tgz | base64`.
3. Copy the same files into a new versioned directory, point `mkdocs.base.yml` at it and delete the old one. The
   iframe-worker directory name must keep `iframe-worker` in it (see above).
4. Regenerate the checksums file:
   `cd userdocs/assets/vendor && find . -type f ! -name checksums.sha256 ! -name README.md | sed 's#^\./##' | sort | xargs shasum -a 256 > checksums.sha256`.
5. Update the table above and add a CHANGELOG entry.
