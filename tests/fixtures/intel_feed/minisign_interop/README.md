# Real-minisign interop fixture (INT-02)

`tests/test_int_02_feed_signature.py::MinisignInteropTestCase` checks that a manifest signed by the real `minisign`
tool verifies with `services/intel_feed_service.verify_manifest`, and that the key id the application computes is the
one minisign prints. Every other INT-02 test signs with a key the test makes itself; this one needs the reference
tool, which was not installed where INT-02 was written. Until these three files are here, the test skips and says so:

| File | What |
|---|---|
| `manifest.json` | a small feed manifest (template below), byte for byte as signed |
| `manifest.json.minisig` | `minisign -S -H` output for it |
| `minisign.pub` | the public key `minisign -G` wrote |

**Never add the secret key.** No private key enters this repository, not even a throwaway one.

## Making them

On any machine with minisign (`apt install minisign`, `brew install minisign`), in an empty directory **outside** the
repository:

1. Make a throwaway key pair, without a password:

   ```sh
   minisign -G -W -p minisign.pub -s interop.key
   ```

   (An older minisign without `-W` asks for a password; an empty one is fine.)

2. Write `manifest.json` from the template below. Set `created_at` to the current UTC time and `not_after` to 60 days
   later, both as `YYYY-MM-DDTHH:MM:SSZ`. The test verifies at `created_at` plus one minute, so the fixture never
   goes stale.

3. Sign it with the prehashed algorithm and the trusted comment the feed uses (the same `created_at` string):

   ```sh
   minisign -S -H -s interop.key -m manifest.json \
     -t "feed=secops-intel sequence=1 kind=snapshot created=2026-10-01T09:00:00Z"
   minisign -V -p minisign.pub -m manifest.json
   ```

4. Copy `manifest.json`, `manifest.json.minisig` and `minisign.pub` into this folder without changing a byte (do not
   reformat the JSON, do not change line endings). Delete `interop.key`.

5. Run `tests/test_int_02_feed_signature.py`; the three interop tests must pass. Write below who made the files, when,
   and with which `minisign -v`.

Template (`created_at` / `not_after` to be replaced; the digests are placeholders, the verifier reads no blob):

```json
{
 "attribution": "attribution.json",
 "created_at": "2026-10-01T09:00:00Z",
 "feed": "secops-intel",
 "files": [
  {"media_type": "application/json", "path": "attribution.json",
   "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "size": 0},
  {"media_type": "application/json", "path": "kev/known_exploited_vulnerabilities.json",
   "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "size": 0}
 ],
 "format_version": 1,
 "kind": "snapshot",
 "not_after": "2026-11-30T09:00:00Z",
 "producer": {"name": "minisign-interop", "version": "manual"},
 "sections": {"kev": {"files": ["kev/known_exploited_vulnerabilities.json"], "kind": "full"}},
 "sequence": 1
}
```

## Produced by

minisign 0.11 (Debian package 0.11-1, `minisign -v`), 2026-09-30, cloud session. Key pair without a password, secret key deleted.
