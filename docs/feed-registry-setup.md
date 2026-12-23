# The intel feed's registry: runner image and Trivy databases

The intel feed service is also an OCI registry, on the same host as the feed address (`INTEL_FEED_URL`), with the same
licence key. Your cluster pulls two kinds of artefact from it:

| Artefact | Who pulls it | Reference |
|---|---|---|
| Runner image | the kubelet, with the runner ServiceAccount's `imagePullSecrets` | `<feed host>/secops-center/scan-runner@sha256:…` |
| Trivy database and Java database | Trivy, in the scan pod, on every scan | `<feed host>/aquasecurity/trivy-db`, `<feed host>/aquasecurity/trivy-java-db:1` |

Every byte comes from the feed host: there is no redirect to another registry. The Trivy databases are on the
registry only once the terms for redistributing them are settled (INT-07-F2); until then Trivy keeps its own source
(`ghcr.io`, a mirror of your own, or the offline volume), and only the runner image comes from the feed's registry.

Nothing points at the feed's registry unless you set it below. Network access: [deployment-network.md](deployment-network.md),
"The intel feed's registry".

## Steps

Run these in the runner namespace (`MANUAL_SCAN_NAMESPACE`, `scan-runner` in the shipped manifests). `<feed host>` is
the host of the feed address, with its port if it has one: for `https://feed.example.com/v1/` it is
`feed.example.com`.

1. **Create the registry login Secret.** The user name is the word `licence` (any non-empty word works; the registry
   reads only the key); the password is your intel feed licence key.

   ```bash
   kubectl -n <runner namespace> create secret docker-registry feed-registry \
     --docker-server=<feed host> --docker-username=licence --docker-password='<feed licence key>'
   ```

   Type the key into the command yourself, or read it from your secret store; do not leave it in shell history or a
   file in a repository. The application never creates this Secret and never copies the key into one.

2. **Let the kubelet use it for the runner image.** The Secret goes on the runner ServiceAccount; the scan Job uses
   that ServiceAccount and needs no change.

   ```bash
   kubectl -n <runner namespace> patch serviceaccount scan-runner \
     -p '{"imagePullSecrets":[{"name":"feed-registry"}]}'
   ```

   If the ServiceAccount already has pull secrets, add this one to the list instead of replacing it.

3. **In the application** (Settings › Scans › Runner, as an administrator):
   - *Runner image* (`MANUAL_SCAN_AGENT_IMAGE`) = `<feed host>/secops-center/scan-runner`, and its digest from the
     intel feed card's **Approve** (Vulnerability Intelligence → Intel feed). The image is always pulled by digest.
   - Once the Trivy databases are on the feed's registry: *Trivy database mirror* (`MANUAL_SCAN_TRIVY_DB_REPOSITORY`)
     = `<feed host>/aquasecurity/trivy-db`, *Feed credential Secret* (`MANUAL_SCAN_FEED_CREDENTIAL_SECRET`) =
     `feed-registry`, and *Trivy timeout* (`MANUAL_SCAN_TRIVY_TIMEOUT`) = `15m`. Trivy downloads the databases on
     every scan within its timeout, 5 minutes by default, and the Java database is about 1 GB.

   Only the filesystem Trivy container gets the Secret: its `.dockerconfigjson` key is mounted read-only as
   `/etc/feed-registry/config.json`, and `DOCKER_CONFIG` points there. Image scans never get it.

4. **Check.** The scan readiness panel shows an *Intel feed registry* row while the runner image or the Trivy mirror
   is on the feed's host. It asks the registry for a pull token with the application's own licence key: *Ready* when
   it gets one, a warning when the licence is not active, the key is not accepted or the registry cannot be reached.
   It cannot see whether the Secret in the runner namespace holds the same key, so run a scan to prove that.

## The licence and the key

- **When the licence is not active**, the registry refuses new pulls: a new runner pod on a node without the image
  waits in `ImagePullBackOff`, and Trivy cannot download its database. Images already on a node keep running, and the
  offline volume keeps working. The scan page says to check the feed licence.
- **Do not rotate the licence key while the licence is inactive.** A node may check a new or changed credential with
  the registry before it uses an image it already has (Kubernetes' `KubeletEnsureSecretPulledImages`), and the
  registry refuses it, so even pods on nodes that have the image would not start. Renew the licence first.
- **Rotating the key:** update the Secret (`kubectl create secret docker-registry … --dry-run=client -o yaml |
  kubectl apply -f -`) and the key in the application (Vulnerability Intelligence → Intel feed) together. The kubelet
  and Trivy both read the same Secret.
- The key in the runner namespace can reach the feed and nothing else. It sits only in the Trivy container, read-only;
  Trivy reads your code but does not run it.
