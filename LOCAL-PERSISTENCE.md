# Local Vault persistence

Docker and Nix local runtimes use Vault's file backend. The server process/container
can be replaced without replacing transit keys or the KV v2 data used by consumers.
Deployments are described in the agent README: restricted renders run a durable,
auto-unsealed raft server or bind an external instance; only the ephemeral
local-apply render still runs the in-memory dev server.

State lives under Codefly's `runtime-cache/<workspace-service-identity>/vault-state`:

- `vault-data/` contains the file backend.
- `credentials.json` contains local root/access credentials and the unseal key,
  written with mode 0600 inside a mode-0700 directory.
- `server.json` contains the local listener/storage configuration, without secrets.
- `runtime.lock` prevents concurrent agents from starting the same storage directory.

Keep data and custody together. Ordinary Stop/Destroy removes only the runtime
process/container. It does not delete local state. An initialized server without
its custody file, or custody without initialized storage, fails explicitly rather
than creating replacement keys. First initialization has an unavoidable failure
window before the returned custody is persisted; recovery fails closed if that
response or file is lost. Back up both before intentional cleanup.

No-configuration startup reuses the saved access token. An explicitly configured
local token is installed using Vault's token API after initialization/unseal.
Initialization and unseal bodies never enter logs or process arguments. Local custody
is a development convenience and is not the production unseal design.

Existing dev-mode ciphertext cannot be migrated after its old in-memory transit key
has already been lost. Reconnect affected sources once using a fresh credential.
Install the fixed agent before reconnecting if the next restart must retain that
credential. Do not restart a shared running stack merely to test migration.

Qualification:

```sh
GOMAXPROCS=2 go test -p 1 -v ./... -count=1
# Required on the supported Linux Nix CI runner (absence is a failure):
VAULT_REQUIRE_NIX=1 go test -race -v ./... -count=1
```

The mandatory persistence test uses the agent's exact image digest, an owned
temporary directory, and disposable containers on random loopback ports. It
creates ciphertext and KV data, removes the first container, starts a replacement
with the same state, and verifies both values. Missing custody, wrong unseal
custody, and invalid access custody must fail before restoring the original
credentials and proving the data remains readable. Bootstrap validates the saved
access token before publishing readiness; it never silently replaces rejected
credentials.

Both full agent lifecycles (Docker and Nix) exercise Stop/Destroy and replacement,
original ciphertext decryption, KV v2 retention, configured-token creation, and
saved-token reuse. Their Codefly homes are test-owned temporary directories.
The dedicated Linux Nix CI job runs the full suite with the race detector,
requires Nix, and cannot skip qualification.
Local hosts without Nix still report the existing explicit skip; that is not
Nix qualification evidence.

Runtime image releases retain JSON HIGH/CRITICAL audit reports and CycloneDX
SBOMs for both amd64 and arm64 in the `vault-runtime-evidence` Actions artifact.
`image.txt` binds those reports to the immutable published digest. A finding or
scanner failure fails the release job; `TestVaultImageAudit` independently audits
the agent's final pin with `FailOnVuln: true`.

Issue #47 owns this qualification and the image blocker for PR #46. Wiki adoption,
source reconnection through the UI, and sync before/after restart remain the
coordinated rollout in https://github.com/obin-ai/core-solutions/issues/133.
No shared Wiki process, container, volume, or encrypted state is changed by these
tests. Already-lost dev keys remain unrecoverable.

### Qualify a runtime image before publication

Build the owner recipe for the target architecture with Buildx and load it
locally. Pass the resulting **repository digest** to the candidate safety tests. They
exercise the full Docker lifecycle, restart with custody, read-back of
ciphertext and KV data, refusal to initialize over saved state, and encrypted
recovery keys. The ordinary image tests continue to assert the published
digest.

```sh
docker buildx build --platform linux/arm64 --file Dockerfile.runtime --load --tag service-vault-runtime:candidate .
VAULT_CANDIDATE_IMAGE="$(docker image inspect --format '{{index .RepoDigests 0}}' service-vault-runtime:candidate)" \
  GOWORK=off go test -race -count=1 -run '^TestVaultRuntimeCandidateSafety$' .
```

For the vulnerability gate, export the same local image with `docker save`
and give the archive to the release workflow's pinned Trivy using
`image --input`, the same HIGH/CRITICAL threshold and exit code 1. Keep
the resulting JSON and CycloneDX SBOM with the image ID and target platform.
Both release architectures need their own reports.

### Source patches in the runtime image

`Dockerfile.runtime` applies `runtime-patches/vault-2.0.3-drop-go-jose-v3.patch`
to the Vault 2.0.3 source before building. go-jose v3 is end-of-life and has no
release that fixes CVE-2026-116587, so the image is built without it; the build
fails if `github.com/go-jose/go-jose/v3` or `github.com/okta/okta-sdk-golang/v5`
is in the binary.

- Vault's own go-jose call sites (audit, PKI ACME, identity OIDC, response
  wrapping) use go-jose v4 with the allowed-algorithm lists upstream Vault 2.2
  uses. `hashicorp/cap` v0.15.0 and `vault-plugin-auth-jwt` v0.27.3 replace the
  releases that imported v3.
- Vault's Okta auth and Okta MFA call sites are ported to `okta-sdk-golang` v6
  by this repository's patch, not by upstream: every v5 release imports
  go-jose v3, and upstream Vault still builds on v5. The ported code compiles
  and is untested against a real Okta organization. This agent enables only
  token auth, KV v2 and transit. Review the patch before enabling Okta auth or
  Okta MFA on this image.
