# Operations

## Release pipeline

Every production input is identified by an exact release ID, full 40-character
product commit, immutable HTTPS URL, and SHA-256. Run every public workflow from
the protected `main` branch. Never reuse a release ID after any byte changes.

1. In the private product repository, dispatch
   `stage-release-candidate.yml`. It runs the repository gate, builds all six
   platforms, strips the handoff down to distributable bytes and metadata, and
   retains `raw-signing-candidate.tar.gz` plus its checksum.
2. Copy that raw archive to an immutable, anonymously readable HTTPS staging
   object. Record its exact URL and digest. GitHub workflow artifacts require an
   authenticated API and therefore are not valid candidate URLs.
3. Dispatch `sign-windows.yml` and `sign-macos.yml` against the same raw object.
   Record both successful run IDs.
4. Dispatch `assemble-final-candidate.yml`. It verifies the native signing
   outputs, replaces the raw Windows and macOS bytes, rebinds their SBOMs, and
   produces a final-signing candidate and publication inputs. Its
   `release_metadata_json` input is one exact object with these string fields:
   `base_url`, `channel`, `homepage_url`, `linux_minimum`, `macos_minimum`,
   `published_at`, `support_url`, `terms_url`, `terms_version`, and
   `windows_minimum`. Unknown, missing, or empty fields fail closed.
5. Publish `final-signing-candidate.tar.gz` at another immutable anonymous URL,
   then dispatch protected `sign-release.yml`. It keylessly signs the six final
   platform archives, `release-manifest.json`, and `update-manifest.json` and
   verifies every bundle against the exact workflow identity.
6. Dispatch `assemble-publication.yml` with the final-assembly and signing run
   IDs. It creates `publication-candidate.tar.gz` and the Sigstore gate.
7. Publish that archive at an immutable anonymous URL. Dispatch
   `verify-candidate.yml`, `qualify-platforms.yml`, and `preview-smoke.yml`
   against the exact same URL and SHA-256. The native qualification matrix runs
   the final binaries on Linux, Windows, and macOS for amd64 and arm64.
8. Dispatch `assemble-promotion-candidate.yml` with the publication, verification,
   native-signing, qualification, and preview run IDs. It rejects missing or
   duplicate records and requires the exact 17-gate set.
9. Publish `promotion-candidate.tar.gz` at an immutable anonymous URL. Dispatch
   `promote-release.yml` first with `dry_run=true`, then with `dry_run=false`
   using the same URL and checksum. The protected production job requires
   approval from a different trusted human before it assumes the narrow AWS
   promotion role.

Workflow artifacts expire after seven days and are only handoff storage. The
anonymous candidate origin must enforce write-once object keys, TLS, and exact
digest recording. Promotion copies validated publication bytes into immutable
release keys; it never executes candidate binaries.

## Keyless provenance

`sign-release.yml` runs on a fresh GitHub-hosted runner in the protected
`production-signing` environment. It cannot run from a pull request, fork,
alternate ref, self-hosted runner, or without protected-environment approval.
The resulting Sigstore identity is the exact `sign-release.yml@refs/heads/main`
workflow identity; older provenance workflow identities are not accepted.

## Promotion

Keep `dry_run` enabled for rehearsals. A production job starts only after
source-free preflight succeeds, all 17 gates are rebound into fresh promotion
evidence, and `production-signing` receives independent approval.

## Recovery

- Evidence, signature, or candidate failure: fix the producer and create new
  evidence; do not edit a record in place.
- Immutable object conflict: stop and investigate. Never overwrite it.
- Conditional channel conflict: inspect the winning promotion and dispatch a
  new reviewed attempt if appropriate.
- CDN or audit interruption after channel commit: retry the same run inputs;
  exact objects are reused and the append-only outcome is completed.
- Signer compromise: disable environment and cloud trust, revoke or rotate the
  affected identity, retain evidence, and release corrected bytes under a new
  release ID.

Rollback is a reviewed promotion that points the channel at an earlier,
retained, complete release using the current ETag. It does not move tags or
rewrite immutable objects.
