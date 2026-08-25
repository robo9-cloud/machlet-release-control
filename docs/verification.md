# Verify a promoted release

Download the channel document, immutable update manifest, and its Sigstore
bundle from the configured public download origin. Verify the manifest with:

```bash
cosign verify-blob \
  --bundle update-manifest.json.sigstore.json \
  --certificate-identity-regexp '^https://github.com/robo9-cloud/machlet-release-control/.github/workflows/sign-release.yml@refs/heads/main$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  update-manifest.json
```

Then verify the selected archive SHA-256 against `update-manifest.json` before
extracting it. Verify that exact archive's retained provenance bundle with:

```bash
cosign verify-blob \
  --bundle machlet_RELEASE_PLATFORM.ARCHIVE.sigstore.json \
  --certificate-identity 'https://github.com/robo9-cloud/machlet-release-control/.github/workflows/sign-release.yml@refs/heads/main' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
machlet_RELEASE_PLATFORM.ARCHIVE
```

Linux archives use `.tar.gz`; Windows and notarized macOS archives use `.zip`.
The manifest media type and filename must agree with that platform contract.

The bundle is portable: the same command verifies its certificate, artifact
digest, timestamp, and transparency proof without trusting the private source
repository. Windows users must additionally require a valid Authenticode
signature and timestamp. macOS users must require `codesign`, Gatekeeper, and
notarization acceptance. A different repository, workflow, ref, issuer,
artifact digest, or signing scheme is not equivalent evidence.

The separately identified `aws-kms-v1` break-glass scheme is disabled. Its
activation and offline verifier contract are documented in
[AWS KMS break-glass provenance](kms-break-glass.md); it is never an implicit
substitute for Sigstore keyless provenance.
