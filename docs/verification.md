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
extracting it. Windows users must additionally require a valid Authenticode
signature and timestamp. macOS users must require `codesign`, Gatekeeper, and
notarization acceptance. A different repository, workflow, ref, issuer,
artifact digest, or signing scheme is not equivalent evidence.
