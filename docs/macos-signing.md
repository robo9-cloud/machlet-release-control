# macOS Developer ID activation

The macOS workflow is implemented but cannot sign or notarize until Apple
Developer Program membership, a Developer ID Application certificate, and App
Store Connect notary API credentials receive explicit approval. Never use an
Apple ID password or place credentials on a persistent runner.

After approval, configure these `production-signing` environment values:

- secret `APPLE_DEVELOPER_ID_P12_BASE64`;
- secret `APPLE_DEVELOPER_ID_P12_PASSWORD`;
- secret `APPLE_NOTARY_KEY_P8_BASE64`;
- variable `APPLE_NOTARY_KEY_ID`;
- variable `APPLE_NOTARY_ISSUER_ID`;
- variable `APPLE_DEVELOPER_IDENTITY`; and
- variable `APPLE_TEAM_ID`.

The workflow runs only on a fresh GitHub-hosted macOS 15 runner after approval
by a different trusted human. It imports the certificate into a random,
temporary keychain; signs both thin Mach-O binaries with hardened runtime and a
secure timestamp; creates the exact ZIP that will be distributed; submits that
same byte sequence with `notarytool`; and requires Accepted status, strict
`codesign` verification, and Gatekeeper acceptance. ZIP is used because there
is no false claim that an unsupported archive format has a stapled ticket.

Cleanup always deletes the keychain, PKCS#12, notary API key, signed workspace,
and generated evidence from the runner after artifact retention. A rejection,
credential error, cancellation, or Apple outage leaves the stable channel
unchanged.

Rotation overlaps old and new certificates and notary keys until clean-host
verification passes for both. Retain historical certificate fingerprints and
notary submission IDs. On suspected exposure, disable the protected
environment, revoke the affected certificate or API key through Apple, retain
audit evidence, and produce corrected bytes under a new release ID.
