# Machlet release control

This public repository is the source-free control plane for inspecting,
qualifying, signing, and promoting immutable Machlet binary candidates. It
contains no Machlet product source and never checks out the private product
repository.

The control plane accepts only a public HTTPS candidate archive plus its exact
SHA-256. Candidate files are parsed as data and are never executed. Production
promotion requires the `production-signing` environment and a GitHub OIDC role
that can write immutable release objects and conditionally update one channel.

## Safety properties

- all actions and downloaded tooling are pinned;
- signing and promotion use fresh GitHub-hosted runners;
- pull requests, forks, non-`main` refs, and self-hosted runners cannot promote;
- candidate extraction rejects traversal, links, devices, excess size, and
  unexpected top-level paths;
- disclosure scans reject source files, private repository identifiers,
  credentials, and workstation paths;
- stable promotion requires signed, current evidence for 17 release gates;
- S3 immutable writes use `If-None-Match`, channel changes use `If-Match`, and
  audit records are append-only.

Run the source-free checks locally with Python 3.12 or newer:

```bash
python3 scripts/audit-repository.py
python3 scripts/validate-workflows.py
python3 scripts/authorize-invocation-test.py
python3 scripts/sign-provenance-test.py
python3 scripts/release-gate-test.py
python3 scripts/windows-signing-test.py
python3 scripts/macos-signing-test.py
python3 scripts/verify-publication-test.py
python3 scripts/qualify-platform-test.py
python3 scripts/preview-smoke-test.py
python3 scripts/assemble-final-candidate-test.py
python3 scripts/assemble-promotion-evidence-test.py
python3 scripts/validate-kms-fallback.py
python3 scripts/release/promotion-evidence-test.py
python3 scripts/ingest-candidate-test.py
```

The complete operator sequence and the boundary between GitHub artifacts and
anonymous immutable HTTPS staging are documented in
[`docs/operations.md`](docs/operations.md). A workflow artifact is a short-lived
handoff between reviewed jobs; it is not a public candidate URL.

The Apache-2.0 license in this repository applies only to this generic release
control tooling. Machlet binaries, product documentation, third-party guest
software, and application templates have separate terms published with their
respective artifacts.
