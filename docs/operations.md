# Operations

## Promotion

Dispatch `promote-release.yml` from `main` with an exact release ID, full
commit, public HTTPS candidate URL, and candidate SHA-256. Keep `dry_run`
enabled for rehearsals. A production job starts only after preflight succeeds
and the protected `production-signing` environment receives approval from a
different trusted human.

## Keyless provenance

Dispatch `sign-provenance.yml` from `main` with the exact release ID, full
commit, immutable public signing-candidate URL, and archive SHA-256. The
protected job parses the candidate as data, signs all six final platform
archives plus `release-manifest.json`, immediately verifies every bundle
against its exact workflow identity and issuer, and retains sanitized evidence.
It cannot run from a pull request, fork, alternate ref, self-hosted runner, or
without approval from `production-signing`.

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
