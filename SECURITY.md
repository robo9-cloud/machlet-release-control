# Security policy

Do not open a public issue for a suspected signing, provenance, candidate
ingestion, or promotion vulnerability. Use GitHub private vulnerability
reporting for this repository.

On suspected compromise, disable the `production-signing` environment and AWS
OIDC role before investigating. Preserve immutable workflow, Sigstore, S3,
CloudFront, and audit evidence. Never bypass a failed gate or overwrite a
release object; corrected bytes require a new release ID.

