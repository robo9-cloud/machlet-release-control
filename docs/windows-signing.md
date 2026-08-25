# Windows Artifact Signing activation

The Windows workflow is implemented but cannot sign until the paid service and
legal identity prerequisites are explicitly approved. Do not add credentials
or weaken the protected environment to make a test pass.

Activation requires an Azure Artifact Signing Basic Public Trust account and
certificate profile in a supported region, identity validation, and a separate
Microsoft Entra application. Its federated credential uses audience
`api://AzureADTokenExchange` and subject
`repo:robo9-cloud/machlet-release-control:environment:production-signing`.
Only `sign-windows.yml` is permitted to use that application, the environment
is limited to `main`, and a different trusted human must approve each job.

Assign only **Artifact Signing Certificate Profile Signer** on the one profile.
Account ownership, profile administration, identity validation, and billing
remain outside the workflow identity. Configure these protected environment
variables after approval:

- `AZURE_SIGNING_CLIENT_ID`
- `AZURE_SIGNING_TENANT_ID`
- `AZURE_SIGNING_SUBSCRIPTION_ID`
- `AZURE_SIGNING_ENDPOINT`
- `AZURE_SIGNING_ACCOUNT`
- `AZURE_SIGNING_CERTIFICATE_PROFILE`

The hosted Windows job signs both architecture-specific executables, uses the
provider's RFC 3161 timestamp service, requires `Get-AuthenticodeSignature` to
report `Valid`, and requires `signtool verify /pa /all /v`. It records only
certificate/timestamp metadata and before/after digests, then deterministically
repackages the verified bytes.

On failure or cancellation, no stable channel changes. Disable the federated
credential and profile role on suspected misuse, preserve provider and GitHub
audit records, follow Microsoft's revocation process, and issue corrected bytes
under a new release ID. Rotation overlaps old and new profiles until both have
passed clean-host and certificate-expiry rehearsals; retain historical public
fingerprints.
