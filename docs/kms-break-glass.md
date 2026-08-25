# AWS KMS break-glass provenance

The fallback is deliberately **disabled**. It is a separate `aws-kms-v1`
scheme and must never be presented as Sigstore keyless provenance. Do not
deploy the CloudFormation template or enable a workflow during a Sigstore
incident unless its trust root was published and rehearsed beforehand.

Activation requires all of the following before an incident:

1. cost and security-owner approval;
2. deployment of `infra/aws/kms-break-glass.yaml` in the approved account;
3. export of the DER public key with `aws kms get-public-key`;
4. publication of the PEM public key and its SHA-256 fingerprint in `trust/`;
5. a signed append-only activation and rotation record;
6. a pull request changing `status` to `enabled`, approved by a different
   trusted human; and
7. a rehearsal proving unrelated repositories, workflows, refs, events, and
   environments cannot assume the signing role.

The workflow role can only describe the one key, obtain its public key, and
sign. Account administration stays with a separate AWS administrator. The key
and immutable audit material use retain-on-delete semantics.

## Offline verification

The release manifest must declare `aws-kms-v1`, the exact public-key
fingerprint, signing algorithm `ECDSA_SHA_256`, and signature URL. After
matching the published PEM fingerprint, verify a downloaded artifact without
AWS access:

```bash
sha256sum machlet_RELEASE_PLATFORM.ARCHIVE
openssl dgst -sha256 \
  -verify machlet-kms-public.pem \
  -signature machlet_RELEASE_PLATFORM.ARCHIVE.aws-kms.sig \
  machlet_RELEASE_PLATFORM.ARCHIVE
```

An outage never changes schemes automatically. If Sigstore is unavailable and
the fallback was not already published and rehearsed, the release waits. A
compromised or superseded key is disabled, retained for investigation, and
replaced through a reviewed ledger entry; old public keys remain available for
historical verification.
