# Signatures recorded from AWS KMS

One file per ML-DSA parameter set, `ml-dsa-44.json`, `ml-dsa-65.json` or
`ml-dsa-87.json`, each holding one access token that AWS KMS signed
(`Sign`, `MessageType` `RAW`, `ML_DSA_SHAKE_256`) through
`latticegate-aws-kms`, with the key's SubjectPublicKeyInfo, the signing
input, the signature, the SDK versions and the date
([ADR 0019](../../docs/decisions/0019-remote-signers.md)). Public data only:
no key ARN, account, credential or request identifier.

Written by `scripts/record-aws-kms-vector.mjs` with a real key; never edited
by hand. While no file is here, the offline tests that verify them with the
ordinary verifiers (`packages/aws-kms/test/recorded.test.ts`,
`signers/aws-kms/recorded/`) report themselves as skipped and ignored, not as
passed: the signers have not yet been exercised against the real service.
