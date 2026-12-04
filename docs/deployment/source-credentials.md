# Offline source credential protection

The [credential module](../../backend/app/connectors/credentials.py) is an
offline foundation, not a configured connector or credential store. No source
credentials are accepted over HTTP or persisted yet. Source connections remain
disabled.

## Envelope contract

Each encryption generates an independent 256-bit data key and 96-bit nonce.
Standard AES-256-GCM protects a nonempty payload of at most 16,384 bytes.
The authenticated context binds organization, source and immutable credential
version UUIDs, with a versioned domain separator. The payload also authenticates
the wrapping-key identifier and wrapped-key digest. Swapping context, wrapping
metadata, nonce or ciphertext fails closed with a sanitized error.

`CredentialEncryptor` requires only a wrapping interface;
`CredentialDecryptor` requires an unwrapping interface. Plaintext and data keys
use secret-typed values. Envelopes hide binary fields from representations and
are internal storage values, never response/log DTOs. Python does not guarantee
zeroization of plaintext/key memory.

The wrapping provider is a trusted dependency. It must authenticate the supplied
context, validate key identity and sanitize provider failures; unavailable key
management must never fall back to plaintext or another key. No production KMS
provider or identity permissions are configured. Interface separation is not
process/IAM isolation.

## Synthetic development only

`DevelopmentKeyManager` requires an explicit environment, an explicit active
key identifier and one to four supplied 256-bit secret keys. It has no default
key, key derivation or automatic key generation. Production mode is rejected.
When eventually wired to runtime settings, the operator must inject keys from
outside the database/repository; the adapter is not currently bound to application
startup and does not establish a production policy.

It uses authenticated encryption to wrap each data key, binding the context and
key identifier. Rotation selects a new active wrapping key while retaining old
keys for reads. Reencrypt into a **new credential version UUID** before retiring
an old key; retirement intentionally makes remaining old envelopes unreadable.
Migration, pool invalidation, storage transactions and rollback/retirement
operations are not implemented.

Production integration still requires a reviewed KMS adapter, runner-only
unwrap identity, separate API/query processes, RLS-protected versioned storage,
audited rotation and actual provider-failure/restore acceptance. Do not enable
customer-source onboarding on the strength of offline cryptographic tests.
