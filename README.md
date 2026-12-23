# Bench Encrypted Registry (v2)

This repository hosts **publicly downloadable, end-to-end encrypted registry metadata and opaque ciphertext blobs** for Bench v2 encrypted sources.

## Security & Privacy Contract

- **Zero plaintext exposure**: No extension IDs, display names, versions, screenshots, changelogs, or source code appear in plaintext in this repository or its releases.
- **Opaque blob addressing**: All encrypted catalog and package artifacts use random UUID identifiers (`blobs/blob-<uuid>.enc`).
- **Authenticated encryption**: Every catalog revision and package blob uses a fresh 256-bit random Content Encryption Key (CEK) with AES-256-GCM and AAD bound to `(sourceId, resourceId, revision, kind)`.
- **Per-device key encapsulation**: CEKs are wrapped per authorized device using X25519 ECDH + HKDF-SHA256 + AES-256-GCM. Unauthorized devices cannot decrypt any catalog or package even though blobs are anonymously downloadable.
- **External trust root & anti-rollback**: Outer `registry-v2.json` is signed with Ed25519 over domain-separated canonical JSON (`bench-registry-v2-sig\n`) and carries a strictly monotonic `revision` and RFC 3339 `expiresAt`.

## Client Verification Order

1. Enforce outer metadata size cap and `schemaVersion === 2`.
2. Verify Ed25519 signature (and optional root `keyRotation` chain signed by the pinned root).
3. Enforce `revision >= highestTrustedRevision` and `now <= expiresAt`.
4. Verify ciphertext `size` and `sha256` before attempting device CEK unwrap and AES-256-GCM decryption.
