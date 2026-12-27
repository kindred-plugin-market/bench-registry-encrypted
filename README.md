# Bench encrypted center

Bench fetches [channel.json](channel.json) anonymously. The public tree contains protocol code and a signed pointer. Each release holds an encrypted catalog and encrypted objects. Names are random SHA-256 digests, with a fixed `r-` prefix on release tags. Sizes, counts, timestamps, a recipient fingerprint and revision numbers are visible.

Only the enrolled device has the decryption identity. A separate Ed25519 key signs the channel and runtime declarations. The host verifies expiry, revision, recipient, authenticated ciphertext, archive integrity and runtime trees. An unlocked client must handle plaintext to run installed code. The publisher and endpoint therefore belong to the trust boundary.

## Publish from a trusted Mac

Use an owner-only directory outside Git for the local inputs, version ledger, native build tools and compiled signer. The publishing key and the device secret stay in separate macOS Keychain items. Never commit an input directory, private key, local inventory or build output.

1. Build with `python3 publisher/publish.py HOME HOST WORK`. Supply absolute paths to an enrolled publisher, the Bench checkout and a new private work directory. This builds locally, checks pinned runtime inputs, encrypts the catalog and objects, then invokes the host verifier. The native archive stays on the Mac.
2. Run the same command with `--resume --publish` to verify again, upload the sealed release with GitHub CLI, read back every object anonymously and push only the signed channel. A clean main checkout and normal Git push are required. A failed readback keeps the previous pointer. After a push, retry pointer verification if a CDN still serves the previous revision.
3. Increase the local version of each changed package before publishing. Renew the channel before the signed 90-day expiry even when package bytes have not changed. For rollback publish a corrected higher revision and increment affected versions.

Run `node --test publisher/publication.test.mjs` for protocol checks. The original `registry-v2.json` and its objects belong to an independent pilot. The built-in center does not read that pointer.
