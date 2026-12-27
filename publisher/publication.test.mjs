import test from "node:test";
import assert from "node:assert/strict";
import {
  generateEd25519Keypair,
  generateX25519Device,
  signOuterRegistry,
  verifyOuterRegistry,
  encryptBlobForDevices,
  decryptBlobForDevice,
} from "./v2-crypto.mjs";
test("only the intended device and context open the object", () => {
  const device = generateX25519Device("local");
  const other = generateX25519Device("other");
  const raw = Buffer.from("sample");
  const { ciphertext, blobRef } = encryptBlobForDevices(
    raw,
    "source",
    "a".repeat(64),
    7,
    "runtime",
    [device],
  );
  const open = (key, kind = "runtime") =>
    decryptBlobForDevice(ciphertext, blobRef, "source", 7, kind, key);
  assert.deepEqual(open(device), raw);
  assert.throws(() => open(other));
  assert.throws(() => open(device, "catalog"));
  ciphertext[0] ^= 1;
  assert.throws(() => open(device));
});
test("pin signature, revision and expiry", () => {
  const key = generateEd25519Keypair();
  const body = {
    schemaVersion: 2,
    sourceId: "source",
    revision: 2,
    expiresAt: "2030-01-01T00:00:00Z",
  };
  body.signatureB64 = signOuterRegistry(body, key.privateKeyB64).signatureB64;
  const check = (rev, date) =>
    verifyOuterRegistry(
      Buffer.from(JSON.stringify(body)),
      key.publicKeyB64,
      rev,
      new Date(date),
    );
  assert.equal(check(2, 0).outer.revision, 2);
  assert.throws(() => check(3, 0));
  assert.throws(() => check(2, "2031-01-01"));
  body.revision = 3;
  assert.throws(() => check(2, 0));
});
