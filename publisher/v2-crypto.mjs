import crypto from "node:crypto";

export const V2_SCHEMA_VERSION = 2;
const SIG_DOMAIN_PREFIX = Buffer.from("bench-registry-v2-sig\n", "utf8");
const ROTATION_DOMAIN_PREFIX = Buffer.from(
  "bench-registry-v2-rotate\n",
  "utf8",
);
const HKDF_SALT = Buffer.from("bench-v2-hkdf-salt", "utf8");

// RFC 8410 ASN.1 DER prefixes for raw 32-byte X25519 / Ed25519 keys.
const X25519_SPKI_PREFIX = Buffer.from("302a300506032b656e032100", "hex");
const X25519_PKCS8_PREFIX = Buffer.from(
  "302e020100300506032b656e04220420",
  "hex",
);
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const ED25519_PKCS8_PREFIX = Buffer.from(
  "302e020100300506032b657004220420",
  "hex",
);

export function sha256Hex(buf) {
  return crypto.createHash("sha256").update(buf).digest("hex");
}

function sortJson(value) {
  if (Array.isArray(value)) return value.map(sortJson);
  if (value && typeof value === "object") {
    const out = {};
    for (const key of Object.keys(value).sort()) {
      if (value[key] !== undefined) out[key] = sortJson(value[key]);
    }
    return out;
  }
  return value;
}

export function canonicalOuterSigningBytes(outer) {
  const copy = { ...outer };
  delete copy.signatureB64;
  const compact = JSON.stringify(sortJson(copy));
  return Buffer.concat([SIG_DOMAIN_PREFIX, Buffer.from(compact, "utf8")]);
}

export function rotationSigningBytes(
  sourceId,
  newPublicKeyB64,
  effectiveFromRevision,
) {
  return Buffer.concat([
    ROTATION_DOMAIN_PREFIX,
    Buffer.from(
      `${sourceId}|${effectiveFromRevision}|${newPublicKeyB64}`,
      "utf8",
    ),
  ]);
}

export function generateEd25519Keypair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const pubRaw = publicKey
    .export({ type: "spki", format: "der" })
    .subarray(-32);
  const privRaw = privateKey
    .export({ type: "pkcs8", format: "der" })
    .subarray(-32);
  return {
    publicKeyB64: pubRaw.toString("base64"),
    privateKeyB64: privRaw.toString("base64"),
  };
}

export function generateX25519Device(deviceId) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("x25519");
  const pubRaw = publicKey
    .export({ type: "spki", format: "der" })
    .subarray(-32);
  const privRaw = privateKey
    .export({ type: "pkcs8", format: "der" })
    .subarray(-32);
  return {
    deviceId,
    publicKeyB64: pubRaw.toString("base64"),
    privateKeyB64: privRaw.toString("base64"),
    fingerprintSha256: sha256Hex(pubRaw),
  };
}

function importEd25519Private(privB64) {
  const raw = Buffer.from(privB64, "base64");
  return crypto.createPrivateKey({
    key: Buffer.concat([ED25519_PKCS8_PREFIX, raw]),
    format: "der",
    type: "pkcs8",
  });
}

function importEd25519Public(pubB64) {
  const raw = Buffer.from(pubB64, "base64");
  return crypto.createPublicKey({
    key: Buffer.concat([ED25519_SPKI_PREFIX, raw]),
    format: "der",
    type: "spki",
  });
}

function importX25519Private(privB64) {
  const raw = Buffer.from(privB64, "base64");
  return crypto.createPrivateKey({
    key: Buffer.concat([X25519_PKCS8_PREFIX, raw]),
    format: "der",
    type: "pkcs8",
  });
}

function importX25519Public(pubB64) {
  const raw = Buffer.from(pubB64, "base64");
  return crypto.createPublicKey({
    key: Buffer.concat([X25519_SPKI_PREFIX, raw]),
    format: "der",
    type: "spki",
  });
}

export function signOuterRegistry(outer, privateKeyB64) {
  const bytes = canonicalOuterSigningBytes(outer);
  const sig = crypto.sign(null, bytes, importEd25519Private(privateKeyB64));
  return { ...outer, signatureB64: sig.toString("base64") };
}

export function signKeyRotation(
  sourceId,
  newPublicKeyB64,
  effectiveFromRevision,
  oldPrivateKeyB64,
) {
  const bytes = rotationSigningBytes(
    sourceId,
    newPublicKeyB64,
    effectiveFromRevision,
  );
  const sig = crypto.sign(null, bytes, importEd25519Private(oldPrivateKeyB64));
  return {
    newPublicKeyB64,
    effectiveFromRevision,
    signedByOldKeyB64: sig.toString("base64"),
  };
}

export function verifyOuterRegistry(
  rawBytes,
  trustedRootPubB64,
  highestTrustedRevision,
  nowDate = new Date(),
) {
  const outer = JSON.parse(Buffer.from(rawBytes).toString("utf8"));
  if (outer.schemaVersion !== V2_SCHEMA_VERSION) {
    const err = new Error(`Unsupported schemaVersion ${outer.schemaVersion}`);
    err.code = "V2_SCHEMA_UNSUPPORTED";
    throw err;
  }
  let activePubB64 = trustedRootPubB64;
  if (outer.keyRotation) {
    const rot = outer.keyRotation;
    const msg = rotationSigningBytes(
      outer.sourceId,
      rot.newPublicKeyB64,
      rot.effectiveFromRevision,
    );
    const ok = crypto.verify(
      null,
      msg,
      importEd25519Public(trustedRootPubB64),
      Buffer.from(rot.signedByOldKeyB64, "base64"),
    );
    if (!ok) {
      const err = new Error("Key rotation signature invalid");
      err.code = "V2_KEY_ROTATION_INVALID";
      throw err;
    }
    if (outer.revision >= rot.effectiveFromRevision) {
      activePubB64 = rot.newPublicKeyB64;
    }
  }
  if (!outer.signatureB64) {
    const err = new Error("Missing outer signature");
    err.code = "V2_SIGNATURE_INVALID";
    throw err;
  }
  const msg = canonicalOuterSigningBytes(outer);
  const ok = crypto.verify(
    null,
    msg,
    importEd25519Public(activePubB64),
    Buffer.from(outer.signatureB64, "base64"),
  );
  if (!ok) {
    const err = new Error("Outer signature mismatch");
    err.code = "V2_SIGNATURE_INVALID";
    throw err;
  }
  if (outer.revision < highestTrustedRevision) {
    const err = new Error("Registry rollback detected");
    err.code = "V2_ROLLBACK_DETECTED";
    throw err;
  }
  const expires = new Date(outer.expiresAt);
  if (Number.isNaN(expires.getTime()) || nowDate > expires) {
    const err = new Error("Catalog expired");
    err.code = "V2_CATALOG_EXPIRED";
    throw err;
  }
  return { outer, activePubB64 };
}

function deriveWrapKey(sharedSecret, sourceId, resourceId, revision, deviceId) {
  const info = Buffer.from(
    `bench-v2-wrap|${sourceId}|${resourceId}|${revision}|${deviceId}`,
    "utf8",
  );
  return Buffer.from(
    crypto.hkdfSync("sha256", sharedSecret, HKDF_SALT, info, 32),
  );
}

function aesGcmEncrypt(key, nonce, plaintext, aad) {
  const cipher = crypto.createCipheriv("aes-256-gcm", key, nonce);
  cipher.setAAD(aad);
  const enc = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([enc, tag]);
}

function aesGcmDecrypt(key, nonce, ciphertextWithTag, aad) {
  if (ciphertextWithTag.length < 16) {
    const err = new Error("Truncated ciphertext");
    err.code = "V2_DECRYPT_FAILED";
    throw err;
  }
  const ct = ciphertextWithTag.subarray(0, ciphertextWithTag.length - 16);
  const tag = ciphertextWithTag.subarray(ciphertextWithTag.length - 16);
  const decipher = crypto.createDecipheriv("aes-256-gcm", key, nonce);
  decipher.setAAD(aad);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ct), decipher.final()]);
}

export function encryptBlobForDevices(
  plaintext,
  sourceId,
  resourceId,
  revision,
  kind,
  recipients,
) {
  const cek = crypto.randomBytes(32);
  const blobNonce = crypto.randomBytes(12);
  const aad = Buffer.from(
    `bench-v2-blob|${sourceId}|${resourceId}|${revision}|${kind}`,
    "utf8",
  );
  const ciphertext = aesGcmEncrypt(cek, blobNonce, Buffer.from(plaintext), aad);

  const envelopes = recipients.map(({ deviceId, publicKeyB64 }) => {
    const eph = crypto.generateKeyPairSync("x25519");
    const epkRaw = eph.publicKey
      .export({ type: "spki", format: "der" })
      .subarray(-32);
    const shared = crypto.diffieHellman({
      privateKey: eph.privateKey,
      publicKey: importX25519Public(publicKeyB64),
    });
    const kek = deriveWrapKey(shared, sourceId, resourceId, revision, deviceId);
    const wrapNonce = crypto.randomBytes(12);
    const wAad = Buffer.from(
      `bench-v2-wrap|${sourceId}|${resourceId}|${revision}|${deviceId}`,
      "utf8",
    );
    const wrapped = aesGcmEncrypt(kek, wrapNonce, cek, wAad);
    return {
      deviceId,
      epkB64: epkRaw.toString("base64"),
      nonceB64: wrapNonce.toString("base64"),
      wrappedKeyB64: wrapped.toString("base64"),
    };
  });

  return {
    ciphertext,
    blobRef: {
      resourceId,
      sha256: sha256Hex(ciphertext),
      size: ciphertext.length,
      nonceB64: blobNonce.toString("base64"),
      envelopes,
    },
  };
}

export function decryptBlobForDevice(
  ciphertext,
  blobRef,
  sourceId,
  revision,
  kind,
  device,
) {
  const ctBuf = Buffer.from(ciphertext);
  if (ctBuf.length !== blobRef.size || sha256Hex(ctBuf) !== blobRef.sha256) {
    const err = new Error("Ciphertext digest mismatch");
    err.code = "V2_CIPHERTEXT_DIGEST_MISMATCH";
    throw err;
  }
  const env = blobRef.envelopes.find((e) => e.deviceId === device.deviceId);
  if (!env) {
    const err = new Error("Device not authorized");
    err.code = "V2_DEVICE_NOT_AUTHORIZED";
    throw err;
  }
  const shared = crypto.diffieHellman({
    privateKey: importX25519Private(device.privateKeyB64),
    publicKey: importX25519Public(env.epkB64),
  });
  const kek = deriveWrapKey(
    shared,
    sourceId,
    blobRef.resourceId,
    revision,
    device.deviceId,
  );
  const wAad = Buffer.from(
    `bench-v2-wrap|${sourceId}|${blobRef.resourceId}|${revision}|${device.deviceId}`,
    "utf8",
  );
  let cek;
  try {
    cek = aesGcmDecrypt(
      kek,
      Buffer.from(env.nonceB64, "base64"),
      Buffer.from(env.wrappedKeyB64, "base64"),
      wAad,
    );
  } catch {
    const err = new Error("Failed to unwrap CEK");
    err.code = "V2_DECRYPT_FAILED";
    throw err;
  }
  const aad = Buffer.from(
    `bench-v2-blob|${sourceId}|${blobRef.resourceId}|${revision}|${kind}`,
    "utf8",
  );
  try {
    return aesGcmDecrypt(
      cek,
      Buffer.from(blobRef.nonceB64, "base64"),
      ctBuf,
      aad,
    );
  } catch {
    const err = new Error("Failed to decrypt blob");
    err.code = "V2_DECRYPT_FAILED";
    throw err;
  }
}
