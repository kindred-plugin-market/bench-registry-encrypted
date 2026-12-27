#!/usr/bin/env node
// Build an immutable, single-recipient release in a local directory.
import { execFileSync } from "node:child_process";
import { randomBytes, createPublicKey, verify } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import assert from "node:assert/strict";
import {
  sha256Hex,
  canonicalOuterSigningBytes,
  encryptBlobForDevices,
  verifyOuterRegistry,
} from "./v2-crypto.mjs";
const [home, build, nativeZip] = process.argv
  .slice(2)
  .map((s) => path.resolve(s));
process.umask(0o077);
const read = (f) => JSON.parse(fs.readFileSync(f));
const identity = read(path.join(home, "identity.json"));
const inputs = read(path.join(home, "inputs.json"));
const signer = path.join(home, "center-signer");
const pub = identity.publicKeyB64;
assert.deepEqual(
  JSON.parse(execFileSync(signer, ["public"], { encoding: "utf8" })),
  identity,
);
assert.equal(pub, "/p0YZ+BuJqHR57WaAa72qE04YZ2E51wQfoVk1b1IKdo=");
const key = createPublicKey({
  format: "der",
  type: "spki",
  key: Buffer.concat([
    Buffer.from("302a300506032b6570032100", "hex"),
    Buffer.from(pub, "base64"),
  ]),
});
const sign = (input) => {
  const sig = execFileSync(signer, ["sign"], {
    input,
    encoding: "utf8",
  }).trim();
  assert(verify(null, input, key, Buffer.from(sig, "base64")));
  return sig;
};
const devices = [
  { deviceId: identity.recipientId, publicKeyB64: identity.recipient },
];
assert.equal(
  sha256Hex(Buffer.from(identity.recipient, "base64")),
  identity.recipientId,
);
assert.equal(Buffer.from(identity.recipient, "base64").length, 32);
const sourceId = "bench-center-v1";
const pointer = path.resolve(import.meta.dirname, "../channel.json");
const previous = fs.existsSync(pointer)
  ? verifyOuterRegistry(fs.readFileSync(pointer), pub, 0, new Date(0)).outer
  : null;
if (previous) assert.equal(previous.sourceId, sourceId);
const revision = (previous?.revision ?? 0) + 1;
const opaque = () => sha256Hex(randomBytes(32));
const tag = opaque();
const out = path.join(build, "encrypted");
fs.mkdirSync(out);
const put = (dir, name, bytes) =>
  fs.writeFileSync(path.join(dir, name), bytes, { flag: "wx", mode: 0o600 });
const release =
  "https://github.com/kindred-plugin-market/bench-registry-encrypted/releases/download/r-" +
  tag +
  "/";
const encrypt = (bytes, id, kind, folder = out) => {
  assert(bytes.length > 0 && bytes.length <= 256 * 1024 * 1024);
  const { ciphertext, blobRef } = encryptBlobForDevices(
    bytes,
    sourceId,
    id,
    revision,
    kind,
    devices,
  );
  put(folder, id, ciphertext);
  assert.equal(
    sha256Hex(fs.readFileSync(path.join(folder, id))),
    blobRef.sha256,
  );
  return blobRef;
};
const runtimeRoot = path.join(home, "sources", inputs.runtime);
const { assets } = read(path.join(runtimeRoot, "catalog-input.json"));
const files = {};
const registry = read(path.join(build, "market.json"));
const ledger = path.join(home, "published.json");
if (previous) assert(fs.existsSync(ledger), "Missing local release history");
const known = read(path.join(home, "versions.json"));
const state = {};
for (const row of registry.extensions) {
  assert(!Object.hasOwn(state, row.id));
  const v = row.versions[0];
  const zip = fs.readFileSync(path.join(build, row.id + ".zip"));
  assert.equal(zip.length, v.size);
  assert.equal(sha256Hex(zip), v.sha256);
  assert.equal(known[row.id], v.version);
  state[row.id] = { version: v.version, sha256: v.sha256 };
  const fp = ledger;
  const old = fs.existsSync(fp) ? read(fp)[row.id] : null;
  if (old) {
    const a = old.version.split(".").map(Number),
      b = v.version.split(".").map(Number);
    const i = b.findIndex((x, index) => x !== a[index]);
    assert(
      i < 0 ? old.sha256 === v.sha256 : b[i] > a[i],
      "Increase the changed plugin version before publishing",
    );
  }
  const id = opaque();
  const plan = row.description.runtime;
  for (const dep of [...plan.required, ...plan.optional])
    assert(
      assets.some((a) => a.id === dep),
      "Runtime dependency missing",
    );
  const payload = JSON.stringify({ ...plan, tag: "center-v1" });
  const signature = sign(Buffer.from("bench-center-runtime-v1\n" + payload));
  row.description.runtime = {
    payload,
    signature: [...Buffer.from(signature, "base64")],
  };
  assert(!files[v.sha256]);
  files[v.sha256] = encrypt(zip, id, "package");
  v.downloadUrl = release + id;
}
assert.deepEqual(Object.keys(state).sort(), Object.keys(known).sort());
for (const a of assets) {
  assert.equal(path.basename(a.file), a.file);
  const bytes = fs.readFileSync(
    path.join(runtimeRoot, ".build/release", a.file),
  );
  assert.equal(bytes.length, a.bytes);
  assert.equal(sha256Hex(bytes), a.sha);
  const id = opaque();
  assert(!files[a.sha]);
  files[a.sha] = encrypt(bytes, id, "runtime");
  a.file = id;
}
const docs = {};
const docsRoot = path.join(home, "sources", inputs.documents);
for (const [name, group] of [
  ["registry.json", "commands"],
  ["rules.json", "rules"],
]) {
  const data = fs.readFileSync(path.join(docsRoot, name));
  docs[name] = data.toString("base64");
  for (const row of JSON.parse(data)[group]) {
    assert(/^(commands|rules)\/[a-zA-Z0-9._-]+\.json$/.test(row.file));
    const value = fs.readFileSync(path.join(docsRoot, row.file));
    assert.equal(sha256Hex(value), row.sha256);
    assert.equal(value.length, row.size);
    docs[row.file] = value.toString("base64");
  }
}
const native = fs.readFileSync(nativeZip);
const local = path.join(
  os.homedir(),
  "Library/Application Support/BenchLocal/objects",
);
fs.mkdirSync(local, { recursive: true });
const localBlob = encrypt(native, opaque(), "local", local);
const catalog = Buffer.from(
  JSON.stringify({
    sourceId,
    revision,
    registry,
    runtime: { tag: "center-v1", assets },
    docs,
    files,
    localBlob,
  }),
);
assert(catalog.length < 4 * 1024 * 1024);
const catalogBlob = encrypt(catalog, tag, "catalog");
const outer = {
  schemaVersion: 2,
  sourceId,
  revision,
  expiresAt: new Date(Date.now() + 90 * 86400000).toISOString(),
  catalogBlob,
};
outer.signatureB64 = sign(canonicalOuterSigningBytes(outer));
const raw = JSON.stringify(outer, null, 2) + "\n";
verifyOuterRegistry(Buffer.from(raw), pub, revision);
for (const item of [...Object.keys(state), ...assets.map((a) => a.id)]) {
  assert(!raw.includes('"' + item + '"'));
}
put(build, "channel.json", raw);
put(build, "published.json", JSON.stringify(state, null, 2));
put(
  build,
  "checks.json",
  JSON.stringify(
    Object.fromEntries(
      [...Object.values(files), catalogBlob].map((ref) => [
        ref.resourceId,
        [ref.sha256, ref.size],
      ]),
    ),
  ),
);
console.log({
  revision,
  plugins: registry.extensions.length,
  runtimes: assets.length,
  docs: Object.keys(docs).length,
  encrypted: fs.readdirSync(out).length,
});
