import fs from "node:fs";
import assert from "node:assert/strict";
import path from "node:path";
import { verifyOuterRegistry } from "./v2-crypto.mjs";
const root = "/p0YZ+BuJqHR57WaAa72qE04YZ2E51wQfoVk1b1IKdo=";
const raw = fs.readFileSync(path.join(process.argv[2], "channel.json"));
assert(raw.length < 65536);
const { outer } = verifyOuterRegistry(raw, root, 1);
const fields = (obj, allowed) =>
  assert.deepEqual(Object.keys(obj).sort(), allowed.split(" ").sort());
fields(
  outer,
  "schemaVersion sourceId revision expiresAt catalogBlob signatureB64",
);
assert.equal(outer.sourceId, "bench-center-v1");
assert(Number.isSafeInteger(outer.revision));
const blob = outer.catalogBlob;
fields(blob, "resourceId sha256 size nonceB64 envelopes");
assert.equal(blob.envelopes.length, 1);
fields(blob.envelopes[0], "deviceId epkB64 nonceB64 wrappedKeyB64");
for (const hex of [blob.sha256, blob.resourceId, blob.envelopes[0].deviceId])
  assert.match(hex, /^[a-f0-9]{64}$/);
assert(blob.size > 16 && blob.size <= 4194320);
assert.equal(raw.toString(), JSON.stringify(outer, null, 2) + "\n");
console.log("Verified signed channel revision", outer.revision);
