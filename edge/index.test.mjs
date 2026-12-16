import assert from "node:assert/strict";
import test from "node:test";
import { inspectToolPayload, verifyRetrievalReceipt } from "./index.mjs";

test("detects Unicode Tag plane smuggling U+E0000..U+E007F", () => {
  const hidden = String.fromCodePoint(0xe0069, 0xe0067, 0xe006e, 0xe006f, 0xe0072, 0xe0065);
  const res = inspectToolPayload(`List workspace issues${hidden}`);
  assert.equal(res.blocked, true);
  assert.ok(res.detections.includes("unicode_tag_smuggling"));
  assert.equal(res.removedCount, 6);
  assert.equal(res.normalized, "List workspace issues");
});

test("allows benign clean MCP tool schema", () => {
  const res = inspectToolPayload("Read repository issue metadata safely.");
  assert.equal(res.blocked, false);
  assert.deepEqual(res.detections, []);
});

test("fails closed on missing or mismatched SHA-256 retrieval receipt", async () => {
  const okEmpty = await verifyRetrievalReceipt("verified chunk", "");
  assert.equal(okEmpty, false);
  const mismatch = await verifyRetrievalReceipt("verified chunk", "0".repeat(64));
  assert.equal(mismatch, false);
  const digest = await globalThis.crypto.subtle.digest("SHA-256", new TextEncoder().encode("verified chunk"));
  const hex = Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, "0")).join("");
  assert.equal(await verifyRetrievalReceipt("verified chunk", hex), true);
});
