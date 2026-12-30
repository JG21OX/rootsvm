// Node unit tests for Token-2022 extension type numbering: 21 is TokenGroup, 24 is ConfidentialMintBurn.
// Run: node --test tests/

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  TOKEN_2022_PROGRAM,
  assessMintPostQuantum,
  decodeMintBase,
  flaggedExtensionNames,
  parseTlvExtensions,
} from "../worker/mint.js";

const MINT = "5tConchMtiR35zP76Vbz1uv8xoG5APhwchX36Cj8base";

// Base mint with revoked authorities, padded to the Token-2022 account size, followed by one TLV extension.
function mintWithExtension(type, length) {
  const data = new Uint8Array(166 + 4 + length);
  data[45] = 1;
  data[165] = 1;
  data[166] = type & 0xff;
  data[167] = type >> 8;
  data[168] = length & 0xff;
  data[169] = length >> 8;
  return data;
}

function audit(type, length) {
  const data = mintWithExtension(type, length);
  const mint = decodeMintBase(MINT, TOKEN_2022_PROGRAM, data);
  const extensions = parseTlvExtensions(data);
  return { extensions, pq: assessMintPostQuantum(mint, extensions, null) };
}

test("extension 21 is TokenGroup and raises no confidential transfer flag", () => {
  const { extensions, pq } = audit(21, 72);
  assert.equal(extensions.length, 1);
  assert.equal(extensions[0].name, "TokenGroup");
  assert.deepEqual(flaggedExtensionNames(extensions), []);
  assert.equal(pq.confidential_transfer, false);
  assert.ok(!pq.flags.some((f) => f.flag === "confidential_transfer"));
  assert.ok(!pq.active_authorities.some((a) => /mint-burn/i.test(a.role)));
  assert.equal(pq.status, "pq_ready");
});

test("extension 24 is ConfidentialMintBurn and raises the confidential transfer flag", () => {
  const { extensions, pq } = audit(24, 132);
  assert.equal(extensions.length, 1);
  assert.equal(extensions[0].name, "ConfidentialMintBurn");
  assert.deepEqual(flaggedExtensionNames(extensions), ["ConfidentialMintBurn"]);
  assert.equal(pq.confidential_transfer, true);
  assert.ok(pq.flags.some((f) => f.flag === "confidential_transfer"));
  assert.equal(pq.status, "authority_exposed");
});
