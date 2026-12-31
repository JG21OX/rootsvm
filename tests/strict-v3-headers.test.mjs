// The browser/Worker ELF parser must apply the same strict sBPF v3 header
// rules as crates/rootsvm-audit (see crates/rootsvm-audit/tests/strict_v3.rs).

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { analyzeElf } from "../site/sbpf.js";

const EHDR = 64;
const PHDR = 56;

function build(rodata, extra) {
  const phnum = (rodata ? 1 : 0) + 1 + extra;
  const tableEnd = EHDR + PHDR * phnum;
  const textOff = tableEnd + (rodata ? 16 : 0);
  const b = new Uint8Array(textOff + 32);
  const v = new DataView(b.buffer);
  b.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1]);
  v.setUint16(16, 3, true);
  v.setUint16(18, 247, true);
  v.setUint32(20, 1, true);
  v.setBigUint64(24, 0x100000000n, true);
  v.setBigUint64(32, BigInt(EHDR), true);
  v.setUint32(48, 3, true);
  v.setUint16(52, EHDR, true);
  v.setUint16(54, PHDR, true);
  v.setUint16(56, phnum, true);
  let i = 0;
  if (rodata) putSeg(v, i++, { type: 1, flags: 4, offset: tableEnd, vaddr: 0n, paddr: 0n, filesz: 16, memsz: 16 });
  putSeg(v, i++, { type: 1, flags: 1, offset: textOff, vaddr: 0x100000000n, paddr: 0x100000000n, filesz: 32, memsz: 32 });
  return { b, v };
}

function putSeg(v, i, s) {
  const base = EHDR + i * PHDR;
  v.setUint32(base, s.type, true);
  v.setUint32(base + 4, s.flags, true);
  v.setBigUint64(base + 8, BigInt(s.offset), true);
  v.setBigUint64(base + 16, s.vaddr, true);
  v.setBigUint64(base + 24, s.paddr, true);
  v.setBigUint64(base + 32, BigInt(s.filesz), true);
  v.setBigUint64(base + 40, BigInt(s.memsz), true);
}

async function issues(b) {
  return (await analyzeElf(b, "test.so")).strict_v3_issues;
}

test("accepts loader layouts, including a trailing PT_NULL header", async () => {
  for (const [r, x] of [[true, 0], [true, 1], [false, 0], [false, 1]]) {
    assert.deepEqual(await issues(build(r, x).b), []);
  }
  const vault = new Uint8Array(readFileSync(new URL("../site/assets/vault_v1.so", import.meta.url)));
  assert.deepEqual(await issues(vault), []);
});

test("ignores headers after .text", async () => {
  const { b } = build(true, 1);
  b.fill(0xff, EHDR + 2 * PHDR, EHDR + 2 * PHDR + 8);
  assert.deepEqual(await issues(b), []);
});

test("rejects bad file header fields", async () => {
  const cases = [
    [(e) => { e.b[7] = 3; }, "e_ident"],
    [(e) => { e.b[6] = 0; }, "e_ident"],
    [(e) => { e.b[12] = 1; }, "e_ident"],
    [(e) => e.v.setUint16(18, 263, true), "EM_BPF"],
    [(e) => e.v.setUint32(20, 0, true), "e_version"],
    [(e) => e.v.setUint16(52, 0, true), "program header table"],
    [(e) => e.v.setBigUint64(32, 72n, true), "program header table"],
  ];
  for (const [mutate, needle] of cases) {
    const e = build(true, 1);
    mutate(e);
    const got = await issues(e.b);
    assert.ok(got.some((s) => s.includes(needle)), `${needle}: ${JSON.stringify(got)}`);
  }
});

test("rejects bad program headers", async () => {
  const text = EHDR + PHDR;
  const cases = [
    [(e) => e.v.setUint32(text, 0, true), "PT_LOAD"],
    [(e) => e.v.setUint32(text + 4, 5, true), "p_flags"],
    [(e) => e.v.setBigUint64(EHDR + 24, 8n, true), "p_paddr"],
    [(e) => { e.v.setBigUint64(text + 16, 0x200000000n, true); e.v.setBigUint64(text + 24, 0x200000000n, true); }, "p_vaddr"],
    [(e) => e.v.setBigUint64(EHDR + 8, e.v.getBigUint64(EHDR + 8, true) + 8n, true), "contiguous"],
    [(e) => e.v.setBigUint64(text + 40, 24n, true), "differs from p_memsz"],
    [(e) => { e.v.setBigUint64(text + 32, 1n << 32n, true); e.v.setBigUint64(text + 40, 1n << 32n, true); }, "32 bits"],
    [(e) => { e.v.setBigUint64(text + 32, 1n << 20n, true); e.v.setBigUint64(text + 40, 1n << 20n, true); }, "past the end of the file"],
    [(e) => { e.v.setBigUint64(text + 32, 30n, true); e.v.setBigUint64(text + 40, 30n, true); }, "p_filesz 30 is not 8-byte aligned"],
  ];
  for (const [mutate, needle] of cases) {
    const e = build(true, 1);
    mutate(e);
    const got = await issues(e.b);
    assert.ok(got.some((s) => s.includes(needle)), `${needle}: ${JSON.stringify(got)}`);
  }
  const e = build(false, 0);
  e.v.setUint32(EHDR + 4, 4, true);
  const got = await issues(e.b);
  assert.ok(got.some((s) => s.includes("no second program header")), JSON.stringify(got));
});

test("checks the entry point after the program headers", async () => {
  for (const entry of [0x100000004n, 0x100000000n + 32n, 0n]) {
    const e = build(true, 1);
    e.v.setBigUint64(24, entry, true);
    assert.ok((await issues(e.b)).some((s) => s.includes("e_entry")));
  }
  const last = build(true, 1);
  last.v.setBigUint64(24, 0x100000000n + 24n, true);
  assert.deepEqual(await issues(last.b), []);

  const bad = build(true, 1);
  bad.v.setUint32(EHDR + PHDR, 0, true);
  bad.v.setBigUint64(24, 4n, true);
  const got = await issues(bad.b);
  assert.ok(got.some((s) => s.includes("PT_LOAD")));
  assert.ok(!got.some((s) => s.includes("e_entry")));
});

test("does not check legacy sBPF versions", async () => {
  for (const flags of [0, 1, 2]) {
    const e = build(true, 1);
    e.v.setUint32(48, flags, true);
    e.v.setUint16(18, 263, true);
    assert.deepEqual(await issues(e.b), []);
  }
});
