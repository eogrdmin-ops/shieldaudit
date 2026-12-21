import { test } from "node:test";
import assert from "node:assert/strict";
import {
  parseCSV, analyzePayments, SAMPLE_CSV, sha256Hex,
  buildDisclosurePack, verifyDisclosurePack,
  validatePayAddressFormat, buildAnomaHandoff,
} from "../src/audit.mjs";

test("sha256 known vector", async () => {
  assert.equal(await sha256Hex("abc"),
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
});

test("parseCSV parses sample", () => {
  const rows = parseCSV(SAMPLE_CSV);
  assert.equal(rows.length, 5);
  assert.equal(rows[0].amount, 3200);
  assert.equal(rows[2].memo, "bonus");
});

test("analyzer flags reuse, memo, timing on sample", () => {
  const { score, findings } = analyzePayments(parseCSV(SAMPLE_CSV));
  const ids = findings.map((f) => f.id);
  assert.ok(ids.includes("address-reuse"), ids.join(","));
  assert.ok(ids.includes("memo"));
  assert.ok(ids.includes("timing"));
  assert.ok(score < 65, `score=${score}`);
});

test("clean batch scores high", () => {
  const rows = Array.from({ length: 8 }, (_, i) => ({
    recipient: `pay-addr-${i}`, amount: 1000, token: "USDT", memo: "",
    scheduledAt: `2027-01-0${1 + i}T0${i}:00:00Z`,
  }));
  const { score, findings } = analyzePayments(rows);
  assert.ok(score >= 85, `score=${score} findings=${JSON.stringify(findings)}`);
});

test("empty input handled", () => {
  assert.equal(analyzePayments([]).grade, "NO_DATA");
});

test("selective disclosure: reveal one, verify, tamper fails", async () => {
  const rows = parseCSV(SAMPLE_CSV);
  const pack = await buildDisclosurePack(rows, 2, "test-salt-123");
  assert.equal(pack.batchSize, 5);
  assert.equal(await verifyDisclosurePack(pack), true);
  const tampered = structuredClone(pack);
  tampered.revealed.amount = 9999;
  assert.equal(await verifyDisclosurePack(tampered), false);
  // pack must not contain other recipients
  const serialized = JSON.stringify(pack);
  assert.ok(!serialized.includes("bob-pay-address-demo"));
  assert.ok(!serialized.includes("dave-pay-address-demo"));
});

test("disclosure rejects bad index", async () => {
  await assert.rejects(() => buildDisclosurePack(parseCSV(SAMPLE_CSV), 99, "s"));
});

test("pay address format check", () => {
  assert.equal(validatePayAddressFormat("alice").ok, false);
  assert.equal(validatePayAddressFormat("0OIl-invalid!").ok, false);
  const plausible = "1".repeat(184);
  assert.equal(validatePayAddressFormat(plausible).ok, true);
});

test("handoff is explicit non-execution", () => {
  const h = buildAnomaHandoff(parseCSV(SAMPLE_CSV)[0], "abc123");
  assert.equal(h.executed, false);
  assert.match(h.warning, /No transaction was sent/);
});

test("quoted CSV fields and public EVM address detection", () => {
  const rows = parseCSV('recipient,amount,token,memo,scheduledAt\n"0x1111111111111111111111111111111111111111",1000,USDT,"salary, January",2027-01-05T09:00:00Z');
  assert.equal(rows.length, 1);
  assert.equal(rows[0].memo, "salary, January");
  const r = analyzePayments(rows);
  assert.ok(r.findings.some((f) => f.id === "public-evm-address"));
});

test("disclosure salt does not unlock other records", async () => {
  const rows = parseCSV(SAMPLE_CSV);
  const pack = await buildDisclosurePack(rows, 1, "revealed-salt");
  assert.equal(pack.salt, "revealed-salt");
  assert.equal(await verifyDisclosurePack(pack), true);
  const forged = { ...pack, revealed: rows[0] };
  assert.equal(await verifyDisclosurePack(forged), false);
});
