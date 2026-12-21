// ShieldAudit core — local-only privacy leak checker + selective-disclosure receipts.
// No network calls. No keys. No funds. Works in browser and Node >= 19 (WebCrypto).

const enc = new TextEncoder();

export async function sha256Hex(text) {
  const buf = await globalThis.crypto.subtle.digest("SHA-256", enc.encode(text));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function splitCSVLine(line) {
  const cells=[]; let cur="", quoted=false;
  for (let i=0;i<line.length;i++) {
    const ch=line[i];
    if (ch==='"') {
      if (quoted && line[i+1]==='"') { cur+='"'; i++; }
      else quoted=!quoted;
    } else if (ch==="," && !quoted) { cells.push(cur); cur=""; }
    else cur+=ch;
  }
  cells.push(cur); return cells;
}

export function parseCSV(text) {
  if (typeof text !== "string" || text.length > 1_000_000) return [];
  const lines = text.trim().split(/\r?\n/).filter((l) => l.trim().length).slice(0, 5001);
  if (lines.length < 2) return [];
  const head = splitCSVLine(lines[0]).map((h) => h.trim().toLowerCase());
  return lines.slice(1).map((line) => {
    const cells = splitCSVLine(line).map((c) => c.trim());
    const row = {};
    head.forEach((h, i) => (row[h] = cells[i] ?? ""));
    return {
      recipient: row.recipient || row.payaddress || row.address || "",
      amount: Number(row.amount || 0),
      token: row.token || "USDT",
      memo: row.memo || "",
      scheduledAt: row.scheduledat || row.time || "",
    };
  }).filter((r) => r.recipient && Number.isFinite(r.amount) && r.amount > 0);
}

const SENSITIVE_MEMO = /(salary|payroll|bonus|rent|loan|medical|tuition|급여|월급|상여|임대|대출)/i;

export function analyzePayments(records) {
  const findings = [];
  const n = records.length;
  if (!n) return { score: 0, grade: "NO_DATA", findings: [{ id: "empty", severity: "high", title: "No payments to analyze", detail: "Add at least one payment row.", fix: "Paste a CSV or load the sample." }] };

  const amounts = records.map((r) => r.amount);
  const uniqueAmounts = new Set(amounts).size;
  const recipients = records.map((r) => r.recipient.toLowerCase());
  const uniqueRecipients = new Set(recipients).size;

  // 1. Unique-amount fingerprinting: a one-of-one amount links deposit<->withdrawal.
  const freq = new Map();
  amounts.forEach((a) => freq.set(a, (freq.get(a) || 0) + 1));
  const singletons = amounts.filter((a) => freq.get(a) === 1).length;
  if (singletons / n > 0.5) findings.push({ id: "unique-amount", severity: "high",
    title: `${singletons}/${n} amounts are unique fingerprints`,
    detail: "A one-of-one amount can link a public deposit to a public withdrawal by exact-value matching, even inside a shielded pool.",
    fix: "Bucket amounts into shared denominations or split into standard tranches; avoid salary-exact values at pool boundaries." });
  else if (singletons > 0) findings.push({ id: "unique-amount", severity: "medium",
    title: `${singletons}/${n} amounts are unique`,
    detail: "Unique amounts are linkable at deposit/withdrawal boundaries.",
    fix: "Round or bucket those amounts into values shared by other payments." });

  // 2. Address / pay-address reuse
  if (uniqueRecipients < n) findings.push({ id: "address-reuse", severity: "high",
    title: `Recipient reuse: ${n - uniqueRecipients} repeat(s)`,
    detail: "Reusing a recipient identifier lets an observer cluster payments to the same person/agent.",
    fix: "Use a fresh Pay Address per payment where the wallet supports it; never reuse a public 0x address at both boundaries." });

  // 3. Sensitive memo leakage
  const memoHits = records.filter((r) => SENSITIVE_MEMO.test(r.memo)).length;
  if (memoHits) findings.push({ id: "memo", severity: "high",
    title: `${memoHits} memo(s) contain sensitive keywords`,
    detail: "Memos often end up in logs, screenshots, indexers or support tickets — outside the shielded pool.",
    fix: "Strip memos before submission; keep purpose notes in your local accounting system only." });

  // 4. Timing clustering
  const times = records.map((r) => Date.parse(r.scheduledAt)).filter(Number.isFinite).sort((a, b) => a - b);
  if (times.length > 1) {
    const spanMin = (times[times.length - 1] - times[0]) / 60000;
    if (spanMin <= 10) findings.push({ id: "timing", severity: "medium",
      title: `All payments scheduled within ${Math.max(0, Math.round(spanMin))} minute(s)`,
      detail: "Tight timing clusters make deposit/withdrawal correlation easier.",
      fix: "Spread submissions over a wider window with randomized delays; batch on a fixed cadence." });
  }

  // 5. Round-number / salary-exact pattern
  const round = amounts.filter((a) => Number.isInteger(a) && a % 100 === 0).length;
  if (round / n > 0.5) findings.push({ id: "round-amount", severity: "low",
    title: `${round}/${n} amounts are round hundreds`,
    detail: "Round values look like salaries/rent and narrow the candidate set.",
    fix: "Prefer shared denominations; if amounts must be exact, separate boundary timing from payout timing." });

  // 6. Small anonymity set
  if (n < 5) findings.push({ id: "small-set", severity: "medium",
    title: `Only ${n} payment(s) in this batch`,
    detail: "Small batches give a small anonymity set; each payment is easier to single out.",
    fix: "Batch more payments together or wait for a larger pool window before submitting." });

  // 7. Public EVM addresses at the boundary
  const evm = records.filter((r) => /^0x[a-fA-F0-9]{40}$/.test(r.recipient.trim())).length;
  if (evm) findings.push({ id: "public-evm-address", severity: "high",
    title: `${evm} recipient(s) look like public EVM addresses`,
    detail: "A public 0x address is linkable across deposits, withdrawals and other onchain activity.",
    fix: "Use a fresh AnomaPay Pay Address for the shielded leg; keep the final EVM withdrawal separated in time and amount." });

  // 8. Mixed tokens shrink each anonymity set
  const tokens = new Set(records.map((r) => (r.token || "USDT").toUpperCase()));
  if (tokens.size > 1) findings.push({ id: "mixed-tokens", severity: "low",
    title: `${tokens.size} tokens in one batch`,
    detail: "Each token has its own anonymity set, so mixed batches are easier to partition.",
    fix: "Split batches by token where practical." });

  const penalty = { high: 22, medium: 12, low: 5 };
  const score = Math.max(0, 100 - findings.reduce((s, f) => s + penalty[f.severity], 0));
  const grade = score >= 85 ? "STRONG" : score >= 65 ? "OK_WITH_FIXES" : score >= 40 ? "RISKY" : "LEAKY";
  return { score, grade, findings, stats: { n, uniqueAmounts, uniqueRecipients, singletons } };
}

export function canonicalRecord(r) {
  const amount = Number(r.amount).toFixed(8).replace(/\.?0+$/, "");
  return [r.recipient.trim(), amount, (r.token || "USDT").toUpperCase(), r.memo || "", r.scheduledAt || ""].join("|");
}

function randomSalt() {
  return [...globalThis.crypto.getRandomValues(new Uint8Array(16))]
    .map((b) => b.toString(16).padStart(2, "0")).join("");
}

// Merkle tree over salted record commitments -> selective disclosure:
// an auditor can verify ONE payment was in the batch without seeing the others.
export async function leafHash(record, salt) {
  return sha256Hex(`leaf:${salt}:${canonicalRecord(record)}`);
}

export async function merkleRoot(leaves) {
  if (!leaves.length) return sha256Hex("empty");
  let level = [...leaves];
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) {
      const a = level[i], b = level[i + 1] ?? level[i];
      next.push(await sha256Hex(`node:${a}:${b}`));
    }
    level = next;
  }
  return level[0];
}

export async function merkleProof(leaves, index) {
  const proof = [];
  let level = [...leaves], idx = index;
  while (level.length > 1) {
    const isRight = idx % 2 === 1;
    const sibling = isRight ? level[idx - 1] : (level[idx + 1] ?? level[idx]);
    proof.push({ sibling, side: isRight ? "left" : "right" });
    const next = [];
    for (let i = 0; i < level.length; i += 2) {
      const a = level[i], b = level[i + 1] ?? level[i];
      next.push(await sha256Hex(`node:${a}:${b}`));
    }
    idx = Math.floor(idx / 2);
    level = next;
  }
  return proof;
}

export async function verifyProof(leaf, proof, root) {
  let cur = leaf;
  for (const step of proof) {
    cur = step.side === "left"
      ? await sha256Hex(`node:${step.sibling}:${cur}`)
      : await sha256Hex(`node:${cur}:${step.sibling}`);
  }
  return cur === root;
}

export async function buildDisclosurePack(records, revealIndex, salt) {
  if (revealIndex < 0 || revealIndex >= records.length) throw new Error("revealIndex out of range");
  // Per-record salts: revealing one salt must not let an auditor brute-force
  // guesses for the other payments in the batch.
  const salts = records.map((_, i) => (i === revealIndex && salt ? salt : randomSalt()));
  const leaves = [];
  for (let i = 0; i < records.length; i++) leaves.push(await leafHash(records[i], salts[i]));
  const root = await merkleRoot(leaves);
  const proof = await merkleProof(leaves, revealIndex);
  return {
    type: "shieldaudit-selective-disclosure/v1",
    chain: "BNB Smart Chain (eip155:56)",
    batchCommitment: root,
    batchSize: records.length,
    revealed: records[revealIndex],
    salt: salts[revealIndex],
    proof,
    note: "Auditor verifies the revealed payment belongs to the committed batch. Other payments stay hidden. This pack contains no keys and moves no funds.",
  };
}

export async function verifyDisclosurePack(pack) {
  const leaf = await leafHash(pack.revealed, pack.salt);
  return verifyProof(leaf, pack.proof, pack.batchCommitment);
}

// Format-only check (NOT official SDK validation): base58 charset + plausible length.
export function validatePayAddressFormat(addr) {
  if (typeof addr !== "string") return { ok: false, reason: "not a string" };
  const a = addr.trim();
  if (!/^[1-9A-HJ-NP-Za-km-z]+$/.test(a)) return { ok: false, reason: "not base58 charset" };
  if (a.length < 100 || a.length > 220) return { ok: false, reason: `length ${a.length} outside expected Pay Address range` };
  return { ok: true, reason: "format plausible — confirm with the official AnomaPay SDK before sending" };
}

// Handoff payload for the real AnomaPay flow. Deliberately NOT executed here:
// shielded mint/transfer/burn needs the official SDK + backend credentials + funds.
export function buildAnomaHandoff(record, batchCommitment) {
  return {
    type: "shieldaudit-anomapay-handoff/v1",
    network: "BNB Smart Chain",
    token: record.token,
    amount: record.amount,
    recipientPayAddress: record.recipient,
    payAddressFormat: validatePayAddressFormat(record.recipient),
    batchCommitment,
    steps: [
      "1. Deposit (mint) ERC-20 into the AnomaPay shielded pool via Permit2 + forwarder — boundary is public.",
      "2. Shielded transfer to the recipient Pay Address — sender/amount/recipient hidden in pool.",
      "3. Recipient withdraws (burn) to an EVM wallet — boundary is public; separate timing/amounts from step 1.",
    ],
    executed: false,
    warning: "Pre-flight handoff only. No transaction was sent. Verify Pay Address with the official SDK and test with a tiny amount first.",
  };
}

export const SAMPLE_CSV = `recipient,amount,token,memo,scheduledAt
alice-pay-address-demo,3200,USDT,monthly salary,2027-01-05T09:00:00Z
bob-pay-address-demo,3200,USDT,monthly salary,2027-01-05T09:01:00Z
carol-pay-address-demo,4750.13,USDT,bonus,2027-01-05T09:02:00Z
alice-pay-address-demo,1200,USDT,rent support,2027-01-05T09:03:00Z
dave-pay-address-demo,3200,USDT,monthly salary,2027-01-05T09:04:00Z`;
