# ShieldAudit — Privacy leak checker for AnomaPay on BNB Chain

**BNB Chain Privacy Hackathon · AnomaPay track ("Onchain Privacy Made Easy", $10,000 pool)**

A shielded pool hides the transfer. It does not hide your habits.
Unique amounts, reused recipient addresses, sensitive memos and tight timing
can link a public deposit to a public withdrawal at the pool boundaries.

ShieldAudit is a **local-only pre-flight audit** for AnomaPay payment batches
(payroll, creator payouts, AI-agent payments) on BNB Smart Chain:

1. **Leak audit** — paste a CSV batch; get a 0–100 privacy score with
   findings and concrete fixes (amount fingerprinting, address reuse,
   memo leakage, timing clustering, round-amount patterns, small anonymity set).
2. **Selective-disclosure receipt** — a Merkle commitment over salted
   SHA-256 record hashes. Prove to an auditor that *one* payment was in the
   committed batch without revealing the others. Tampering fails verification.
3. **AnomaPay handoff payload** — a structured mint → shielded transfer →
   burn checklist for the real flow, explicitly marked `executed: false`.

## Honest limits (read this first)

- ShieldAudit does **not** send shielded transactions. Real AnomaPay
  mint/transfer/burn requires the official SDK (`@anomaorg/anoma-app-sdk`),
  backend/indexer access and the user's own funds. We do not fake it.
- Pay Address checking here is format-only, not official SDK validation.
- Privacy ≠ tax exemption. Payroll reporting duties still apply.
- Sample addresses are demo strings, not real Pay Addresses.
- Nothing leaves the browser: no network calls (`connect-src 'none'`), no wallet, no keys, no storage.

## Run

```bash
python3 -m http.server 8000   # then open http://localhost:8000
node --test test/audit.test.mjs
```

Zero dependencies. Node ≥ 19 / any modern browser (WebCrypto).

## Structure

- `index.html` — demo UI (audit, disclosure pack, threat-model table)
- `src/audit.mjs` — core engine (CSV, analyzer, Merkle disclosure, handoff)
- `test/audit.test.mjs` — 11 tests: hash vector, leak detection, clean batch,
  disclosure verify + tamper-fail + non-revelation, format check, non-execution

## Why this fits the track

AnomaPay makes shielded ERC-20 transfers possible on BNB Chain; the hard part
for a first-time user is understanding what is *still* visible. ShieldAudit
makes that boundary visible and actionable before money moves, and adds the
auditability layer (selective disclosure) that payroll/treasury users need.
LLM-assisted build, as the track explicitly welcomes.
