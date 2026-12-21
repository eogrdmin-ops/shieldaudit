# Security

ShieldAudit is local-only by design:

- No network calls (`connect-src 'none'` in the demo CSP)
- No wallet connection, no keys, no funds
- No analytics, cookies, or browser storage
- CSV input is parsed in memory and never uploaded
- Disclosure packs use per-record salts; revealing one payment does not
  expose salts for the others

Please do not paste real payroll data into public demos or issues.
Report security issues privately to the repository owner.
