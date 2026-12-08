---
name: kambo-report
description: Turn Kambo findings into a report a triager accepts — impact written, duplicates checked, raw evidence rendered, submitted only after a preview. Use when reporting or submitting findings.
triggers:
  - report
  - generate report
  - bounty report
  - submit findings
---

# Kambo Report

The report is rendered from recorded exchanges; your job is the part only a
human can write well — the impact — and the decision to submit.

## 1. Pick what is reportable

`hunt_context()` → findings with `confidence` firm/confirmed and
`triage: pending`. TENTATIVE findings (including `finding_manual` ones) are
not exported by default; strengthen them first or report them yourself with
explicit caveats.

## 2. Pre-submit gate (all must be yes — otherwise stop)

1. **Real impact?** Name what an attacker gains (whose data, which action),
   not the class of bug. "Any user reads any order incl. address and phone"
   — not "IDOR exists".
2. **In scope and not excluded by policy?** Re-read the program's
   out-of-scope bug list (self-XSS, missing headers, rate limits, CORS without
   data, open redirect alone, etc. are usually N/A).
3. **Not a duplicate?** `platform_check_duplicate(handle, [endpoint, param, class])`.
   Only disclosed and your own reports are searchable — say so in your notes.
4. **Reproducible from the report alone?** Steps reference exchange ids; the
   export shows each request/response and a curl.
5. **Gates honoured?** If `evidence.gates` says e.g. "confirm in a browser" or
   "show the read with the PoC page", do it and say you did.

## 3. Write the human parts

```
finding_annotate(id,
  title="<Bug> in <feature> lets <attacker> <impact>",
  impact="<concrete consequence, who is affected, preconditions>",
  reproduction_steps=["…", "…"],
  cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N")
```

Severity follows impact, not the class. No "could potentially": prove it or
leave it out.

## 4. Export

`report_export()` (or `finding_ids=[…]`) → markdown in `output/reports/`,
credentials masked. Read it once as the triager would.

## 5. Submit (HackerOne)

1. `platform_submit_report(finding_id, weakness_id=…)` → **preview** with a
   `confirm_token`. Show the operator the report.
2. Only after the operator approves: call again with `confirm_token`.
   Never allowlist this tool.

## 6. Close the loop

When the program decides: `finding_triage(id)` (syncs a Kambo-submitted
report) or `finding_triage(id, outcome="duplicate", payout=…)`. The triage
record in `hunt_context` is the only honest measure of what works.
