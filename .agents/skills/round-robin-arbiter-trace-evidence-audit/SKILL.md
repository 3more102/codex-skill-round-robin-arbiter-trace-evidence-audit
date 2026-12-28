---
name: round-robin-arbiter-trace-evidence-audit
description: Audit explicit finite round-robin request masks, observed grants, accepted events and optional pointer witnesses against cyclic priority and accepted-only pointer progression. Use for declared combinational arbiter traces; not for missing-event reconstruction, stall locking, physical RTL/CDC proof, or fairness beyond supplied observations.
---

# Round-robin arbiter trace evidence audit

Read [schema and semantics](references/schema.md). Obtain explicit requester count, initial pointer, consecutive observed rows and acceptance events. Do not invent missing cycles, lock grants under stall unless supported by a different specification, or assume a grant was accepted just because it was valid.

Run `python3 scripts/audit.py /absolute/path/to/evidence.json` from this skill's folder. Report cyclic priority, grant legality, accepted-event consistency, expected pointer updates, missing witnesses and contradicted claims. An invalid accepted grant makes the reference pointer unknown; do not infer recovery from a later witness. Incomplete evidence is REVIEW, not PASS.

A passing trace covers only the supplied finite mathematical arbitration contract. It does not prove trace extraction, actual RTL, stall protocol, unbounded fairness, clocking, CDC, metastability or hardware.
