# PATTERN_ADOPTION: mcp-sentinel

MCP supply-chain integrity gate (Rust binary, not Node/TS): config
scanning, tool-definition hash pinning with drift verification, and a
tamper-evident audit chain.
Declared 2026-11-20 against pattern-standards references/catalog.md;
statuses and evidence follow references/adoption-format.md.

| Pattern | Status | Evidence |
|---|---|---|
| P83 | adopted | src/main.rs:124-139 (each pin entry carries the hash of the previous chain head), src/main.rs:307-318 (watch sweeps append drift events into the same chain), src/main.rs:223-248 (verification walks the chain and reports the break point), src/store.rs:1-3 (genesis previous hash convention) |
| T13 | adopted | src/ioc.rs:41 (evaluate is a pure function from server blob to findings), src/serve.rs:66-177 (tool dispatch shell around the CLI-grade core) |
| T1 | partial | src/serve.rs:69-72, 92-93 (boundary args extracted with ok_or; no parsed newtypes downstream) |

Note: pin, verify, and watch (src/main.rs:97-158, 160-221, 261-330)
implement tool-catalog drift detection, which has no catalog ID yet;
it is described here for provenance rather than forced into a near-miss
row.
