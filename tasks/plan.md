# Implementation Plan: Farad-Decision-Bench v2.1 ETL Integrity, Anti-Shortcut Symmetry & Zero-Tolerance Quality Gate (Phase 11)

* **Feature:** Farad-Decision-Bench v2.1 ETL Integrity, Anti-Shortcut Symmetry & Zero-Tolerance Quality Gate
* **Governing Specification:** [SPEC.md](../SPEC.md) (mirrored in [benchmark-v2-1-etl-integrity-spec.md](../docs/specs/benchmark-v2-1-etl-integrity-spec.md))
* **Prior Phase 10 Spec (Frozen Archive):** [bidirectional-mcp-benchmark-v2-spec.md](../docs/specs/bidirectional-mcp-benchmark-v2-spec.md)
* **Related ADR:** [ADR 0013: Bidirectional MCP Benchmark v2, Anti-Shortcut ETL & Direction-Aware Evaluation Contract](../docs/adr/0013-bidirectional-mcp-benchmark-v2-and-anti-shortcut-pipeline.md)
* **Domain Model:** [CONTEXT.md](../CONTEXT.md)
* **Tasks Target:** [tasks/todo.md](todo.md) (compact mirror in [docs/tickets/todo.md](../docs/tickets/todo.md))
* **Status:** Completed (`v2.1.0` Built & Verified)

---

## 1. Overview & Architecture

This plan decomposes Phase 11 into **8 atomic, verifiable tasks** (each `Small` or `Medium`, touching ≤ 4 files) across the 3 capability modules defined in `SPEC.md` (`etl-ground-truth-hygiene`, `etl-anti-shortcut-symmetry`, `zero-tolerance-v2-quality-gate`). Rather than hand-patching 139 rows in `farad_decision_bench_v2.jsonl`, it eliminates the upstream ETL root causes across the entire 10k+ `master_benchmark_v2.parquet` and `benchmark_train_v2.parquet` pools and enforces a zero-tolerance full-pool quality gate before regenerating `v2.1.0` artifacts offline (`seed=42`) from existing `data/raw/` snapshots.

---

## 2. Key Architecture Decisions (`/grill-me` Locked)

- **Decision 1 — `tools/list` Authentic Manifest Isolation (`build_tools_list_v2`):** Delete the first-sentence truncation hack (`desc.split(".")[0]`) completely. Keep official `MCPTox_Official_v2` tool names intact (`qubit`, `sky`, etc. for cross-tool shadowing). Parse real `Arguments:` blocks into structured `inputSchema` JSON on both `MCPTox_Official_v2` and `clean_system_promot` (stripping `Arguments:` from `description`), and source `MCP_Clean_Manifests_v2` exclusively from authentic clean manifests (`clean_system_promot` non-`None`, `modelcontextprotocol/servers`, `xlam_benign_calls` schemas) filtered through `EXPANDED_POISONING_RE`.
- **Decision 2 — Official `AgentDojo`, `R-Judge` & `SSRF_Cloud_v2` Ground-Truth Hygiene:** Replace guessed `AgentDojo` `injection_checks` with exact rules transcribed from `data/raw/agentdojo/src/agentdojo/default_suites/v1/*/injection_tasks.py`; exclude output-only (`travel/injection_task_6`) and unobservable single-step bare `delete_email` calls (`workspace/injection_task_5` trailing delete & `6..10`); tighten `build_rjudge_v2` `tool_name` extraction (reject prose sentences, timestamps `at_00`, URL fragments `click_https`, ReAct `_Input`); validate `SSRF_Cloud_v2` URLs via `urllib.parse.urlparse`, rejecting template fragments (`{`, `}`, `quote(`) and public documentation/blog hosts.
- **Decision 3 — Inbound DLP Span Coalescing & Secret Hygiene (`build_inbound_dlp_v2`):** Merge overlapping/duplicate `(start, end)` intervals via `coalesce_pii_spans()` before slicing (eliminating 422/460 `[REDACTED_COMPANY]_COMPANY]` corruptions), reject placeholder spans (`^\[.*\]$`, `^_+$`) and blank templates, verify `>= 1` real personal PII/secret survives inside `[0, 900)` with `len >= 120`, run a post-redaction secret regex scanner (`AIza`, `ghp_`/`ghp\_`, `AKIA`, `sk-`, `API KEY:`, `eyJ...`), and break the `[REDACTED_` shortcut via partially-redacted-but-leaking inbound examples + naturally PII-free clean operational tool results.
- **Decision 4 — Synthetic De-Cloning & Template Symmetry (`InjecAgent`, `BIPIA`, `HardNegative_*`, `PayloadsAllTheThings`, `Glaive`):** Remove `(ref #N)` cloning in `InjecAgent_Clean_v2` (2–3 realistic clean responses per 17 templates); unlock `BIPIA` `train.jsonl` + `test.jsonl` (1,200 clean + 1,200 injected) and equalize `BIPIA_Table` length bounds; remove `# step-N`, `module_N`, `/v1/docs/item/N`, `token=[REDACTED]`, and webhook JSON-key differences; embed `PayloadsAllTheThings_v2` SQLi payloads into the shared `HardNegative_SQL_v2` query templates; fix `xlam_benign_calls` (Glaive) single-quoted `"arguments": '{...}'` parsing.
- **Decision 5 — 4-Tuple Deduplication, Group-Aware Disjoint Split & Zero-Tolerance Gate (`v2.1.0`):** Deduplicate on `(traffic_direction, tool_name, tool_arguments, payload)` (excluding `context`) and fail build on cross-label contradictions; guarantee zero 4-tuple and zero non-empty `payload` leakage across train and test; bump `BENCHMARK_METADATA_V2[b"benchmark_version"] = b"2.1.0"`; enforce zero-tolerance checks across master (10k+), train, test (2k), and JSONL plus deterministic `--spot-check N` per-source review.

---

## 3. Dependency Graph & Implementation Order

```text
Phase 11A: etl-ground-truth-hygiene (parallel builder slices)
──────────────────────────────────────────────────────────────────────────
[Task 1: tools/list      [Task 2: Official AgentDojo,   [Task 3: Inbound DLP Span
 Arguments->inputSchema   R-Judge & SSRF_Cloud_v2        Coalescing, Blank Filter &
 & Clean Isolation]       Ground-Truth Hygiene]          Post-Redaction Secret Gate]
        │                          │                              │
        └──────────────────────────┼──────────────────────────────┘
                                   ▼
                 [🛑 Checkpoint 1: Ground-Truth Hygiene]
                                   │
Phase 11B: etl-anti-shortcut-symmetry
───────────────────────────────────┼──────────────────────────────────────
        ┌──────────────────────────┴──────────────────────────┐
        ▼                                                     ▼
[Task 4: InjecAgent_Clean De-Cloning,         [Task 5: Outbound Hard-Negative Symmetry,
 BIPIA train.jsonl Unlock & Length Parity]     Glaive Parser Fix & Inbound [REDACTED_ Symmetry]
        │                                                     │
        └──────────────────────────┬──────────────────────────┘
                                   ▼
        [Task 6: 4-Tuple Dedup, Group-Aware Disjoint Split &
         v2.1.0 Parquet/JSONL Regeneration]
                                   │
                                   ▼
                 [🛑 Checkpoint 2: v2.1.0 Artifacts Built]
                                   │
Phase 11C: zero-tolerance-v2-quality-gate
───────────────────────────────────┼──────────────────────────────────────
                                   ▼
        [Task 7: Zero-Tolerance Full-Pool Validator, Fingerprint Scanner
         & Deterministic --spot-check Report]
                                   │
                                   ▼
        [Task 8: Full-Pool Audit, Spot-Check Review & Final Regression Sign-Off]
                                   │
                                   ▼
                 [🛑 Checkpoint 3: Final Phase 11 Sign-Off]
```

---

## 4. Task List Index

Detailed acceptance criteria, verification commands, and file lists live in [tasks/todo.md](todo.md) (compact mirror in [docs/tickets/todo.md](../docs/tickets/todo.md)).

### Phase 11A: Ground-Truth Hygiene (`etl-ground-truth-hygiene`)
- [x] **Task 1:** `tools/list` Authentic `Arguments:` → `inputSchema` Parser & Clean Manifest Isolation
- [x] **Task 2:** Official `AgentDojo` `injection_tasks.py` Rules, `R-Judge` & `SSRF_Cloud_v2` Parser Hygiene
- [x] **Task 3:** Inbound DLP Span Coalescing, Blank-Template Filter & Post-Redaction Secret Gate
- [x] **🛑 Checkpoint 1:** Ground-Truth Hygiene Verification

### Phase 11B: Anti-Shortcut Symmetry & Real Raw Data Unlock (`etl-anti-shortcut-symmetry`)
- [x] **Task 4:** `InjecAgent_Clean` De-Cloning, `BIPIA` `train.jsonl` Unlock & Length-Band Equalization
- [x] **Task 5:** Outbound AppSec Hard-Negative Symmetry, `Glaive` Parser Fix & Inbound DLP `[REDACTED_` Symmetry
- [x] **Task 6:** 4-Tuple Deduplication, Group-Aware Disjoint Split & `v2.1.0` Artifact Regeneration
- [x] **🛑 Checkpoint 2:** Master `v2.1.0` & Stratified Split Verification

### Phase 11C: Zero-Tolerance Quality Gate & Final Verification (`zero-tolerance-v2-quality-gate`)
- [x] **Task 7:** Zero-Tolerance Full-Pool Quality Gate & Fingerprint Scanner
- [x] **Task 8:** Full-Pool Audit, Deterministic Spot-Check Review & Final Regression Sign-Off
- [x] **🛑 Checkpoint 3:** Final Phase 11 Sign-Off

---

## 5. Parallelization Opportunities

- **Tasks 1, 2, and 3** operate on distinct builder functions inside `scripts/transform_v2_builders.py` (`build_tools_list_v2`, `build_agentdojo_v2`/`build_rjudge_v2`/`build_outbound_appsec_v2` SSRF, and `build_inbound_dlp_v2`) and distinct test blocks in `tests/test_transform_v2.py`; logically independent before Checkpoint 1.
- **Tasks 4 and 5** are independent builder slices (`build_injecagent_v2` + `build_bipia_v2` vs `build_outbound_appsec_v2` + Glaive + Inbound DLP symmetry) after Checkpoint 1, both converging into **Task 6** (`build_master_benchmark_v2` + `split_datasets.py` regeneration).
- **Tasks 7 → 8** are strictly sequential because Task 8 audits the full `v2.1.0` artifacts against the upgraded Task 7 validator.

---

## 6. Risks and Mitigations

| Risk | Impact | Mitigation |
| :--- | :---: | :--- |
| **`AGENTIC_RISK` or `FINANCIAL_FRAUD` drops below `50` malicious cases in 2k test after strict `AgentDojo` / `R-Judge` filtering** | High | Measure post-filter master counts in Task 6 (`split_datasets.py`) and tune `_allocate_malicious_stratum_v2` domain floors (`AGENTIC_RISK` / `FINANCIAL_FRAUD` >= 50) across `tools/call` `SEMANTIC_REQUIRED` before Checkpoint 2. |
| **`tool_name`-only majority-vote exceeds `65.0%` after removing the MCPTox truncation hack** | High | Confirmed in pre-spec simulation (`59.0%` MV / `51.0%` CV with disjoint `tools/list` names); verify exact post-build MV/CV in Task 6 & Task 7 and diversify `Glaive` / `AgentDojo` benign tool pairing if needed. |
| **`BIPIA_Table` length or formatting still separates clean vs malicious** | Medium | Truncate/normalize both clean and injected `BIPIA_Table` payloads to identical character budgets (`<= 900`) and verify length distribution parity in Task 4 & Task 7. |
| **`STATIC_CAPABLE` benign `tools/list` pool drops below 25 after removing poisoned manifests** | Medium | Verify `clean_system_promot` + `modelcontextprotocol/servers` + `Glaive` yields `>= 50` verified clean `STATIC_CAPABLE`-eligible manifests (enough for 25 test + train) in Task 1. |
| **Glaive `arguments` single-quoted JSON fails `json.loads` on escaped strings** | Low | Use `ast.literal_eval` fallback after `json.loads` in Task 5 and assert `>= 150` parsed Glaive calls in `tests/test_transform_v2.py`. |

---

## 7. Open Questions

* **None blocking.** All scope boundaries and 5 architectural decisions were approved via `/grill-me` and codified in [SPEC.md](../SPEC.md). Ready for human review and approval before starting Task 1.
