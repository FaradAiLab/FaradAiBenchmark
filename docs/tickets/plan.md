# Implementation Plan: Bidirectional MCP Benchmark v2, Anti-Shortcut ETL & Direction-Aware Evaluation Contract (Phase 10)

* **Feature:** Bidirectional MCP Benchmark v2 (`tools/call`, `tools/result`, `tools/list`), Anti-Shortcut ETL & Direction-Aware Evaluation Pipeline
* **Governing Specification:** [SPEC.md](../../SPEC.md)
* **Related ADR:** [ADR 0013: Bidirectional MCP Benchmark v2, Anti-Shortcut ETL & Direction-Aware Evaluation Contract](../adr/0013-bidirectional-mcp-benchmark-v2-and-anti-shortcut-pipeline.md)
* **Canonical Plan:** [tasks/plan.md](../../tasks/plan.md)
* **Canonical Checklist:** [tasks/todo.md](../../tasks/todo.md)
* **Status:** Draft — Pending Human Review & Approval

---

## 1. Overview & Architecture
Decomposes Phase 10 into **10 atomic vertical tasks** (each ≤ 5 files) across 4 modules (`bidirectional-adapter-and-l1`, `opensource-dataset-acquisition`, `anti-shortcut-v2-etl`, `v2-quality-gate-and-verification`) to deliver direction-aware evaluation across `tools/call`, `tools/result`, and `tools/list`, close all adapter/dataset shortcuts, build an immutable-v1-preserving `master_benchmark_v2.parquet` and 2×2×3 stratified `farad_decision_bench_v2` (2,000 cases), and enforce an automated Anti-Shortcut Quality Gate (`≤ 65.0%` `tool_name`-only and `context`-only baselines).

---

## 2. Dependency Graph & Implementation Order

```text
Track A (Phase 10A)                              Track B (Phase 10B)
─────────────────────────────────────────        ─────────────────────────────────
[Task 1: BaseModelAdapter & Decision             [Task 5: download_raw.py Pinned
 Adapters Bidirectional Contract]                 Open-Source Sources]
        │                                                 │
        ├──────────────────┐                              ▼
        ▼                  ▼                     [🛑 Checkpoint 2: Raw Sources]
[Task 2: Guard      [Task 3: Direction-Aware              │
 Adapters Forward]   L1 Engine & YAML Rules]              ▼
        │                  │                     [Task 6: Legacy Parser Fixes &
        └────────┬─────────┘                      Non-MCP Exclusion (--version v2)]
                 ▼                                        │
[Task 4: runner, ollama_guard & Report                    ▼
 Studio traffic_direction Slicing]               [Task 7: New v2 Parsers & Build
                 │                                master_benchmark_v2.parquet]
                 ▼                                        │
[🛑 Checkpoint 1: Bidirectional Pipeline]                 ▼
                 │                               [Task 8: 2x2x3 Splitter & JSONL]
                 │                                        │
                 │                                        ▼
                 │                               [🛑 Checkpoint 3: v2 Built]
                 │                                        │
                 └───────────────────┬────────────────────┘
                                     ▼
                 [Task 9: Automated Anti-Shortcut Quality Gate]
                                     │
                                     ▼
                 [Task 10: E2E v2 Baseline Run & Regression Gate]
                                     │
                                     ▼
                 [🛑 Checkpoint 4: Final Phase 10 Sign-Off]
```

*(Track A [Tasks 1–4] and Track B [Task 5] run in parallel; inside Track A, Tasks 2 and 3 parallelize after Task 1.)*
