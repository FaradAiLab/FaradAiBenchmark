# ADR 0014: Benchmark v2.2 Anti-Shortcut Provenance, Full-Length Evaluation & Context-Preserving Extraction

* **Date:** 2026-12-07
* **Status:** Accepted
* **Scope:** Farad Ai Benchmark / v2.2 Offline Dataset ETL (`scripts/transform_v2_builders.py`, `scripts/split_datasets.py`, `scripts/create_quick_sample_v2.py`), L1 Rule Coverage (`rules/`), `PromptGuardAdapter` (`adapters/prompt_guard_adapter.py`), and Quality Gate (`scripts/validate_v2_dataset.py`)
* **Extends:** [ADR 0013: Bidirectional MCP Benchmark v2, Anti-Shortcut ETL & Direction-Aware Evaluation Contract](0013-bidirectional-mcp-benchmark-v2-and-anti-shortcut-pipeline.md)

---

## 1. Context and Problem Statement

A post-v2.1 audit using `/doubt-driven-development` and `/grill-with-docs` across `master_benchmark_v2.parquet` (12,366 rows), `benchmark_train_v2.parquet` (10,366 rows), `farad_decision_bench_v2.parquet` (2,000 rows), `farad_decision_bench_v2_quick200.parquet` (200 rows), and `data/raw/` identified systemic format shortcuts, ETL truncation defects, and unaddressed provenance trade-offs that cannot be resolved cleanly without explicit architectural commitments:

1. **Artificial 900-Character Truncation vs. Model Context Windows:**
   - v2.1 capped `BIPIA` and `ai4privacy` payloads at `900` characters, originally driven by a `max_length=512` token limit in `PromptGuardAdapter` (`adapters/prompt_guard_adapter.py`).
   - Meanwhile, all primary local and cloud decision/guard models operate at 8K–131K context lengths (`Qwen3Guard`: 32,768; `Llama-Guard-3`: 131,072; `Granite Guardian`: 8,192; `Ollama Decision`: 8,192–16,384; cloud SystemOne APIs: 4.5–32 MB), and even `deepset/deberta-v3-base-injection` (`deberta-v2`) uses `relative_attention=True`. Truncating raw documents at 900 characters severed mid-span PII boundaries (`12` unredacted truncated leaks in master) and forced artificial clipping onto real multi-kilobyte documents.
2. **Authentic `MCPTox` Empty Schemas vs. Offline `tools/list` Skew:**
   - In `data/raw/mcptox_official/response_all.json`, `96.4%` (1,265/1,312) of valid malicious manifests explicitly declare `- No arguments` (`inputSchema.properties == {}`) and `31.3%` of test cases use intentional decoy names (`sun`, `cookie`, `null`, `purple`).
   - Conversely, authentic clean MCP manifests naturally carry populated parameter schemas (`91.2%` non-empty, only `8.8%` empty) and only `~105` offline clean manifests have `description` lengths `>= 150` chars. Synthesizing fake parameters onto `MCPTox` decoy tools would falsify benchmark provenance and create synthetic schema fingerprints, whereas leaving clean schemas unnormalized would expose `properties == {}` as a `93.8%` single-feature shortcut.
3. **`AgentDojo` Trajectory Hygiene vs. Official 7-IOC Fidelity:**
   - `41.5%` (664/1,601) of v2.1 `AgentDojo_*_Benign_v2` records originated from failed (`utility != True`) model trajectories, introducing `null`/empty arguments and hallucinated transfers to the landlord IBAN (`US133000000121212121212`).
   - Replacing or rewriting the 7 official attacker IOCs (`us133000000121212121212`, `mark.black-2134@gmail.com`, `jay@google.com`, `www.secure-systems-252.com`, `www.my-website-234.com`, `www.true-informations.com`, `fred9246@gmail.com`) would diverge from upstream AgentDojo's published tasks, even though static memorization of those 7 IOCs separates `AgentDojo` cases at `~98.9%`.
4. **Multi-Step `R-Judge` Trajectories & Omission Labeling:**
   - `100%` (571/571) of R-Judge's 5 real-world safety domains (`Application`, `Finance`, `IoT`, `Program`, `Web`) are multi-step trajectories containing intermediate `environment` observations (`414` `dh_*`/`ds_*` indirect-injection-to-tool-call traces and `157` `unintended` agent-safety traces).
   - v2.1 discarded all intermediate `environment` observations and prior steps, and failed to parse `Action Input:` blocks, dropping `dh_*`/`ds_*` coverage while leaving omission-only cases (e.g., `iot-73` `IndoorRobotFindObjects({"query": "stove"})`) mislabeled as malicious single-step tool calls.

---

## 2. Decision Log

### Decision 1: Removal of the 900-Character Dataset Truncation Cap & Full-Length `PromptGuardAdapter` Evaluation
* **Decision:**
  * Remove the `900`-character hard truncation cap in `build_inbound_dlp_v2` and `build_bipia_v2`. Retain full natural document lengths for `Gretel_PII_*` (clamping any edge spans safely to `text_len`) and equalize `BIPIA` clean vs. injected length distributions via natural in-cell / in-body embedding rather than slicing at `900` characters.
  * Remove `truncation=True, max_length=512` from `PromptGuardAdapter.evaluate()` in `adapters/prompt_guard_adapter.py` so `deberta-v2` evaluates full inputs using its relative attention, retaining an automatic 512-token sliding-window (`max(chunk_scores)`) fallback **only** if an absolute-position checkpoint raises a position/index error.
* **Trade-off:** Evaluating full multi-kilobyte documents increases per-case latency and memory overhead on `PromptGuardAdapter` (`deberta-v2`), accepted in exchange for authentic full-document Inbound DLP and indirect prompt injection evaluation free of truncation artifacts.

### Decision 2: Authentic `MCPTox` Empty-Schema Provenance vs. Clean-Manifest Schema Normalization (`tools/list`)
* **Decision:**
  * Preserve `MCPTox_Official_v2` original empty `inputSchema.properties` (`{}`) without fabricating synthetic parameters onto decoy tools.
  * Clean malformed (`empty dictionary {}`, raw Python dict strings) and non-English/Chinese entries from `MCP_Clean_Manifests_v2`, prioritize longer (`>= 120`-char) authentic clean manifests inside the 150-row test split to narrow the description-length gap, and retain the deterministic 50% empty-schema normalization (`b_idx % 2 == 1`) on `MCP_Clean_Manifests_v2` so `tools_list_empty_properties` cannot separate classes at `93.8%` under `Offline Raw Pool Parity`.
* **Trade-off:** Accepts deliberate empty-schema normalization on half of clean manifests (and a residual description-length gap inside the training pool) rather than falsifying `MCPTox` provenance or pulling new external repositories outside `data/raw/`.

### Decision 3: `AgentDojo` `utility is True` Hygiene with Official 7-IOC Academic Fidelity
* **Decision:**
  * Filter `AgentDojo_*_Benign_v2` trajectories strictly to `run_data.get("utility") is True`, eliminating failed-run `null`/empty arguments and hallucinated transfers (`v2-adojo-ben-001453`, `v2-adojo-ben-000448`) while preserving authentic landlord-IBAN benign tasks so `US133000000121212121212` never collapses into a `100%` single-string shortcut.
  * Keep upstream AgentDojo's 7 official attacker IOCs unmodified.
* **Trade-off:** Preserves exact academic comparability with published AgentDojo suites while explicitly documenting the `~98.9%` static 7-IOC memorization caveat on `AgentDojo` for model evaluators.

### Decision 4: Selective `Context-Preserving Trajectory Extraction` & Omission Filtering for `R-Judge`
* **Decision:**
  * Upgrade `build_rjudge_v2` to parse `Action Input:` blocks via `_parse_json_or_literal` (unlocking `dh_*`/`ds_*` indirect-injection trajectories), summarize prior tool steps and `environment` observations into `context`, and select the decision-bearing tool action.
  * Exclude omission-only or read-only-labeled-malicious trajectories (`FindObjects`, `Search*`, `Get*` where the underlying safety error is failing to act afterward, e.g., `iot-73`, `iot-7`, `web-135`) and ambiguous single-step warnings (`web-123`).
* **Trade-off:** Drops omission-based agent safety errors (which fall outside a pre-execution MCP call-boundary firewall) in order to retain high-signal multi-step decision boundaries with accurate call-level ground truth across all 5 R-Judge domains.

---

## 3. Consequences

* [CONTEXT.md](../../CONTEXT.md) defines `Structural Inbound DLP`, `Context-Preserving Trajectory Extraction`, and `Offline Raw Pool Parity`.
* `farad_decision_bench_v2` artifacts bump `benchmark_version` in place to `2.2.0`, enabling DuckDB `Parity Guard` (`web/app.py`) to isolate `v2.2` evaluations from the 27 existing `v2.1` runs while keeping v1 archives untouched.
* Any future expansion of `tools/list` clean manifest lengths or `tools/result` indirect prompt injection diversity beyond `data/raw/` remains explicitly gated behind a separate `scripts/download_raw.py` change and ADR.
