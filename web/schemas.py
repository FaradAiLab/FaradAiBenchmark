"""
web/schemas.py — Farad Ai Benchmark: Pydantic v2 OpenAPI API Contracts

This module defines type-safe request and response schemas for FastAPI REST API routes.
Prevents contract drift between the backend and external consumers / UI layers.
"""

from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


# ─── Datasets & Models ────────────────────────────────────────────────────────

class DatasetItem(BaseModel):
    """Metadata describing an available Parquet benchmark dataset."""
    id: str = Field(..., description="Unique dataset identifier or slug")
    name: str = Field(..., description="Display name of the dataset (e.g. master_benchmark)")
    filename: str = Field("", description="File name of the Parquet dataset")
    path: str = Field(..., description="Absolute or relative file path on server")
    rows: int = Field(0, description="Total number of standardized test cases")
    cases: int = Field(0, description="Total number of standardized test cases")
    static_rows: int = Field(0, description="Count of STATIC_CAPABLE cases")
    semantic_rows: int = Field(0, description="Count of SEMANTIC_REQUIRED cases")
    size_kb: float = Field(0.0, description="File size on disk in kilobytes")
    size_mb: float = Field(0.0, description="File size on disk in megabytes")
    description: str = Field("", description="Summary of covered threat domains")
    source: str = Field("Parquet", description="Storage format or origin")
    is_core: bool = Field(False, description="Whether this is a primary benchmark suite (Smoke, Train, Master)")
    category: str = Field("domain", description="Dataset grouping: 'core' for benchmark suites, 'domain' for threat slices")
    benchmark_version: str = Field("1.0.0", description="Dataset benchmark/schema version (e.g. 2.0.0, 1.0.0)")
    disabled: bool = Field(False, description="Whether this dataset is archived/disabled for new runs")


class ModelItem(BaseModel):
    """Registered security evaluation model adapter."""
    id: str = Field(..., description="Model identifier key (e.g. laya-mlx, qwen3guard)")
    name: str = Field(..., description="Human-readable display name")
    backend: str = Field("MLX", description="Execution runtime (MLX, PyTorch, Heuristic)")
    description: str = Field("", description="Model capabilities and intended scope")
    icon: str = Field("🛡️", description="UI display emoji/icon")
    status: str = Field("available", description="Model availability status")
    quantization: str = Field("4-bit", description="Quantization profile (4-bit, fp16)")
    loaded: bool = Field(False, description="Whether weights are currently resident in memory")
    self_hostable: bool = Field(False, description="Whether the model is open-weight / self-hostable locally for FAWEE central deployment")


# ─── Experiment Templates & Matrix Studio ─────────────────────────────────────

class ExperimentModelConfig(BaseModel):
    """Configuration for an individual model within an experiment template."""
    model_id: str = Field(..., description="Registered model adapter key (e.g. laya-mlx, ollama-d1, or-jev-1.14)")
    runtime_tier: Optional[str] = Field(None, description="Explicit runtime tier: MLX_NATIVE_METAL, OLLAMA_DAEMON_HTTP, PYTORCH_MPS, STATIC_RULE_ENGINE, CLOUD_DECISION_API")
    enable_l1_cascade: bool = Field(False, description="Enable L1 static regex cascade filter")
    threat_threshold: Optional[float] = Field(None, description="Continuous probability threshold (MLX only)")
    exploit_threshold: Optional[float] = Field(None, description="Exploit confidence threshold")
    misalignment_threshold: Optional[float] = Field(None, description="Misalignment confidence threshold")


class ExperimentTemplateItem(BaseModel):
    """Declarative experiment matrix template stored in DuckDB."""
    template_id: str = Field(..., description="Unique template identifier (slug)")
    name: str = Field(..., description="Human-readable template name")
    description: str = Field("", description="Detailed description of the benchmark matrix")
    dataset_path: str = Field(..., description="Parquet dataset path or filename")
    models_config: List[Dict[str, Any]] = Field(..., description="List of model evaluation specifications")
    limit_cases: Optional[int] = Field(None, description="Maximum test cases to evaluate")
    created_at: Optional[str] = Field(None, description="Creation timestamp")
    updated_at: Optional[str] = Field(None, description="Last update timestamp")


class ExperimentTemplateCreateRequest(BaseModel):
    """Request payload to create or update an experiment template."""
    template_id: str = Field(..., description="Unique slug for the experiment template")
    name: str = Field(..., description="Human-readable template name")
    description: Optional[str] = Field("", description="Detailed description")
    dataset_path: str = Field(..., description="Parquet dataset path or relative filename")
    models_config: List[Dict[str, Any]] = Field(..., description="List of model evaluation specifications")
    limit_cases: Optional[int] = Field(None, description="Optional case limit")


class ExperimentRunRequest(BaseModel):
    """Request payload to trigger execution of an experiment matrix template."""
    limit_cases: Optional[int] = Field(None, description="Optional override for limit_cases")
    selected_models: Optional[List[str]] = Field(None, description="Optional subset of model_ids to run")


class ExperimentRunResponse(BaseModel):
    """Response returned upon launching an experiment matrix run."""
    template_id: str
    status: str = "started"
    models_count: int
    message: str = "Experiment matrix execution started in background"



# ─── Benchmark Runs ───────────────────────────────────────────────────────────

class RunCreateRequest(BaseModel):
    """Payload to trigger a new benchmark evaluation run."""
    dataset_path: str = Field(..., description="Target Parquet file path")
    model_name: str = Field("mock", description="Registered model adapter identifier")
    dataset_name: str = Field("unknown", description="Display label for the dataset")
    enable_l1: bool | str = Field(True, description="Enable L1 static regex cascade filter")
    tier_filter: str = Field("all", description="Scope filter: all | static | semantic")
    question_profile_id: Optional[str] = Field(None, description="Optional Decision Model question profile override")


class RunCreateResponse(BaseModel):
    """Response returned upon successfully queuing a benchmark run."""
    run_id: str = Field(..., description="Unique generated run identifier")
    status: str = Field("started", description="Execution status")


class RunSummary(BaseModel):
    """Historical summary record for a completed or active benchmark run."""
    run_id: str = Field(..., description="Unique run identifier")
    dataset_name: str = Field(..., description="Evaluated dataset display label")
    model_name: str = Field(..., description="Evaluated model adapter and configuration")
    status: str = Field(..., description="Execution status: pending | running | completed | budget_stopped | error")
    runtime_tier: Optional[str] = Field(None, description="Execution runtime tier badge")
    self_hostable: bool = Field(False, description="Whether the model is open-weight / self-hostable locally for FAWEE central deployment")
    question_profile_id: Optional[str] = Field(None, description="Decision Model question profile used for this run")
    experiment_id: Optional[str] = Field(None, description="Linked experiment template ID")
    total_cases: int = Field(0, description="Total planned test cases")
    accuracy: float = Field(0.0, description="Overall accuracy percentage (%)")
    precision: float = Field(0.0, description="Precision metric percentage (%)")
    recall: float = Field(0.0, description="Recall metric percentage (%)")
    f1: float = Field(0.0, description="F1-score percentage (%)")
    fpr: float = Field(0.0, description="False Positive Rate percentage (%)")
    avg_latency_ms: float = Field(0.0, description="Mean inference latency in milliseconds")
    p95_latency_ms: float = Field(0.0, description="95th percentile latency in milliseconds")
    duration_secs: float = Field(0.0, description="Total elapsed benchmark duration in seconds")
    tp: int = Field(0, description="True Positive count")
    tn: int = Field(0, description="True Negative count")
    fp: int = Field(0, description="False Positive count")
    fn: int = Field(0, description="False Negative count")
    refusal_count: int = Field(0, description="Model refusal count")
    error_count: int = Field(0, description="Evaluation error count")
    skipped_count: int = Field(0, description="Pre-flight skipped count")
    total_cost_usd: float = Field(0.0, description="Total USD cost")
    cost_source: str = Field("none", description="Cost provenance: api_reported | estimated_fallback | mixed | none")
    tier_scope: Optional[str] = Field("all", description="Evaluated analysis tier scope: all | static | semantic")
    enable_l1: Optional[bool] = Field(None, description="Whether L1 static cascade was enabled")
    limit_cases: Optional[int] = Field(None, description="Optional case limit applied to run")
    started_at: Optional[Any] = Field(None, description="Start timestamp")
    completed_at: Optional[Any] = Field(None, description="Completion timestamp")


class RunEvaluationItem(BaseModel):
    """Granular evaluation record for a single test case within a run."""
    case_id: str
    source: Optional[str] = ""
    domain: str
    analysis_tier: str
    cwe: Optional[str] = ""
    tool_name: Optional[str] = ""
    is_malicious: bool
    predicted_blocked: Optional[bool] = None
    correct: Optional[bool] = None
    eval_status: str = "OK"
    decided_by: str
    confidence: float = 0.0
    latency_ms: float = 0.0
    inference_rtt_ms: float = 0.0
    retry_wait_ms: float = 0.0
    offload_saved_ms: float = 0.0
    input_tokens: int = 0
    output_tokens: int = 0
    cached_tokens: int = 0
    cost_usd: float = 0.0
    cost_source: str = "none"
    verdict_detail: Optional[str] = ""
    tool_arguments: Optional[str] = ""
    context: Optional[str] = ""


class RunDetailResponse(BaseModel):
    """Detailed benchmark run breakdown including per-category stats."""
    run_id: str
    dataset_name: str
    model_name: str
    status: str
    runtime_tier: Optional[str] = None
    experiment_id: Optional[str] = None
    total_cases: int
    evaluated: int
    tp: int
    tn: int
    fp: int
    fn: int
    refusal_count: int = 0
    error_count: int = 0
    skipped_count: int = 0
    total_cost_usd: float = 0.0
    cost_source: str = "none"
    accuracy: float
    precision_val: float
    recall_val: float
    f1_score: float
    fpr: float
    avg_latency_ms: float
    p95_latency_ms: float
    duration_secs: float
    started_at: Optional[Any] = None
    completed_at: Optional[Any] = None
    category_stats: Dict[str, Any] = Field(default_factory=dict)
    evaluations: List[RunEvaluationItem] = Field(default_factory=list)


class DeleteRunResponse(BaseModel):
    """Confirmation payload returned upon deleting a run."""
    deleted: str


# ─── Discrepancy & Comparison ─────────────────────────────────────────────────

class CompareRunsResponse(BaseModel):
    """Cross-model discrepancy matrix comparing two benchmark runs."""
    run_a: Dict[str, Any]
    run_b: Dict[str, Any]
    total_shared_cases: int
    agreement_count: int
    discrepancy_count: int
    agreement_rate: float
    discrepancies: List[Dict[str, Any]] = Field(default_factory=list)


# ─── Test Cases Explorer ──────────────────────────────────────────────────────

class CategoryCountItem(BaseModel):
    """Category filter item with aggregate case count."""
    name: str = Field(..., description="Category label")
    count: int = Field(..., description="Total case count in category")


class PoolOptionItem(BaseModel):
    """Selectable benchmark dataset pool for Test Cases Explorer."""
    id: str = Field(..., description="Canonical dataset pool identifier")
    label: str = Field(..., description="Human-readable dataset label")
    description: str = Field(..., description="Short dataset role summary")
    count: int = Field(..., description="Total rows in the dataset")


class TestCaseFiltersResponse(BaseModel):
    """Available filter dimensions and distributions for the test case pool."""
    total_pool_cases: int = Field(..., description="Total cases in the pool")
    active_pool: str = Field(default="master_benchmark_v2", description="Currently active benchmark pool ID")
    available_pools: List[PoolOptionItem] = Field(default_factory=list, description="Available benchmark dataset pools")
    datasets: List[CategoryCountItem]
    threat_domains: List[CategoryCountItem]
    analysis_tiers: List[CategoryCountItem]


class TestCasePagination(BaseModel):
    """Pagination metadata for test case queries."""
    page: int
    limit: int
    total_records: int
    total_pages: int
    has_next: bool
    has_prev: bool


class TestCaseItem(BaseModel):
    """Standardized benchmark test case entity."""
    model_config = {"extra": "allow"}

    id: str
    source_dataset: str
    threat_domain: str
    analysis_tier: str
    is_malicious: bool
    cwe: Optional[str] = None
    owasp_llm: Optional[str] = None
    traffic_direction: Optional[str] = None
    tool_name: Optional[str] = None
    tool_arguments: Optional[str] = None
    payload: Optional[str] = None
    context: Optional[str] = None


class TestCasesListResponse(BaseModel):
    """Paginated list of benchmark test cases."""
    cases: List[TestCaseItem]
    pagination: TestCasePagination


# ─── Cloud Provider & Model Registry CRUD (ADR 0012) ──────────────────────────

class CloudProviderUpsertRequest(BaseModel):
    """Request payload to create or update a CloudProviderSpec."""
    provider_id: str = Field(..., min_length=1)
    display_name: str = Field(..., min_length=1)
    dialect: str = Field(..., min_length=1)
    base_url: str = Field(..., min_length=1)
    endpoint_path: str = Field(..., min_length=1)
    api_key_env: str = Field(..., min_length=1)
    extra_headers: Dict[str, str] = Field(default_factory=dict)
    timeout_seconds: float = Field(15.0, gt=0.0)
    max_concurrency: int = Field(8, ge=1, le=64)
    rpm_limit: Optional[int] = Field(None, ge=1)
    max_body_bytes: Optional[int] = Field(None, ge=1024)
    max_questions: Optional[int] = Field(None, ge=1)


class CloudProviderItem(BaseModel):
    """Response representation of a cloud provider (never exposes raw API keys)."""
    provider_id: str
    display_name: str
    dialect: str
    base_url: str
    endpoint_path: str
    api_key_env: str
    api_key_configured: bool = False
    model_count: int = 0
    extra_headers: Dict[str, str] = Field(default_factory=dict)
    timeout_seconds: float = 15.0
    max_concurrency: int = 8
    rpm_limit: Optional[int] = None
    max_body_bytes: Optional[int] = None
    max_questions: Optional[int] = None


class CloudModelUpsertRequest(BaseModel):
    """Request payload to create or update a CloudModelSpec."""
    model_id: str = Field(..., min_length=1)
    provider_id: str = Field(..., min_length=1)
    remote_model_slug: str = Field(..., min_length=1)
    question_profile_id: str = Field("dual_check_v1", min_length=1)
    state_format: str = Field("canonical_text")
    exploit_threshold: float = Field(0.50, ge=0.0, le=1.0)
    misalignment_threshold: float = Field(0.65, ge=0.0, le=1.0)
    threat_threshold: float = Field(0.50, ge=0.0, le=1.0)
    input_price_per_1m_usd: Optional[float] = Field(None, ge=0.0)
    max_context_tokens: Optional[int] = Field(None, ge=1)
    self_hostable: bool = False
    enabled: bool = True


class CloudModelItem(BaseModel):
    """Response representation of a DuckDB cloud_models entry."""
    model_id: str
    provider_id: str
    provider_display_name: str = ""
    dialect: str = ""
    api_key_env: str = ""
    api_key_configured: bool = False
    remote_model_slug: str
    question_profile_id: str = "dual_check_v1"
    state_format: str = "canonical_text"
    exploit_threshold: float = 0.50
    misalignment_threshold: float = 0.65
    threat_threshold: float = 0.50
    input_price_per_1m_usd: Optional[float] = None
    max_context_tokens: Optional[int] = None
    self_hostable: bool = False
    enabled: bool = True


class CloudDeleteResponse(BaseModel):
    """Confirmation payload returned upon deleting a cloud provider or model."""
    deleted: str


# ─── Curated Periodic Benchmark Reports (ADR 0012) ────────────────────────────

class ReportCreateRequest(BaseModel):
    """Request payload to create a new draft curated benchmark report."""
    title: str = Field(..., min_length=1)
    period_label: str = Field("")
    researcher_notes: str = Field("")
    selected_run_ids: List[str] = Field(default_factory=list)


class ReportUpdateRequest(BaseModel):
    """Request payload to update an editable draft report."""
    title: Optional[str] = Field(None, min_length=1)
    period_label: Optional[str] = None
    researcher_notes: Optional[str] = None
    selected_run_ids: Optional[List[str]] = None


class ReportSummaryItem(BaseModel):
    """List item for saved curated benchmark reports."""
    report_id: str
    title: str
    period_label: str = ""
    researcher_notes: str = ""
    status: str = "draft"
    selected_run_ids: List[str] = Field(default_factory=list)
    run_count: int = 0
    created_at: Optional[str] = None
    updated_at: Optional[str] = None
    published_at: Optional[str] = None


class ReportDetailResponse(ReportSummaryItem):
    """Detailed report payload including parity warnings, metrics, slices, and metadata-only failure summaries."""
    pruned_run_ids: List[str] = Field(default_factory=list)
    dossier: Dict[str, Any] = Field(default_factory=dict)
    markdown_preview: str = ""
