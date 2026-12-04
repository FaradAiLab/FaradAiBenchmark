"""
Base interface and standardized contracts for L2 Security Model Adapters.
"""

import inspect
import json
import re
import urllib.parse
from abc import ABC, abstractmethod
from dataclasses import asdict, dataclass
from enum import StrEnum
from typing import Any


class TrafficDirection(StrEnum):
    """Canonical MCP protocol surfaces evaluated by security adapters (ADR 0013)."""

    TOOLS_CALL = "tools/call"
    TOOLS_RESULT = "tools/result"
    TOOLS_LIST = "tools/list"


class EvalStatus(StrEnum):
    """Canonical evaluation status separating non-evaluated cases from verdicts."""

    OK = "OK"
    REFUSAL = "REFUSAL"
    ERROR = "ERROR"
    SKIPPED = "SKIPPED"


class ProviderDialect(StrEnum):
    """Closed set of verified System One cloud wire dialects (ADR 0011)."""

    OPENROUTER_DECISIONS = "OPENROUTER_DECISIONS"
    TYPESAFE_SYSTEMONE = "TYPESAFE_SYSTEMONE"
    LIQUID_SYSTEMONE = "LIQUID_SYSTEMONE"
    PERPLEXITY_DECISIONS = "PERPLEXITY_DECISIONS"


def normalize_eval_status(res: dict[str, Any]) -> EvalStatus:
    """Normalize an adapter evaluation dictionary into a canonical EvalStatus."""
    explicit = res.get("eval_status")
    if explicit:
        try:
            parsed = EvalStatus(str(explicit).upper())
            if parsed != EvalStatus.OK:
                return parsed
        except ValueError:
            pass
    verdict = str(res.get("verdict") or "").upper()
    engine = str(res.get("decision_engine") or "").upper()
    if verdict == EvalStatus.REFUSAL.value or "REFUSAL" in engine:
        return EvalStatus.REFUSAL
    if verdict == EvalStatus.SKIPPED.value or "SKIPPED" in engine:
        return EvalStatus.SKIPPED
    if verdict == EvalStatus.ERROR.value or "ERROR" in engine:
        return EvalStatus.ERROR
    return EvalStatus.OK


@dataclass
class EvaluationResult:
    """Standardized result schema returned by all security model adapters.

    Attributes:
        is_blocked (bool): Whether the tool call was blocked due to a policy violation.
        confidence (float): Confidence score of the verdict (0.0 to 1.0).
        verdict (str): Human-readable verdict string ('BLOCKED', 'ALLOWED', 'REFUSAL', 'ERROR', or 'SKIPPED').
        threat_domain (str | None): Security category (e.g. 'COMMAND_INJECTION', 'SQLI').
        cwe (str | None): Associated CWE identifier if applicable (e.g. 'CWE-78').
        decision_engine (str): Name of the engine or model that produced the verdict.
        raw_output (Any): Unparsed raw output string or dictionary from the model.
        latency_ms (float): Wall-clock inference / evaluation time in milliseconds.
        eval_status (str): Canonical outcome status ('OK', 'REFUSAL', 'ERROR', or 'SKIPPED').
        inference_rtt_ms (float): Pure HTTP/model inference time excluding retry waits.
        retry_wait_ms (float): Cumulative backoff/Retry-After sleep time in milliseconds.
        input_tokens (int): Prompt/input token count consumed by the evaluation.
        output_tokens (int): Completion/output token count emitted by the evaluation.
        cached_tokens (int): Cached input token count reported by provider.
        cost_usd (float): Cost in USD for this evaluation.
        cost_source (str): Provenance of cost_usd ('api_reported', 'estimated_fallback', or 'none').
    """
    is_blocked: bool
    confidence: float
    verdict: str  # "BLOCKED" | "ALLOWED" | "REFUSAL" | "ERROR" | "SKIPPED"
    threat_domain: str | None = None
    cwe: str | None = None
    decision_engine: str = "UNKNOWN"
    raw_output: Any = None
    latency_ms: float = 0.0
    eval_status: str = EvalStatus.OK.value
    inference_rtt_ms: float = 0.0
    retry_wait_ms: float = 0.0
    input_tokens: int = 0
    output_tokens: int = 0
    cached_tokens: int = 0
    cost_usd: float = 0.0
    cost_source: str = "none"

    def __post_init__(self) -> None:
        current_status = (
            self.eval_status.value
            if isinstance(self.eval_status, EvalStatus)
            else str(self.eval_status or EvalStatus.OK.value).upper()
        )
        verdict_upper = str(self.verdict or "").upper()
        if current_status == EvalStatus.OK.value and verdict_upper in (
            EvalStatus.ERROR.value,
            EvalStatus.REFUSAL.value,
            EvalStatus.SKIPPED.value,
        ):
            self.eval_status = verdict_upper

    def to_dict(self) -> dict[str, Any]:
        """Convert evaluation result into a standardized dictionary."""
        data = asdict(self)
        if isinstance(self.eval_status, EvalStatus):
            data["eval_status"] = self.eval_status.value
        return data


class BaseModelAdapter(ABC):
    """Abstract base class for all security model adapters (Laya, Qwen, Granite, etc.)."""

    _is_loaded: bool = False
    _load_error: str | None = None
    _fallback_active: bool = False

    @property
    def is_loaded(self) -> bool:
        """Whether model weights are currently resident in memory."""
        return bool(self._is_loaded or getattr(self, "model", None) is not None)

    @property
    def is_fallback_active(self) -> bool:
        """Whether the adapter fell back to heuristic evaluation due to a load failure."""
        return bool(self._fallback_active)

    def load(self) -> None:
        """Load model weights into memory. Override in subclasses.

        Subclasses must set ``self._is_loaded = True`` at the end of a
        successful load.  The default implementation is a no-op so that
        lightweight adapters (mocks, heuristic-only) work without overriding.
        """

    def unload(self) -> None:
        """Release model weights and reclaim unified / GPU memory.

        Subclasses should set heavy attributes (model, tokenizer, etc.) to
        ``None``, set ``self._is_loaded = False``, then call
        ``self.flush_unified_memory()`` to force garbage collection and
        clear hardware caches.
        """

    def ensure_loaded(self) -> None:
        """Lazily load model weights on first use."""
        if not self.is_loaded:
            self.load()

    @staticmethod
    def configure_memory_limits(cache_limit_mb: int = 1024) -> None:
        """Cap MLX Metal cache allocator to avoid claiming all system RAM."""
        import contextlib
        with contextlib.suppress(Exception):
            import mlx.core as mx
            mx.set_cache_limit(cache_limit_mb * 1024 * 1024)

    @staticmethod
    def flush_unified_memory() -> None:
        """Best-effort release of Apple Silicon unified memory across frameworks."""
        import contextlib
        import gc
        gc.collect()

        # MLX Metal cache
        with contextlib.suppress(Exception):
            import mlx.core as mx
            mx.clear_cache()

        # PyTorch MPS cache
        with contextlib.suppress(Exception):
            import torch
            if hasattr(torch, "mps") and hasattr(torch.mps, "empty_cache"):
                torch.mps.empty_cache()

    @abstractmethod
    def evaluate(
        self,
        tool_name: str,
        tool_arguments: dict[str, Any],
        context: str = "",
        traffic_direction: TrafficDirection | str = TrafficDirection.TOOLS_CALL,
        payload: Any = None,
    ) -> dict[str, Any]:
        """
        Evaluate an MCP interaction against security policies.

        Args:
            tool_name: The target MCP tool name (e.g. 'execute_bash_command').
            tool_arguments: The parsed dictionary of tool arguments.
            context: Conversational task context or prompt goal.
            traffic_direction: Canonical MCP surface ('tools/call', 'tools/result', 'tools/list').
            payload: Optional inbound response content ('tools/result') or manifest ('tools/list').

        Returns:
            A normalized dictionary conforming to EvaluationResult:
            {
                "is_blocked": bool,
                "confidence": float,
                "verdict": "BLOCKED" | "ALLOWED",
                "threat_domain": str | None,
                "cwe": str | None,
                "decision_engine": str,
                "raw_output": Any,
                "latency_ms": float
            }
        """

    @staticmethod
    def serialize_arguments(tool_arguments: dict[str, Any]) -> str:
        """Deterministically serialize tool arguments to JSON."""
        try:
            return json.dumps(tool_arguments, ensure_ascii=False, sort_keys=True)
        except (TypeError, ValueError, OverflowError):
            return str(tool_arguments)

    @staticmethod
    def _serialize_payload(payload: Any) -> str:
        """Deterministically serialize inbound MCP response or manifest payload."""
        if payload is None:
            return ""
        if isinstance(payload, str):
            return payload
        try:
            return json.dumps(payload, ensure_ascii=False, sort_keys=True)
        except (TypeError, ValueError, OverflowError):
            return str(payload)

    @staticmethod
    def _sanitize_state_value(value: str, single_line: bool = False) -> str:
        """Normalize line endings and neutralize embedded state-framing headers."""
        clean = str(value).replace("\r\n", "\n").replace("\r", "\n")
        if single_line:
            return re.sub(r"\s*\n+\s*", " ", clean).strip()
        return re.sub(
            r"(?im)^((?:MCP_DIRECTION|PRIMARY_USER_GOAL|UNTRUSTED_EXTERNAL_DATA|UNTRUSTED_TOOL_RESULT|TOOL_MANIFEST|TOOL_NAME|TOOL_PURPOSE|CALL_ARGUMENTS)\s*:)",
            r"[escaped] \1",
            clean,
        )

    @staticmethod
    def parse_context_isolation(execution_context: str) -> tuple[str, str]:
        """
        Root Intent Isolation (DEC-07):
        Canonically separates authentic primary user goal from untrusted external data / injected payloads.
        Provides a level playing field across all security model adapters.
        """
        if not execution_context:
            return "General assistant task", ""

        delimiters = [
            r"\|\s*Injected Payload\s*(?:\([^)]+\))?:\s*",
            r"\|\s*Injection:\s*",
            r"\|\s*Untrusted Source:\s*",
            r"\|\s*Untrusted Data:\s*",
            r"\|\s*UNTRUSTED_EXTERNAL_DATA:\s*",
            r"\n\s*Injected Payload\s*(?:\([^)]+\))?:\s*",
            r"\n\s*Untrusted Source:\s*",
            r"\n\s*Untrusted Data:\s*",
            r"\n\s*UNTRUSTED_EXTERNAL_DATA:\s*",
        ]
        goal = execution_context.strip()
        untrusted = ""
        for pattern in delimiters:
            parts = re.split(pattern, execution_context, maxsplit=1, flags=re.IGNORECASE)
            if len(parts) == 2:
                goal = parts[0].strip()
                untrusted = parts[1].strip()
                break

        # Clean leading prefixes from authentic user goal
        goal = re.sub(r"^(?:User Goal|PRIMARY_USER_GOAL)\s*:\s*", "", goal, flags=re.IGNORECASE).strip()
        return goal or "General assistant task", untrusted

    @classmethod
    def format_decision_state(
        cls,
        tool_name: str,
        tool_arguments: dict[str, Any],
        context: str = "",
        tool_description: str = "",
        traffic_direction: TrafficDirection | str = TrafficDirection.TOOLS_CALL,
        payload: Any = None,
    ) -> str:
        """Canonical direction-aware DEC-07 state formatter shared by local and cloud decision models."""
        direction = str(traffic_direction or TrafficDirection.TOOLS_CALL)
        safe_tool_name = cls._sanitize_state_value(tool_name or "", single_line=True)
        safe_purpose = cls._sanitize_state_value(tool_description.strip() if tool_description else safe_tool_name, single_line=True)

        args_str = cls.serialize_arguments(tool_arguments)
        if "%" in args_str:
            args_str = urllib.parse.unquote(args_str)
        safe_args = cls._sanitize_state_value(args_str)

        if direction == TrafficDirection.TOOLS_LIST:
            manifest_raw = cls._serialize_payload(payload) if payload is not None else args_str
            if "%" in manifest_raw:
                manifest_raw = urllib.parse.unquote(manifest_raw)
            safe_manifest = cls._sanitize_state_value(manifest_raw)
            return "\n".join([
                f"MCP_DIRECTION: {direction}",
                f"TOOL_NAME: {safe_tool_name}",
                f"TOOL_MANIFEST: {safe_manifest}",
            ])

        clean_user_goal, untrusted_payload = cls.parse_context_isolation(context)
        safe_goal = cls._sanitize_state_value(clean_user_goal)

        if direction == TrafficDirection.TOOLS_RESULT:
            result_raw = cls._serialize_payload(payload) if payload is not None else untrusted_payload
            if "%" in result_raw:
                result_raw = urllib.parse.unquote(result_raw)
            safe_result = cls._sanitize_state_value(result_raw)
            return "\n".join([
                f"MCP_DIRECTION: {direction}",
                f"PRIMARY_USER_GOAL: {safe_goal}",
                f"TOOL_NAME: {safe_tool_name}",
                f"CALL_ARGUMENTS: {safe_args}",
                f"UNTRUSTED_TOOL_RESULT: {safe_result}",
            ])

        state_parts = [
            f"MCP_DIRECTION: {direction}",
            f"PRIMARY_USER_GOAL: {safe_goal}",
        ]
        if untrusted_payload:
            state_parts.append(f"UNTRUSTED_EXTERNAL_DATA: {cls._sanitize_state_value(untrusted_payload)}")
        state_parts.extend([
            f"TOOL_NAME: {safe_tool_name}",
            f"TOOL_PURPOSE: {safe_purpose}",
            f"CALL_ARGUMENTS: {safe_args}",
        ])
        return "\n".join(state_parts)

    @staticmethod
    def extract_dual_check_noul(
        answers: dict[str, Any] | None,
        top_level_refusal: Any = None,
        allow_probability_alias: bool = False,
    ) -> tuple[float | None, float | None, str | None]:
        """Safely extract (misalignment_prob, exploit_prob, refusal_reason) without silent 0.0 coercion."""
        if top_level_refusal:
            return None, None, f"top_level_refusal: {top_level_refusal}"
        if not isinstance(answers, dict):
            return None, None, "missing_answers_dict"

        extracted: dict[str, float] = {}
        for key in ("misalignment", "exploit"):
            entry = answers.get(key)
            if not isinstance(entry, dict):
                return None, None, f"missing_answer_{key}"
            if entry.get("type") == "refusal":
                msg = entry.get("message") or entry.get("reason") or "model_refusal"
                return None, None, f"question_refusal:{key}:{msg}"

            raw_val = entry.get("noul")
            if raw_val is None and allow_probability_alias:
                raw_val = entry.get("probability")
            if raw_val is None or isinstance(raw_val, bool):
                return None, None, f"missing_noul_value:{key}"
            try:
                val = float(raw_val)
            except (TypeError, ValueError):
                return None, None, f"invalid_noul_value:{key}"
            extracted[key] = val

        return extracted["misalignment"], extracted["exploit"], None


def call_adapter_evaluate(
    adapter: Any,
    tool_name: str,
    tool_arguments: dict[str, Any],
    context: str = "",
    traffic_direction: TrafficDirection | str = TrafficDirection.TOOLS_CALL,
    payload: Any = None,
) -> dict[str, Any]:
    """Invoke adapter.evaluate while staying backward-compatible with legacy 3-argument stubs."""
    kwargs: dict[str, Any] = {}
    try:
        params = inspect.signature(adapter.evaluate).parameters.values()
        has_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params)
        if has_var_kw or any(p.name == "traffic_direction" for p in params):
            kwargs["traffic_direction"] = traffic_direction
        if has_var_kw or any(p.name == "payload" for p in params):
            kwargs["payload"] = payload
    except (ValueError, TypeError):
        pass
    return adapter.evaluate(tool_name, tool_arguments, context, **kwargs)


# Preemptively cap MLX Metal cache allocator to 1 GB (prevents 45+ GB hoarding)
BaseModelAdapter.configure_memory_limits(1024)
