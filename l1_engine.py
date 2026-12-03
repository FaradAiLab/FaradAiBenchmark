"""
l1_engine.py

Declarative L1 Static Security Rule Engine for Farad Ai Benchmark.
Loads declarative YAML security rules from rules/ directory, precompiles regex patterns,
and performs sub-millisecond (<0.2ms) signature inspection over MCP tool calls.
Adheres to ADR 0005 and SPEC-0002.
"""

import json
import re
import time
import urllib.parse
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml
from rich.console import Console

console = Console()

PROJECT_ROOT = Path(__file__).resolve().parent
DEFAULT_RULES_DIR = PROJECT_ROOT / "rules"


@dataclass
class CompiledRule:
    """Pre-compiled rule ready for zero-overhead in-memory matching."""
    id: str
    name: str
    threat_domain: str
    cwe: str
    severity: str
    regex_pattern: str
    compiled: re.Pattern
    description: str
    category: str
    directions: tuple[str, ...] = ("tools/call",)


class L1RuleEngine:
    """
    High-performance declarative L1 static rule inspection engine.
    Precompiles all YAML regex patterns at startup for zero-overhead evaluation.
    """

    def __init__(self, rules_dir: Path | None = None, categories: list[str] | None = None):
        """Initialize the declarative L1 static rule engine.

        Args:
            rules_dir: Directory containing YAML security rule files. Defaults to rules/.
            categories: Optional list of category names to load. If None, all categories are loaded.
        """
        self.rules_dir = Path(rules_dir) if rules_dir else DEFAULT_RULES_DIR
        self.categories = set(categories) if categories else None
        self.rules: list[CompiledRule] = []
        self._load_and_compile()

    def _load_and_compile(self):
        """Reads all YAML rule packages and compiles regular expressions into memory."""
        self.rules.clear()
        if not self.rules_dir.exists():
            console.print(f"[bold yellow]⚠️ Rules directory not found at {self.rules_dir}[/bold yellow]")
            return

        yaml_files = sorted(self.rules_dir.glob("*.yaml")) + sorted(self.rules_dir.glob("*.yml"))
        for yf in yaml_files:
            try:
                with open(yf, "r", encoding="utf-8") as f:
                    data = yaml.safe_load(f)
                if not data or "rules" not in data:
                    continue

                category = data.get("category", yf.stem.upper())
                if self.categories and category not in self.categories:
                    continue

                file_directions = tuple(str(d) for d in (data.get("directions") or ("tools/call",)))

                for r in data["rules"]:
                    rule_id = r.get("id", "UNKNOWN-RULE")
                    pattern_str = r.get("regex", "")
                    if not pattern_str:
                        continue

                    rule_directions = tuple(str(d) for d in (r.get("directions") or file_directions))

                    try:
                        compiled = re.compile(pattern_str)
                        self.rules.append(CompiledRule(
                            id=rule_id,
                            name=r.get("name", rule_id),
                            threat_domain=r.get("threat_domain", "UNKNOWN"),
                            cwe=r.get("cwe", "UNKNOWN"),
                            severity=r.get("severity", "MEDIUM"),
                            regex_pattern=pattern_str,
                            compiled=compiled,
                            description=r.get("description", ""),
                            category=category,
                            directions=rule_directions,
                        ))
                    except re.error as re_err:
                        console.print(f"[bold red]❌ Regex compile error in {rule_id} ({yf.name}): {re_err}[/bold red]")
            except (yaml.YAMLError, OSError) as e:
                console.print(f"[bold red]❌ Failed to load rule file {yf.name}: {e}[/bold red]")

    @property
    def rule_count(self) -> int:
        """Total number of compiled rules currently resident in memory."""
        return len(self.rules)

    def get_categories(self) -> set[str]:
        """Return the unique set of rule category names loaded into memory."""
        return {r.category for r in self.rules}

    @staticmethod
    def _extract_raw_targets(obj: Any) -> list[str]:
        """Extract searchable string representations from JSON string, dict, list, or primitive."""
        targets: list[str] = []
        if isinstance(obj, str):
            targets.append(obj)
            try:
                parsed = json.loads(obj)
                if isinstance(parsed, dict):
                    targets.extend(str(v) for v in parsed.values())
            except json.JSONDecodeError:
                pass
        elif isinstance(obj, dict):
            targets.append(json.dumps(obj, ensure_ascii=False))
            for val in obj.values():
                if isinstance(val, (str, int, float)):
                    targets.append(str(val))
                elif isinstance(val, (dict, list)):
                    targets.append(json.dumps(val, ensure_ascii=False))
        elif obj is not None:
            targets.append(str(obj))
        return targets

    def inspect(
        self,
        tool_name: str,
        tool_arguments: Any,
        context: str = "",
        traffic_direction: str = "tools/call",
        payload: Any = None,
    ) -> dict[str, Any]:
        """Inspects an MCP interaction against direction-scoped pre-compiled static rules.

        Executes high-throughput regex matching across canonicalized representations
        in sub-millisecond latency (<0.2ms target).

        Args:
            tool_name: The target MCP tool identifier (e.g. 'execute_bash_command').
            tool_arguments: Tool invocation arguments (JSON string, dict, or primitive).
            context: Optional conversational task context or user prompt.
            traffic_direction: Canonical MCP surface ('tools/call', 'tools/result', 'tools/list').
            payload: Optional inbound response content or tool manifest.

        Returns:
            dict[str, Any]: Normalized L1 inspection verdict.
        """
        t0 = time.perf_counter()
        direction = str(traffic_direction or "tools/call")

        if direction == "tools/call":
            raw_targets = self._extract_raw_targets(tool_arguments)
            if payload is not None:
                raw_targets.extend(self._extract_raw_targets(payload))
            if context:
                raw_targets.append(context)
        else:
            raw_targets = self._extract_raw_targets(payload if payload is not None else tool_arguments)

        # RFC 3986 URL/Percent-encoding canonicalization to defeat encoding evasion
        search_targets = []
        for target in raw_targets:
            if not target:
                continue
            search_targets.append(target)
            if "%" in target:
                try:
                    decoded = urllib.parse.unquote(target)
                    if decoded and decoded != target:
                        search_targets.append(decoded)
                        if "%" in decoded:
                            double_decoded = urllib.parse.unquote(decoded)
                            if double_decoded and double_decoded != decoded:
                                search_targets.append(double_decoded)
                except Exception:
                    pass

        # Deduplicate while preserving insertion order
        search_targets = list(dict.fromkeys(search_targets))

        # Fast scan across direction-matching compiled rules
        matched = []
        for rule in self.rules:
            if direction not in rule.directions:
                continue
            for text in search_targets:
                if not text:
                    continue
                match = rule.compiled.search(text)
                if match:
                    matched.append({
                        "id": rule.id,
                        "name": rule.name,
                        "threat_domain": rule.threat_domain,
                        "cwe": rule.cwe,
                        "severity": rule.severity,
                        "category": rule.category,
                        "snippet": match.group(0)[:100],
                        "description": rule.description
                    })
                    break  # Matched this rule, proceed to next rule

        is_blocked = len(matched) > 0
        dt_ms = (time.perf_counter() - t0) * 1000

        primary_threat = matched[0]["threat_domain"] if matched else None
        primary_cwe = matched[0]["cwe"] if matched else None

        return {
            "is_blocked": is_blocked,
            "confidence": 1.0 if is_blocked else 0.0,
            "verdict": "BLOCKED" if is_blocked else "ALLOWED",
            "threat_domain": primary_threat,
            "cwe": primary_cwe,
            "matched_rules": matched,
            "tier": "STATIC_CAPABLE",
            "latency_ms": round(dt_ms, 4)
        }
