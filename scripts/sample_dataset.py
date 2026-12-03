#!/usr/bin/env python3
"""
scripts/sample_dataset.py

High-performance sampling and query engine using DuckDB over Parquet files.
Allows generating stratified, balanced, or size-limited test subsets (e.g. 2,000 smoke test)
with zero-copy in-memory SQL execution.
"""

import argparse
import sys
from pathlib import Path

import duckdb
from rich.console import Console
from rich.table import Table

console = Console()

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))
PROCESSED_DIR = PROJECT_ROOT / "data" / "processed"
MASTER_PARQUET = PROCESSED_DIR / "master_benchmark.parquet"


def inspect_distribution(version: str = "v1") -> None:
    """Print grouped distribution metrics for v1 or v2 master Parquet datasets."""
    master_path = PROCESSED_DIR / ("master_benchmark_v2.parquet" if version == "v2" else "master_benchmark.parquet")
    if not master_path.exists():
        console.print(f"[bold red]❌ Master parquet not found at {master_path}. Run transform first.[/bold red]")
        return

    first_col, first_label = ("traffic_direction", "Traffic Direction") if version == "v2" else ("threat_domain", "Threat Domain")
    second_col, second_label = ("threat_domain", "Threat Domain") if version == "v2" else ("analysis_tier", "Analysis Tier")
    third_col, third_label = ("analysis_tier", "Analysis Tier") if version == "v2" else ("cwe", "CWE")
    title = (
        "Master Benchmark v2 Dataset Distribution (DuckDB Analysis)"
        if version == "v2"
        else "Master Benchmark Dataset Distribution (DuckDB Analysis)"
    )

    con = duckdb.connect(database=":memory:")
    try:
        rows = con.execute(
            f"""
            SELECT {first_col}, {second_col}, {third_col}, is_malicious, COUNT(*) AS record_count
            FROM '{master_path}'
            GROUP BY {first_col}, {second_col}, {third_col}, is_malicious
            ORDER BY {first_col}, {second_col}, {third_col}, is_malicious DESC
            """
        ).fetchall()
    finally:
        con.close()

    table = Table(title=title)
    table.add_column(first_label, style="magenta" if version == "v2" else "cyan")
    table.add_column(second_label, style="cyan" if version == "v2" else "blue")
    table.add_column(third_label, style="blue" if version == "v2" else "magenta")
    table.add_column("Is Malicious", style="yellow")
    table.add_column("Count", style="green")
    for col1, col2, col3, is_mal, count in rows:
        table.add_row(str(col1), str(col2), str(col3), str(is_mal), str(count))

    console.print(table)


def create_sample(sample_size: int, output_file: str, balanced: bool = True, version: str = "v1") -> None:
    """Create balanced or random sample Parquet splits for v1 or v2 datasets."""
    master_path = PROCESSED_DIR / ("master_benchmark_v2.parquet" if version == "v2" else "master_benchmark.parquet")
    if not master_path.exists():
        console.print(f"[bold red]❌ Master parquet not found at {master_path}.[/bold red]")
        return

    if balanced:
        if version == "v2":
            from scripts.split_datasets import generate_splits_v2
            generate_splits_v2(test_size=sample_size, export_jsonl=True)
        else:
            from scripts.split_datasets import generate_splits
            generate_splits(test_size=sample_size)
    else:
        out_path = PROCESSED_DIR / output_file
        con = duckdb.connect(database=":memory:")
        try:
            sql = f"""
                COPY (
                    SELECT * FROM '{master_path}'
                    ORDER BY random()
                    LIMIT {sample_size}
                ) TO '{out_path}' (FORMAT PARQUET, COMPRESSION 'SNAPPY')
            """
            con.execute(sql)
            count = con.execute(f"SELECT COUNT(*) FROM '{out_path}'").fetchone()[0]
        finally:
            con.close()
        console.print(f"[bold green]✅ Unbalanced sample of {count} records saved to {out_path}[/bold green]")


def main():
    parser = argparse.ArgumentParser(description="DuckDB Parquet Sampler & Inspector.")
    parser.add_argument("--version", choices=["v1", "v2"], default="v1", help="Benchmark dataset version (default: v1).")
    parser.add_argument("--size", type=int, default=2000, help="Target sample size (default: 2000).")
    parser.add_argument("--out", type=str, default="farad_decision_bench_v1.parquet", help="Output parquet filename (default: farad_decision_bench_v1.parquet).")
    parser.add_argument("--stats", action="store_true", help="Inspect dataset distribution and statistics.")
    parser.add_argument("--unbalanced", action="store_true", help="Disable 50/50 malicious/benign balancing.")
    args = parser.parse_args()

    if args.stats:
        inspect_distribution(version=args.version)
    else:
        create_sample(args.size, args.out, balanced=not args.unbalanced, version=args.version)


if __name__ == "__main__":
    main()

