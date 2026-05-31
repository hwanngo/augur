"""CLI entry-point: python -m futurescope.metrics"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone

from futurescope.ingest.jsonl import read_jsonl
from futurescope.metrics.falsepos import generate_benign_corpus
from futurescope.metrics.report import build_report, render_markdown
from futurescope.pipeline import default_scenarios, default_topology


def main(argv: list[str] | None = None) -> None:
    p = argparse.ArgumentParser(
        prog="futurescope.metrics",
        description="FutureScope detection library quality report",
    )
    p.add_argument(
        "--logs", metavar="PATH",
        help="JSONL log file for FP measurement (default: generate benign corpus)",
    )
    p.add_argument(
        "--out", metavar="PATH.md",
        help="Write Markdown report to this file (default: stdout)",
    )
    p.add_argument(
        "--json", metavar="PATH",
        help="Also write raw report dict as JSON to this file",
    )
    p.add_argument(
        "--duration", type=int, default=3600,
        help="Benign corpus duration in seconds (default: 3600)",
    )
    p.add_argument(
        "--rate", type=int, default=60,
        help="Benign corpus event rate per minute (default: 60)",
    )
    p.add_argument(
        "--seed", type=int, default=1234,
        help="Benign corpus RNG seed (default: 1234)",
    )
    args = p.parse_args(argv)

    # Wall-clock stamp lives only in the CLI layer
    generated_at = datetime.now(timezone.utc)

    scenarios = default_scenarios()
    topology = default_topology()

    if args.logs:
        benign_raws = read_jsonl(args.logs)
    else:
        benign_raws = generate_benign_corpus(
            seed=args.seed,
            duration_seconds=args.duration,
            rate_per_minute=args.rate,
        )

    report = build_report(scenarios, topology, benign_raws, generated_at)
    md = render_markdown(report)

    if args.out:
        with open(args.out, "w") as fh:
            fh.write(md)
    else:
        print(md)

    if args.json:
        with open(args.json, "w") as fh:
            json.dump(report, fh, indent=2)

    # One-line summary to stderr
    cov = report["coverage"]
    fp = report["false_positive"]
    det = report["detectability"]
    print(
        f"[metrics] {cov['scenario_count']} scenarios | "
        f"MITRE {len(cov['tactics_covered'])}/14 tactics | "
        f"FP rate {fp['fp_rate']:.4f} | "
        f"detectability {det['detectability_rate']:.1%}",
        file=sys.stderr,
    )


if __name__ == "__main__":
    main()
