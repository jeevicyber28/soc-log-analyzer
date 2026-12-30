"""Command-line interface for SOC Log Analyzer."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from .detections import detect_alerts
from .parser import parse_lines
from .report import build_report, export_alerts_csv


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="soc-analyzer",
        description="Analyze SSH authentication logs for defensive SOC investigations.",
    )
    parser.add_argument("log_file", type=Path, help="Path to a syslog-style SSH log file")
    parser.add_argument(
        "--output",
        type=Path,
        help="Write the complete JSON report to this path",
    )
    parser.add_argument(
        "--csv",
        dest="csv_output",
        type=Path,
        help="Write formula-safe alert findings to a CSV file",
    )
    parser.add_argument(
        "--year",
        type=int,
        default=2026,
        help="Year to apply to syslog timestamps (default: 2026)",
    )
    parser.add_argument(
        "--threshold",
        type=int,
        default=5,
        help="Failed-login threshold for detection (default: 5)",
    )
    parser.add_argument(
        "--window",
        type=int,
        default=600,
        help="Detection window in seconds (default: 600)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if not (1 <= args.year <= 9999):
        print("error: --year must be between 1 and 9999", file=sys.stderr)
        return 2

    if not args.log_file.is_file():
        print(f"error: log file not found: {args.log_file}", file=sys.stderr)
        return 2

    try:
        with args.log_file.open("r", encoding="utf-8", errors="replace") as handle:
            events = parse_lines(handle, year=args.year)
        alerts = detect_alerts(events, threshold=args.threshold, window=args.window)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    report = build_report(
        events,
        alerts,
        source_file=str(args.log_file),
        threshold=args.threshold,
        window=args.window,
    )

    if args.output:
        try:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        except OSError as exc:
            print(f"error: could not write report to {args.output}: {exc}", file=sys.stderr)
            return 2

    if args.csv_output:
        try:
            args.csv_output.parent.mkdir(parents=True, exist_ok=True)
            args.csv_output.write_text(export_alerts_csv(alerts), encoding="utf-8")
        except OSError as exc:
            print(f"error: could not write CSV report to {args.csv_output}: {exc}", file=sys.stderr)
            return 2

    summary = report["summary"]
    print(f"Events analyzed: {summary['events_analyzed']}")
    print(f"Failed logins:   {summary['failed_logins']}")
    print(f"Successful logins: {summary['successful_logins']}")
    print(f"Unique source IPs: {summary['unique_source_ips']}")
    print(f"Alerts:          {summary['alerts']}")

    for alert in alerts:
        mitre_tag = f" [{alert.mitre_technique}]" if alert.mitre_technique else ""
        print(
            f"[{alert.severity.upper()}]{mitre_tag} {alert.rule_id}: {alert.description} "
            f"(lines {', '.join(map(str, alert.evidence_lines))})"
        )

    if args.output:
        print(f"JSON report:      {args.output}")
    if args.csv_output:
        print(f"CSV alerts:       {args.csv_output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
