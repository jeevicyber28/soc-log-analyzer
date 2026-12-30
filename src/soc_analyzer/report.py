"""Report assembly for SOC Log Analyzer results."""

from __future__ import annotations

from collections import Counter
import csv
from datetime import datetime, timezone
import io
from typing import Iterable

from .detections import Alert
from .parser import AuthEvent

_DANGEROUS_CSV_PREFIXES = ("=", "+", "-", "@", "\t", "\r", "\n")

ALERT_CSV_FIELDS = (
    "rule_id",
    "title",
    "severity",
    "mitre_tactic",
    "mitre_technique",
    "source_ip",
    "username",
    "first_seen",
    "last_seen",
    "event_count",
    "evidence_lines",
    "description",
)


def sanitize_csv_cell(value: object) -> object:
    """Neutralize spreadsheet formula-injection prefixes (including leading spaces)."""
    if isinstance(value, str):
        if value.startswith(_DANGEROUS_CSV_PREFIXES) or value.lstrip(" ").startswith(_DANGEROUS_CSV_PREFIXES):
            return "'" + value
    return value


def build_report(
    events: Iterable[AuthEvent],
    alerts: Iterable[Alert],
    *,
    source_file: str,
    threshold: int,
    window: int,
) -> dict[str, object]:
    """Build a stable JSON-serializable report."""
    event_list = list(events)
    alert_list = list(alerts)
    severity_counts = Counter(alert.severity for alert in alert_list)
    source_ips = {event.source_ip for event in event_list if event.source_ip}

    return {
        "schema_version": "1.0",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "source_file": source_file,
        "configuration": {
            "failed_login_threshold": threshold,
            "window_seconds": window,
        },
        "summary": {
            "events_analyzed": len(event_list),
            "failed_logins": sum(event.event_type == "failed_login" for event in event_list),
            "successful_logins": sum(
                event.event_type == "successful_login" for event in event_list
            ),
            "unique_source_ips": len(source_ips),
            "alerts": len(alert_list),
            "severity_counts": dict(sorted(severity_counts.items())),
        },
        "events": [event.to_dict() for event in event_list],
        "alerts": [alert.to_dict() for alert in alert_list],
    }


def export_alerts_csv(alerts: Iterable[Alert]) -> str:
    """Render detected alerts as formula-safe CSV text."""
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=ALERT_CSV_FIELDS, lineterminator="\n")
    writer.writeheader()
    for alert in alerts:
        data = alert.to_dict()
        data["username"] = data["username"] or ""
        data["evidence_lines"] = ",".join(map(str, alert.evidence_lines))
        safe_row = {field: sanitize_csv_cell(data.get(field, "")) for field in ALERT_CSV_FIELDS}
        writer.writerow(safe_row)
    return buf.getvalue()
