import csv
from datetime import datetime
import io
import json
from pathlib import Path

import pytest

from soc_analyzer import build_report, detect_alerts, parse_line, parse_lines
from soc_analyzer.cli import main as cli_main
from soc_analyzer.report import export_alerts_csv, sanitize_csv_cell


FAILED = (
    "Aug 25 09:00:01 lab-host sshd[1001]: "
    "Failed password for alice from 198.51.100.24 port 51231 ssh2"
)
SUCCESS = (
    "Aug 25 09:06:20 lab-host sshd[1007]: "
    "Accepted password for alice from 198.51.100.24 port 51237 ssh2"
)


def test_parse_failed_login_line():
    event = parse_line(FAILED, year=2026, line_number=4)

    assert event is not None
    assert event.event_type == "failed_login"
    assert event.username == "alice"
    assert event.source_ip == "198.51.100.24"
    assert event.pid == 1001
    assert event.timestamp == datetime(2026, 8, 25, 9, 0, 1)
    assert event.line_number == 4


def test_unrelated_line_is_ignored():
    assert parse_line("Aug 25 09:30:00 lab-host systemd[1]: Started service.") is None
    assert parse_line("not a syslog line") is None


def test_brute_force_alert_is_created():
    lines = [
        f"Aug 25 09:0{i}:00 lab-host sshd[10{i}]: Failed password for alice from 198.51.100.24 port 5000{i} ssh2"
        for i in range(1, 6)
    ]
    events = parse_lines(lines, year=2026)
    alerts = detect_alerts(events, threshold=5, window=600)

    brute_force = [alert for alert in alerts if alert.rule_id == "SSH-BRUTE-FORCE-001"]
    assert len(brute_force) == 1
    assert brute_force[0].event_count == 5
    assert brute_force[0].severity == "medium"
    assert brute_force[0].mitre_tactic == "Credential Access"
    assert brute_force[0].mitre_technique == "T1110"


def test_success_after_repeated_failures_is_high_severity():
    lines = [
        f"Aug 25 09:0{i}:00 lab-host sshd[20{i}]: Failed password for alice from 198.51.100.24 port 6000{i} ssh2"
        for i in range(1, 6)
    ] + [SUCCESS]
    alerts = detect_alerts(parse_lines(lines, year=2026), threshold=5, window=600)

    matching = [alert for alert in alerts if alert.rule_id == "SSH-SUCCESS-AFTER-FAIL-001"]
    assert len(matching) == 1
    assert matching[0].severity == "high"
    assert matching[0].event_count == 6
    assert matching[0].mitre_tactic == "Initial Access"
    assert matching[0].mitre_technique == "T1078"


def test_invalid_user_probing_alert_is_created():
    lines = [
        f"Aug 25 09:1{i}:00 lab-host sshd[30{i}]: Invalid user user{i} from 192.0.2.44 port 4000{i}"
        for i in range(1, 4)
    ]
    alerts = detect_alerts(parse_lines(lines, year=2026), threshold=5, window=600)

    probing = [alert for alert in alerts if alert.rule_id == "SSH-USER-PROBING-001"]
    assert len(probing) == 1
    assert probing[0].event_count == 3
    assert probing[0].mitre_tactic == "Discovery"
    assert probing[0].mitre_technique == "T1087"


def test_lowercase_invalid_user_failed_password_triggers_probing_alert():
    lines = [
        f"Aug 25 09:2{i}:00 lab-host sshd[31{i}]: Failed password for invalid user guest{i} from 198.51.100.77 port 4100{i} ssh2"
        for i in range(1, 4)
    ]
    alerts = detect_alerts(parse_lines(lines, year=2026), threshold=5, window=600)

    probing = [alert for alert in alerts if alert.rule_id == "SSH-USER-PROBING-001"]
    assert len(probing) == 1
    assert probing[0].event_count == 3


def test_report_contains_summary_counts():
    events = parse_lines([FAILED, SUCCESS], year=2026)
    report = build_report(
        events,
        [],
        source_file="samples/auth.log",
        threshold=5,
        window=600,
    )

    assert report["schema_version"] == "1.0"
    assert report["summary"]["events_analyzed"] == 2
    assert report["summary"]["failed_logins"] == 1
    assert report["summary"]["successful_logins"] == 1


def test_csv_export_neutralizes_formulas_and_includes_mitre_columns():
    assert sanitize_csv_cell("=CMD|'calc'!A0") == "'=CMD|'calc'!A0"
    assert sanitize_csv_cell("  +SUM(1,2)") == "'  +SUM(1,2)"
    assert sanitize_csv_cell("\n@evil") == "'\n@evil"
    assert sanitize_csv_cell("alice") == "alice"

    lines = [
        f"Aug 25 09:0{i}:00 lab-host sshd[40{i}]: Failed password for =admin from 198.51.100.90 port 5000{i} ssh2"
        for i in range(1, 6)
    ]
    alerts = detect_alerts(parse_lines(lines, year=2026), threshold=5, window=600)
    rows = list(csv.DictReader(io.StringIO(export_alerts_csv(alerts))))
    assert len(rows) == 1
    assert rows[0]["mitre_technique"] == "T1110"
    assert rows[0]["username"] == "'=admin"


def test_invalid_detection_configuration_is_rejected():
    events = parse_lines([FAILED], year=2026)
    with pytest.raises(ValueError):
        detect_alerts(events, threshold=1)
    with pytest.raises(ValueError):
        detect_alerts(events, window=0)
    with pytest.raises(ValueError):
        detect_alerts(events, threshold=True)
    with pytest.raises(ValueError):
        detect_alerts(events, window=True)


def test_malformed_syslog_month_and_impossible_date_are_ignored():
    assert parse_line("Foo 10 09:00:01 h sshd[1]: Failed password for root from 192.0.2.1 port 22") is None
    assert parse_line("Feb 30 09:00:01 h sshd[1]: Failed password for root from 192.0.2.1 port 22", year=2026) is None
    with pytest.raises(ValueError):
        parse_line(FAILED, year=0)
    with pytest.raises(ValueError):
        parse_line(FAILED, year=True)


def test_crlf_mixed_case_invalid_user_and_pam_delimiter_parsing():
    crlf_line = (
        "Dec 24 08:00:00 lab-host sshd[600]: "
        "Failed password for Invalid user admin from 198.51.100.88 port 50222 ssh2\r\n"
    )
    ev1 = parse_line(crlf_line, year=2026)
    assert ev1 is not None
    assert ev1.username == "admin"
    assert ev1.source_ip == "198.51.100.88"
    assert not ev1.raw.endswith("\r")
    assert not ev1.message.endswith("\r")

    pam_semicolon = (
        "Dec 24 08:00:05 lab-host sshd[601]: pam_unix(sshd:auth): "
        "authentication failure; user=ops; rhost=203.0.113.55\r\n"
    )
    ev2 = parse_line(pam_semicolon, year=2026)
    assert ev2 is not None
    assert ev2.username == "ops"
    assert ev2.source_ip == "203.0.113.55"


def test_same_second_failure_after_success_is_not_counted_as_preceding():
    lines = [
        "Dec 24 09:00:00 lab-host sshd[1]: Failed password for bob from 198.51.100.10 port 40001 ssh2",
        "Dec 24 09:00:00 lab-host sshd[2]: Accepted password for bob from 198.51.100.10 port 40002 ssh2",
        "Dec 24 09:00:00 lab-host sshd[3]: Failed password for bob from 198.51.100.10 port 40003 ssh2",
    ]
    alerts = detect_alerts(parse_lines(lines, year=2026), threshold=2, window=600)
    assert not any(a.rule_id == "SSH-SUCCESS-AFTER-FAIL-001" for a in alerts)


def test_pam_rhost_first_and_failed_publickey_and_ipv6_parsing():
    pam_rhost_first = (
        "Dec 10 14:00:00 lab-host sshd[500]: pam_unix(sshd:auth): "
        "authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=203.0.113.99  user=ops"
    )
    ev1 = parse_line(pam_rhost_first, year=2026)
    assert ev1 is not None
    assert ev1.event_type == "failed_login"
    assert ev1.source_ip == "203.0.113.99"
    assert ev1.username == "ops"

    pam_no_user = (
        "Dec 10 14:00:05 lab-host sshd[501]: pam_unix(sshd:auth): "
        "authentication failure; logname= uid=0 euid=0 tty=ssh rhost=203.0.113.99"
    )
    ev2 = parse_line(pam_no_user, year=2026)
    assert ev2 is not None
    assert ev2.source_ip == "203.0.113.99"
    assert ev2.username is None

    pubkey_fail = "Dec 10 14:00:10 lab-host sshd[502]: Failed publickey for deploy from 2001:db8::10 port 51234 ssh2"
    ev3 = parse_line(pubkey_fail, year=2026)
    assert ev3 is not None
    assert ev3.event_type == "failed_login"
    assert ev3.source_ip == "2001:db8::10"
    assert ev3.username == "deploy"


def test_cli_generates_json_and_csv_reports_and_handles_invalid_args(tmp_path):
    sample = Path(__file__).resolve().parent.parent / "samples" / "auth.log"
    out_file = tmp_path / "nested" / "report.json"
    csv_file = tmp_path / "nested" / "alerts.csv"

    rc = cli_main([str(sample), "--year", "2026", "--output", str(out_file), "--csv", str(csv_file)])
    assert rc == 0
    payload = json.loads(out_file.read_text(encoding="utf-8"))
    assert payload["summary"]["events_analyzed"] == 11
    assert payload["summary"]["alerts"] == 3
    assert payload["alerts"][0]["mitre_technique"]

    csv_rows = list(csv.DictReader(io.StringIO(csv_file.read_text(encoding="utf-8"))))
    assert len(csv_rows) == 3
    assert {row["mitre_technique"] for row in csv_rows} == {"T1110", "T1087", "T1078"}

    assert cli_main([str(sample), "--year", "0"]) == 2
    assert cli_main([str(tmp_path / "missing.log")]) == 2
    assert cli_main([str(sample), "--output", str(tmp_path)]) == 2
    assert cli_main([str(sample), "--csv", str(tmp_path)]) == 2
