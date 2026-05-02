#!/usr/bin/env python3
"""
Send Cloudways analyzer artifacts (traffic JSON + reference CSV) AND
per-application WordPress health reports (wp_health_report_*.json) to
the remote aggregator REST API.

Only JSON and CSV are transmitted, base64 is not used.

Examples:

    python3 send_cloudways_artifacts.py \
        --api-url "https://report-collector.example.com/ingest" \
        --api-token "secret" \
        --server-ip "78.141.217.106" \
        --traffic-json /tmp/top5_backend_traffic_summary.json \
        --reference-csv /tmp/cloudways_reference_tables.csv \
        --health-reports-glob "/tmp/wp_health_report_*.json"
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import re
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable


def now_utc_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def parse_server_targets(values: list[str]) -> list[str]:
    targets: list[str] = []
    for raw in values:
        for part in raw.replace("\n", ",").split(","):
            ip = part.strip()
            if ip:
                targets.append(ip)
    return targets


def expand_globs(patterns: Iterable[str]) -> list[Path]:
    seen: dict[str, Path] = {}
    for pattern in patterns:
        if not pattern:
            continue
        for match in glob.glob(pattern):
            p = Path(match)
            if p.is_file() and p.suffix.lower() == ".json":
                seen[str(p.resolve())] = p
    return sorted(seen.values(), key=lambda p: p.name)


def derive_site_label(report: dict, fallback_name: str) -> str:
    for key in ("site_url", "site", "url", "domain"):
        v = report.get(key)
        if isinstance(v, str) and v.strip():
            return v.strip()
    return fallback_name


def load_health_reports(paths: list[Path]) -> list[dict]:
    reports: list[dict] = []
    for path in paths:
        try:
            text = path.read_text(encoding="utf-8")
            data = json.loads(text)
        except Exception as exc:
            print(f"[warn] skipping {path}: {exc}", file=sys.stderr)
            continue
        if not isinstance(data, dict):
            print(f"[warn] skipping {path}: not a JSON object", file=sys.stderr)
            continue

        timestamp_in_name = ""
        m = re.search(r"wp_health_report_(\d{8}_\d{6})", path.name)
        if m:
            timestamp_in_name = m.group(1)

        reports.append(
            {
                "filename": path.name,
                "path": str(path),
                "timestamp_in_name": timestamp_in_name,
                "site_label": derive_site_label(data, path.stem),
                "report": data,
            }
        )
    return reports


def post_artifacts(
    api_url: str,
    api_token: str,
    server_ip: str,
    traffic: dict,
    reference_csv_text: str,
    health_reports: list[dict],
    timeout: int = 60,
) -> dict:
    payload = {
        "server_ip": server_ip,
        "uploaded_at": now_utc_iso(),
        "traffic_json": traffic,
        "reference_csv": reference_csv_text,
        "health_reports": health_reports,
    }
    body = json.dumps(payload).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    if api_token:
        headers["Authorization"] = f"Bearer {api_token}"
    req = urllib.request.Request(api_url, data=body, method="POST", headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        response_body = resp.read().decode("utf-8", errors="replace")
        status = getattr(resp, "status", 200)
    return {"status": status, "body": response_body}


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Send Cloudways traffic JSON, reference CSV and WP health reports to remote REST API."
    )
    parser.add_argument("--api-url", required=True, help="Remote ingest endpoint")
    parser.add_argument("--api-token", default=os.environ.get("CLOUDWAYS_AGGREGATOR_TOKEN", ""), help="Bearer token")
    parser.add_argument(
        "--server-ip",
        action="append",
        required=True,
        help="Server IP (repeatable, or comma-separated list)",
    )

    parser.add_argument(
        "--traffic-json",
        dest="traffic_json",
        default="/tmp/top5_backend_traffic_summary.json",
    )
    # Backward-compatible alias from the previous version.
    parser.add_argument("--json-path", dest="traffic_json")

    parser.add_argument(
        "--reference-csv",
        dest="reference_csv",
        default="/tmp/cloudways_reference_tables.csv",
    )
    parser.add_argument("--csv-path", dest="reference_csv")

    parser.add_argument(
        "--health-reports-glob",
        action="append",
        default=None,
        help=(
            "Glob pattern for wp_health_report_*.json files. Repeatable. "
            "Default: /tmp/wp_health_report_*.json and ./wp_health_report_*.json"
        ),
    )
    parser.add_argument(
        "--health-report",
        action="append",
        default=[],
        help="Explicit path to a wp_health_report_*.json file (repeatable).",
    )
    parser.add_argument(
        "--skip-health-reports",
        action="store_true",
        help="Do not collect or send wp_health_report_*.json files.",
    )

    parser.add_argument("--timeout", type=int, default=60)
    args = parser.parse_args()

    targets = parse_server_targets(args.server_ip)
    if not targets:
        raise SystemExit("No server targets supplied.")

    traffic_path = Path(args.traffic_json)
    if not traffic_path.exists():
        raise SystemExit(f"Traffic JSON not found: {traffic_path}")
    try:
        traffic = json.loads(traffic_path.read_text(encoding="utf-8"))
    except Exception as exc:
        raise SystemExit(f"Failed to parse traffic JSON {traffic_path}: {exc}")

    csv_path = Path(args.reference_csv)
    csv_text = ""
    if csv_path.exists():
        csv_text = csv_path.read_text(encoding="utf-8")
    else:
        print(f"[warn] reference CSV not found: {csv_path}", file=sys.stderr)

    health_reports: list[dict] = []
    if not args.skip_health_reports:
        patterns = args.health_reports_glob or [
            "/tmp/wp_health_report_*.json",
            "wp_health_report_*.json",
        ]
        report_paths = expand_globs(patterns)
        for explicit in args.health_report:
            p = Path(explicit)
            if p.exists() and p not in report_paths:
                report_paths.append(p)
        health_reports = load_health_reports(report_paths)
        print(f"Collected {len(health_reports)} wp_health_report_*.json files", file=sys.stderr)
        for r in health_reports:
            print(f"  - {r['filename']} ({r['site_label']})", file=sys.stderr)

    overall_ok = True
    for server_ip in targets:
        try:
            result = post_artifacts(
                api_url=args.api_url,
                api_token=args.api_token,
                server_ip=server_ip,
                traffic=traffic,
                reference_csv_text=csv_text,
                health_reports=health_reports,
                timeout=args.timeout,
            )
            print(f"{server_ip}: status={result['status']}")
            print(result["body"])
        except Exception as exc:
            overall_ok = False
            print(f"{server_ip}: FAILED ({exc})", file=sys.stderr)

    return 0 if overall_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
