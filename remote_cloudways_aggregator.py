#!/usr/bin/env python3
from __future__ import annotations

import argparse
import argparse
import csv
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List

from flask import Flask, jsonify, request


def now_utc_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def app_base_dir() -> Path:
    base = os.environ.get("CLOUDWAYS_AGGREGATOR_DATA_DIR", "/tmp/cloudways_aggregator")
    p = Path(base)
    p.mkdir(parents=True, exist_ok=True)
    (p / "uploads").mkdir(parents=True, exist_ok=True)
    (p / "reports").mkdir(parents=True, exist_ok=True)
    return p


def require_token():
    expected = os.environ.get("CLOUDWAYS_AGGREGATOR_TOKEN", "").strip()
    if not expected:
        return None
    got = request.headers.get("Authorization", "")
    if got.startswith("Bearer "):
        got = got.split(" ", 1)[1].strip()
    if got != expected:
        return jsonify({"ok": False, "error": "unauthorized"}), 401
    return None


def status_bucket(error_rate: float) -> str:
    if error_rate >= 20:
        return "CRITICAL"
    if error_rate >= 10:
        return "HIGH"
    if error_rate >= 5:
        return "MODERATE"
    return "HEALTHY"


def key_insight(row: dict) -> str:
    app = (row.get("top_apps") or [{}])[0]
    endpoint = (app.get("top_endpoints") or [["N/A", 0]])[0]
    ua = (app.get("top_non_browser_user_agents") or [["N/A", 0]])[0]
    return (
        f"Peak app {app.get('app', 'N/A')} at {app.get('error_rate_percent', 0)}% errors; "
        f"top endpoint {endpoint[0]} ({endpoint[1]} hits), top non-browser UA {ua[0]}"
    )


def aggregate_payloads(payloads: List[dict]) -> dict:
    servers = []
    fleet_top_endpoints: Dict[str, int] = {}
    fleet_top_asn: Dict[str, int] = {}
    fleet_total_requests = 0
    fleet_total_errors = 0

    for payload in payloads:
        runtime = payload.get("server_runtime", {}) or {}
        top5 = payload.get("top5", []) or []
        total_requests = sum(int(x.get("total_requests", 0) or 0) for x in top5)
        total_errors = sum(int(x.get("error_count", 0) or 0) for x in top5)
        fleet_total_requests += total_requests
        fleet_total_errors += total_errors
        overall_error = round((total_errors / total_requests * 100.0), 2) if total_requests else 0.0
        peak = max((float(x.get("error_rate_percent", 0) or 0.0) for x in top5), default=0.0)
        status = status_bucket(peak)

        for app in top5:
            for endpoint, count in app.get("top_endpoints", []) or []:
                fleet_top_endpoints[endpoint] = fleet_top_endpoints.get(endpoint, 0) + int(count or 0)
            for asn, count in app.get("top_asn", []) or []:
                fleet_top_asn[asn] = fleet_top_asn.get(asn, 0) + int(count or 0)

        server_row = {
            "server_ip": runtime.get("server_ip", ""),
            "hostname": runtime.get("hostname", ""),
            "server_label": runtime.get("server_label", ""),
            "php_version": (runtime.get("php_version", {}) or {}).get("detected", "UNKNOWN"),
            "mariadb_version": (runtime.get("mariadb_version", {}) or {}).get("detected", "UNKNOWN"),
            "total_traffic_top5": total_requests,
            "total_errors_top5": total_errors,
            "overall_error_rate_percent": overall_error,
            "peak_app_error_rate_percent": round(peak, 2),
            "status": status,
            "top_apps": top5,
            "unknown_asn_ips": payload.get("top_unknown_asn_ips", []) or [],
        }
        server_row["high_level_insight"] = key_insight(server_row)
        servers.append(server_row)

    servers.sort(key=lambda x: x["overall_error_rate_percent"], reverse=True)
    fleet_error_rate = round((fleet_total_errors / fleet_total_requests * 100.0), 2) if fleet_total_requests else 0.0
    return {
        "generated_at": now_utc_iso(),
        "server_count": len(servers),
        "fleet_totals": {
            "total_requests_top5": fleet_total_requests,
            "total_errors_top5": fleet_total_errors,
            "overall_error_rate_percent": fleet_error_rate,
        },
        "top_endpoints_fleet": sorted(fleet_top_endpoints.items(), key=lambda x: x[1], reverse=True)[:20],
        "top_asn_fleet": sorted(fleet_top_asn.items(), key=lambda x: x[1], reverse=True)[:20],
        "servers": servers,
    }


def write_aggregate_csv(data: dict, path: Path):
    with path.open("w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(
            [
                "server_ip",
                "server_label",
                "hostname",
                "php_version",
                "mariadb_version",
                "total_traffic_top5",
                "total_errors_top5",
                "overall_error_rate_percent",
                "peak_app_error_rate_percent",
                "status",
            ]
        )
        for row in data.get("servers", []):
            w.writerow(
                [
                    row.get("server_ip", ""),
                    row.get("server_label", ""),
                    row.get("hostname", ""),
                    row.get("php_version", ""),
                    row.get("mariadb_version", ""),
                    row.get("total_traffic_top5", 0),
                    row.get("total_errors_top5", 0),
                    row.get("overall_error_rate_percent", 0.0),
                    row.get("peak_app_error_rate_percent", 0.0),
                    row.get("status", ""),
                ]
            )


def write_aggregate_html(data: dict, path: Path):
    lines = []
    lines.append("<html><head><meta charset='utf-8'><style>")
    lines.append("body{font-family:Arial,sans-serif;font-size:11pt;line-height:1.4}")
    lines.append("table{border-collapse:collapse;width:100%;margin:10px 0 16px}")
    lines.append("th,td{border:1px solid #bbb;padding:6px;vertical-align:top}")
    lines.append("th{background:#f2f2f2}")
    lines.append("h1,h2,h3{margin:12px 0 6px}")
    lines.append("</style></head><body>")
    lines.append("<h1>SRE Health Report</h1>")
    lines.append(f"<p><b>Generated:</b> {data.get('generated_at')}</p>")
    lines.append("<h2>Fleet-Wide Overview</h2>")
    lines.append(
        "<table><tr><th>Server IP</th><th>Hostname</th><th>PHP</th><th>MariaDB</th>"
        "<th>Total Traffic</th><th>Total Errors</th><th>Overall Err%</th><th>Peak App Err%</th><th>Status</th></tr>"
    )
    for row in data.get("servers", []):
        lines.append(
            "<tr>"
            f"<td>{row.get('server_ip','')}</td>"
            f"<td>{row.get('server_label') or row.get('hostname')}</td>"
            f"<td>{row.get('php_version','')}</td>"
            f"<td>{row.get('mariadb_version','')}</td>"
            f"<td>{row.get('total_traffic_top5',0)}</td>"
            f"<td>{row.get('total_errors_top5',0)}</td>"
            f"<td>{row.get('overall_error_rate_percent',0.0)}</td>"
            f"<td>{row.get('peak_app_error_rate_percent',0.0)}</td>"
            f"<td>{row.get('status','')}</td>"
            "</tr>"
        )
    lines.append("</table>")

    lines.append("<h2>Critical Findings Requiring Immediate Action</h2>")
    lines.append("<ol>")
    for row in data.get("servers", []):
        if row.get("status") in {"CRITICAL", "HIGH"}:
            lines.append(
                "<li>"
                f"Server {row.get('server_ip')} ({row.get('server_label') or row.get('hostname')}): "
                f"{row.get('high_level_insight')}"
                "</li>"
            )
    lines.append("</ol>")

    for idx, row in enumerate(data.get("servers", []), start=1):
        lines.append(
            f"<h2>Server {idx}: {row.get('server_ip')} | "
            f"{row.get('server_label') or row.get('hostname')}</h2>"
        )
        lines.append(f"<p><b>High-Level Insight:</b> {row.get('high_level_insight','N/A')}</p>")
        lines.append(
            "<table><tr><th>Total Traffic (Top 5)</th><th>Total Errors (Top 5)</th>"
            "<th>Overall Error Rate</th><th>Peak App Error Rate</th></tr>"
            f"<tr><td>{row.get('total_traffic_top5',0)}</td>"
            f"<td>{row.get('total_errors_top5',0)}</td>"
            f"<td>{row.get('overall_error_rate_percent',0.0)}%</td>"
            f"<td>{row.get('peak_app_error_rate_percent',0.0)}%</td></tr></table>"
        )
        lines.append(
            "<table><tr><th colspan='8'>Application Quick View (Top 5 by Traffic)</th></tr>"
            "<tr><th>Application</th><th>Total Requests</th><th>Error Count</th><th>Error Rate</th>"
            "<th>OCP in use</th><th>Redis connected</th><th>Top Endpoint</th><th>Top ASN</th></tr>"
        )
        for app in row.get("top_apps", []) or []:
            redis = app.get("redis_info", {}) or {}
            top_endpoint = (app.get("top_endpoints", []) or [["N/A", 0]])[0]
            top_asn = (app.get("top_asn", []) or [["UNKNOWN", 0]])[0]
            lines.append(
                "<tr>"
                f"<td>{app.get('app','')}</td>"
                f"<td>{app.get('total_requests',0)}</td>"
                f"<td>{app.get('error_count',0)}</td>"
                f"<td>{app.get('error_rate_percent',0.0)}%</td>"
                f"<td>{redis.get('ocp_in_use', False)}</td>"
                f"<td>{redis.get('redis_connected', False)}</td>"
                f"<td>{top_endpoint[0]} ({top_endpoint[1]})</td>"
                f"<td>{top_asn[0]} ({top_asn[1]})</td>"
                "</tr>"
            )
        lines.append("</table>")

    lines.append("<h2>Consolidated Fleet Endpoints</h2>")
    lines.append("<table><tr><th>Endpoint</th><th>Aggregate Hits</th></tr>")
    for endpoint, hits in data.get("top_endpoints_fleet", []):
        lines.append(f"<tr><td>{endpoint}</td><td>{hits}</td></tr>")
    lines.append("</table>")
    lines.append("<h2>Consolidated Fleet ASN</h2>")
    lines.append("<table><tr><th>ASN</th><th>Aggregate Hits</th></tr>")
    for asn, hits in data.get("top_asn_fleet", []):
        lines.append(f"<tr><td>{asn}</td><td>{hits}</td></tr>")
    lines.append("</table>")
    lines.append("</body></html>")
    path.write_text("\n".join(lines), encoding="utf-8")


app = Flask(__name__)


@app.route("/health", methods=["GET"])
def health():
    return jsonify({"ok": True, "generated_at": now_utc_iso()})


@app.route("/ingest", methods=["POST"])
def ingest():
    auth = require_token()
    if auth is not None:
        return auth

    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"ok": False, "error": "invalid JSON body"}), 400

    server_ip = str(payload.get("server_ip", "")).strip()
    traffic = payload.get("traffic_json")
    reference_csv = payload.get("reference_csv")
    if not server_ip:
        return jsonify({"ok": False, "error": "server_ip is required"}), 400
    if not isinstance(traffic, dict):
        return jsonify({"ok": False, "error": "traffic_json object is required"}), 400
    if not isinstance(reference_csv, str):
        return jsonify({"ok": False, "error": "reference_csv text is required"}), 400

    base = app_base_dir()
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    upload_dir = base / "uploads" / server_ip / stamp
    upload_dir.mkdir(parents=True, exist_ok=True)
    (upload_dir / "traffic.json").write_text(json.dumps(traffic, indent=2), encoding="utf-8")
    (upload_dir / "reference.csv").write_text(reference_csv, encoding="utf-8")

    state_file = base / "state.json"
    state = {"servers": {}}
    if state_file.exists():
        try:
            state = json.loads(state_file.read_text(encoding="utf-8"))
        except Exception:
            state = {"servers": {}}
    state.setdefault("servers", {})
    state["servers"][server_ip] = {
        "received_at": now_utc_iso(),
        "latest_upload_dir": str(upload_dir),
        "traffic_json": traffic,
        "reference_csv_path": str(upload_dir / "reference.csv"),
    }
    state_file.write_text(json.dumps(state, indent=2), encoding="utf-8")

    return jsonify({"ok": True, "server_ip": server_ip, "stored_at": str(upload_dir)})


@app.route("/aggregate", methods=["POST"])
def aggregate():
    auth = require_token()
    if auth is not None:
        return auth

    base = app_base_dir()
    state_file = base / "state.json"
    if not state_file.exists():
        return jsonify({"ok": False, "error": "no ingested payloads found"}), 404

    state = json.loads(state_file.read_text(encoding="utf-8"))
    payloads = []
    for server_data in (state.get("servers") or {}).values():
        traffic = server_data.get("traffic_json")
        if isinstance(traffic, dict):
            payloads.append(traffic)
    if not payloads:
        return jsonify({"ok": False, "error": "no traffic payloads available"}), 404

    aggregated = aggregate_payloads(payloads)
    reports_dir = base / "reports"
    reports_dir.mkdir(parents=True, exist_ok=True)

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    json_path = reports_dir / f"fleet_aggregate_{stamp}.json"
    csv_path = reports_dir / f"fleet_aggregate_{stamp}.csv"
    html_path = reports_dir / f"fleet_aggregate_{stamp}.html"
    latest_json = reports_dir / "fleet_aggregate_latest.json"
    latest_csv = reports_dir / "fleet_aggregate_latest.csv"
    latest_html = reports_dir / "fleet_aggregate_latest.html"

    json_path.write_text(json.dumps(aggregated, indent=2), encoding="utf-8")
    write_aggregate_csv(aggregated, csv_path)
    write_aggregate_html(aggregated, html_path)

    latest_json.write_text(json.dumps(aggregated, indent=2), encoding="utf-8")
    write_aggregate_csv(aggregated, latest_csv)
    write_aggregate_html(aggregated, latest_html)

    return jsonify(
        {
            "ok": True,
            "server_count": aggregated.get("server_count", 0),
            "aggregate_json": str(json_path),
            "aggregate_csv": str(csv_path),
            "aggregate_html": str(html_path),
            "latest_json": str(latest_json),
            "latest_csv": str(latest_csv),
            "latest_html": str(latest_html),
        }
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Remote Cloudways artifact collector and fleet report aggregator."
    )
    parser.add_argument(
        "--listen-host",
        default=os.environ.get("CLOUDWAYS_AGGREGATOR_HOST", "0.0.0.0"),
    )
    parser.add_argument(
        "--listen-port",
        type=int,
        default=int(os.environ.get("CLOUDWAYS_AGGREGATOR_PORT", "8099")),
    )
    parser.add_argument(
        "--storage-dir",
        default=os.environ.get("CLOUDWAYS_AGGREGATOR_DATA_DIR", "/tmp/cloudways_aggregator"),
        help="Base directory for uploads/state/reports",
    )
    parser.add_argument(
        "--api-token",
        default=os.environ.get("CLOUDWAYS_AGGREGATOR_TOKEN", ""),
        help="Bearer token required by /ingest and /aggregate",
    )
    args = parser.parse_args()

    os.environ["CLOUDWAYS_AGGREGATOR_HOST"] = args.listen_host
    os.environ["CLOUDWAYS_AGGREGATOR_PORT"] = str(args.listen_port)
    os.environ["CLOUDWAYS_AGGREGATOR_DATA_DIR"] = args.storage_dir
    if args.api_token:
        os.environ["CLOUDWAYS_AGGREGATOR_TOKEN"] = args.api_token

    host = args.listen_host
    port = args.listen_port
    app.run(host=host, port=port)
