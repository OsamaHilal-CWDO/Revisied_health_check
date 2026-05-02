#!/usr/bin/env python3
"""
Remote Cloudways aggregator.

Receives per-server payloads from `send_cloudways_artifacts.py` and produces
fleet-wide JSON / HTML / CSV reports that highlight:

- Server runtime (PHP / MariaDB) - one row per server (the same value applies
  to every application on that server).
- Per-server traffic + error rate audit (built from the analyzer top5 JSON).
- Per-server aggregated WordPress audit (built by summing the
  `wp_health_report_*.json` files for every application on that server):
    * Total post revisions to clean up
    * Database cleanup totals (unapproved/spam comments, orphaned meta,
      unused terms, transients, oembed cache)
    * Aggregated plugin updates required (deduplicated, with the list of
      apps that need each update)
    * WordPress core update availability
    * HTTP error totals (404 / 500 / 503) + trends
    * Slow-log aggregation (top slow scripts, top slow plugins, top slow
      themes, top slow functions)
    * Resource pressure (memory, CPU, request time)
    * Largest databases + autoload bloat warnings
    * Capacity ceilings
- Fleet-wide rollups across servers (only items that are high / worrying are
  surfaced in the executive summary section).

Endpoints:
    GET  /health     liveness probe
    POST /ingest     accepts {server_ip, traffic_json, reference_csv,
                              health_reports[], uploaded_at}
    POST /aggregate  rebuilds the fleet report from all stored payloads
    GET  /aggregate/latest  returns latest aggregated JSON

Storage layout (under CLOUDWAYS_AGGREGATOR_DATA_DIR):
    uploads/<server_ip>/<stamp>/traffic.json
    uploads/<server_ip>/<stamp>/reference.csv
    uploads/<server_ip>/<stamp>/health_reports/<filename>.json
    state.json                       # latest payload per server
    reports/fleet_aggregate_*.json   # snapshotted reports
    reports/fleet_aggregate_latest.{json,csv,html}
"""
from __future__ import annotations

import argparse
import csv
import html
import json
import os
import re
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from flask import Flask, jsonify, request, send_file


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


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


def safe_int(value: Any, default: int = 0) -> int:
    try:
        if value is None:
            return default
        if isinstance(value, bool):
            return int(value)
        return int(float(value))
    except (TypeError, ValueError):
        return default


def safe_float(value: Any, default: float = 0.0) -> float:
    try:
        if value is None:
            return default
        return float(value)
    except (TypeError, ValueError):
        return default


def status_bucket(error_rate: float) -> str:
    if error_rate >= 20:
        return "CRITICAL"
    if error_rate >= 10:
        return "HIGH"
    if error_rate >= 5:
        return "MODERATE"
    return "HEALTHY"


# ---------------------------------------------------------------------------
# Health report introspection
# ---------------------------------------------------------------------------

# Thresholds used to decide "worrying" findings.
THRESHOLD_REVISIONS = 500
THRESHOLD_AUTOLOAD_KB = 1024  # 1 MB
THRESHOLD_QUERY_MS = 100
THRESHOLD_FCP_MS = 2500
THRESHOLD_TTFB_MS = 800
THRESHOLD_404_PER_DAY = 200
THRESHOLD_500_PER_DAY = 5
THRESHOLD_REQUEST_AVG_SEC = 1.0
THRESHOLD_MEMORY_AVG_MB = 64
THRESHOLD_CPU_AVG = 70
THRESHOLD_UNUSED_TERMS = 50


def normalize_app_name(report_entry: dict) -> str:
    """Pick a stable identifier for a wp_health_report payload."""
    if not isinstance(report_entry, dict):
        return "unknown"
    label = (report_entry.get("site_label") or "").strip()
    if label:
        return label
    report = report_entry.get("report") or {}
    site = (report.get("site_url") or report.get("site") or "").strip()
    if site:
        return site
    return report_entry.get("filename") or "unknown"


def summarize_health_report(entry: dict) -> dict:
    """Extract the fields we surface in aggregations.

    Returns a flat dict with primitive metrics plus any worrying findings
    detected for this single health report.
    """
    report = entry.get("report") if isinstance(entry, dict) else None
    if not isinstance(report, dict):
        return {"app": entry.get("filename", "unknown") if isinstance(entry, dict) else "unknown",
                "warnings": [], "raw_available": False}

    site = report.get("site_url") or report.get("site") or entry.get("site_label", "")
    timestamp = report.get("timestamp") or entry.get("timestamp_in_name", "")

    backend = report.get("backend") or {}
    cleanup = backend.get("cleanup") or {}
    posts = cleanup.get("posts") or {}
    comments_cleanup = cleanup.get("comments") or {}
    orphaned = cleanup.get("orphaned_meta") or {}
    orphan_terms = cleanup.get("orphaned_terms") or {}
    duplicate_meta = cleanup.get("duplicate_meta") or {}
    transients_clean = cleanup.get("transients") or {}
    oembed_clean = cleanup.get("oembed_cache") or {}

    autoload = backend.get("autoload") or {}
    memory = backend.get("memory") or {}
    cron = backend.get("cron") or {}
    transients = backend.get("transients") or {}

    updates = backend.get("updates") or {}
    plugins_updates = ((updates.get("plugins") or {}).get("updates")) or []
    themes_updates = ((updates.get("themes") or {}).get("updates")) or []
    core_updates = ((updates.get("core") or {}).get("updates_available")) or []
    core_current = ((updates.get("core") or {}).get("current_version")) or ""

    db = backend.get("database") or {}
    db_total_size_raw = str(db.get("total_size") or "")
    db_size_mb = parse_db_total_size(db_total_size_raw)

    query_perf = backend.get("query_performance") or {}
    core_queries = query_perf.get("core_queries") or []
    woo = query_perf.get("woocommerce") or {}
    woo_queries = woo.get("queries") or []

    frontend = report.get("frontend") or {}
    ttfb = (frontend.get("ttfb") or {})
    page_load = (frontend.get("page_load") or {})
    page_size = (frontend.get("page_size") or {})
    throughput = (frontend.get("throughput") or {})

    resources = report.get("resources") or {}
    res_memory = resources.get("memory") or {}
    res_request = resources.get("request_time") or {}
    res_cpu = resources.get("cpu") or {}
    high_memory_scripts = resources.get("high_memory_scripts") or []

    slow_logs = report.get("slow_logs") or {}
    top_slow_scripts = slow_logs.get("top_slow_scripts") or []
    trace_plugins = slow_logs.get("trace_plugins") or []
    trace_themes = slow_logs.get("trace_themes") or []
    trace_functions = slow_logs.get("trace_functions") or []

    errors = report.get("errors") or {}
    http_errors = errors.get("http_errors") or {}
    error_summary = http_errors.get("error_summary") or {}
    error_404 = error_summary.get("404") or {}
    error_500 = error_summary.get("500") or {}
    error_503 = error_summary.get("503") or {}

    capacity = report.get("capacity") or {}

    revisions = safe_int(posts.get("revisions"))
    auto_drafts = safe_int(posts.get("auto_drafts"))

    summary = {
        "app": normalize_app_name(entry),
        "site_url": site,
        "timestamp": timestamp,
        "filename": entry.get("filename", ""),
        "raw_available": True,

        # Updates
        "core_current_version": core_current,
        "core_updates_available": list(core_updates),
        "plugin_updates": [
            {
                "name": str(p.get("name", "")),
                "version": str(p.get("version", "")),
                "update_version": str(p.get("update_version", "")),
            }
            for p in plugins_updates
            if isinstance(p, dict)
        ],
        "theme_updates": [
            {
                "name": str(t.get("name", "")),
                "version": str(t.get("version", "")),
                "update_version": str(t.get("update_version", "")),
            }
            for t in themes_updates
            if isinstance(t, dict)
        ],

        # Cleanup
        "post_revisions": revisions,
        "auto_drafts": auto_drafts,
        "comments_unapproved": safe_int(comments_cleanup.get("unapproved")),
        "comments_spam": safe_int(comments_cleanup.get("spam")),
        "comments_deleted": safe_int(comments_cleanup.get("deleted")),
        "orphaned_meta_post": safe_int(orphaned.get("post_meta")),
        "orphaned_meta_comment": safe_int(orphaned.get("comment_meta")),
        "orphaned_meta_user": safe_int(orphaned.get("user_meta")),
        "orphaned_meta_term": safe_int(orphaned.get("term_meta")),
        "orphaned_term_relationships": safe_int(orphan_terms.get("term_relationships")),
        "unused_terms": safe_int(orphan_terms.get("unused_terms")),
        "duplicate_meta_post": safe_int(duplicate_meta.get("post_meta")),
        "duplicate_meta_comment": safe_int(duplicate_meta.get("comment_meta")),
        "duplicate_meta_user": safe_int(duplicate_meta.get("user_meta")),
        "duplicate_meta_term": safe_int(duplicate_meta.get("term_meta")),
        "transient_options": safe_int(transients_clean.get("transient_options")),
        "transient_timeouts": safe_int(transients_clean.get("transient_timeouts")),
        "site_transient_options": safe_int(transients_clean.get("site_transient_options")),
        "site_transient_timeouts": safe_int(transients_clean.get("site_transient_timeouts")),
        "oembed_post_meta": safe_int(oembed_clean.get("oembed_post_meta")),
        "oembed_post_meta_timeouts": safe_int(oembed_clean.get("oembed_post_meta_timeouts")),

        # Autoload / DB
        "autoload_size_kb": safe_float(autoload.get("size_kb")),
        "autoload_status": str(autoload.get("status", "")),
        "memory_current_mb": safe_float(memory.get("current_usage_mb")),
        "memory_limit": str(memory.get("memory_limit", "")),
        "memory_status": str(memory.get("status", "")),
        "cron_jobs_total": safe_int(cron.get("total_cron_jobs")),
        "transients_total": safe_int(transients.get("total_transients")),
        "db_total_size_raw": db_total_size_raw,
        "db_size_mb": db_size_mb,
        "largest_db_tables": list(db.get("largest_tables") or []),

        # Slow / warning queries
        "slow_core_query_count": sum(
            1 for q in core_queries
            if isinstance(q, dict) and str(q.get("status", "")).lower() in {"warning", "critical"}
        ),
        "slow_woo_query_count": sum(
            1 for q in woo_queries
            if isinstance(q, dict) and str(q.get("status", "")).lower() in {"warning", "critical"}
        ),

        # Frontend
        "ttfb_avg_ms": safe_float(ttfb.get("average_ms")),
        "ttfb_status": str(ttfb.get("status", "")),
        "page_load_ms": safe_float(page_load.get("page_load_ms")),
        "fcp_ms": safe_float(page_load.get("estimated_fcp_ms")),
        "page_load_status": str(page_load.get("page_load_status", "")),
        "fcp_status": str(page_load.get("fcp_status", "")),
        "page_size_kb": safe_float(page_size.get("page_size_kb")),
        "page_size_status": str(page_size.get("size_status", "")),
        "page_total_resources": safe_int(page_size.get("total_resources")),
        "page_resource_status": str(page_size.get("resource_status", "")),
        "throughput_rps": safe_float(throughput.get("requests_per_second")),
        "throughput_error_rate": safe_float(throughput.get("error_rate_percent")),
        "throughput_status": str(throughput.get("status", "")),

        # Resource usage
        "res_memory_avg_mb": safe_float(res_memory.get("average_mb")),
        "res_memory_max_mb": safe_float(res_memory.get("max_mb")),
        "res_memory_p95_mb": safe_float(res_memory.get("p95_mb")),
        "res_memory_samples": safe_int(res_memory.get("samples")),
        "res_request_avg_sec": safe_float(res_request.get("average_sec")),
        "res_request_p95_sec": safe_float(res_request.get("p95_sec")),
        "res_request_max_sec": safe_float(res_request.get("max_sec")),
        "res_request_samples": safe_int(res_request.get("samples")),
        "res_cpu_avg_percent": safe_float(res_cpu.get("average_percent")),
        "res_cpu_p95_percent": safe_float(res_cpu.get("p95_percent")),
        "res_cpu_max_percent": safe_float(res_cpu.get("max_percent")),
        "high_memory_scripts": list(high_memory_scripts),

        # Slow logs
        "slow_total_requests": safe_int(slow_logs.get("total_slow_requests")),
        "slow_top_scripts": list(top_slow_scripts),
        "slow_top_plugins": list(trace_plugins),
        "slow_top_themes": list(trace_themes),
        "slow_top_functions": list(trace_functions),

        # HTTP errors
        "http_404_total": safe_int(error_404.get("total_count")),
        "http_404_daily_avg": safe_float(error_404.get("daily_average")),
        "http_404_trend": str(error_404.get("trend", "")),
        "http_500_total": safe_int(error_500.get("total_count")),
        "http_500_daily_avg": safe_float(error_500.get("daily_average")),
        "http_500_trend": str(error_500.get("trend", "")),
        "http_503_total": safe_int(error_503.get("total_count")),
        "http_503_daily_avg": safe_float(error_503.get("daily_average")),
        "http_503_trend": str(error_503.get("trend", "")),
        "top_404_urls": [
            {"url": str((u or {}).get("url", "")), "count": safe_int((u or {}).get("count"))}
            for u in (http_errors.get("top_urls", {}) or {}).get("404", []) or []
        ],
        "top_500_urls": [
            {"url": str((u or {}).get("url", "")), "count": safe_int((u or {}).get("count"))}
            for u in (http_errors.get("top_urls", {}) or {}).get("500", []) or []
        ],

        # Capacity
        "capacity_max_concurrent_users": safe_int(capacity.get("estimated_max_concurrent_users")),
        "capacity_daily": safe_int(capacity.get("estimated_daily_capacity")),
        "capacity_recommendation": str(capacity.get("recommendation", "")),
    }

    summary["worrying"] = compute_worrying(summary)
    return summary


def parse_db_total_size(raw: str) -> float:
    """Parse strings like 'Name\\tSize\\nqgkdzkvzcn\\t298 MB' into MB float."""
    if not raw:
        return 0.0
    m = re.search(r"([0-9]+(?:\.[0-9]+)?)\s*(MB|GB|KB)", raw, re.IGNORECASE)
    if not m:
        return 0.0
    value = float(m.group(1))
    unit = m.group(2).upper()
    if unit == "GB":
        value *= 1024.0
    elif unit == "KB":
        value /= 1024.0
    return round(value, 2)


def compute_worrying(summary: dict) -> List[dict]:
    """Inspect a single health summary and return a list of worrying findings."""
    issues: List[dict] = []

    if summary["post_revisions"] >= THRESHOLD_REVISIONS:
        issues.append({
            "severity": "high" if summary["post_revisions"] >= 5000 else "medium",
            "category": "cleanup",
            "metric": "post_revisions",
            "value": summary["post_revisions"],
            "message": f"{summary['post_revisions']} post revisions queued for cleanup",
        })

    if summary["unused_terms"] >= THRESHOLD_UNUSED_TERMS:
        issues.append({
            "severity": "medium",
            "category": "cleanup",
            "metric": "unused_terms",
            "value": summary["unused_terms"],
            "message": f"{summary['unused_terms']} unused taxonomy terms",
        })

    if summary["autoload_size_kb"] >= THRESHOLD_AUTOLOAD_KB:
        issues.append({
            "severity": "high",
            "category": "performance",
            "metric": "autoload_size_kb",
            "value": summary["autoload_size_kb"],
            "message": f"Autoload size is {summary['autoload_size_kb']:.0f} KB",
        })

    if summary["plugin_updates"]:
        issues.append({
            "severity": "medium",
            "category": "updates",
            "metric": "plugin_updates",
            "value": len(summary["plugin_updates"]),
            "message": f"{len(summary['plugin_updates'])} plugins need updates",
        })

    if summary["core_updates_available"]:
        issues.append({
            "severity": "high",
            "category": "updates",
            "metric": "core_updates",
            "value": len(summary["core_updates_available"]),
            "message": (
                f"WordPress core update available "
                f"({summary['core_current_version']} -> {', '.join(summary['core_updates_available'])})"
            ),
        })

    if summary["http_500_total"] > 0:
        sev = "critical" if summary["http_500_daily_avg"] >= THRESHOLD_500_PER_DAY else "high"
        issues.append({
            "severity": sev,
            "category": "errors",
            "metric": "http_500_total",
            "value": summary["http_500_total"],
            "message": (
                f"{summary['http_500_total']} HTTP 500 errors "
                f"(avg {summary['http_500_daily_avg']:.1f}/day, trend {summary['http_500_trend'] or 'n/a'})"
            ),
        })

    if summary["http_503_total"] > 0:
        issues.append({
            "severity": "high",
            "category": "errors",
            "metric": "http_503_total",
            "value": summary["http_503_total"],
            "message": f"{summary['http_503_total']} HTTP 503 errors observed",
        })

    if summary["http_404_daily_avg"] >= THRESHOLD_404_PER_DAY:
        issues.append({
            "severity": "medium",
            "category": "errors",
            "metric": "http_404_daily_avg",
            "value": round(summary["http_404_daily_avg"], 1),
            "message": (
                f"{summary['http_404_total']} HTTP 404 errors "
                f"(avg {summary['http_404_daily_avg']:.0f}/day, trend {summary['http_404_trend'] or 'n/a'})"
            ),
        })

    if summary["res_request_avg_sec"] >= THRESHOLD_REQUEST_AVG_SEC:
        issues.append({
            "severity": "high",
            "category": "performance",
            "metric": "request_time_avg_sec",
            "value": round(summary["res_request_avg_sec"], 2),
            "message": (
                f"Average request time {summary['res_request_avg_sec']:.2f}s "
                f"(p95 {summary['res_request_p95_sec']:.2f}s)"
            ),
        })

    if summary["res_memory_avg_mb"] >= THRESHOLD_MEMORY_AVG_MB:
        issues.append({
            "severity": "medium",
            "category": "performance",
            "metric": "memory_avg_mb",
            "value": round(summary["res_memory_avg_mb"], 1),
            "message": (
                f"Average per-request memory {summary['res_memory_avg_mb']:.1f} MB "
                f"(max {summary['res_memory_max_mb']:.0f} MB)"
            ),
        })

    if summary["res_cpu_avg_percent"] >= THRESHOLD_CPU_AVG:
        issues.append({
            "severity": "high",
            "category": "performance",
            "metric": "cpu_avg_percent",
            "value": round(summary["res_cpu_avg_percent"], 1),
            "message": (
                f"Average CPU {summary['res_cpu_avg_percent']:.1f}% "
                f"(p95 {summary['res_cpu_p95_percent']:.1f}%, max {summary['res_cpu_max_percent']:.0f}%)"
            ),
        })

    if summary["ttfb_avg_ms"] >= THRESHOLD_TTFB_MS:
        issues.append({
            "severity": "medium",
            "category": "performance",
            "metric": "ttfb_ms",
            "value": round(summary["ttfb_avg_ms"], 0),
            "message": f"TTFB averaging {summary['ttfb_avg_ms']:.0f} ms",
        })

    if summary["fcp_ms"] >= THRESHOLD_FCP_MS:
        issues.append({
            "severity": "medium",
            "category": "performance",
            "metric": "fcp_ms",
            "value": round(summary["fcp_ms"], 0),
            "message": f"Estimated FCP {summary['fcp_ms']:.0f} ms",
        })

    if summary["slow_core_query_count"] + summary["slow_woo_query_count"] > 0:
        n = summary["slow_core_query_count"] + summary["slow_woo_query_count"]
        issues.append({
            "severity": "medium",
            "category": "performance",
            "metric": "slow_queries",
            "value": n,
            "message": f"{n} slow/warning core+woo queries flagged",
        })

    return issues


# ---------------------------------------------------------------------------
# Aggregation across applications on a server
# ---------------------------------------------------------------------------


def aggregate_server_health(server_health: List[dict]) -> dict:
    """Combine the per-application health summaries for a single server."""

    if not server_health:
        return {
            "applications": 0,
            "applications_with_health_report": 0,
            "totals": {},
            "plugin_updates_aggregate": [],
            "theme_updates_aggregate": [],
            "core_updates_aggregate": [],
            "largest_databases": [],
            "highest_revisions": [],
            "slow_plugins_aggregate": [],
            "slow_themes_aggregate": [],
            "slow_scripts_aggregate": [],
            "http_errors_total": {"404": 0, "500": 0, "503": 0},
            "worrying_findings": [],
        }

    totals = defaultdict(int)
    totals_float = defaultdict(float)

    plugin_index: Dict[str, dict] = {}
    theme_index: Dict[str, dict] = {}
    core_index: Dict[str, dict] = {}

    largest_dbs: List[Tuple[str, float]] = []
    revision_top: List[Tuple[str, int]] = []

    plugin_slow: Dict[str, int] = defaultdict(int)
    theme_slow: Dict[str, int] = defaultdict(int)
    function_slow: Dict[str, int] = defaultdict(int)
    script_slow: Dict[str, int] = defaultdict(int)

    http_404 = http_500 = http_503 = 0

    findings: List[dict] = []

    for s in server_health:
        for k in (
            "post_revisions", "auto_drafts",
            "comments_unapproved", "comments_spam", "comments_deleted",
            "orphaned_meta_post", "orphaned_meta_comment",
            "orphaned_meta_user", "orphaned_meta_term",
            "orphaned_term_relationships", "unused_terms",
            "duplicate_meta_post", "duplicate_meta_comment",
            "duplicate_meta_user", "duplicate_meta_term",
            "transient_options", "transient_timeouts",
            "site_transient_options", "site_transient_timeouts",
            "oembed_post_meta", "oembed_post_meta_timeouts",
            "cron_jobs_total", "transients_total",
            "slow_core_query_count", "slow_woo_query_count",
            "slow_total_requests",
            "http_404_total", "http_500_total", "http_503_total",
            "capacity_max_concurrent_users", "capacity_daily",
            "page_total_resources",
        ):
            totals[k] += safe_int(s.get(k))

        for k in (
            "autoload_size_kb", "memory_current_mb",
            "ttfb_avg_ms", "page_load_ms", "fcp_ms",
            "page_size_kb", "throughput_rps",
            "res_memory_avg_mb", "res_request_avg_sec",
            "res_cpu_avg_percent",
        ):
            totals_float[k] += safe_float(s.get(k))

        http_404 += safe_int(s.get("http_404_total"))
        http_500 += safe_int(s.get("http_500_total"))
        http_503 += safe_int(s.get("http_503_total"))

        for upd in s.get("plugin_updates", []) or []:
            key = upd.get("name", "")
            if not key:
                continue
            entry = plugin_index.setdefault(
                key,
                {
                    "name": key,
                    "current_versions": set(),
                    "update_versions": set(),
                    "apps": [],
                },
            )
            entry["current_versions"].add(upd.get("version", ""))
            entry["update_versions"].add(upd.get("update_version", ""))
            entry["apps"].append(s.get("app", ""))

        for upd in s.get("theme_updates", []) or []:
            key = upd.get("name", "")
            if not key:
                continue
            entry = theme_index.setdefault(
                key,
                {
                    "name": key,
                    "current_versions": set(),
                    "update_versions": set(),
                    "apps": [],
                },
            )
            entry["current_versions"].add(upd.get("version", ""))
            entry["update_versions"].add(upd.get("update_version", ""))
            entry["apps"].append(s.get("app", ""))

        if s.get("core_updates_available"):
            key = s.get("core_current_version", "")
            entry = core_index.setdefault(
                key,
                {"current_version": key, "update_versions": set(), "apps": []},
            )
            for v in s["core_updates_available"]:
                entry["update_versions"].add(v)
            entry["apps"].append(s.get("app", ""))

        if s.get("db_size_mb"):
            largest_dbs.append((s.get("app", ""), s["db_size_mb"]))
        if s.get("post_revisions"):
            revision_top.append((s.get("app", ""), s["post_revisions"]))

        for row in s.get("slow_top_plugins", []) or []:
            if isinstance(row, dict):
                plugin_slow[str(row.get("plugin", ""))] += safe_int(row.get("count"))
        for row in s.get("slow_top_themes", []) or []:
            if isinstance(row, dict):
                theme_slow[str(row.get("theme", ""))] += safe_int(row.get("count"))
        for row in s.get("slow_top_functions", []) or []:
            if isinstance(row, dict):
                function_slow[str(row.get("function", ""))] += safe_int(row.get("count"))
        for row in s.get("slow_top_scripts", []) or []:
            if isinstance(row, dict):
                script_slow[str(row.get("script", ""))] += safe_int(row.get("count"))

        for w in s.get("worrying", []) or []:
            findings.append({**w, "app": s.get("app", "")})

    # Finalize
    plugin_updates_agg = []
    for entry in sorted(plugin_index.values(), key=lambda e: len(e["apps"]), reverse=True):
        plugin_updates_agg.append({
            "name": entry["name"],
            "from_versions": sorted(v for v in entry["current_versions"] if v),
            "to_versions": sorted(v for v in entry["update_versions"] if v),
            "apps_affected": sorted(set(entry["apps"])),
            "apps_count": len(set(entry["apps"])),
        })

    theme_updates_agg = []
    for entry in sorted(theme_index.values(), key=lambda e: len(e["apps"]), reverse=True):
        theme_updates_agg.append({
            "name": entry["name"],
            "from_versions": sorted(v for v in entry["current_versions"] if v),
            "to_versions": sorted(v for v in entry["update_versions"] if v),
            "apps_affected": sorted(set(entry["apps"])),
            "apps_count": len(set(entry["apps"])),
        })

    core_updates_agg = []
    for entry in core_index.values():
        core_updates_agg.append({
            "current_version": entry["current_version"],
            "update_versions": sorted(entry["update_versions"]),
            "apps_affected": sorted(set(entry["apps"])),
            "apps_count": len(set(entry["apps"])),
        })

    largest_dbs.sort(key=lambda x: x[1], reverse=True)
    revision_top.sort(key=lambda x: x[1], reverse=True)

    finding_severity = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    findings.sort(key=lambda f: (finding_severity.get(f.get("severity", "low"), 9), -safe_int(f.get("value"))))

    return {
        "applications": len(server_health),
        "applications_with_health_report": sum(1 for s in server_health if s.get("raw_available")),
        "totals": dict(totals),
        "averages": {
            k: round(v / max(1, len(server_health)), 2) for k, v in totals_float.items()
        },
        "plugin_updates_aggregate": plugin_updates_agg,
        "theme_updates_aggregate": theme_updates_agg,
        "core_updates_aggregate": core_updates_agg,
        "largest_databases": [{"app": a, "size_mb": s} for a, s in largest_dbs[:10]],
        "highest_revisions": [{"app": a, "revisions": r} for a, r in revision_top[:10]],
        "slow_plugins_aggregate": sorted(
            ({"plugin": k, "hits": v} for k, v in plugin_slow.items() if k),
            key=lambda r: r["hits"], reverse=True
        )[:15],
        "slow_themes_aggregate": sorted(
            ({"theme": k, "hits": v} for k, v in theme_slow.items() if k),
            key=lambda r: r["hits"], reverse=True
        )[:10],
        "slow_functions_aggregate": sorted(
            ({"function": k, "hits": v} for k, v in function_slow.items() if k),
            key=lambda r: r["hits"], reverse=True
        )[:15],
        "slow_scripts_aggregate": sorted(
            ({"script": k, "hits": v} for k, v in script_slow.items() if k),
            key=lambda r: r["hits"], reverse=True
        )[:15],
        "http_errors_total": {
            "404": http_404,
            "500": http_500,
            "503": http_503,
        },
        "worrying_findings": findings,
    }


# ---------------------------------------------------------------------------
# Fleet aggregation (across servers)
# ---------------------------------------------------------------------------


def key_insight(row: dict) -> str:
    app = (row.get("top_apps") or [{}])[0]
    endpoint = (app.get("top_endpoints") or [["N/A", 0]])[0]
    ua = (app.get("top_non_browser_user_agents") or [["N/A", 0]])[0]
    return (
        f"Peak app {app.get('app', 'N/A')} at {app.get('error_rate_percent', 0)}% errors; "
        f"top endpoint {endpoint[0]} ({endpoint[1]} hits), top non-browser UA {ua[0]}"
    )


def aggregate_payloads(servers_state: Dict[str, dict]) -> dict:
    servers = []
    fleet_top_endpoints: Dict[str, int] = defaultdict(int)
    fleet_top_asn: Dict[str, int] = defaultdict(int)
    fleet_total_requests = 0
    fleet_total_errors = 0
    fleet_404 = fleet_500 = fleet_503 = 0
    fleet_revisions = 0
    fleet_unused_terms = 0
    fleet_apps = 0

    fleet_plugin_updates: Dict[str, dict] = {}
    fleet_core_updates: Dict[str, dict] = {}
    fleet_findings: List[dict] = []

    for server_ip, server_data in servers_state.items():
        traffic = server_data.get("traffic_json") or {}
        runtime = traffic.get("server_runtime") or {}
        top5 = traffic.get("top5") or []
        total_requests = sum(safe_int(x.get("total_requests")) for x in top5)
        total_errors = sum(safe_int(x.get("error_count")) for x in top5)
        fleet_total_requests += total_requests
        fleet_total_errors += total_errors
        overall_error = round((total_errors / total_requests * 100.0), 2) if total_requests else 0.0
        peak = max((safe_float(x.get("error_rate_percent")) for x in top5), default=0.0)
        traffic_status = status_bucket(peak)

        for app in top5:
            for endpoint, count in app.get("top_endpoints", []) or []:
                fleet_top_endpoints[endpoint] += safe_int(count)
            for asn, count in app.get("top_asn", []) or []:
                fleet_top_asn[asn] += safe_int(count)

        # Health report aggregation
        health_entries = server_data.get("health_reports") or []
        per_app_health = [summarize_health_report(e) for e in health_entries]
        server_health_summary = aggregate_server_health(per_app_health)

        worst_health_severity = "none"
        sev_rank = {"critical": 3, "high": 2, "medium": 1, "low": 0, "none": -1}
        for f in server_health_summary["worrying_findings"]:
            sev = f.get("severity", "low")
            if sev_rank.get(sev, -1) > sev_rank.get(worst_health_severity, -1):
                worst_health_severity = sev

        combined_status = traffic_status
        if worst_health_severity == "critical":
            combined_status = "CRITICAL"
        elif worst_health_severity == "high" and combined_status not in {"CRITICAL"}:
            combined_status = "HIGH"
        elif worst_health_severity == "medium" and combined_status == "HEALTHY":
            combined_status = "MODERATE"

        php = (runtime.get("php_version") or {}).get("detected", "UNKNOWN")
        mariadb = (runtime.get("mariadb_version") or {}).get("detected", "UNKNOWN")

        server_row = {
            "server_ip": runtime.get("server_ip") or server_ip,
            "hostname": runtime.get("hostname", ""),
            "server_label": runtime.get("server_label", ""),
            "received_at": server_data.get("received_at", ""),
            "php_version": php,
            "mariadb_version": mariadb,
            "total_traffic_top5": total_requests,
            "total_errors_top5": total_errors,
            "overall_error_rate_percent": overall_error,
            "peak_app_error_rate_percent": round(peak, 2),
            "traffic_status": traffic_status,
            "health_status": worst_health_severity.upper(),
            "status": combined_status,
            "top_apps": top5,
            "unknown_asn_ips": traffic.get("top_unknown_asn_ips") or [],
            "applications_health": per_app_health,
            "health_summary": server_health_summary,
        }
        server_row["high_level_insight"] = key_insight(server_row)
        servers.append(server_row)

        fleet_404 += server_health_summary["http_errors_total"]["404"]
        fleet_500 += server_health_summary["http_errors_total"]["500"]
        fleet_503 += server_health_summary["http_errors_total"]["503"]
        fleet_revisions += server_health_summary["totals"].get("post_revisions", 0)
        fleet_unused_terms += server_health_summary["totals"].get("unused_terms", 0)
        fleet_apps += server_health_summary["applications"]

        for upd in server_health_summary["plugin_updates_aggregate"]:
            entry = fleet_plugin_updates.setdefault(
                upd["name"],
                {
                    "name": upd["name"],
                    "from_versions": set(),
                    "to_versions": set(),
                    "servers": set(),
                    "apps": set(),
                },
            )
            entry["from_versions"].update(upd["from_versions"])
            entry["to_versions"].update(upd["to_versions"])
            entry["servers"].add(server_row["server_ip"])
            entry["apps"].update(upd["apps_affected"])

        for upd in server_health_summary["core_updates_aggregate"]:
            key = upd["current_version"]
            entry = fleet_core_updates.setdefault(
                key,
                {"current_version": key, "update_versions": set(), "servers": set(), "apps": set()},
            )
            entry["update_versions"].update(upd["update_versions"])
            entry["servers"].add(server_row["server_ip"])
            entry["apps"].update(upd["apps_affected"])

        for f in server_health_summary["worrying_findings"]:
            fleet_findings.append({**f, "server_ip": server_row["server_ip"]})

    severity_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    servers.sort(
        key=lambda r: (
            severity_rank.get(r["status"].lower(), 9),
            -r["overall_error_rate_percent"],
        )
    )

    fleet_error_rate = round((fleet_total_errors / fleet_total_requests * 100.0), 2) if fleet_total_requests else 0.0

    plugin_updates_fleet = []
    for entry in sorted(fleet_plugin_updates.values(), key=lambda e: len(e["apps"]), reverse=True):
        plugin_updates_fleet.append({
            "name": entry["name"],
            "from_versions": sorted(v for v in entry["from_versions"] if v),
            "to_versions": sorted(v for v in entry["to_versions"] if v),
            "servers": sorted(entry["servers"]),
            "apps": sorted(entry["apps"]),
            "apps_count": len(entry["apps"]),
            "servers_count": len(entry["servers"]),
        })

    core_updates_fleet = []
    for entry in fleet_core_updates.values():
        core_updates_fleet.append({
            "current_version": entry["current_version"],
            "update_versions": sorted(entry["update_versions"]),
            "servers": sorted(entry["servers"]),
            "apps": sorted(entry["apps"]),
            "apps_count": len(entry["apps"]),
            "servers_count": len(entry["servers"]),
        })

    fleet_findings.sort(key=lambda f: (severity_rank.get(f.get("severity", "low"), 9), -safe_int(f.get("value"))))

    return {
        "generated_at": now_utc_iso(),
        "server_count": len(servers),
        "fleet_totals": {
            "total_requests_top5": fleet_total_requests,
            "total_errors_top5": fleet_total_errors,
            "overall_error_rate_percent": fleet_error_rate,
            "applications_with_health_reports": fleet_apps,
            "http_404_total": fleet_404,
            "http_500_total": fleet_500,
            "http_503_total": fleet_503,
            "post_revisions_total": fleet_revisions,
            "unused_terms_total": fleet_unused_terms,
        },
        "fleet_plugin_updates": plugin_updates_fleet,
        "fleet_core_updates": core_updates_fleet,
        "fleet_worrying_findings": fleet_findings,
        "top_endpoints_fleet": sorted(fleet_top_endpoints.items(), key=lambda x: x[1], reverse=True)[:20],
        "top_asn_fleet": sorted(fleet_top_asn.items(), key=lambda x: x[1], reverse=True)[:20],
        "servers": servers,
    }


# ---------------------------------------------------------------------------
# Output writers
# ---------------------------------------------------------------------------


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
                "applications",
                "total_traffic_top5",
                "total_errors_top5",
                "overall_error_rate_percent",
                "peak_app_error_rate_percent",
                "traffic_status",
                "health_status",
                "status",
                "post_revisions_total",
                "unused_terms_total",
                "http_404_total",
                "http_500_total",
                "http_503_total",
                "plugin_updates_unique",
                "core_updates_pending",
            ]
        )
        for row in data.get("servers", []):
            health = row.get("health_summary") or {}
            totals = health.get("totals") or {}
            errors = health.get("http_errors_total") or {}
            w.writerow(
                [
                    row.get("server_ip", ""),
                    row.get("server_label", ""),
                    row.get("hostname", ""),
                    row.get("php_version", ""),
                    row.get("mariadb_version", ""),
                    health.get("applications", 0),
                    row.get("total_traffic_top5", 0),
                    row.get("total_errors_top5", 0),
                    row.get("overall_error_rate_percent", 0.0),
                    row.get("peak_app_error_rate_percent", 0.0),
                    row.get("traffic_status", ""),
                    row.get("health_status", ""),
                    row.get("status", ""),
                    totals.get("post_revisions", 0),
                    totals.get("unused_terms", 0),
                    errors.get("404", 0),
                    errors.get("500", 0),
                    errors.get("503", 0),
                    len(health.get("plugin_updates_aggregate", []) or []),
                    len(health.get("core_updates_aggregate", []) or []),
                ]
            )


def render_severity_badge(severity: str) -> str:
    color = {
        "critical": "#b30000",
        "high": "#d35400",
        "medium": "#c08400",
        "low": "#1e7e34",
    }.get(severity.lower(), "#555")
    return (
        f"<span style='background:{color};color:#fff;padding:2px 6px;border-radius:3px;"
        f"font-size:9pt;'>{html.escape(severity.upper())}</span>"
    )


def status_color(status: str) -> str:
    return {
        "CRITICAL": "#b30000",
        "HIGH": "#d35400",
        "MODERATE": "#c08400",
        "HEALTHY": "#1e7e34",
    }.get(status.upper(), "#555")


def write_aggregate_html(data: dict, path: Path):
    out: List[str] = []
    out.append("<!doctype html><html><head><meta charset='utf-8'>")
    out.append("<title>SRE Fleet Health Report</title><style>")
    out.append("body{font-family:Arial,Helvetica,sans-serif;font-size:11pt;line-height:1.45;margin:18px;color:#222}")
    out.append("h1,h2,h3,h4{margin:14px 0 8px}")
    out.append("h1{border-bottom:2px solid #444;padding-bottom:6px}")
    out.append("h2{border-bottom:1px solid #ccc;padding-bottom:4px}")
    out.append("table{border-collapse:collapse;width:100%;margin:8px 0 18px;font-size:10.5pt}")
    out.append("th,td{border:1px solid #c9c9c9;padding:6px 8px;vertical-align:top;text-align:left}")
    out.append("th{background:#f2f2f2}")
    out.append(".badge{padding:2px 6px;border-radius:3px;color:#fff;font-size:9pt}")
    out.append(".muted{color:#777;font-size:10pt}")
    out.append(".section{margin:8px 0 24px}")
    out.append(".kv{width:auto;min-width:480px}")
    out.append(".kv td:first-child{background:#fafafa;font-weight:bold;width:240px}")
    out.append("ul{margin:6px 0 12px 20px}")
    out.append("</style></head><body>")

    out.append("<h1>SRE Fleet Health & Audit Report</h1>")
    out.append(f"<p class='muted'>Generated at {html.escape(data.get('generated_at',''))} -")
    out.append(f" {data.get('server_count', 0)} servers, "
               f"{data.get('fleet_totals', {}).get('applications_with_health_reports', 0)} applications with health reports.</p>")

    # Fleet executive summary
    fleet = data.get("fleet_totals", {}) or {}
    out.append("<h2>Fleet Executive Summary</h2>")
    out.append("<table class='kv'>")
    out.append(f"<tr><td>Servers</td><td>{data.get('server_count', 0)}</td></tr>")
    out.append(f"<tr><td>Applications with health reports</td><td>{fleet.get('applications_with_health_reports', 0)}</td></tr>")
    out.append(f"<tr><td>Total traffic (top5 across servers)</td><td>{fleet.get('total_requests_top5', 0):,}</td></tr>")
    out.append(f"<tr><td>Total errors (top5 across servers)</td><td>{fleet.get('total_errors_top5', 0):,}</td></tr>")
    out.append(f"<tr><td>Overall error rate</td><td>{fleet.get('overall_error_rate_percent', 0.0)}%</td></tr>")
    out.append(f"<tr><td>HTTP 404 total (last 7d)</td><td>{fleet.get('http_404_total', 0):,}</td></tr>")
    out.append(f"<tr><td>HTTP 500 total (last 7d)</td><td>{fleet.get('http_500_total', 0):,}</td></tr>")
    out.append(f"<tr><td>HTTP 503 total (last 7d)</td><td>{fleet.get('http_503_total', 0):,}</td></tr>")
    out.append(f"<tr><td>Post revisions queued for cleanup</td><td>{fleet.get('post_revisions_total', 0):,}</td></tr>")
    out.append(f"<tr><td>Unused taxonomy terms</td><td>{fleet.get('unused_terms_total', 0):,}</td></tr>")
    out.append("</table>")

    # Per-server overview
    out.append("<h2>Per-Server Overview</h2>")
    out.append(
        "<table><tr>"
        "<th>Server IP</th><th>Hostname / Label</th><th>PHP</th><th>MariaDB</th>"
        "<th>Apps</th><th>Total Traffic</th><th>Total Errors</th><th>Err%</th>"
        "<th>Peak App Err%</th><th>HTTP 5xx</th><th>Revisions</th>"
        "<th>Plugin Updates</th><th>Status</th>"
        "</tr>"
    )
    for row in data.get("servers", []):
        health = row.get("health_summary") or {}
        totals = health.get("totals") or {}
        errors = health.get("http_errors_total") or {}
        plugin_count = len(health.get("plugin_updates_aggregate", []) or [])
        status = row.get("status", "")
        color = status_color(status)
        out.append(
            "<tr>"
            f"<td>{html.escape(row.get('server_ip',''))}</td>"
            f"<td>{html.escape(row.get('server_label') or row.get('hostname',''))}</td>"
            f"<td>{html.escape(row.get('php_version',''))}</td>"
            f"<td>{html.escape(row.get('mariadb_version',''))}</td>"
            f"<td>{health.get('applications', 0)}</td>"
            f"<td>{row.get('total_traffic_top5', 0):,}</td>"
            f"<td>{row.get('total_errors_top5', 0):,}</td>"
            f"<td>{row.get('overall_error_rate_percent', 0.0)}%</td>"
            f"<td>{row.get('peak_app_error_rate_percent', 0.0)}%</td>"
            f"<td>{(errors.get('500', 0) + errors.get('503', 0)):,}</td>"
            f"<td>{totals.get('post_revisions', 0):,}</td>"
            f"<td>{plugin_count}</td>"
            f"<td><span class='badge' style='background:{color}'>{html.escape(status)}</span></td>"
            "</tr>"
        )
    out.append("</table>")

    # Critical findings (only worrying entries)
    findings = data.get("fleet_worrying_findings", []) or []
    if findings:
        out.append("<h2>Top Worrying Findings (Fleet)</h2>")
        out.append("<table><tr><th>Severity</th><th>Server</th><th>Application</th>"
                   "<th>Category</th><th>Metric</th><th>Value</th><th>Message</th></tr>")
        for f in findings[:60]:
            out.append(
                "<tr>"
                f"<td>{render_severity_badge(f.get('severity','low'))}</td>"
                f"<td>{html.escape(f.get('server_ip',''))}</td>"
                f"<td>{html.escape(f.get('app',''))}</td>"
                f"<td>{html.escape(f.get('category',''))}</td>"
                f"<td>{html.escape(f.get('metric',''))}</td>"
                f"<td>{html.escape(str(f.get('value','')))}</td>"
                f"<td>{html.escape(f.get('message',''))}</td>"
                "</tr>"
            )
        out.append("</table>")

    # Fleet plugin updates
    plugin_fleet = data.get("fleet_plugin_updates", []) or []
    if plugin_fleet:
        out.append("<h2>Aggregate Plugin Updates Required (across the fleet)</h2>")
        out.append("<table><tr><th>Plugin</th><th>From</th><th>To</th><th>Apps</th><th>Servers</th><th>Apps affected</th></tr>")
        for upd in plugin_fleet:
            out.append(
                "<tr>"
                f"<td>{html.escape(upd['name'])}</td>"
                f"<td>{html.escape(', '.join(upd['from_versions']))}</td>"
                f"<td>{html.escape(', '.join(upd['to_versions']))}</td>"
                f"<td>{upd['apps_count']}</td>"
                f"<td>{upd['servers_count']}</td>"
                f"<td>{html.escape(', '.join(upd['apps']))}</td>"
                "</tr>"
            )
        out.append("</table>")

    core_fleet = data.get("fleet_core_updates", []) or []
    if core_fleet:
        out.append("<h2>WordPress Core Updates Pending</h2>")
        out.append("<table><tr><th>Current Version</th><th>Available Update(s)</th><th>Apps</th><th>Servers</th><th>Apps affected</th></tr>")
        for upd in core_fleet:
            out.append(
                "<tr>"
                f"<td>{html.escape(upd['current_version'])}</td>"
                f"<td>{html.escape(', '.join(upd['update_versions']))}</td>"
                f"<td>{upd['apps_count']}</td>"
                f"<td>{upd['servers_count']}</td>"
                f"<td>{html.escape(', '.join(upd['apps']))}</td>"
                "</tr>"
            )
        out.append("</table>")

    # Per-server detailed breakout
    for idx, row in enumerate(data.get("servers", []), start=1):
        health = row.get("health_summary") or {}
        totals = health.get("totals") or {}
        errors = health.get("http_errors_total") or {}
        out.append(
            f"<h2>Server {idx}: {html.escape(row.get('server_ip',''))} - "
            f"{html.escape(row.get('server_label') or row.get('hostname',''))}</h2>"
        )
        out.append(
            f"<p><b>Runtime:</b> PHP {html.escape(row.get('php_version',''))} | "
            f"MariaDB {html.escape(row.get('mariadb_version',''))} | "
            f"Applications: {health.get('applications', 0)} | "
            f"Status: <span class='badge' style='background:{status_color(row.get('status',''))}'>"
            f"{html.escape(row.get('status',''))}</span></p>"
        )
        out.append(f"<p class='muted'><b>Insight:</b> {html.escape(row.get('high_level_insight',''))}</p>")

        # Aggregated cleanup totals
        out.append("<h3>Aggregated Database Cleanup Totals</h3>")
        out.append("<table class='kv'>")
        cleanup_rows = [
            ("Post revisions", totals.get("post_revisions", 0)),
            ("Auto drafts", totals.get("auto_drafts", 0)),
            ("Comments unapproved", totals.get("comments_unapproved", 0)),
            ("Comments spam", totals.get("comments_spam", 0)),
            ("Comments deleted", totals.get("comments_deleted", 0)),
            ("Orphaned post meta", totals.get("orphaned_meta_post", 0)),
            ("Orphaned comment meta", totals.get("orphaned_meta_comment", 0)),
            ("Orphaned user meta", totals.get("orphaned_meta_user", 0)),
            ("Orphaned term meta", totals.get("orphaned_meta_term", 0)),
            ("Orphaned term relationships", totals.get("orphaned_term_relationships", 0)),
            ("Unused terms", totals.get("unused_terms", 0)),
            ("Transient options", totals.get("transient_options", 0)),
            ("Site transient options", totals.get("site_transient_options", 0)),
            ("Oembed cache rows", totals.get("oembed_post_meta", 0)),
            ("Total cron jobs", totals.get("cron_jobs_total", 0)),
            ("Total transients", totals.get("transients_total", 0)),
            ("Slow core queries", totals.get("slow_core_query_count", 0)),
            ("Slow Woo queries", totals.get("slow_woo_query_count", 0)),
        ]
        for label, value in cleanup_rows:
            out.append(f"<tr><td>{html.escape(label)}</td><td>{value:,}</td></tr>")
        out.append("</table>")

        # HTTP errors per server
        out.append("<h3>HTTP Error Totals (last 7 days, summed across apps)</h3>")
        out.append("<table class='kv'>")
        out.append(f"<tr><td>404 total</td><td>{errors.get('404', 0):,}</td></tr>")
        out.append(f"<tr><td>500 total</td><td>{errors.get('500', 0):,}</td></tr>")
        out.append(f"<tr><td>503 total</td><td>{errors.get('503', 0):,}</td></tr>")
        out.append("</table>")

        # Plugins requiring updates on this server
        if health.get("plugin_updates_aggregate"):
            out.append("<h3>Plugins Requiring Updates on this Server</h3>")
            out.append("<table><tr><th>Plugin</th><th>From</th><th>To</th><th>Apps Affected</th></tr>")
            for upd in health["plugin_updates_aggregate"]:
                out.append(
                    "<tr>"
                    f"<td>{html.escape(upd['name'])}</td>"
                    f"<td>{html.escape(', '.join(upd['from_versions']))}</td>"
                    f"<td>{html.escape(', '.join(upd['to_versions']))}</td>"
                    f"<td>{upd['apps_count']}: {html.escape(', '.join(upd['apps_affected']))}</td>"
                    "</tr>"
                )
            out.append("</table>")

        if health.get("core_updates_aggregate"):
            out.append("<h3>WordPress Core Updates on this Server</h3>")
            out.append("<table><tr><th>Current</th><th>Available</th><th>Apps</th></tr>")
            for upd in health["core_updates_aggregate"]:
                out.append(
                    "<tr>"
                    f"<td>{html.escape(upd['current_version'])}</td>"
                    f"<td>{html.escape(', '.join(upd['update_versions']))}</td>"
                    f"<td>{upd['apps_count']}: {html.escape(', '.join(upd['apps_affected']))}</td>"
                    "</tr>"
                )
            out.append("</table>")

        # Largest databases / highest revisions
        if health.get("largest_databases"):
            out.append("<h3>Largest Databases on this Server</h3>")
            out.append("<table><tr><th>Application</th><th>DB Size (MB)</th></tr>")
            for db in health["largest_databases"]:
                out.append(f"<tr><td>{html.escape(db['app'])}</td><td>{db['size_mb']:.2f}</td></tr>")
            out.append("</table>")

        if health.get("highest_revisions"):
            out.append("<h3>Applications with Highest Post Revision Counts</h3>")
            out.append("<table><tr><th>Application</th><th>Revisions</th></tr>")
            for r in health["highest_revisions"]:
                out.append(f"<tr><td>{html.escape(r['app'])}</td><td>{r['revisions']:,}</td></tr>")
            out.append("</table>")

        # Slow logs / pressure
        if health.get("slow_plugins_aggregate"):
            out.append("<h3>Top Slow Plugins (aggregated traces)</h3>")
            out.append("<table><tr><th>Plugin</th><th>Trace Hits</th></tr>")
            for r in health["slow_plugins_aggregate"]:
                out.append(f"<tr><td>{html.escape(r['plugin'])}</td><td>{r['hits']:,}</td></tr>")
            out.append("</table>")

        if health.get("slow_themes_aggregate"):
            out.append("<h3>Top Slow Themes (aggregated traces)</h3>")
            out.append("<table><tr><th>Theme</th><th>Trace Hits</th></tr>")
            for r in health["slow_themes_aggregate"]:
                out.append(f"<tr><td>{html.escape(r['theme'])}</td><td>{r['hits']:,}</td></tr>")
            out.append("</table>")

        if health.get("slow_scripts_aggregate"):
            out.append("<h3>Top Slow Scripts</h3>")
            out.append("<table><tr><th>Script</th><th>Slow Hits</th></tr>")
            for r in health["slow_scripts_aggregate"]:
                out.append(f"<tr><td>{html.escape(r['script'])}</td><td>{r['hits']:,}</td></tr>")
            out.append("</table>")

        # Worrying findings table for this server
        sf = health.get("worrying_findings", []) or []
        if sf:
            out.append("<h3>Worrying Findings (per-application)</h3>")
            out.append("<table><tr><th>Severity</th><th>Application</th><th>Category</th>"
                       "<th>Metric</th><th>Value</th><th>Message</th></tr>")
            for f in sf:
                out.append(
                    "<tr>"
                    f"<td>{render_severity_badge(f.get('severity','low'))}</td>"
                    f"<td>{html.escape(f.get('app',''))}</td>"
                    f"<td>{html.escape(f.get('category',''))}</td>"
                    f"<td>{html.escape(f.get('metric',''))}</td>"
                    f"<td>{html.escape(str(f.get('value','')))}</td>"
                    f"<td>{html.escape(f.get('message',''))}</td>"
                    "</tr>"
                )
            out.append("</table>")

        # Per-app traffic quick view (top5)
        out.append("<h3>Application Quick View (Top 5 by traffic)</h3>")
        out.append(
            "<table><tr><th>Application</th><th>Total Requests</th><th>Errors</th><th>Err%</th>"
            "<th>OCP</th><th>Redis</th><th>Top Endpoint</th><th>Top ASN</th></tr>"
        )
        for app in row.get("top_apps", []) or []:
            redis = app.get("redis_info", {}) or {}
            top_endpoint = (app.get("top_endpoints", []) or [["N/A", 0]])[0]
            top_asn = (app.get("top_asn", []) or [["UNKNOWN", 0]])[0]
            out.append(
                "<tr>"
                f"<td>{html.escape(str(app.get('app','')))}</td>"
                f"<td>{safe_int(app.get('total_requests')):,}</td>"
                f"<td>{safe_int(app.get('error_count')):,}</td>"
                f"<td>{app.get('error_rate_percent', 0.0)}%</td>"
                f"<td>{redis.get('ocp_in_use', False)}</td>"
                f"<td>{redis.get('redis_connected', False)}</td>"
                f"<td>{html.escape(str(top_endpoint[0]))} ({top_endpoint[1]})</td>"
                f"<td>{html.escape(str(top_asn[0]))} ({top_asn[1]})</td>"
                "</tr>"
            )
        out.append("</table>")

    out.append("<h2>Consolidated Fleet Endpoints</h2>")
    out.append("<table><tr><th>Endpoint</th><th>Aggregate Hits</th></tr>")
    for endpoint, hits in data.get("top_endpoints_fleet", []):
        out.append(f"<tr><td>{html.escape(str(endpoint))}</td><td>{hits:,}</td></tr>")
    out.append("</table>")
    out.append("<h2>Consolidated Fleet ASN</h2>")
    out.append("<table><tr><th>ASN</th><th>Aggregate Hits</th></tr>")
    for asn, hits in data.get("top_asn_fleet", []):
        out.append(f"<tr><td>{html.escape(str(asn))}</td><td>{hits:,}</td></tr>")
    out.append("</table>")

    out.append("</body></html>")
    path.write_text("\n".join(out), encoding="utf-8")


# ---------------------------------------------------------------------------
# Flask app
# ---------------------------------------------------------------------------


app = Flask(__name__)


def load_state() -> dict:
    base = app_base_dir()
    state_file = base / "state.json"
    if state_file.exists():
        try:
            return json.loads(state_file.read_text(encoding="utf-8"))
        except Exception:
            pass
    return {"servers": {}}


def save_state(state: dict) -> None:
    base = app_base_dir()
    (base / "state.json").write_text(json.dumps(state, indent=2), encoding="utf-8")


def store_health_reports(upload_dir: Path, health_reports: list) -> list:
    """Persist health report payloads to disk and return cleaned entries."""
    cleaned: List[dict] = []
    if not isinstance(health_reports, list):
        return cleaned
    health_dir = upload_dir / "health_reports"
    health_dir.mkdir(parents=True, exist_ok=True)
    for entry in health_reports:
        if not isinstance(entry, dict):
            continue
        report = entry.get("report")
        if not isinstance(report, dict):
            continue
        filename = entry.get("filename") or f"wp_health_report_{len(cleaned)+1}.json"
        # Sanitize filename
        filename = re.sub(r"[^A-Za-z0-9_.\-]+", "_", str(filename))
        if not filename.lower().endswith(".json"):
            filename = filename + ".json"
        try:
            (health_dir / filename).write_text(json.dumps(report, indent=2), encoding="utf-8")
        except Exception:
            pass
        cleaned.append({
            "filename": filename,
            "site_label": str(entry.get("site_label") or ""),
            "timestamp_in_name": str(entry.get("timestamp_in_name") or ""),
            "report": report,
        })
    return cleaned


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
    reference_csv = payload.get("reference_csv", "")
    health_reports = payload.get("health_reports") or []
    if not server_ip:
        return jsonify({"ok": False, "error": "server_ip is required"}), 400
    if not isinstance(traffic, dict):
        return jsonify({"ok": False, "error": "traffic_json object is required"}), 400
    if reference_csv is not None and not isinstance(reference_csv, str):
        return jsonify({"ok": False, "error": "reference_csv must be a string"}), 400
    if not isinstance(health_reports, list):
        return jsonify({"ok": False, "error": "health_reports must be a list"}), 400

    base = app_base_dir()
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    safe_ip = re.sub(r"[^A-Za-z0-9._-]+", "_", server_ip)
    upload_dir = base / "uploads" / safe_ip / stamp
    upload_dir.mkdir(parents=True, exist_ok=True)
    (upload_dir / "traffic.json").write_text(json.dumps(traffic, indent=2), encoding="utf-8")
    if isinstance(reference_csv, str):
        (upload_dir / "reference.csv").write_text(reference_csv, encoding="utf-8")
    stored_health = store_health_reports(upload_dir, health_reports)

    state = load_state()
    state.setdefault("servers", {})
    state["servers"][server_ip] = {
        "received_at": now_utc_iso(),
        "uploaded_at": str(payload.get("uploaded_at", "")),
        "latest_upload_dir": str(upload_dir),
        "traffic_json": traffic,
        "reference_csv_path": str(upload_dir / "reference.csv"),
        "health_reports": stored_health,
    }
    save_state(state)

    return jsonify({
        "ok": True,
        "server_ip": server_ip,
        "stored_at": str(upload_dir),
        "health_reports_received": len(stored_health),
    })


def _classify_uploaded_file(filename: str, content_text: str) -> str:
    """Return one of: traffic_json | reference_csv | health_report |
    observation_notes_csv | consolidated_html | raw."""
    name = (filename or "").lower()
    if name.endswith(".json"):
        if "wp_health_report" in name:
            return "health_report"
        # Detect traffic JSON either by filename or by content shape.
        if "top5_backend_traffic" in name or "traffic" in name:
            return "traffic_json"
        try:
            obj = json.loads(content_text)
            if isinstance(obj, dict) and ("server_runtime" in obj or "top5" in obj):
                return "traffic_json"
            if isinstance(obj, dict) and "site_url" in obj and "backend" in obj:
                return "health_report"
        except Exception:
            pass
        return "raw"
    if name.endswith(".csv"):
        if "observation" in name or "notes" in name:
            return "observation_notes_csv"
        return "reference_csv"
    if name.endswith(".html") or name.endswith(".htm"):
        return "consolidated_html"
    return "raw"


def _parse_health_report_text(filename: str, text: str) -> Optional[dict]:
    try:
        report = json.loads(text)
    except Exception:
        return None
    if not isinstance(report, dict):
        return None
    site_label = (
        report.get("site_url")
        or report.get("site")
        or report.get("url")
        or ""
    )
    timestamp_in_name = ""
    m = re.search(r"wp_health_report_(\d{8}_\d{6})", filename or "")
    if m:
        timestamp_in_name = m.group(1)
    return {
        "filename": filename or f"wp_health_report_{timestamp_in_name or 'unknown'}.json",
        "site_label": str(site_label),
        "timestamp_in_name": timestamp_in_name,
        "report": report,
    }


@app.route("/upload", methods=["POST"])
def upload():
    """Multipart upload of a single artifact file.

    This endpoint mirrors the old workflow ergonomics so each Cloudways
    server can simply curl every artifact one by one without needing the
    `send_cloudways_artifacts.py` helper.

    Form fields:
        file        - REQUIRED, the artifact (JSON / CSV / HTML)
        server_ip   - REQUIRED, server identifier used to bucket data
        run_id      - optional, free-form identifier kept with the upload
        hostname    - optional, recorded in state metadata
        health_source - optional, recorded in state metadata

    The endpoint figures out what kind of file it is by filename / content
    and updates the per-server state accordingly. Multiple calls for the
    same server are additive: traffic.json and reference.csv are replaced,
    every wp_health_report_*.json is appended (deduplicated by filename).
    """
    auth = require_token()
    if auth is not None:
        return auth

    server_ip = (request.form.get("server_ip") or "").strip()
    if not server_ip:
        return jsonify({"ok": False, "error": "server_ip form field is required"}), 400

    upload_file = request.files.get("file")
    if upload_file is None or not upload_file.filename:
        return jsonify({"ok": False, "error": "file is required (multipart 'file' field)"}), 400

    run_id = (request.form.get("run_id") or "").strip()
    hostname = (request.form.get("hostname") or "").strip()
    health_source = (request.form.get("health_source") or "").strip()

    raw_bytes = upload_file.read()
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        text = raw_bytes.decode("utf-8", errors="replace")

    base = app_base_dir()
    safe_ip = re.sub(r"[^A-Za-z0-9._-]+", "_", server_ip)
    safe_filename = re.sub(r"[^A-Za-z0-9._-]+", "_", upload_file.filename)
    upload_dir = base / "uploads" / safe_ip / "current"
    upload_dir.mkdir(parents=True, exist_ok=True)
    (upload_dir / safe_filename).write_bytes(raw_bytes)

    classification = _classify_uploaded_file(safe_filename, text)

    state = load_state()
    state.setdefault("servers", {})
    server_entry = state["servers"].setdefault(server_ip, {
        "received_at": "",
        "latest_upload_dir": str(upload_dir),
        "traffic_json": {},
        "health_reports": [],
        "artifacts": {},
        "metadata": {},
    })
    server_entry.setdefault("artifacts", {})
    server_entry.setdefault("metadata", {})
    server_entry["received_at"] = now_utc_iso()
    server_entry["latest_upload_dir"] = str(upload_dir)
    if run_id:
        server_entry["metadata"]["run_id"] = run_id
    if hostname:
        server_entry["metadata"]["hostname"] = hostname
    if health_source:
        server_entry["metadata"]["health_source"] = health_source

    summary = {"classification": classification, "stored_as": str(upload_dir / safe_filename)}

    if classification == "traffic_json":
        try:
            server_entry["traffic_json"] = json.loads(text)
        except Exception as exc:
            return jsonify({"ok": False, "error": f"invalid traffic JSON: {exc}"}), 400

    elif classification == "health_report":
        entry = _parse_health_report_text(safe_filename, text)
        if entry is None:
            return jsonify({"ok": False, "error": "invalid wp_health_report JSON"}), 400
        existing = server_entry.get("health_reports") or []
        existing = [e for e in existing if e.get("filename") != entry["filename"]]
        existing.append(entry)
        server_entry["health_reports"] = existing
        summary["site_label"] = entry["site_label"]

    elif classification == "reference_csv":
        server_entry["reference_csv"] = text
        server_entry["reference_csv_path"] = str(upload_dir / safe_filename)

    elif classification == "observation_notes_csv":
        server_entry["artifacts"]["observation_notes_csv"] = str(upload_dir / safe_filename)

    elif classification == "consolidated_html":
        server_entry["artifacts"]["consolidated_html"] = str(upload_dir / safe_filename)

    else:
        server_entry["artifacts"][safe_filename] = str(upload_dir / safe_filename)

    save_state(state)

    return jsonify({
        "ok": True,
        "server_ip": server_ip,
        "run_id": run_id,
        "hostname": hostname,
        "health_source": health_source,
        "classification": classification,
        "summary": summary,
        "health_reports_for_server": len(server_entry.get("health_reports") or []),
        "has_traffic_json": bool(server_entry.get("traffic_json")),
    })


@app.route("/compile", methods=["POST"])
def compile_alias():
    """Backward-compatible alias for /aggregate to mirror the old API."""
    return aggregate()


@app.route("/aggregate", methods=["POST", "GET"])
def aggregate():
    auth = require_token()
    if auth is not None:
        return auth

    base = app_base_dir()
    state = load_state()
    servers_state = state.get("servers") or {}
    if not servers_state:
        return jsonify({"ok": False, "error": "no ingested payloads found"}), 404

    aggregated = aggregate_payloads(servers_state)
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

    return jsonify({
        "ok": True,
        "server_count": aggregated.get("server_count", 0),
        "applications_with_health_reports":
            aggregated.get("fleet_totals", {}).get("applications_with_health_reports", 0),
        "aggregate_json": str(json_path),
        "aggregate_csv": str(csv_path),
        "aggregate_html": str(html_path),
        "latest_json": str(latest_json),
        "latest_csv": str(latest_csv),
        "latest_html": str(latest_html),
    })


@app.route("/aggregate/latest", methods=["GET"])
def aggregate_latest():
    auth = require_token()
    if auth is not None:
        return auth
    base = app_base_dir()
    latest_json = base / "reports" / "fleet_aggregate_latest.json"
    if not latest_json.exists():
        return jsonify({"ok": False, "error": "no aggregate report yet"}), 404
    return send_file(str(latest_json), mimetype="application/json")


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

    app.run(host=args.listen_host, port=args.listen_port)
