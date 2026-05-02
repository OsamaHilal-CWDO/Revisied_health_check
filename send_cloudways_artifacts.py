#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import urllib.request
from pathlib import Path


def parse_server_targets(values: list[str]) -> list[str]:
    targets: list[str] = []
    for raw in values:
        for part in raw.replace("\n", ",").split(","):
            ip = part.strip()
            if ip:
                targets.append(ip)
    return targets


def post_artifacts(
    api_url: str,
    api_token: str,
    server_ip: str,
    traffic_json_path: str,
    reference_csv_path: str,
    timeout: int = 30,
) -> dict:
    traffic = json.loads(Path(traffic_json_path).read_text(encoding="utf-8"))
    csv_text = Path(reference_csv_path).read_text(encoding="utf-8")

    payload = {
        "server_ip": server_ip,
        "traffic_json": traffic,
        "reference_csv": csv_text,
        "uploaded_at": traffic.get("generated_at", ""),
    }
    body = json.dumps(payload).encode("utf-8")

    req = urllib.request.Request(
        api_url,
        data=body,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {api_token}",
        },
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        response_body = resp.read().decode("utf-8", errors="replace")
        status = getattr(resp, "status", 200)
    return {"status": status, "body": response_body}


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Send Cloudways traffic JSON + reference CSV to remote REST API."
    )
    parser.add_argument("--api-url", required=True, help="Remote ingest endpoint")
    parser.add_argument("--api-token", required=True, help="Bearer token")
    parser.add_argument("--server-ip", action="append", required=True, help="Server IP (repeatable)")
    parser.add_argument("--json-path", default="/tmp/top5_backend_traffic_summary.json")
    parser.add_argument("--csv-path", default="/tmp/cloudways_reference_tables.csv")
    parser.add_argument("--timeout", type=int, default=30)
    args = parser.parse_args()

    targets = parse_server_targets(args.server_ip)
    if not targets:
        raise SystemExit("No server targets supplied.")

    for server_ip in targets:
        result = post_artifacts(
            api_url=args.api_url,
            api_token=args.api_token,
            server_ip=server_ip,
            traffic_json_path=args.json_path,
            reference_csv_path=args.csv_path,
            timeout=args.timeout,
        )
        print(f"{server_ip}: status={result['status']}")
        print(result["body"])

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
