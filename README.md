# HealthChecks

Utilities for Cloudways traffic analysis and WordPress health reporting.

## Included scripts

- `analyze_cloudways_backend_traffic.py`
  Geo-enabled backend access log analyzer for Cloudways applications. Includes:
  - PHP/MariaDB runtime snapshot (`php -v`, `mysql -V`)
  - per-app Redis/OCP check (`sudo --user="$(stat -c '%U' .)" /usr/local/bin/wp redis info`)
  - hourly request buckets with UTC timestamps
  - JSON/TXT/CSV outputs for local and remote aggregation
- `analyze_cloudways_backend_traffic_nogeo.py`
  Same analyzer without GeoIP/ASN enrichment (faster).
- `build_cloudways_google_doc_report.py`
  Builds Google Doc-ready HTML and CSV outputs from traffic + health JSON/log
  artifacts.
- `send_cloudways_artifacts.py`
  **Optional** Python wrapper that does the same thing as the curl recipe
  below in a single call: globs `/tmp/wp_health_report_*.json`, reads the
  traffic JSON / reference CSV, and POSTs everything as one JSON body to
  `/ingest`. You do not need it if you prefer plain curl + `/upload`.
- `remote_cloudways_aggregator.py`
  Flask service that receives artifacts from many servers and generates a
  fleet-wide audit report (HTML + JSON + CSV) summarising traffic, errors,
  database cleanup, plugin updates and other "worrying" findings.

## Quick usage

### 1) Run analyzer + WP health checks on each source server

The WP health checker (`wp_health_check`) drops one
`/tmp/wp_health_report_<YYYYMMDD>_<HHMMSS>.json` per application. Keep these
files alongside the traffic analyzer output so the sender can pick them up.

```bash
python3 analyze_cloudways_backend_traffic.py \
  --applications-root /home/master/applications \
  --strict-root \
  --all-days \
  --disable-whois-asn \
  --country-dat /usr/share/GeoIP/GeoIP.dat \
  --countryv6-dat /usr/share/GeoIP/GeoIPv6.dat \
  --server-ip 78.141.217.106 \
  --server-label server-78-141-217-106 \
  --output-json /tmp/top5_backend_traffic_summary.json \
  --output-txt /tmp/top5_backend_traffic_summary.txt \
  --output-reference-csv /tmp/cloudways_reference_tables.csv \
  --progress
```

### 2) Send traffic JSON, reference CSV **and** WP health reports to remote server

You have two equivalent options.

#### Option A: plain curl + `/upload` (recommended, matches the old workflow)

`/upload` is multipart and accepts one file at a time. It auto-classifies the
file by name / content (traffic JSON, reference CSV, observation notes CSV,
consolidated HTML, or `wp_health_report_*.json`) and updates the per-server
state. Multiple `wp_health_report_*.json` uploads are appended.

```bash
API="https://report-collector.example.com"
TOKEN="replace-with-secret-token"
RUN_ID="run-$(date +%s)"
SERVER_IP="78.141.217.106"
HOSTNAME="$(hostname)"
HEALTH_SOURCE="json"   # or "log"

upload_one() {
  local f="$1"
  [[ -s "$f" ]] || { echo "MISSING_OR_EMPTY: $f"; return 1; }
  curl -sS --retry 3 --retry-delay 2 --retry-all-errors \
    -w '\nHTTP_CODE:%{http_code}\n' \
    -X POST "$API/upload" \
    -H "Authorization: Bearer $TOKEN" \
    -F "run_id=$RUN_ID" \
    -F "server_ip=$SERVER_IP" \
    -F "hostname=$HOSTNAME" \
    -F "health_source=$HEALTH_SOURCE" \
    -F "file=@$f"
}

# Analyzer artifacts
upload_one /tmp/top5_backend_traffic_summary.json
upload_one /tmp/cloudways_reference_tables.csv

# Optional: pre-built consolidated HTML / observation notes CSV
[[ -s /tmp/cloudways_consolidated_report.html ]] && upload_one /tmp/cloudways_consolidated_report.html
[[ -s /tmp/cloudways_observation_notes_template.csv ]] && upload_one /tmp/cloudways_observation_notes_template.csv

# All WP health reports (one per application)
for f in /tmp/wp_health_report_*.json; do upload_one "$f"; done

# Trigger fleet aggregation
curl -sS -X POST "$API/compile" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d "{\"run_id\":\"$RUN_ID\"}"
```

`/compile` is just an alias for `POST /aggregate`, kept for compatibility with
the previous workflow.

#### Option B: the Python wrapper (single call)

If you'd rather have one Python invocation per server (no shell loop, no
per-file curl), `send_cloudways_artifacts.py` is a thin wrapper that bundles
everything into one POST to `/ingest`:

```bash
python3 send_cloudways_artifacts.py \
  --api-url "https://report-collector.example.com/ingest" \
  --api-token "replace-with-secret-token" \
  --server-ip "78.141.217.106" \
  --traffic-json /tmp/top5_backend_traffic_summary.json \
  --reference-csv /tmp/cloudways_reference_tables.csv \
  --health-reports-glob "/tmp/wp_health_report_*.json"
```

`--health-reports-glob` is repeatable. By default the sender already looks at
`/tmp/wp_health_report_*.json` and `./wp_health_report_*.json`. You can also
add explicit files with `--health-report /path/to/file.json` or skip them
entirely with `--skip-health-reports`.

Both options end up in the same per-server state and produce the same
aggregate report.

### 3) Start remote aggregator server (Flask)

```bash
CLOUDWAYS_AGGREGATOR_HOST=0.0.0.0 \
CLOUDWAYS_AGGREGATOR_PORT=8080 \
CLOUDWAYS_AGGREGATOR_DATA_DIR=/tmp/cloudways_aggregate_store \
CLOUDWAYS_AGGREGATOR_TOKEN=replace-with-secret-token \
python3 remote_cloudways_aggregator.py
```

Endpoints:

- `GET  /health` - liveness probe.
- `POST /upload` - **multipart, one file per call.** Form fields:
  `file` (the artifact), `server_ip`, optional `run_id`, `hostname`,
  `health_source`. Auto-classifies the file by name / content. Use this
  from any plain `curl` script (see the recipe above). Multiple
  `wp_health_report_*.json` uploads are appended.
- `POST /ingest` - accepts a single JSON body with `traffic_json`,
  `reference_csv` and `health_reports[]`. Used by
  `send_cloudways_artifacts.py`. Equivalent to one or more `/upload`
  calls.
- `POST /aggregate` (alias `POST /compile`) - rebuilds the fleet aggregate
  report and writes:
  - `<data_dir>/reports/fleet_aggregate_<stamp>.{json,csv,html}`
  - `<data_dir>/reports/fleet_aggregate_latest.{json,csv,html}`
- `GET  /aggregate/latest` - returns the latest aggregate JSON.

### What the aggregate report highlights

The aggregator reads the JSON health reports from every application on every
server and rolls them up so the executive summary only mentions things that
are high or worrying. Per-server sections include:

- PHP and MariaDB runtime versions (one row per server, since they apply to
  every app on that server).
- Total traffic, error rate and HTTP 4xx/5xx/503 totals.
- Aggregated database cleanup totals across all applications on the server
  (post revisions, auto drafts, unapproved/spam comments, orphaned post /
  comment / user / term meta, unused taxonomy terms, transients, oembed
  cache rows...).
- Plugin updates rolled up across all applications on the server, with the
  list of applications that need each update and the version delta.
- WordPress core update availability (with the affected applications).
- Slow-log roll-ups: top slow plugins, themes, functions and scripts.
- Largest databases on the server and applications with the highest revision
  counts.
- Per-application "worrying findings" table sorted by severity.

The fleet-level executive summary lists:

- Fleet HTTP 404 / 500 / 503 totals.
- Total post revisions queued for cleanup across the fleet.
- Aggregate plugin updates required (one row per plugin, listing the
  servers and applications affected).
- WordPress core updates pending.
- Top worrying findings across the fleet, sorted by severity.

## Notes

- Sender script transmits **only JSON and CSV** through REST API, as
  requested.
- All `wp_health_report_*.json` files are sent in the same request as the
  traffic JSON / reference CSV; one POST per server per run.
- Aggregate report includes server runtime (PHP/MariaDB), Redis/OCP findings,
  per-server top apps, hourly traffic rollups and the new health audit
  rollups.
- ASN quality is exposed via unknown ASN sample IPs, helping you detect ASN
  resolution gaps.
