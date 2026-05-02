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
  Sends analyzer `.json` and `.csv` artifacts **plus all per-application
  WordPress health reports (`/tmp/wp_health_report_*.json`)** to a remote REST
  API endpoint. Only JSON and CSV bodies are transmitted.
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

The sender reports how many health reports were collected before posting:

```
Collected 5 wp_health_report_*.json files
  - wp_health_report_20260502_102753.json (https://www.ictteamwork.nl)
  - wp_health_report_20260502_102929.json (...)
  ...
```

### 3) Start remote aggregator server (Flask)

```bash
CLOUDWAYS_AGGREGATOR_HOST=0.0.0.0 \
CLOUDWAYS_AGGREGATOR_PORT=8080 \
CLOUDWAYS_AGGREGATOR_DATA_DIR=/tmp/cloudways_aggregate_store \
CLOUDWAYS_AGGREGATOR_TOKEN=replace-with-secret-token \
python3 remote_cloudways_aggregator.py
```

Endpoints:

- `GET  /health` - liveness probe
- `POST /ingest` - accepts traffic JSON, reference CSV, and the list of WP
  health reports per server. Persists each upload to
  `<data_dir>/uploads/<server_ip>/<timestamp>/`.
- `POST /aggregate` - rebuilds the fleet aggregate report and writes:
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
