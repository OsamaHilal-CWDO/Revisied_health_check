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
  Builds Google Doc-ready HTML and CSV outputs from traffic + health JSON/log artifacts.
- `send_cloudways_artifacts.py`  
  Sends analyzer `.json` and `.csv` artifacts to a remote REST API endpoint.
- `remote_cloudways_aggregator.py`  
  Flask service that receives artifacts from many servers and generates an aggregate HTML/JSON report.

## Quick usage

### 1) Run analyzer on each source server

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

### 2) Send only JSON + CSV to remote server

```bash
python3 send_cloudways_artifacts.py \
  --api-url "https://report-collector.example.com/ingest" \
  --api-token "replace-with-secret-token" \
  --server-ip "78.141.217.106" \
  --traffic-json /tmp/top5_backend_traffic_summary.json \
  --reference-csv /tmp/cloudways_reference_tables.csv
```

### 3) Start remote aggregator server (Flask)

```bash
CLOUDWAYS_AGGREGATOR_HOST=0.0.0.0 \
CLOUDWAYS_AGGREGATOR_PORT=8080 \
CLOUDWAYS_AGGREGATOR_DATA_DIR=/tmp/cloudways_aggregate_store \
CLOUDWAYS_AGGREGATOR_TOKEN=replace-with-secret-token \
python3 remote_cloudways_aggregator.py
```

Then fetch fleet outputs:

- `POST /aggregate` → create/refresh aggregate outputs
- output files:
  - `/tmp/cloudways_aggregate_store/reports/fleet_aggregate_latest.html`
  - `/tmp/cloudways_aggregate_store/reports/fleet_aggregate_latest.json`
  - `/tmp/cloudways_aggregate_store/reports/fleet_aggregate_latest.csv`

## Notes

- Sender script transmits **only JSON and CSV** through REST API, as requested.
- Aggregate report includes server runtime (PHP/MariaDB), Redis/OCP findings, per-server top apps, and hourly traffic rollups.
- ASN quality is exposed via unknown ASN sample IPs, helping you detect ASN resolution gaps.
