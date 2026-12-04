# 🔒 Encrypted-Traffic Metadata Anomaly Lab

> **Explainable Anomaly Detection & Telemetry Platform for Live Zeek Network Metadata and Synthetic Encrypted-Traffic Lab Datasets**

---

## 📌 Overview

When network traffic is encrypted, Deep Packet Inspection (DPI) cannot read payload contents. However, **connection metadata**—such as timestamps, 5-tuple addresses/ports, protocol/service, duration, packet/byte counters, connection states, and optional TLS ClientHello metadata (SNI, JA3)—reveals patterns worth reviewing.

This project supports two strictly separated data modes in the web dashboard:
1. **Live (Zeek Sensor)**: Real connection metadata ingested from an authorized [Zeek](https://zeek.org/) sensor via `POST /api/ingest/zeek`, evaluated with configurable, explainable rules and rolling-baseline checks. Flagged entries are labeled **`Needs Review`** (never confirmed attacks) with human-readable reasons.
2. **Sample (Synthetic)**: Generated synthetic encrypted-traffic datasets (`core/generator.py`) for offline lab testing and ML exploration (`IsolationForest` / `OneClassSVM`). Sample data is kept completely separate from Live Zeek telemetry.

> **Metadata-Only Privacy Guardrail**: This lab **never** captures, stores, or displays packet payloads, raw packet bytes, or decrypted message contents, and does not perform browser-side packet sniffing. Only monitor networks and devices you own or have explicit authorization to monitor.

---

## ⚠️ Deployment Reality: Vercel / Browser Apps vs. Local Network Sensors

A **browser-hosted or Vercel-hosted web application cannot directly sniff local network traffic**. Browsers execute inside a strict security sandbox with no raw socket or promiscuous-mode NIC access, and Vercel serverless functions cannot capture packets on your LAN or Wi-Fi.

To display real traffic on the dashboard, you need:
1. **An authorized network sensor (Zeek)** running on a host, router, VM, or mirror/TAP port that has visibility into the target network.
2. **A reachable, persistent backend (`server/app.py`)** listening for authenticated HTTPS/HTTP metadata uploads on `POST /api/ingest/zeek` (for example running locally on `http://localhost:5000`, on a LAN host, or on a persistent server/VPS—note that ephemeral serverless platforms do not retain in-memory live buffers across invocations without an external database/stream).
3. **A log forwarder (`scripts/zeek_forwarder.py`)** tailing Zeek's JSON `conn.log` and sending metadata records to the backend using a shared secret.

### Persistent web deployment

This repository includes `render.yaml`, `Procfile`, and a Gunicorn dependency for deployment to a persistent Python host such as Render or Railway. Configure `ZEEK_INGEST_TOKEN` as a deployment secret before enabling ingestion. The service should use `app:app` as its Python entry point and one worker, because live telemetry is kept in process memory.

Use a persistent disk or external database for `CAPTURE_HISTORY_PATH` if the host's filesystem is ephemeral. Render's [`render.yaml`](render.yaml) mounts a 1 GB disk at `/var/data`. Do not use serverless platforms or ordinary ephemeral workers for live telemetry, because in-memory flow and sensor state is lost when an instance restarts or scales.

### Control a laptop sensor from the public dashboard

A hosted dashboard cannot capture traffic from a visitor's laptop by itself. To use the public Render URL to start or stop Zeek on a Windows laptop, run the laptop companion agent while that laptop is online:

1. In Render, configure `ZEEK_INGEST_TOKEN` and `DASHBOARD_CONTROL_TOKEN` under **Environment**. Keep both private. The Blueprint generates values for these variables; you may also set your own strong values.
2. Install WSL, Ubuntu, and Zeek on the laptop, and install this project's Python requirements. The built-in sensor expects Zeek at `/opt/zeek/bin/zeek` inside WSL.
3. On the laptop, run [`Start_Laptop_Sensor_Agent.ps1`](Start_Laptop_Sensor_Agent.ps1). Enter the public HTTPS dashboard URL, then enter the two matching Render secrets when prompted. Keep the PowerShell window open; the agent only accepts the fixed sensor start, timed scan, and stop commands.
4. Open the public dashboard, enter the Render `DASHBOARD_CONTROL_TOKEN`, and unlock controls. Click **Start Built-in Sensor** or **Scan Live Now**. The laptop agent starts Zeek and forwards metadata over HTTPS to Render.

The agent must be running before a hosted control request can be sent. Closing the dashboard stops a continuous sensor after a short grace period; timed scans stop after two minutes. Render cannot start laptop software when the agent is not running. WSL may not see Windows applications' external traffic; use a sensor interface that is authorized and can actually observe the traffic you intend to monitor.

---

## 🚀 Quick Start (Live Zeek Sensor + Dashboard)

### 1. Install Dependencies
```bash
python3 -m venv venv
source venv/bin/activate      # On Windows PowerShell: .\venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### 2. Configure the Shared Ingestion Secret
`POST /api/ingest/zeek`, `POST /api/ingest/heartbeat`, and `POST /api/ingest/clear` **fail closed** (return `503`) unless `ZEEK_INGEST_TOKEN` is configured. Never commit `.env` or print secrets in logs.

Generate a strong random token and export it:
```bash
export ZEEK_INGEST_TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
```
On Windows PowerShell:
```powershell
$env:ZEEK_INGEST_TOKEN = python -c "import secrets; print(secrets.token_urlsafe(32))"
```
The host dashboard can generate a fresh phone control key on demand. Each generation invalidates the previous key. `DASHBOARD_CONTROL_TOKEN` may be set for a manually managed backend, but the host dashboard's **Generate New Key** button replaces it.
See [`.env.example`](.env.example) for all optional sensor timeout and configurable rule threshold variables (`RULE_HIGH_OUTBOUND_BYTES`, `RULE_ASYMMETRIC_RATIO`, `RULE_LONG_DURATION_SEC`, `RULE_BURST_CONN_COUNT`, `RULE_BEACON_MAX_CV`, `RULE_BASELINE_ZSCORE`, etc.).

### 3. Start the Backend & Web Dashboard
```bash
python3 app.py
```
Open **`http://localhost:5000`** on the computer running the backend. For Android or another device on the same trusted Wi-Fi/LAN, open `http://<backend-computer-LAN-IP>:5000` (for example, `http://192.168.1.25:5000`); do not use `localhost` or `127.0.0.1` on the phone because those refer to the phone itself. Allow inbound TCP port 5000 for the backend on your private network if its firewall blocks the connection. To start/stop/scan the host sensor or reset Live data from a phone, press **Generate New Key** on the host dashboard. If the phone is already on the dashboard, press **Show Simple Key QR** on the host, then tap **Scan QR** on the phone and capture that simpler QR. Decoding is local to the phone and the image is not uploaded. After a successful scan, tap **Unlock Controls**. Alternatively, press **Show Link QR** and scan it with the phone's camera app to open the dashboard and pair automatically, or enter the displayed key manually. Generating another key immediately invalidates the previous key and its QR; keys are not saved by the phone browser. Both QR types are created locally by the backend. Do not share them outside your trusted LAN or expose this development server directly to the public internet. The dashboard starts showing metadata without waiting for external font or chart downloads; charts load separately when the network is available. Live dashboard polling defaults to once per second. Zeek connection records are normally finalized when a connection ends or times out, so an active long-lived connection may not appear immediately even when polling is frequent. The dashboard opens in **Live (Zeek)** mode with sensor connection status (`Waiting for Zeek Sensor` / `Sensor Connected` / `Sensor Idle / Stale` / `Sensor Disconnected`) and last-record-received timestamp. You can switch to **Sample (Synthetic)** at any time without mixing synthetic flows into Live data.

Use **Generate Report** to download an HTML report for the currently selected source (Live or Sample). It includes summary counts, sensor status, connection metadata, and the detector's explanations. Open the downloaded file and choose **Print / Save as PDF** to create a PDF. Reports contain metadata only and label detections as **Needs Review**, not confirmed attacks.

The **Recent Activity** panel keeps the last 25 built-in sensor captures in `data/capture_history.sqlite3`, including after a backend restart. It stores connection metadata only and retains at most 5,000 records per capture; if a capture exceeds that limit, the panel indicates how many records were retained. Select **Get Report** beside any activity to download its HTML report. **Reset Live Report** clears only the current Live feed; it does not erase this saved capture history. Captures started outside the dashboard are not added to this history.

In Live mode, **Reset Live Report** asks for confirmation, then clears the in-memory Zeek records, report totals, charts, and captured-connection entries in the monitor. It does not stop Zeek, remove saved Recent Activity captures, or delete reports already downloaded; new incoming records will appear again. The monitor shows observed network connections (endpoints and available hostname/encryption metadata), not operating-system process names or user activity.

On Windows with WSL, use **Start Built-in Sensor** in Live controls to launch Zeek and the metadata forwarder without keeping their terminals open. The backend must be started with `ZEEK_INGEST_TOKEN` set. Configure `ZEEK_WSL_DISTRO`, `ZEEK_INTERFACE`, and `ZEEK_SENSOR_ID` if the defaults (`Ubuntu`, `eth0`, `wsl-zeek`) differ. The built-in sensor writes to `~/zeek-logs/metadata-lab` so it does not conflict with a manually started Zeek log directory. The forwarder combines `conn.log` with matching `ssl.log` (TLS server name/version), `http.log` (host, method, status only; no URI/path or body), and recent `dns.log` answers (approximate hostname-to-IP association). Closing all authorized dashboard tabs stops the built-in sensor automatically; a missed dashboard heartbeat triggers stop within 20 seconds, and a best-effort page-close signal normally stops it within 5 seconds. The short close grace allows the dashboard to reload without stopping the sensor. This auto-stop applies to the sensor started by the dashboard; Zeek processes started manually in a terminal must still be stopped at their source. Zeek needs permission to capture on the selected interface; the app tries non-interactive `sudo` first and then runs Zeek directly if the binary has capture capabilities. To enable the latter once in Ubuntu, run `sudo apt install libcap2-bin` and `sudo setcap cap_net_raw,cap_net_admin+eip /opt/zeek/bin/zeek`; verify with `getcap /opt/zeek/bin/zeek`. This grants network-capture capabilities to Zeek only. The app will not prompt for or store your Ubuntu password.

**Scan Live Now** starts a two-minute Zeek metadata capture and stops it automatically; if the built-in sensor is already running, the scan reuses it and schedules it to stop at the end of the scan. The scan button is disabled while a timed scan is already running. **Refresh Live Feed** only reloads records already received by the backend. Use **Start Built-in Sensor** for continuous collection and **Stop Sensor** to end it manually. Live defaults to globally routable unicast connections; use **Show Local/Private (N)** to inspect all observed connections, including local, private, and network-control traffic. Each row, inspector, and report labels its network scope; local/private records are not necessarily website visits. Sample data stays separate. A refresh cannot make traffic visible to a sensor that cannot observe it; for example, WSL may see browser connections to the local dashboard without seeing external Windows browser traffic. A hostname is shown only when Zeek receives DNS, TLS SNI, or HTTP Host metadata; application contents and encrypted page activity are not collected.

On Windows, double-click [`Start_Anomaly_Lab.vbs`](Start_Anomaly_Lab.vbs) to start the backend hidden and open the dashboard; it chooses the project `.venv` Python when available and creates a fresh random ingestion token in memory. On the host dashboard, **Generate New Key** creates a fresh phone control key; every click rotates it. Use **Start Built-in Sensor** in the dashboard to start live Zeek capture/forwarding, and double-click [`Stop_Anomaly_Lab.vbs`](Stop_Anomaly_Lab.vbs) to stop the app and its managed sensor. Do not start a second backend in PowerShell while using the launcher. The first run still requires Python dependencies to be installed. If Windows SmartScreen or policy blocks local scripts, inspect them and launch only if trusted. WSL's `eth0` may see connections from the Windows browser to the local dashboard while not seeing that browser's external website connections; normal WSL NAT does not make WSL's interface a copy of all Windows network traffic. If the Live feed shows only the dashboard's local server port, use Zeek on the monitored device or an authorized network sensor with visibility of the actual traffic (for example, a configured mirror/SPAN feed), then forward that sensor's metadata to this backend.

---

## 🛰️ Running Zeek on an Authorized Test Device / Network

### Option A: Live Capture on a Linux / macOS Sensor Host
1. Install Zeek (Ubuntu/Debian example):
   ```bash
   sudo apt-get update && sudo apt-get install -y zeek
   ```
   *(On macOS with Homebrew: `brew install zeek`)*
2. Find the interface on the test device you own or are authorized to monitor (e.g., `eth0`, `wlan0`, or `en0`), then run Zeek with **JSON logging enabled** in a dedicated log directory:
   ```bash
   mkdir -p ~/zeek-logs && cd ~/zeek-logs
   sudo zeek -i eth0 -e 'redef LogAscii::use_json = T;'
   ```
   This writes connection, TLS, HTTP, and DNS metadata logs when those protocol analyzers are available. The dashboard can show TLS SNI or HTTP host names, observed encryption state, source/destination endpoints, duration, bytes, and basic HTTP method/status for plaintext HTTP. It intentionally does not forward or store HTTP URI paths, request/response bodies, or packet payloads in the dashboard. Encrypted TLS connections do not reveal page paths, content, form submissions, or what a person did inside a site. Connection duration is the duration of one network connection, not a measure of how long a person viewed a page. A source IP identifies an observed network endpoint, not a person. DNS-derived hostnames are approximate because many sites share CDN IP addresses; hostnames may also be unavailable when DNS/SNI is hidden.
   *(Tip: To persist JSON output in your site policy, add `redef LogAscii::use_json = T;` to `local.zeek`.)*

### Option B: Replay an Authorized PCAP Through Zeek (Safe Test Workflow)
If you already have an authorized `.pcap` file for testing:
```bash
mkdir -p ~/zeek-logs && cd ~/zeek-logs
zeek -r /path/to/authorized-test.pcap -e 'redef LogAscii::use_json = T;'
```

### 4. Forward Zeek JSON `conn.log` to the Backend
Export the same `ZEEK_INGEST_TOKEN` on the sensor host and run [`scripts/zeek_forwarder.py`](scripts/zeek_forwarder.py):

```bash
export ZEEK_INGEST_TOKEN="<same-token-as-backend>"
python3 scripts/zeek_forwarder.py \
  --log-file ~/zeek-logs/conn.log \
  --ssl-log ~/zeek-logs/ssl.log \
  --http-log ~/zeek-logs/http.log \
  --dns-log ~/zeek-logs/dns.log \
  --endpoint http://127.0.0.1:5000 \
  --sensor-id lab-sensor-01 \
  --from-start
```
- Omit `--from-start` to tail only new connections; add `--once` to forward an existing file and exit.
- If the backend is on another machine, use HTTPS (e.g., `https://your-collector.example.com`) so the bearer token and metadata are encrypted in transit.

### Quick Manual Test with `curl`
```bash
curl -X POST http://127.0.0.1:5000/api/ingest/zeek \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer $ZEEK_INGEST_TOKEN" \
  -d '{
    "ts": 1733227200.125,
    "uid": "CtestConn001",
    "id.orig_h": "192.168.1.50",
    "id.orig_p": 54322,
    "id.resp_h": "93.184.216.34",
    "id.resp_p": 443,
    "proto": "tcp",
    "service": "ssl",
    "duration": 1.42,
    "orig_bytes": 1240,
    "resp_bytes": 4820,
    "orig_pkts": 8,
    "resp_pkts": 10,
    "conn_state": "SF"
  }'
```

---

## 🧪 Running Tests

```bash
python -m unittest discover -s tests -v
```
Tests cover:
- Zeek JSON parsing (dotted `id.orig_h`, nested `id`, batches, NDJSON, epoch/ISO timestamps, missing fields, payload-key stripping)
- Input validation (invalid IPs, ports, negative values, malformed JSON)
- Duplicate suppression (`uid` and deterministic fallback keys)
- Persistent Recent Activity for built-in captures and historical HTML report data
- Authenticated laptop-agent command relay, queued start/stop operations, and HTTPS forwarding
- Explainable anomaly rules & rolling baseline (`Needs Review` labels, configurable thresholds)
- Ingestion authentication (`ZEEK_INGEST_TOKEN` fail-closed / 401 / 200), sensor status transitions, and live vs. sample store isolation

---

## 💻 Terminal CLI Usage (Sample & Offline PCAP Lab)

```bash
# 1. Generate synthetic dataset
python3 lab_cli.py generate --num-flows 100 --ratio 0.25 --out data/flows.json

# 2. Run anomaly detection inference
python3 lab_cli.py detect --file data/flows.json --model isolation_forest

# 3. Inspect flow metadata table
python3 lab_cli.py inspect --file data/flows.json --limit 20

# 4. JA3 signature lookup
python3 lab_cli.py ja3-lookup --hash 3b2a1060b2984534f3780f2d93e1cf70

# 5. Parse offline PCAP capture file
python3 lab_cli.py pcap --file sample.pcap --out data/pcap_flows.json
```

---

## 🛠 Project Architecture

```
Encrypted-Traffic Metadata Anomaly Lab/
├── app.py                   # Root Flask launcher
├── lab_cli.py               # Terminal CLI application
├── requirements.txt         # Python dependencies
├── .env.example             # Environment variable template (auth + rule thresholds)
├── core/
│   ├── zeek_ingestor.py     # Zeek conn.log JSON validator, normalizer & payload stripper
│   ├── rules_detector.py    # Configurable explainable rule & rolling-baseline detector
│   ├── telemetry_store.py   # Live/Sample separated store, dedup, auth & sensor health
│   ├── sensor_agent_relay.py # Authenticated hosted-to-laptop sensor command relay
│   ├── capture_history.py   # Bounded persistent metadata history for built-in captures
│   ├── zeek_sensor_controller.py # Local Windows/WSL sensor lifecycle controller
│   ├── anomaly_detector.py  # Sample ML (IsolationForest/OneClassSVM) + heuristic engine
│   ├── feature_extractor.py # Numerical feature extraction for ML models
│   ├── generator.py         # Synthetic encrypted flow generator (Sample mode)
│   ├── ja3_database.py      # Threat intelligence JA3 signature lookup
│   └── pcap_parser.py       # Offline Scapy PCAP metadata parser
├── server/
│   └── app.py               # Flask REST API (/api/ingest/zeek, /api/sensor/status, etc.)
├── scripts/
│   ├── zeek_forwarder.py    # Stdlib Zeek JSON conn.log tailer & authenticated forwarder
│   └── local_sensor_agent.py # Laptop agent for hosted sensor start/stop commands
├── Start_Laptop_Sensor_Agent.ps1 # Starts the companion agent from Windows
├── static/
│   ├── index.html           # Live/Sample dashboard UI
│   ├── css/style.css        # Cybersecurity dark mode design system
│   └── js/
│       ├── app.js           # Live polling, sensor status, charts & modal inspector
│       └── vendor/          # Locally bundled QR scanner and its MIT license
└── tests/                   # Automated standard-library unittest suite
```

---

## 📜 License
MIT License - Developed for Network Security & Anomaly Detection Research.
