# CyberSentinel — Autonomous Threat Detection Agent

CyberSentinel ingests PCAP or live network traffic, normalizes packet and flow features, applies deterministic security rules, falls back to an ML ensemble, and emits structured incident reports with Nmap enrichment.

## Architecture

```text
+------------------+      +----------------------+      +---------------------+      +----------------------+
| Layer 1          | ---> | Layer 2              | ---> | Layer 3             | ---> | Layer 4              |
| Ingestion        |      | Rule Pre-Filter      |      | ML Classification   |      | Incident Reporting   |
| Scapy/tshark     |      | SYN/DoS/SQLi/Auth/C2 |      | RF + GB + LR voting |      | SQLite + JSON        |
| Live/PCAP/Nmap   |      | RuleHit evidence     |      | joblib persistence  |      | Flask dashboard/API  |
+------------------+      +----------------------+      +---------------------+      +----------------------+
```

## Prerequisites

- Python 3.11
- `tshark` installed and available on `PATH`
- `nmap` installed and available on `PATH`
- Administrator/root privileges for live capture where required by the OS

## Installation

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

Optional `.env`:

```text
LOG_LEVEL=INFO
DATABASE_URL=sqlite:///cybersentinel.db
INTERFACE_NAME=eth0
NMAP_PATH=C:\Program Files (x86)\Nmap\nmap.exe
NMAP_ARGS=-Pn -O -sV --top-ports 100 --version-light --max-retries 2 --host-timeout 60s
UPLOAD_FOLDER=uploads
PORT=5000
```

## Usage

Train the default model with synthetic data when an NSL-KDD-compatible subset is not present:

```powershell
python -m agent.ml_pipeline
```

Run the Flask server:

```powershell
python app.py
```

Analyze a PCAP via curl:

```powershell
curl.exe -X POST http://127.0.0.1:5000/api/analyze/pcap -F "pcap=@sample.pcap"
```

Run live capture from Python:

```powershell
python -c "from agent.ingestion import PacketIngestor; print(PacketIngestor().sniff_live(interface='YOUR_INTERFACE', timeout=30))"
```

## API Reference

| Method | Endpoint | Purpose |
| --- | --- | --- |
| `POST` | `/api/analyze/pcap` | Upload and analyze a PCAP file. |
| `GET` | `/api/incidents` | List incidents with optional `severity`, `category`, and `limit`. |
| `GET` | `/api/incidents/<id>` | Fetch one incident by UUID. |
| `GET` | `/api/stats` | Return aggregate incident counts and average confidence. |
| `POST` | `/api/scan/ip` | Run Nmap against a supplied IP address. |
| `GET` | `/` | Serve the inline HTML dashboard. |

## Attack Categories

- Port Scan — reconnaissance behavior such as Nmap-style SYN scans against many low-numbered ports.
- DoS — short-duration high-volume flows consistent with volumetric flooding.
- SQL Injection — HTTP URI or payload patterns containing classic SQLi tokens.
- Brute Force — repeated authentication attempts against SSH, FTP, HTTP, or HTTPS targets.
- C2 Beaconing — periodic outbound communication to the same destination with low interval variance.

## Severity Levels

- `CRITICAL` — confidence greater than or equal to `0.90`
- `HIGH` — confidence greater than or equal to `0.75`
- `MEDIUM` — confidence greater than or equal to `0.55`
- `LOW` — confidence below `0.55`

## Known Limitations and Future Work

- Synthetic training data is useful for development but should be replaced or augmented with validated enterprise telemetry before production deployment.
- Rule thresholds are intentionally transparent and should be tuned against local baselines.
- Nmap enrichment can be slow and may require permission; production use should add rate limiting and scan authorization controls.
- Nmap defaults are optimized for API responsiveness; increase `NMAP_ARGS` coverage for deeper authorized scans.
- Live capture privileges and interface names vary by operating system.
- Future work should add asynchronous analysis jobs, analyst workflow states, authentication, alert routing, and richer protocol parsers.

## Command Sequence

Install dependencies:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

Generate synthetic data and train the model:

```powershell
python -m agent.ml_pipeline
```

Start the Flask server:

```powershell
python app.py
```

Analyze a sample PCAP:

```powershell
curl.exe -X POST http://127.0.0.1:5000/api/analyze/pcap -F "pcap=@sample.pcap"
```
