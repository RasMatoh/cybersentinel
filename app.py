"""Flask API and inline dashboard for CyberSentinel."""

from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import Any

from dotenv import load_dotenv
from flask import Flask, jsonify, render_template_string, request
from werkzeug.utils import secure_filename

from agent.constants import DEFAULT_UPLOAD_DIR, RULE_BYPASS_CONFIDENCE
from agent.ingestion import PacketIngestor
from agent.ml_pipeline import MLPipeline
from agent.reporter import IncidentReporter
from agent.rules import RuleEngine, RuleHit

load_dotenv()
logging.basicConfig(level=getattr(logging, os.getenv("LOG_LEVEL", "INFO").upper(), logging.INFO))
logger = logging.getLogger(__name__)


def create_app(
    reporter: IncidentReporter | None = None,
    ingestor: PacketIngestor | None = None,
    rule_engine: RuleEngine | None = None,
    ml_pipeline: MLPipeline | None = None,
) -> Flask:
    """Create and configure the Flask application."""
    app = Flask(__name__)
    app.config["UPLOAD_FOLDER"] = os.getenv("UPLOAD_FOLDER", DEFAULT_UPLOAD_DIR)
    Path(app.config["UPLOAD_FOLDER"]).mkdir(parents=True, exist_ok=True)

    incident_reporter = reporter or IncidentReporter()
    packet_ingestor = ingestor or PacketIngestor()
    rules = rule_engine or RuleEngine()
    ml = ml_pipeline or MLPipeline()

    @app.post("/api/analyze/pcap")
    def analyze_pcap() -> Any:
        """Analyze an uploaded PCAP and return incident reports."""
        upload = request.files.get("pcap")
        if upload is None or not upload.filename:
            return jsonify({"error": "multipart file field 'pcap' is required"}), 400
        filename = secure_filename(upload.filename)
        path = Path(app.config["UPLOAD_FOLDER"]) / filename
        upload.save(path)
        features = packet_ingestor.parse_pcap(path)
        reports = analyze_features(features, packet_ingestor, rules, ml, incident_reporter)
        return jsonify([report.to_dict() for report in reports])

    @app.get("/api/incidents")
    def incidents() -> Any:
        """Return recent incidents with optional filters."""
        limit = int(request.args.get("limit", "50"))
        return jsonify(
            incident_reporter.list_incidents(
                severity=request.args.get("severity"),
                category=request.args.get("category"),
                limit=limit,
            )
        )

    @app.get("/api/incidents/<incident_id>")
    def incident_detail(incident_id: str) -> Any:
        """Return one incident report."""
        incident = incident_reporter.get_incident(incident_id)
        if incident is None:
            return jsonify({"error": "incident not found"}), 404
        return jsonify(incident)

    @app.get("/api/stats")
    def stats() -> Any:
        """Return aggregate incident statistics."""
        return jsonify(incident_reporter.stats())

    @app.post("/api/scan/ip")
    def scan_ip() -> Any:
        """Run Nmap scan against a provided IP."""
        payload = request.get_json(silent=True) or {}
        ip = payload.get("ip")
        if not ip:
            return jsonify({"error": "ip is required"}), 400
        return jsonify(packet_ingestor.run_nmap(str(ip)))

    @app.get("/")
    def dashboard() -> str:
        """Serve the inline dark terminal dashboard."""
        return render_template_string(DASHBOARD_HTML)

    return app


def analyze_features(
    features: list[dict[str, Any]],
    ingestor: PacketIngestor,
    rules: RuleEngine,
    ml: MLPipeline,
    reporter: IncidentReporter,
) -> list[Any]:
    """Run features through rule and ML detection and persist incidents."""
    reports = []
    for feature in features:
        rule_hits = rules.evaluate(feature)
        bypass_hit = max(rule_hits, key=lambda hit: hit.confidence, default=None)
        if bypass_hit and bypass_hit.confidence >= RULE_BYPASS_CONFIDENCE:
            category = bypass_hit.category
            confidence = bypass_hit.confidence
            probabilities: dict[str, float] = {}
            source = "rule"
        else:
            category, confidence, probabilities = ml.predict(feature)
            source = "hybrid" if rule_hits else "ml"
            if category == "Benign":
                continue

        nmap_findings = ingestor.run_nmap(str(feature.get("src_ip"))) if feature.get("src_ip") else None
        reports.append(
            reporter.create_report(
                features=feature,
                category=category,
                confidence=confidence,
                detection_source=source,
                rule_hits=rule_hits,
                ml_probabilities=probabilities,
                nmap_findings=nmap_findings,
            )
        )
    return reports


DASHBOARD_HTML = """
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>CyberSentinel</title>
  <link rel="preconnect" href="https://fonts.googleapis.com">
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
  <link href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;700&display=swap" rel="stylesheet">
  <style>
    body { margin: 0; background: #0d1117; color: #c9d1d9; font-family: 'JetBrains Mono', monospace; }
    header { padding: 24px; border-bottom: 1px solid #00ff41; color: #00ff41; }
    main { padding: 24px; }
    .cards { display: grid; grid-template-columns: repeat(3, 1fr); gap: 16px; margin-bottom: 24px; }
    .card, .panel { border: 1px solid #1f6f3f; background: #010409; padding: 16px; box-shadow: 0 0 18px rgba(0,255,65,.08); }
    .value { font-size: 32px; color: #00ff41; font-weight: 700; }
    table { width: 100%; border-collapse: collapse; margin-top: 16px; }
    th, td { border-bottom: 1px solid #1f6f3f; padding: 10px; text-align: left; }
    th { color: #00ff41; }
    .badge { padding: 4px 8px; border-radius: 4px; font-weight: 700; color: #0d1117; }
    .CRITICAL { background: #ff375f; } .HIGH { background: #ff9f0a; } .MEDIUM { background: #ffd60a; } .LOW { background: #00ff41; }
    button { background: #00ff41; color: #0d1117; border: 0; padding: 8px 12px; font-weight: 700; cursor: pointer; }
    input { color: #c9d1d9; }
  </style>
</head>
<body>
  <header><h1>CyberSentinel — Autonomous Threat Detection Agent</h1></header>
  <main>
    <section class="cards">
      <div class="card"><div>Total</div><div id="total" class="value">0</div></div>
      <div class="card"><div>Critical</div><div id="critical" class="value">0</div></div>
      <div class="card"><div>High</div><div id="high" class="value">0</div></div>
    </section>
    <section class="panel">
      <h2>Upload PCAP</h2>
      <form id="uploadForm"><input type="file" name="pcap" required><button type="submit">Analyze</button></form>
      <pre id="uploadStatus"></pre>
    </section>
    <section class="panel">
      <h2>Incidents</h2>
      <table><thead><tr><th>Time</th><th>Severity</th><th>Category</th><th>Source</th><th>Confidence</th><th>Src</th><th>Dst</th></tr></thead><tbody id="incidents"></tbody></table>
    </section>
  </main>
  <script>
    async function refresh() {
      const stats = await fetch('/api/stats').then(r => r.json());
      document.getElementById('total').textContent = stats.total_incidents || 0;
      document.getElementById('critical').textContent = (stats.by_severity || {}).CRITICAL || 0;
      document.getElementById('high').textContent = (stats.by_severity || {}).HIGH || 0;
      const incidents = await fetch('/api/incidents?limit=50').then(r => r.json());
      document.getElementById('incidents').innerHTML = incidents.map(i => `<tr><td>${i.timestamp}</td><td><span class="badge ${i.severity}">${i.severity}</span></td><td>${i.category}</td><td>${i.detection_source}</td><td>${Number(i.confidence).toFixed(2)}</td><td>${i.src_ip}</td><td>${i.dst_ip}</td></tr>`).join('');
    }
    document.getElementById('uploadForm').addEventListener('submit', async event => {
      event.preventDefault();
      const body = new FormData(event.target);
      const result = await fetch('/api/analyze/pcap', { method: 'POST', body }).then(r => r.json());
      document.getElementById('uploadStatus').textContent = JSON.stringify(result, null, 2);
      refresh();
    });
    refresh(); setInterval(refresh, 30000);
  </script>
</body>
</html>
"""


app = create_app()


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.getenv("PORT", "5000")))
