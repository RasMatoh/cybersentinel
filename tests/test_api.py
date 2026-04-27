"""Flask API integration tests for CyberSentinel."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from typing import Any

from app import create_app
from agent.ingestion import PacketIngestor
from agent.reporter import IncidentReporter


def test_stats_endpoint_returns_200(tmp_path: Path) -> None:
    """Stats endpoint returns HTTP 200."""
    reporter = IncidentReporter(db_url=f"sqlite:///{tmp_path / 'test.db'}", report_dir=tmp_path / "reports")
    app = create_app(reporter=reporter)
    client = app.test_client()
    response = client.get("/api/stats")
    assert response.status_code == 200


def test_incidents_endpoint_returns_list(tmp_path: Path) -> None:
    """Incidents endpoint returns a list."""
    reporter = IncidentReporter(db_url=f"sqlite:///{tmp_path / 'test.db'}", report_dir=tmp_path / "reports")
    app = create_app(reporter=reporter)
    client = app.test_client()
    response = client.get("/api/incidents")
    assert response.status_code == 200
    assert isinstance(response.get_json(), list)


def test_scan_ip_returns_findings(monkeypatch: Any, tmp_path: Path) -> None:
    """Scan endpoint returns mocked Nmap findings."""
    monkeypatch.setenv("NMAP_PATH", sys.executable)
    monkeypatch.setenv("NMAP_ARGS", "-Pn -O -sV --top-ports 100")

    def fake_run(*args: Any, **kwargs: Any) -> subprocess.CompletedProcess[str]:
        """Return deterministic fake subprocess output."""
        return subprocess.CompletedProcess(args=args, returncode=0, stdout="80/tcp open http\n", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)
    reporter = IncidentReporter(db_url=f"sqlite:///{tmp_path / 'test.db'}", report_dir=tmp_path / "reports")
    app = create_app(reporter=reporter)
    client = app.test_client()
    response = client.post("/api/scan/ip", json={"ip": "203.0.113.10"})
    assert response.status_code == 200
    assert response.get_json()["open_ports"][0]["service"] == "http"


def test_scan_ip_uses_configurable_nmap_args(monkeypatch: Any, tmp_path: Path) -> None:
    """Scan endpoint passes configured Nmap arguments to subprocess."""
    captured_command: list[str] = []
    monkeypatch.setenv("NMAP_PATH", sys.executable)
    monkeypatch.setenv("NMAP_ARGS", "-Pn --top-ports 10")

    def fake_run(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        """Capture subprocess command for assertion."""
        captured_command.extend(args)
        return subprocess.CompletedProcess(args=args, returncode=0, stdout="", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)
    reporter = IncidentReporter(db_url=f"sqlite:///{tmp_path / 'test.db'}", report_dir=tmp_path / "reports")
    app = create_app(reporter=reporter)
    client = app.test_client()
    response = client.post("/api/scan/ip", json={"ip": "203.0.113.10"})
    assert response.status_code == 200
    assert captured_command == [sys.executable, "-Pn", "--top-ports", "10", "203.0.113.10"]


def test_scan_ip_handles_missing_nmap(monkeypatch: Any) -> None:
    """Nmap scan returns structured unavailable response when executable is missing."""
    monkeypatch.delenv("NMAP_PATH", raising=False)
    monkeypatch.setattr("shutil.which", lambda _: None)
    findings = PacketIngestor().run_nmap("203.0.113.10")
    assert findings["available"] is False
    assert findings["open_ports"] == []
