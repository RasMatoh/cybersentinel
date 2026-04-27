"""Unit tests for CyberSentinel rule engine."""

from __future__ import annotations

from agent.rules import RuleEngine


def test_syn_scan_triggers() -> None:
    """SYN_SCAN emits a Port Scan rule hit."""
    engine = RuleEngine()
    hit = None
    for port in range(1, 18):
        hits = engine.evaluate(
            {
                "src_ip": "source",
                "dst_ip": f"target-{port}",
                "dst_port": port,
                "tcp_flags": "SYN",
                "timestamp": float(port) / 2.0,
            }
        )
        if hits:
            hit = hits[0]
    assert hit is not None
    assert hit.category == "Port Scan"


def test_high_volume_triggers() -> None:
    """HIGH_VOLUME emits a DoS rule hit."""
    hits = RuleEngine().evaluate({"flow_packet_count": 1001, "flow_duration": 4.9})
    assert hits[0].category == "DoS"


def test_sqli_detection() -> None:
    """SQLI_PATTERNS detects union select in HTTP URI."""
    hits = RuleEngine().evaluate({"http_uri": "/search?q=1 union select password from users"})
    assert hits[0].category == "SQL Injection"


def test_no_false_positive() -> None:
    """Benign flow does not emit a rule hit."""
    hits = RuleEngine().evaluate(
        {
            "src_ip": "source",
            "dst_ip": "target",
            "dst_port": 443,
            "tcp_flags": "A",
            "flow_packet_count": 3,
            "flow_duration": 2.0,
            "http_uri": "/",
            "payload_snippet": "hello",
            "timestamp": 1.0,
        }
    )
    assert hits == []
