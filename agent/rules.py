"""Rule-based threat pre-filter for CyberSentinel."""

from __future__ import annotations

import logging
import re
import statistics
import time
from collections import defaultdict, deque
from dataclasses import asdict, dataclass
from typing import Any

from agent.constants import (
    AUTH_FAIL_ATTEMPT_THRESHOLD,
    AUTH_FAIL_CONFIDENCE,
    AUTH_FAIL_PORTS,
    AUTH_FAIL_WINDOW_SECONDS,
    BEACON_MIN_OCCURRENCES,
    BEACON_STDDEV_THRESHOLD_SECONDS,
    BEACON_CONFIDENCE,
    HIGH_VOLUME_CONFIDENCE,
    HIGH_VOLUME_PACKET_THRESHOLD,
    HIGH_VOLUME_WINDOW_SECONDS,
    SQLI_CONFIDENCE,
    SYN_FLAG_VALUE,
    SYN_SCAN_CONFIDENCE,
    SYN_SCAN_UNIQUE_PORT_THRESHOLD,
    SYN_SCAN_WINDOW_SECONDS,
    TALKATIVE_PORT_MAX,
)

logger = logging.getLogger(__name__)


@dataclass(slots=True)
class RuleHit:
    """Structured rule detection result."""

    rule_id: str
    category: str
    confidence: float
    evidence: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        """Serialize a rule hit to a dictionary."""
        return asdict(self)


class RuleEngine:
    """Stateful rule engine for deterministic threat detections."""

    def __init__(self) -> None:
        """Initialize sliding-window state."""
        self.syn_ports_by_src: dict[str, deque[tuple[float, int]]] = defaultdict(deque)
        self.auth_attempts_by_src: dict[str, deque[float]] = defaultdict(deque)
        self.pair_times: dict[tuple[str, str], deque[float]] = defaultdict(deque)
        self.sqli_pattern = re.compile(
            r"(union\s+select|or\s+1\s*=\s*1|--|/\*|\*/|xp_cmdshell|sleep\s*\(|benchmark\s*\(|drop\s+table|information_schema)",
            re.IGNORECASE,
        )

    def evaluate(self, features: dict[str, Any]) -> list[RuleHit]:
        """Evaluate all rules against a feature dictionary."""
        now = float(features.get("timestamp") or time.time())
        hits: list[RuleHit] = []
        hits.extend(self._evaluate_syn_scan(features, now))
        hits.extend(self._evaluate_high_volume(features))
        hits.extend(self._evaluate_sqli(features))
        hits.extend(self._evaluate_auth_fail(features, now))
        hits.extend(self._evaluate_beacon(features, now))
        return hits

    def _evaluate_syn_scan(self, features: dict[str, Any], now: float) -> list[RuleHit]:
        """Detect Nmap-style SYN scans against low-numbered ports."""
        src_ip = str(features.get("src_ip", ""))
        dst_port = int(features.get("dst_port") or 0)
        tcp_flags = self._tcp_flags_value(features.get("tcp_flags", ""))
        if not src_ip or tcp_flags != SYN_FLAG_VALUE or dst_port not in range(1, TALKATIVE_PORT_MAX + 1):
            return []

        window = self.syn_ports_by_src[src_ip]
        window.append((now, dst_port))
        self._trim_window(window, now, SYN_SCAN_WINDOW_SECONDS)
        unique_ports = {port for _, port in window}
        if len(unique_ports) > SYN_SCAN_UNIQUE_PORT_THRESHOLD:
            return [
                RuleHit(
                    "SYN_SCAN",
                    "Port Scan",
                    SYN_SCAN_CONFIDENCE,
                    {"src_ip": src_ip, "unique_dst_ports": len(unique_ports), "window_seconds": SYN_SCAN_WINDOW_SECONDS},
                )
            ]
        return []

    def _evaluate_high_volume(self, features: dict[str, Any]) -> list[RuleHit]:
        """Detect high packet counts within short flow durations."""
        packet_count = int(features.get("flow_packet_count") or 0)
        duration = float(features.get("flow_duration") or 0.0)
        if packet_count > HIGH_VOLUME_PACKET_THRESHOLD and duration <= HIGH_VOLUME_WINDOW_SECONDS:
            return [
                RuleHit(
                    "HIGH_VOLUME",
                    "DoS",
                    HIGH_VOLUME_CONFIDENCE,
                    {"flow_packet_count": packet_count, "flow_duration": duration},
                )
            ]
        return []

    def _evaluate_sqli(self, features: dict[str, Any]) -> list[RuleHit]:
        """Detect classic SQL injection tokens in URI or payload text."""
        http_uri = str(features.get("http_uri") or "")
        payload = str(features.get("payload_snippet") or "")
        searchable = f"{http_uri} {payload}"
        match = self.sqli_pattern.search(searchable)
        if match:
            return [
                RuleHit(
                    "SQLI_PATTERNS",
                    "SQL Injection",
                    SQLI_CONFIDENCE,
                    {"matched_token": match.group(0), "http_uri": http_uri},
                )
            ]
        return []

    def _evaluate_auth_fail(self, features: dict[str, Any], now: float) -> list[RuleHit]:
        """Detect repeated authentication attempts to common auth services."""
        src_ip = str(features.get("src_ip", ""))
        dst_port = int(features.get("dst_port") or 0)
        if not src_ip or dst_port not in AUTH_FAIL_PORTS:
            return []

        window = self.auth_attempts_by_src[src_ip]
        window.append(now)
        self._trim_time_window(window, now, AUTH_FAIL_WINDOW_SECONDS)
        if len(window) > AUTH_FAIL_ATTEMPT_THRESHOLD:
            return [
                RuleHit(
                    "AUTH_FAIL",
                    "Brute Force",
                    AUTH_FAIL_CONFIDENCE,
                    {"src_ip": src_ip, "attempts": len(window), "dst_port": dst_port},
                )
            ]
        return []

    def _evaluate_beacon(self, features: dict[str, Any], now: float) -> list[RuleHit]:
        """Detect periodic outbound connection timing to the same destination."""
        src_ip = str(features.get("src_ip", ""))
        dst_ip = str(features.get("dst_ip", ""))
        if not src_ip or not dst_ip:
            return []

        key = (src_ip, dst_ip)
        window = self.pair_times[key]
        window.append(now)
        while len(window) > BEACON_MIN_OCCURRENCES * 4:
            window.popleft()
        if len(window) < BEACON_MIN_OCCURRENCES:
            return []

        times = list(window)
        intervals = [second - first for first, second in zip(times, times[1:])]
        stddev = statistics.pstdev(intervals) if len(intervals) > 1 else 0.0
        if stddev < BEACON_STDDEV_THRESHOLD_SECONDS:
            return [
                RuleHit(
                    "BEACON",
                    "C2 Beaconing",
                    BEACON_CONFIDENCE,
                    {"src_ip": src_ip, "dst_ip": dst_ip, "occurrences": len(window), "interval_stddev": stddev},
                )
            ]
        return []

    def _trim_window(self, window: deque[tuple[float, int]], now: float, seconds: float) -> None:
        """Remove timestamped port entries outside a time window."""
        while window and now - window[0][0] > seconds:
            window.popleft()

    def _trim_time_window(self, window: deque[float], now: float, seconds: float) -> None:
        """Remove timestamps outside a time window."""
        while window and now - window[0] > seconds:
            window.popleft()

    def _tcp_flags_value(self, tcp_flags: Any) -> int:
        """Normalize TCP flags into an integer value for rule checks."""
        if isinstance(tcp_flags, int):
            return tcp_flags
        value = str(tcp_flags).upper()
        if value in {"S", "SYN"}:
            return SYN_FLAG_VALUE
        try:
            return int(value, 0)
        except ValueError:
            return 0
