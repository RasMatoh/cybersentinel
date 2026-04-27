"""Traffic ingestion, tshark fallback, and Nmap integration."""

from __future__ import annotations

import json
import logging
import os
import shutil
import shlex
import statistics
import subprocess
import time
from collections import defaultdict
from pathlib import Path
from typing import Any, Callable

from dotenv import load_dotenv
from scapy.all import IP, TCP, UDP, Raw, rdpcap, sniff

from agent.constants import (
    DEFAULT_INTERFACE,
    DEFAULT_NMAP_ARGS,
    DEFAULT_NMAP_BINARY,
    HTTP_PORTS,
    LIVE_CAPTURE_PACKET_COUNT,
    LIVE_CAPTURE_STORE,
    MAX_PAYLOAD_DECODE_ERRORS,
    NMAP_TIMEOUT_SECONDS,
    PAYLOAD_SNIPPET_BYTES,
    TSHARK_TIMEOUT_SECONDS,
)

load_dotenv()
logger = logging.getLogger(__name__)


class PacketIngestor:
    """Ingest packets from PCAP files, live interfaces, or tshark JSON output."""

    def parse_pcap(self, path: str | Path) -> list[dict[str, Any]]:
        """Parse a PCAP file with Scapy and return feature dictionaries."""
        pcap_path = Path(path)
        try:
            packets = rdpcap(str(pcap_path))
            return self._packets_to_features(list(packets))
        except (OSError, ValueError) as error:
            logger.warning("Scapy PCAP parsing failed for %s: %s", pcap_path, error)
            return self.parse_with_tshark(pcap_path)

    def sniff_live(
        self,
        interface: str | None = None,
        packet_count: int = LIVE_CAPTURE_PACKET_COUNT,
        timeout: int | None = None,
        callback: Callable[[dict[str, Any]], None] | None = None,
    ) -> list[dict[str, Any]]:
        """Capture packets from a live interface and return feature dictionaries."""
        iface = interface or os.getenv("INTERFACE_NAME", DEFAULT_INTERFACE)
        captured: list[Any] = []

        def handle_packet(packet: Any) -> None:
            captured.append(packet)
            if callback is not None:
                features = self._packets_to_features([packet])
                if features:
                    callback(features[0])

        sniff(iface=iface, prn=handle_packet, count=packet_count, timeout=timeout, store=LIVE_CAPTURE_STORE)
        return self._packets_to_features(captured)

    def parse_with_tshark(self, path: str | Path) -> list[dict[str, Any]]:
        """Parse a PCAP file through tshark JSON output using the common schema."""
        command = ["tshark", "-r", str(path), "-T", "json"]
        result = subprocess.run(command, capture_output=True, text=True, timeout=TSHARK_TIMEOUT_SECONDS, check=True)
        packets = json.loads(result.stdout)
        return self._tshark_json_to_features(packets)

    def run_nmap(self, ip: str) -> dict[str, Any]:
        """Run Nmap OS fingerprinting and port enumeration for an IP address."""
        nmap_binary = self._resolve_nmap_binary()
        if nmap_binary is None:
            return {
                "ip": ip,
                "available": False,
                "error": "Nmap executable not found. Set NMAP_PATH in .env or add nmap to PATH.",
                "open_ports": [],
                "os": None,
                "os_hints": [],
                "stderr": "",
                "raw_output": "",
            }

        command = [nmap_binary, *self._resolve_nmap_args(), ip]
        try:
            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=NMAP_TIMEOUT_SECONDS,
                check=False,
            )
        except (subprocess.TimeoutExpired, OSError) as error:
            logger.error("Nmap execution failed for %s: %s", ip, error)
            return {"ip": ip, "error": str(error), "open_ports": [], "os": None, "raw_output": ""}

        return self._parse_nmap_output(ip, result.stdout, result.stderr, result.returncode)

    def _resolve_nmap_binary(self) -> str | None:
        """Resolve Nmap executable from .env path or system PATH."""
        configured_path = os.getenv("NMAP_PATH")
        if configured_path:
            return configured_path if Path(configured_path).exists() else None
        return shutil.which(DEFAULT_NMAP_BINARY)

    def _resolve_nmap_args(self) -> list[str]:
        """Resolve configurable Nmap arguments from .env or fast defaults."""
        configured_args = os.getenv("NMAP_ARGS", DEFAULT_NMAP_ARGS)
        return shlex.split(configured_args, posix=False)

    def _packets_to_features(self, packets: list[Any]) -> list[dict[str, Any]]:
        """Convert Scapy packets into enriched feature dictionaries."""
        flow_packets: dict[tuple[str, str, int, int, str], list[Any]] = defaultdict(list)
        for packet in packets:
            key = self._flow_key(packet)
            if key is not None:
                flow_packets[key].append(packet)

        features: list[dict[str, Any]] = []
        last_time_by_flow: dict[tuple[str, str, int, int, str], float] = {}

        for key, flow in flow_packets.items():
            times = [float(packet.time) for packet in flow if hasattr(packet, "time")]
            flow_start = min(times) if times else time.time()
            flow_end = max(times) if times else flow_start
            flow_duration = max(flow_end - flow_start, 0.0)
            byte_count = sum(len(packet) for packet in flow)

            for packet in flow:
                packet_time = float(packet.time) if hasattr(packet, "time") else time.time()
                previous = last_time_by_flow.get(key)
                inter_arrival = 0.0 if previous is None else max(packet_time - previous, 0.0)
                last_time_by_flow[key] = packet_time
                feature = self._packet_to_feature(packet)
                feature.update(
                    {
                        "inter_arrival_time": inter_arrival,
                        "flow_packet_count": len(flow),
                        "flow_byte_count": byte_count,
                        "flow_duration": flow_duration,
                    }
                )
                features.append(feature)
        return features

    def _packet_to_feature(self, packet: Any) -> dict[str, Any]:
        """Extract base fields from one Scapy packet."""
        src_ip = packet[IP].src if packet.haslayer(IP) else ""
        dst_ip = packet[IP].dst if packet.haslayer(IP) else ""
        protocol = "OTHER"
        src_port = 0
        dst_port = 0
        tcp_flags = ""

        if packet.haslayer(TCP):
            protocol = "TCP"
            src_port = int(packet[TCP].sport)
            dst_port = int(packet[TCP].dport)
            tcp_flags = str(packet[TCP].flags)
        elif packet.haslayer(UDP):
            protocol = "UDP"
            src_port = int(packet[UDP].sport)
            dst_port = int(packet[UDP].dport)

        payload = bytes(packet[Raw].load) if packet.haslayer(Raw) else b""
        payload_snippet = payload[:PAYLOAD_SNIPPET_BYTES].decode("utf-8", errors=MAX_PAYLOAD_DECODE_ERRORS)
        http_method, http_uri = self._extract_http(payload, dst_port)

        return {
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": src_port,
            "dst_port": dst_port,
            "protocol": protocol,
            "packet_length": len(packet),
            "inter_arrival_time": 0.0,
            "tcp_flags": tcp_flags,
            "http_method": http_method,
            "http_uri": http_uri,
            "payload_snippet": payload_snippet,
            "flow_packet_count": 1,
            "flow_byte_count": len(packet),
            "flow_duration": 0.0,
        }

    def _flow_key(self, packet: Any) -> tuple[str, str, int, int, str] | None:
        """Return a stable flow key for a Scapy packet."""
        if not packet.haslayer(IP):
            return None
        base = self._packet_to_feature(packet)
        return (
            str(base["src_ip"]),
            str(base["dst_ip"]),
            int(base["src_port"]),
            int(base["dst_port"]),
            str(base["protocol"]),
        )

    def _extract_http(self, payload: bytes, dst_port: int) -> tuple[str | None, str | None]:
        """Extract HTTP method and URI from raw payload when present."""
        if dst_port not in HTTP_PORTS or not payload:
            return None, None
        first_line = payload.splitlines()[0].decode("utf-8", errors=MAX_PAYLOAD_DECODE_ERRORS) if payload.splitlines() else ""
        parts = first_line.split()
        if len(parts) >= 2 and parts[0] in {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"}:
            return parts[0], parts[1]
        return None, None

    def _tshark_json_to_features(self, packets: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Convert tshark JSON packets into feature dictionaries."""
        features: list[dict[str, Any]] = []
        pair_times: dict[tuple[str, str, int, int, str], list[float]] = defaultdict(list)
        raw_rows: list[dict[str, Any]] = []

        for item in packets:
            layers = item.get("_source", {}).get("layers", {})
            ip_layer = layers.get("ip", {})
            tcp_layer = layers.get("tcp", {})
            udp_layer = layers.get("udp", {})
            frame_layer = layers.get("frame", {})
            protocol = "TCP" if tcp_layer else "UDP" if udp_layer else "OTHER"
            transport = tcp_layer or udp_layer
            src_port = int(transport.get("tcp.srcport", transport.get("udp.srcport", 0)) or 0)
            dst_port = int(transport.get("tcp.dstport", transport.get("udp.dstport", 0)) or 0)
            packet_time = float(frame_layer.get("frame.time_epoch", 0.0) or 0.0)
            src_ip = ip_layer.get("ip.src", "")
            dst_ip = ip_layer.get("ip.dst", "")
            key = (src_ip, dst_ip, src_port, dst_port, protocol)
            pair_times[key].append(packet_time)
            raw_rows.append(
                {
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "src_port": src_port,
                    "dst_port": dst_port,
                    "protocol": protocol,
                    "packet_length": int(frame_layer.get("frame.len", 0) or 0),
                    "timestamp": packet_time,
                    "tcp_flags": tcp_layer.get("tcp.flags.str", ""),
                    "http_method": layers.get("http", {}).get("http.request.method"),
                    "http_uri": layers.get("http", {}).get("http.request.uri"),
                    "payload_snippet": str(layers.get("data", {}).get("data.data", ""))[:PAYLOAD_SNIPPET_BYTES],
                    "flow_key": key,
                }
            )

        flow_counts = {key: len(values) for key, values in pair_times.items()}
        flow_bytes: dict[tuple[str, str, int, int, str], int] = defaultdict(int)
        for row in raw_rows:
            flow_bytes[row["flow_key"]] += int(row["packet_length"])

        last_seen: dict[tuple[str, str, int, int, str], float] = {}
        for row in raw_rows:
            key = row.pop("flow_key")
            timestamp = float(row.pop("timestamp"))
            previous = last_seen.get(key)
            times = pair_times[key]
            row["inter_arrival_time"] = 0.0 if previous is None else max(timestamp - previous, 0.0)
            row["flow_packet_count"] = flow_counts[key]
            row["flow_byte_count"] = flow_bytes[key]
            row["flow_duration"] = max(times) - min(times) if len(times) > 1 else 0.0
            last_seen[key] = timestamp
            features.append(row)
        return features

    def _parse_nmap_output(self, ip: str, stdout: str, stderr: str, returncode: int) -> dict[str, Any]:
        """Extract open ports and OS hints from Nmap stdout."""
        open_ports: list[dict[str, str]] = []
        os_hints: list[str] = []

        for line in stdout.splitlines():
            stripped = line.strip()
            if "/tcp" in stripped and "open" in stripped:
                parts = stripped.split()
                if len(parts) >= 3:
                    open_ports.append({"port": parts[0], "state": parts[1], "service": parts[2]})
            if stripped.startswith(("OS details:", "Running:", "Aggressive OS guesses:")):
                os_hints.append(stripped)

        return {
            "ip": ip,
            "available": True,
            "returncode": returncode,
            "open_ports": open_ports,
            "os": os_hints[0] if os_hints else None,
            "os_hints": os_hints,
            "stderr": stderr,
            "raw_output": stdout,
        }


def beacon_stddev(values: list[float]) -> float:
    """Return population standard deviation for beacon intervals."""
    if len(values) < 2:
        return 0.0
    return statistics.pstdev(values)
