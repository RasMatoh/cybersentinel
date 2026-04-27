"""Incident report generation and persistence."""

from __future__ import annotations

import json
import logging
import os
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from dotenv import load_dotenv
from sqlalchemy import JSON, Column, DateTime, Float, String, Text, create_engine, func, select
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from agent.constants import (
    DEFAULT_DB_PATH,
    DEFAULT_INCIDENT_LIMIT,
    DEFAULT_REPORT_DIR,
    MAX_INCIDENT_LIMIT,
    SEVERITY_CRITICAL_THRESHOLD,
    SEVERITY_HIGH_THRESHOLD,
    SEVERITY_MEDIUM_THRESHOLD,
)
from agent.rules import RuleHit

load_dotenv()
logger = logging.getLogger(__name__)


class Base(DeclarativeBase):
    """SQLAlchemy declarative base."""


class IncidentRecord(Base):
    """SQLAlchemy incident table mapping."""

    __tablename__ = "incidents"

    id = Column(String(36), primary_key=True)
    timestamp = Column(DateTime(timezone=True), nullable=False, index=True)
    src_ip = Column(String(64), nullable=False, index=True)
    dst_ip = Column(String(64), nullable=False, index=True)
    category = Column(String(64), nullable=False, index=True)
    severity = Column(String(16), nullable=False, index=True)
    confidence = Column(Float, nullable=False)
    detection_source = Column(String(16), nullable=False)
    rule_hits = Column(JSON, nullable=False)
    ml_probabilities = Column(JSON, nullable=False)
    nmap_findings = Column(JSON, nullable=True)
    payload_excerpt = Column(Text, nullable=True)
    recommendation = Column(Text, nullable=False)
    raw_features = Column(JSON, nullable=False)


@dataclass(slots=True)
class IncidentReport:
    """Serializable incident report emitted by CyberSentinel."""

    id: str
    timestamp: str
    src_ip: str
    dst_ip: str
    category: str
    severity: str
    confidence: float
    detection_source: str
    rule_hits: list[dict[str, Any]]
    ml_probabilities: dict[str, float]
    nmap_findings: dict[str, Any] | None
    payload_excerpt: str | None
    recommendation: str
    raw_features: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the incident report to a dictionary."""
        return asdict(self)


class IncidentReporter:
    """Build, persist, query, and serialize incident reports."""

    def __init__(self, db_url: str | None = None, report_dir: str | Path = DEFAULT_REPORT_DIR) -> None:
        """Initialize database engine and report output directory."""
        self.db_url = db_url or os.getenv("DATABASE_URL", DEFAULT_DB_PATH)
        self.report_dir = Path(report_dir)
        self.report_dir.mkdir(parents=True, exist_ok=True)
        self.engine = create_engine(self.db_url, future=True)
        Base.metadata.create_all(self.engine)
        self.session_factory = sessionmaker(self.engine, expire_on_commit=False, future=True)

    def create_report(
        self,
        features: dict[str, Any],
        category: str,
        confidence: float,
        detection_source: str,
        rule_hits: list[RuleHit] | list[dict[str, Any]],
        ml_probabilities: dict[str, float],
        nmap_findings: dict[str, Any] | None = None,
    ) -> IncidentReport:
        """Create, persist, and serialize one incident report."""
        incident_id = str(uuid.uuid4())
        severity = self.severity_for_confidence(confidence)
        normalized_hits = [hit.to_dict() if isinstance(hit, RuleHit) else hit for hit in rule_hits]
        report = IncidentReport(
            id=incident_id,
            timestamp=datetime.now(timezone.utc).isoformat(),
            src_ip=str(features.get("src_ip", "")),
            dst_ip=str(features.get("dst_ip", "")),
            category=category,
            severity=severity,
            confidence=float(confidence),
            detection_source=detection_source,
            rule_hits=normalized_hits,
            ml_probabilities=ml_probabilities,
            nmap_findings=nmap_findings,
            payload_excerpt=str(features.get("payload_snippet") or "")[:256],
            recommendation=self.recommendation_for_category(category),
            raw_features=features,
        )
        self.persist(report)
        self.write_json(report)
        return report

    def persist(self, report: IncidentReport) -> None:
        """Persist a report to SQLite."""
        record = IncidentRecord(
            id=report.id,
            timestamp=datetime.fromisoformat(report.timestamp),
            src_ip=report.src_ip,
            dst_ip=report.dst_ip,
            category=report.category,
            severity=report.severity,
            confidence=report.confidence,
            detection_source=report.detection_source,
            rule_hits=report.rule_hits,
            ml_probabilities=report.ml_probabilities,
            nmap_findings=report.nmap_findings,
            payload_excerpt=report.payload_excerpt,
            recommendation=report.recommendation,
            raw_features=report.raw_features,
        )
        with self.session_factory() as session:
            session.add(record)
            session.commit()

    def write_json(self, report: IncidentReport) -> Path:
        """Write a report JSON document under the reports directory."""
        path = self.report_dir / f"{report.id}.json"
        path.write_text(json.dumps(report.to_dict(), indent=2, default=str), encoding="utf-8")
        return path

    def list_incidents(
        self,
        severity: str | None = None,
        category: str | None = None,
        limit: int = DEFAULT_INCIDENT_LIMIT,
    ) -> list[dict[str, Any]]:
        """Return recent incidents with optional filters."""
        safe_limit = min(max(int(limit), 1), MAX_INCIDENT_LIMIT)
        statement = select(IncidentRecord).order_by(IncidentRecord.timestamp.desc()).limit(safe_limit)
        if severity:
            statement = statement.where(IncidentRecord.severity == severity)
        if category:
            statement = statement.where(IncidentRecord.category == category)
        with self.session_factory() as session:
            return [self._record_to_dict(record) for record in session.scalars(statement).all()]

    def get_incident(self, incident_id: str) -> dict[str, Any] | None:
        """Return one incident by UUID."""
        with self.session_factory() as session:
            record = session.get(IncidentRecord, incident_id)
            return self._record_to_dict(record) if record else None

    def stats(self) -> dict[str, Any]:
        """Return aggregate incident statistics."""
        with self.session_factory() as session:
            total = session.scalar(select(func.count()).select_from(IncidentRecord)) or 0
            avg_confidence = session.scalar(select(func.avg(IncidentRecord.confidence))) or 0.0
            by_severity = dict(session.execute(select(IncidentRecord.severity, func.count()).group_by(IncidentRecord.severity)).all())
            by_category = dict(session.execute(select(IncidentRecord.category, func.count()).group_by(IncidentRecord.category)).all())
            by_source = dict(session.execute(select(IncidentRecord.detection_source, func.count()).group_by(IncidentRecord.detection_source)).all())
        return {
            "total_incidents": int(total),
            "by_severity": by_severity,
            "by_category": by_category,
            "detection_source_breakdown": by_source,
            "avg_confidence": float(avg_confidence),
        }

    def severity_for_confidence(self, confidence: float) -> str:
        """Map confidence to required severity levels."""
        if confidence >= SEVERITY_CRITICAL_THRESHOLD:
            return "CRITICAL"
        if confidence >= SEVERITY_HIGH_THRESHOLD:
            return "HIGH"
        if confidence >= SEVERITY_MEDIUM_THRESHOLD:
            return "MEDIUM"
        return "LOW"

    def recommendation_for_category(self, category: str) -> str:
        """Return hardcoded containment, preservation, and remediation guidance."""
        recommendations = {
            "Port Scan": "Contain by rate-limiting or blocking the source, preserve firewall and packet logs, then harden exposed services and close unnecessary ports.",
            "DoS": "Contain with upstream filtering or DDoS controls, preserve flow telemetry and packet captures, then remediate capacity, WAF, and rate-limit gaps.",
            "SQL Injection": "Contain by blocking the payload source and affected route, preserve web logs and database audit trails, then remediate with parameterized queries and input validation.",
            "Brute Force": "Contain by locking targeted accounts and blocking the source, preserve authentication logs, then enforce MFA, throttling, and credential resets.",
            "C2 Beaconing": "Contain by isolating the host and blocking destination indicators, preserve memory, disk, and network evidence, then eradicate malware and rotate exposed credentials.",
        }
        return recommendations.get(category, "Review the incident, preserve evidence, contain affected assets, and remediate the root cause.")

    def _record_to_dict(self, record: IncidentRecord) -> dict[str, Any]:
        """Convert a SQLAlchemy record to an API-safe dictionary."""
        return {
            "id": record.id,
            "timestamp": record.timestamp.isoformat(),
            "src_ip": record.src_ip,
            "dst_ip": record.dst_ip,
            "category": record.category,
            "severity": record.severity,
            "confidence": record.confidence,
            "detection_source": record.detection_source,
            "rule_hits": record.rule_hits,
            "ml_probabilities": record.ml_probabilities,
            "nmap_findings": record.nmap_findings,
            "payload_excerpt": record.payload_excerpt,
            "recommendation": record.recommendation,
            "raw_features": record.raw_features,
        }
