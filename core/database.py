import uuid
import os
from datetime import datetime
from sqlalchemy import (
    create_engine, Column, Integer, String, Text, Float,
    Boolean, DateTime, ForeignKey, UniqueConstraint
)
from sqlalchemy.orm import declarative_base, sessionmaker, relationship

Base = declarative_base()


class Target(Base):
    __tablename__ = "targets"
    __table_args__ = (UniqueConstraint("domain", "source", name="uq_domain_source"),)

    id            = Column(Integer, primary_key=True)
    domain        = Column(String(255), nullable=False)
    source        = Column(String(30), nullable=False)   # owned | bugbounty | engagement
    program_name  = Column(String(255))                  # H1/BC handle or client name
    engagement_id = Column(String(255))
    scope_rules   = Column(Text)                         # JSON: {include:[], exclude:[]}
    contact_email = Column(String(255))
    submission_url= Column(Text)
    added_at      = Column(DateTime, default=datetime.utcnow)
    last_scanned  = Column(DateTime)
    active        = Column(Boolean, default=True)

    scans    = relationship("Scan",    back_populates="target", cascade="all, delete-orphan")
    findings = relationship("Finding", back_populates="target", cascade="all, delete-orphan")


class Scan(Base):
    __tablename__ = "scans"

    id           = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    target_id    = Column(Integer, ForeignKey("targets.id"), nullable=False)
    started_at   = Column(DateTime, default=datetime.utcnow)
    completed_at = Column(DateTime)
    scan_type    = Column(String(50))
    status       = Column(String(20), default="running")  # running|completed|failed
    findings_count = Column(Integer, default=0)
    error_log    = Column(Text)

    target   = relationship("Target",  back_populates="scans")
    findings = relationship("Finding", back_populates="scan")


class Finding(Base):
    __tablename__ = "findings"

    id            = Column(Integer, primary_key=True)
    target_id     = Column(Integer, ForeignKey("targets.id"), nullable=False)
    scan_id       = Column(String(36), ForeignKey("scans.id"), nullable=False)
    vuln_type     = Column(String(100))
    severity      = Column(String(20))   # CRITICAL|HIGH|MEDIUM|LOW|INFO
    title         = Column(String(500))
    description   = Column(Text)
    evidence      = Column(Text)         # JSON blob
    url           = Column(Text)
    remediation   = Column(Text)
    status        = Column(String(30), default="new")  # new|low-confidence|verified|false_positive|reported|fixed
    cvss_score    = Column(Float)
    confidence    = Column(Integer, default=50)  # 0-100
    discovered_at = Column(DateTime, default=datetime.utcnow)
    verified_at   = Column(DateTime)
    reported_at   = Column(DateTime)

    target = relationship("Target", back_populates="findings")
    scan   = relationship("Scan",   back_populates="findings")
    report = relationship("Report", back_populates="finding", uselist=False)


class Report(Base):
    __tablename__ = "reports"

    id             = Column(Integer, primary_key=True)
    finding_id     = Column(Integer, ForeignKey("findings.id"), nullable=False)
    report_type    = Column(String(30))  # internal|bugbounty|engagement
    output_path    = Column(Text)
    submission_url = Column(Text)
    submitted_at   = Column(DateTime)
    status         = Column(String(30), default="draft")
    response_body  = Column(Text)

    finding = relationship("Finding", back_populates="report")


def get_engine(db_path: str = None):
    if db_path is None:
        base = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        db_path = os.path.join(base, "db", "findings.db")
    os.makedirs(os.path.dirname(db_path), exist_ok=True)
    return create_engine(f"sqlite:///{db_path}", echo=False, future=True)


def init_db(db_path: str = None):
    engine = get_engine(db_path)
    Base.metadata.create_all(engine)
    return engine


def get_session(engine=None):
    if engine is None:
        engine = get_engine()
    Session = sessionmaker(bind=engine, autoflush=False)
    return Session()
