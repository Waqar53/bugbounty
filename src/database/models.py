"""Database models for BugBountyAI"""

from datetime import datetime
from sqlalchemy import (
    Column, Integer, String, Text, DateTime, 
    Float, Boolean, JSON, ForeignKey, Enum
)
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import relationship
import enum

Base = declarative_base()


class SeverityEnum(enum.Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class ScanStatusEnum(enum.Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    PAUSED = "paused"


class VulnerabilityTypeEnum(enum.Enum):
    SQL_INJECTION = "sql_injection"
    XSS = "xss"
    IDOR = "idor"
    SSRF = "ssrf"
    XXE = "xxe"
    AUTH_BYPASS = "auth_bypass"
    CSRF = "csrf"
    COMMAND_INJECTION = "command_injection"
    PATH_TRAVERSAL = "path_traversal"
    OPEN_REDIRECT = "open_redirect"
    BUSINESS_LOGIC = "business_logic"
    OTHER = "other"


class Target(Base):
    __tablename__ = "targets"
    
    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(255), nullable=False)
    url = Column(String(1024), nullable=False)
    description = Column(Text)
    authorization_proof = Column(Text)
    scope_rules = Column(JSON)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    is_active = Column(Boolean, default=True)
    
    platform = Column(String(50))
    program_id = Column(String(255))
    max_severity_payout = Column(Float)
    
    scans = relationship("Scan", back_populates="target", cascade="all, delete-orphan")
    vulnerabilities = relationship("Vulnerability", back_populates="target")


class Scan(Base):
    __tablename__ = "scans"
    
    id = Column(Integer, primary_key=True, index=True)
    target_id = Column(Integer, ForeignKey("targets.id"), nullable=False)
    status = Column(Enum(ScanStatusEnum), default=ScanStatusEnum.PENDING)
    
    started_at = Column(DateTime)
    completed_at = Column(DateTime)
    duration_seconds = Column(Integer)
    
    scan_types = Column(JSON)
    max_depth = Column(Integer, default=3)
    max_requests = Column(Integer, default=1000)
    
    endpoints_found = Column(Integer, default=0)
    vulnerabilities_found = Column(Integer, default=0)
    critical_count = Column(Integer, default=0)
    high_count = Column(Integer, default=0)
    medium_count = Column(Integer, default=0)
    low_count = Column(Integer, default=0)
    
    scan_metadata = Column(JSON)
    error_log = Column(Text)
    
    target = relationship("Target", back_populates="scans")
    vulnerabilities = relationship("Vulnerability", back_populates="scan")
    reconnaissance_data = relationship("ReconnaissanceData", back_populates="scan")


class ReconnaissanceData(Base):
    __tablename__ = "reconnaissance_data"
    
    id = Column(Integer, primary_key=True, index=True)
    scan_id = Column(Integer, ForeignKey("scans.id"), nullable=False)
    
    endpoints = Column(JSON)
    forms = Column(JSON)
    parameters = Column(JSON)
    cookies = Column(JSON)
    headers = Column(JSON)
    
    tech_stack = Column(JSON)
    server_info = Column(JSON)
    cms_detected = Column(String(100))
    framework_detected = Column(String(100))
    
    attack_surface_map = Column(JSON)
    
    created_at = Column(DateTime, default=datetime.utcnow)
    
    scan = relationship("Scan", back_populates="reconnaissance_data")


class Vulnerability(Base):
    __tablename__ = "vulnerabilities"
    
    id = Column(Integer, primary_key=True, index=True)
    target_id = Column(Integer, ForeignKey("targets.id"), nullable=False)
    scan_id = Column(Integer, ForeignKey("scans.id"))
    
    title = Column(String(500), nullable=False)
    vulnerability_type = Column(String(100), nullable=False)
    severity = Column(String(50), nullable=False)
    cvss_score = Column(Float)
    cwe_id = Column(String(20))
    
    url = Column(String(2048), nullable=False)
    parameter = Column(String(255))
    method = Column(String(10))
    endpoint = Column(String(1024))
    
    description = Column(Text, nullable=False)
    impact = Column(Text)
    steps_to_reproduce = Column(Text)
    proof_of_concept = Column(Text)
    
    request_data = Column(Text)
    response_data = Column(Text)
    screenshot_path = Column(String(512))
    
    remediation = Column(Text)
    patch_code = Column(Text)
    references = Column(JSON)
    
    ai_confidence_score = Column(Float)
    ai_reasoning = Column(Text)
    false_positive_likelihood = Column(Float)
    
    is_verified = Column(Boolean, default=False)
    is_reported = Column(Boolean, default=False)
    reported_at = Column(DateTime)
    bug_bounty_id = Column(String(255))
    payout_amount = Column(Float)
    
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    
    target = relationship("Target", back_populates="vulnerabilities")
    scan = relationship("Scan", back_populates="vulnerabilities")


class Report(Base):
    __tablename__ = "reports"
    
    id = Column(Integer, primary_key=True, index=True)
    scan_id = Column(Integer, ForeignKey("scans.id"))
    
    report_type = Column(String(50))
    format = Column(String(20))
    
    title = Column(String(500))
    content = Column(Text)
    file_path = Column(String(512))
    
    generated_at = Column(DateTime, default=datetime.utcnow)
