"""Database repositories for data access"""

from typing import Optional, List, Dict, Any
from sqlalchemy.orm import Session
from datetime import datetime
from src.database.models import (
    Scan, Target, Vulnerability, ReconnaissanceData, Report,
    ScanStatusEnum
)
from src.database.init_db import get_session_factory
from loguru import logger


class BaseRepository:
    """Base repository with common database operations"""
    
    def __init__(self):
        self.SessionLocal = get_session_factory()
    
    def get_session(self) -> Session:
        return self.SessionLocal()


class TargetRepository(BaseRepository):
    """Repository for Target operations"""
    
    async def create(self, name: str, url: str, **kwargs) -> Target:
        """Create a new target"""
        with self.get_session() as session:
            target = Target(name=name, url=url, **kwargs)
            session.add(target)
            session.commit()
            session.refresh(target)
            return target
    
    async def get_by_id(self, target_id: int) -> Optional[Target]:
        """Get target by ID"""
        with self.get_session() as session:
            return session.query(Target).filter(Target.id == target_id).first()
    
    async def get_by_url(self, url: str) -> Optional[Target]:
        """Get target by URL"""
        with self.get_session() as session:
            return session.query(Target).filter(Target.url == url).first()
    
    async def get_all(self) -> List[Target]:
        """Get all targets"""
        with self.get_session() as session:
            return session.query(Target).all()


class ScanRepository(BaseRepository):
    """Repository for Scan operations"""
    
    async def create(self, target_id: int, scan_types: List[str] = None) -> Scan:
        """Create a new scan"""
        with self.get_session() as session:
            scan = Scan(
                target_id=target_id,
                status=ScanStatusEnum.PENDING,
                scan_types=scan_types or ["sql_injection", "xss", "idor"]
            )
            session.add(scan)
            session.commit()
            session.refresh(scan)
            return scan
    
    async def get_by_id(self, scan_id: int) -> Optional[Scan]:
        """Get scan by ID"""
        with self.get_session() as session:
            return session.query(Scan).filter(Scan.id == scan_id).first()
    
    async def update_status(
        self,
        scan_id: int,
        status: ScanStatusEnum,
        **kwargs
    ):
        """Update scan status"""
        with self.get_session() as session:
            scan = session.query(Scan).filter(Scan.id == scan_id).first()
            if scan:
                scan.status = status
                
                if status == ScanStatusEnum.RUNNING and not scan.started_at:
                    scan.started_at = datetime.utcnow()
                
                if status == ScanStatusEnum.COMPLETED:
                    scan.completed_at = datetime.utcnow()
                
                for key, value in kwargs.items():
                    if hasattr(scan, key):
                        setattr(scan, key, value)
                
                session.commit()
    
    async def save_reconnaissance_data(self, scan_id: int, data: Dict[str, Any]):
        """Save reconnaissance data for a scan"""
        with self.get_session() as session:
            recon = ReconnaissanceData(
                scan_id=scan_id,
                endpoints=data.get("endpoints"),
                forms=data.get("forms"),
                parameters=data.get("parameters"),
                cookies=data.get("cookies"),
                headers=data.get("headers"),
                tech_stack=data.get("tech_stack"),
                attack_surface_map=data.get("attack_surface")
            )
            session.add(recon)
            session.commit()
    
    async def update_vulnerability_counts(self, scan_id: int, vulns: List):
        """Update vulnerability counts for a scan"""
        with self.get_session() as session:
            scan = session.query(Scan).filter(Scan.id == scan_id).first()
            if scan:
                scan.vulnerabilities_found = len(vulns)
                scan.critical_count = sum(1 for v in vulns if v.severity.value == "critical")
                scan.high_count = sum(1 for v in vulns if v.severity.value == "high")
                scan.medium_count = sum(1 for v in vulns if v.severity.value == "medium")
                scan.low_count = sum(1 for v in vulns if v.severity.value == "low")
                session.commit()
    
    async def get_report(self, scan_id: int) -> Optional[Dict]:
        """Get report for a scan"""
        with self.get_session() as session:
            report = session.query(Report).filter(Report.scan_id == scan_id).first()
            if report:
                return {"content": report.content, "title": report.title}
            return None


class VulnerabilityRepository(BaseRepository):
    """Repository for Vulnerability operations"""
    
    async def create(self, scan_id: int, target_id: int = None, **kwargs) -> Vulnerability:
        """Create a new vulnerability"""
        with self.get_session() as session:
            # Get target_id from scan if not provided
            if not target_id:
                scan = session.query(Scan).filter(Scan.id == scan_id).first()
                target_id = scan.target_id if scan else 1
            
            vuln = Vulnerability(
                scan_id=scan_id,
                target_id=target_id,
                **kwargs
            )
            session.add(vuln)
            session.commit()
            session.refresh(vuln)
            return vuln
    
    async def get_by_scan(self, scan_id: int) -> List[Vulnerability]:
        """Get all vulnerabilities for a scan"""
        with self.get_session() as session:
            return session.query(Vulnerability).filter(
                Vulnerability.scan_id == scan_id
            ).all()
    
    async def get_by_id(self, vuln_id: int) -> Optional[Vulnerability]:
        """Get vulnerability by ID"""
        with self.get_session() as session:
            return session.query(Vulnerability).filter(
                Vulnerability.id == vuln_id
            ).first()
    
    async def mark_verified(self, vuln_id: int, verified: bool = True):
        """Mark a vulnerability as verified"""
        with self.get_session() as session:
            vuln = session.query(Vulnerability).filter(
                Vulnerability.id == vuln_id
            ).first()
            if vuln:
                vuln.is_verified = verified
                session.commit()


class ReportRepository(BaseRepository):
    """Repository for Report operations"""
    
    async def create(self, scan_id: int, **kwargs) -> Report:
        """Create a new report"""
        with self.get_session() as session:
            report = Report(scan_id=scan_id, **kwargs)
            session.add(report)
            session.commit()
            session.refresh(report)
            return report
    
    async def get_by_scan(self, scan_id: int) -> Optional[Report]:
        """Get report for a scan"""
        with self.get_session() as session:
            return session.query(Report).filter(Report.scan_id == scan_id).first()
