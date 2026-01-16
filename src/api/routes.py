"""
API routes for security scanning operations.
"""

from fastapi import APIRouter, HTTPException, BackgroundTasks
from pydantic import BaseModel, Field
from typing import List, Optional, Dict, Any
from loguru import logger
from src.agents.orchestrator import ScanOrchestrator
from src.database.repositories import ScanRepository, TargetRepository, VulnerabilityRepository

router = APIRouter()


class ScanRequest(BaseModel):
    """Request model for initiating a scan."""
    target_url: str = Field(..., description="Target URL to scan")
    scan_types: Optional[List[str]] = Field(
        default=None,
        description="Vulnerability types to scan for"
    )
    max_depth: int = Field(default=3, ge=1, le=10, description="Maximum crawl depth")


class ScanResponse(BaseModel):
    """Response model for scan initiation."""
    scan_id: int
    status: str
    message: str


class ScanStatus(BaseModel):
    """Response model for scan status."""
    scan_id: int
    status: str
    vulnerabilities_found: int
    started_at: Optional[str]
    completed_at: Optional[str]
    duration_seconds: Optional[int]


@router.post("/scans", response_model=ScanResponse)
async def create_scan(request: ScanRequest, background_tasks: BackgroundTasks):
    """
    Initiate a new security scan.
    
    The scan runs asynchronously. Use GET /scans/{scan_id} to check status.
    """
    
    logger.info(f"Scan request: {request.target_url}")
    
    try:
        target_repo = TargetRepository()
        target = await target_repo.create(
            name=request.target_url,
            url=request.target_url
        )
        
        scan_repo = ScanRepository()
        scan = await scan_repo.create(
            target_id=target.id,
            scan_types=request.scan_types or ["sql_injection", "xss", "idor", "ssrf"]
        )
        
        background_tasks.add_task(
            execute_scan,
            scan.id,
            request.target_url,
            request.scan_types,
            request.max_depth
        )
        
        return ScanResponse(
            scan_id=scan.id,
            status="started",
            message=f"Scan initiated for {request.target_url}"
        )
        
    except Exception as e:
        logger.error(f"Scan creation failed: {e}")
        raise HTTPException(status_code=500, detail=str(e))


async def execute_scan(
    scan_id: int,
    target_url: str,
    scan_types: List[str],
    max_depth: int
):
    """Background task for scan execution."""
    try:
        orchestrator = ScanOrchestrator(scan_id)
        await orchestrator.execute(target_url, scan_types, max_depth)
    except Exception as e:
        logger.error(f"Scan {scan_id} failed: {e}")


@router.get("/scans/{scan_id}")
async def get_scan_status(scan_id: int) -> Dict[str, Any]:
    """Get status of a scan."""
    
    scan_repo = ScanRepository()
    scan = await scan_repo.get_by_id(scan_id)
    
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    
    return {
        "scan_id": scan.id,
        "status": scan.status.value,
        "vulnerabilities_found": scan.vulnerabilities_found or 0,
        "started_at": scan.started_at.isoformat() if scan.started_at else None,
        "completed_at": scan.completed_at.isoformat() if scan.completed_at else None,
        "duration_seconds": scan.duration_seconds
    }


@router.get("/scans/{scan_id}/vulnerabilities")
async def get_vulnerabilities(scan_id: int) -> Dict[str, Any]:
    """Get all vulnerabilities for a scan."""
    
    vuln_repo = VulnerabilityRepository()
    vulns = await vuln_repo.get_by_scan(scan_id)
    
    return {
        "scan_id": scan_id,
        "total": len(vulns),
        "vulnerabilities": [
            {
                "id": v.id,
                "title": v.title,
                "type": v.vulnerability_type,
                "severity": v.severity,
                "cvss_score": v.cvss_score,
                "cwe_id": v.cwe_id,
                "url": v.url,
                "parameter": v.parameter,
                "description": v.description[:300] + "..." if len(v.description) > 300 else v.description,
                "confidence": v.ai_confidence_score
            }
            for v in vulns
        ]
    }


@router.get("/scans/{scan_id}/vulnerabilities/{vuln_id}")
async def get_vulnerability_detail(scan_id: int, vuln_id: int) -> Dict[str, Any]:
    """Get detailed information for a specific vulnerability."""
    
    vuln_repo = VulnerabilityRepository()
    vuln = await vuln_repo.get_by_id(vuln_id)
    
    if not vuln or vuln.scan_id != scan_id:
        raise HTTPException(status_code=404, detail="Vulnerability not found")
    
    return {
        "id": vuln.id,
        "title": vuln.title,
        "type": vuln.vulnerability_type,
        "severity": vuln.severity,
        "cvss_score": vuln.cvss_score,
        "cwe_id": vuln.cwe_id,
        "url": vuln.url,
        "parameter": vuln.parameter,
        "method": vuln.method,
        "description": vuln.description,
        "proof_of_concept": vuln.proof_of_concept,
        "request": vuln.request_data,
        "response": vuln.response_data[:3000] if vuln.response_data else None,
        "remediation": vuln.remediation,
        "confidence": vuln.ai_confidence_score,
        "indicator": vuln.ai_reasoning
    }


@router.get("/scans/{scan_id}/report")
async def get_scan_report(scan_id: int) -> Dict[str, Any]:
    """Get scan report with statistics."""
    
    vuln_repo = VulnerabilityRepository()
    vulns = await vuln_repo.get_by_scan(scan_id)
    
    return {
        "scan_id": scan_id,
        "total_vulnerabilities": len(vulns),
        "by_severity": {
            "critical": sum(1 for v in vulns if v.severity == "critical"),
            "high": sum(1 for v in vulns if v.severity == "high"),
            "medium": sum(1 for v in vulns if v.severity == "medium"),
            "low": sum(1 for v in vulns if v.severity == "low")
        },
        "by_type": {},
        "vulnerabilities": [
            {
                "title": v.title,
                "severity": v.severity,
                "type": v.vulnerability_type,
                "parameter": v.parameter,
                "remediation": v.remediation
            }
            for v in vulns
        ]
    }


@router.get("/targets")
async def list_targets() -> Dict[str, Any]:
    """List all scan targets."""
    
    target_repo = TargetRepository()
    targets = await target_repo.get_all()
    
    return {
        "total": len(targets),
        "targets": [
            {
                "id": t.id,
                "name": t.name,
                "url": t.url,
                "created_at": t.created_at.isoformat() if t.created_at else None
            }
            for t in targets
        ]
    }
