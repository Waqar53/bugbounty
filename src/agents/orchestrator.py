"""
Fast scan orchestrator - simplified for reliable execution.
"""

from typing import List, Dict, Optional, Any
from datetime import datetime
import asyncio
from urllib.parse import urlparse, parse_qs
from loguru import logger
from src.scanners.base_scanner import ScanTarget, VulnerabilityResult, Severity
from src.scanners.sql_injection import SQLInjectionScanner
from src.scanners.xss import XSSScanner
from src.scanners.idor import IDORScanner
from src.scanners.ssrf import SSRFScanner
from src.agents.report_generator import ReportGenerator


class ScanOrchestrator:
    """
    Fast vulnerability scanning without heavy crawling.
    Directly tests the provided URL and its parameters.
    """
    
    SCANNER_MAP = {
        "sql_injection": SQLInjectionScanner,
        "xss": XSSScanner,
        "idor": IDORScanner,
        "ssrf": SSRFScanner,
    }
    
    def __init__(self, scan_id: int = None):
        self.scan_id = scan_id
        self.vulnerabilities: List[VulnerabilityResult] = []
        
    async def execute(
        self,
        target_url: str,
        scan_types: Optional[List[str]] = None,
        max_depth: int = 2,
        max_endpoints: int = 20
    ) -> Dict[str, Any]:
        """Execute fast vulnerability scan."""
        
        logger.info(f"Scan started: {target_url}")
        start_time = datetime.utcnow()
        
        try:
            # Update status
            await self._update_status("running")
            
            # Parse URL to extract parameters
            targets = self._create_targets(target_url)
            
            if not targets:
                logger.warning("No testable parameters found")
                return self._result(target_url, start_time, "completed")
            
            # Run scanners
            scan_types = scan_types or list(self.SCANNER_MAP.keys())
            await self._run_scanners(targets, scan_types)
            
            # Deduplicate results
            unique = self._deduplicate()
            
            # Generate reports
            duration = int((datetime.utcnow() - start_time).total_seconds())
            
            # Save to database
            await self._save_results(unique, duration)
            
            logger.info(f"Scan completed: {len(unique)} vulnerabilities in {duration}s")
            
            return self._result(target_url, start_time, "completed", unique)
            
        except Exception as e:
            logger.error(f"Scan failed: {e}")
            await self._update_status("failed", str(e))
            return self._result(target_url, start_time, "failed", error=str(e))
    
    def _create_targets(self, url: str) -> List[ScanTarget]:
        """Create scan targets from URL."""
        
        targets = []
        parsed = urlparse(url)
        
        # Extract query parameters
        params = parse_qs(parsed.query)
        flat_params = {k: v[0] if v else "" for k, v in params.items()}
        
        # Create base target
        base_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
        
        if flat_params:
            targets.append(ScanTarget(
                url=base_url,
                method="GET",
                parameters=flat_params
            ))
        else:
            # Add common test parameters if none exist
            targets.append(ScanTarget(
                url=base_url,
                method="GET",
                parameters={"id": "1", "search": "test", "page": "1"}
            ))
        
        logger.info(f"Created {len(targets)} scan targets with {len(flat_params)} parameters")
        return targets
    
    async def _run_scanners(self, targets: List[ScanTarget], scan_types: List[str]):
        """Run all enabled scanners on targets."""
        
        for scanner_name in scan_types:
            if scanner_name not in self.SCANNER_MAP:
                continue
                
            scanner_class = self.SCANNER_MAP[scanner_name]
            logger.info(f"Running {scanner_name} scanner")
            
            try:
                async with scanner_class() as scanner:
                    for target in targets:
                        try:
                            results = await asyncio.wait_for(
                                scanner.scan(target),
                                timeout=60  # 60 second timeout per scan
                            )
                            self.vulnerabilities.extend(results)
                            
                            for r in results:
                                logger.info(f"FOUND: {r.title} ({r.severity.value})")
                                
                        except asyncio.TimeoutError:
                            logger.warning(f"Scanner timeout: {scanner_name} on {target.url}")
                        except Exception as e:
                            logger.warning(f"Scanner error: {e}")
                            
            except Exception as e:
                logger.error(f"Failed to initialize {scanner_name}: {e}")
    
    def _deduplicate(self) -> List[VulnerabilityResult]:
        """Remove duplicate findings."""
        
        seen = set()
        unique = []
        
        for vuln in self.vulnerabilities:
            key = (vuln.url, vuln.parameter, vuln.vulnerability_type.value)
            if key not in seen:
                seen.add(key)
                unique.append(vuln)
        
        return unique
    
    async def _update_status(self, status: str, error: str = None):
        """Update scan status in database."""
        
        if not self.scan_id:
            return
            
        try:
            from src.database.repositories import ScanRepository
            from src.database.models import ScanStatusEnum
            
            repo = ScanRepository()
            status_enum = ScanStatusEnum[status.upper()]
            await repo.update_status(self.scan_id, status_enum, error_log=error)
        except Exception as e:
            logger.debug(f"Status update skipped: {e}")
    
    async def _save_results(self, vulnerabilities: List[VulnerabilityResult], duration: int):
        """Save scan results to database."""
        
        if not self.scan_id:
            return
            
        try:
            from src.database.repositories import ScanRepository, VulnerabilityRepository
            from src.database.models import ScanStatusEnum
            
            vuln_repo = VulnerabilityRepository()
            
            for vuln in vulnerabilities:
                await vuln_repo.create(
                    scan_id=self.scan_id,
                    title=vuln.title,
                    vulnerability_type=vuln.vulnerability_type.value,
                    severity=vuln.severity.value,
                    cvss_score=vuln.cvss_score,
                    cwe_id=vuln.cwe_id,
                    url=vuln.url,
                    parameter=vuln.parameter,
                    method=vuln.method,
                    description=vuln.description,
                    proof_of_concept=vuln.evidence.payload,
                    request_data=vuln.evidence.request,
                    response_data=vuln.evidence.response[:3000],
                    remediation=vuln.remediation,
                    ai_confidence_score=vuln.confidence,
                    ai_reasoning=vuln.evidence.indicator
                )
            
            scan_repo = ScanRepository()
            await scan_repo.update_status(
                self.scan_id,
                ScanStatusEnum.COMPLETED,
                duration_seconds=duration,
                vulnerabilities_found=len(vulnerabilities)
            )
            
        except Exception as e:
            logger.debug(f"Save results skipped: {e}")
    
    def _result(
        self,
        target: str,
        start: datetime,
        status: str,
        vulns: List[VulnerabilityResult] = None,
        error: str = None
    ) -> Dict[str, Any]:
        """Create result dictionary."""
        
        vulns = vulns or []
        duration = int((datetime.utcnow() - start).total_seconds())
        
        stats = {
            "total": len(vulns),
            "critical": sum(1 for v in vulns if v.severity == Severity.CRITICAL),
            "high": sum(1 for v in vulns if v.severity == Severity.HIGH),
            "medium": sum(1 for v in vulns if v.severity == Severity.MEDIUM),
            "low": sum(1 for v in vulns if v.severity == Severity.LOW)
        }
        
        return {
            "scan_id": self.scan_id,
            "status": status,
            "target": target,
            "duration_seconds": duration,
            "vulnerabilities_found": len(vulns),
            "statistics": stats,
            "error": error,
            "vulnerabilities": [v.to_dict() for v in vulns]
        }
