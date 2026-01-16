"""
Base scanner infrastructure for vulnerability detection.
"""

from abc import ABC, abstractmethod
from typing import Dict, List, Optional, Any
from dataclasses import dataclass, field
from enum import Enum
import asyncio
from loguru import logger
from src.utils.http_client import HTTPClient
from src.utils.rate_limiter import RateLimiter


class VulnerabilityType(Enum):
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


class Severity(Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


@dataclass
class Parameter:
    """Represents a testable parameter."""
    name: str
    value: str
    location: str  # query, body, header, cookie, path
    data_type: str = "string"


@dataclass
class ScanTarget:
    """Target endpoint for vulnerability scanning."""
    url: str
    method: str = "GET"
    parameters: Dict[str, str] = field(default_factory=dict)
    headers: Dict[str, str] = field(default_factory=dict)
    cookies: Dict[str, str] = field(default_factory=dict)
    body: Optional[str] = None
    content_type: str = "application/x-www-form-urlencoded"
    
    def get_all_parameters(self) -> List[Parameter]:
        """Extract all testable parameters from target."""
        params = []
        
        for name, value in self.parameters.items():
            params.append(Parameter(name=name, value=str(value), location="query"))
        
        for name, value in self.headers.items():
            if name.lower() not in ['host', 'content-length', 'user-agent']:
                params.append(Parameter(name=name, value=str(value), location="header"))
        
        for name, value in self.cookies.items():
            params.append(Parameter(name=name, value=str(value), location="cookie"))
        
        return params


@dataclass
class Evidence:
    """Evidence supporting vulnerability detection."""
    request: str
    response: str
    payload: str
    response_time_ms: int
    indicator: str


@dataclass
class VulnerabilityResult:
    """Detailed vulnerability finding."""
    found: bool
    vulnerability_type: VulnerabilityType
    severity: Severity
    confidence: float
    title: str
    description: str
    url: str
    parameter: str
    method: str
    evidence: Evidence
    remediation: str
    cvss_score: Optional[float] = None
    cwe_id: Optional[str] = None
    references: List[str] = field(default_factory=list)
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for serialization."""
        return {
            "found": self.found,
            "type": self.vulnerability_type.value,
            "severity": self.severity.value,
            "confidence": self.confidence,
            "title": self.title,
            "description": self.description,
            "url": self.url,
            "parameter": self.parameter,
            "method": self.method,
            "payload": self.evidence.payload,
            "request": self.evidence.request,
            "response": self.evidence.response[:2000],
            "indicator": self.evidence.indicator,
            "remediation": self.remediation,
            "cvss_score": self.cvss_score,
            "cwe_id": self.cwe_id,
            "references": self.references
        }


class BaseScanner(ABC):
    """
    Abstract base class for vulnerability scanners.
    
    Provides common infrastructure for HTTP requests, rate limiting,
    and result formatting.
    """
    
    vulnerability_type: VulnerabilityType = None
    
    def __init__(self, requests_per_second: int = 5):
        self.http_client: Optional[HTTPClient] = None
        self.rate_limiter = RateLimiter(requests_per_second=requests_per_second)
        self.results: List[VulnerabilityResult] = []
        
    async def __aenter__(self):
        self.http_client = HTTPClient(timeout=30, verify_ssl=False)
        await self.http_client.__aenter__()
        return self
        
    async def __aexit__(self, exc_type, exc_val, exc_tb):
        if self.http_client:
            await self.http_client.__aexit__(exc_type, exc_val, exc_tb)
    
    @abstractmethod
    async def scan(self, target: ScanTarget) -> List[VulnerabilityResult]:
        """
        Execute vulnerability scan on target.
        
        Args:
            target: ScanTarget with URL and parameters to test
            
        Returns:
            List of detected vulnerabilities
        """
        pass
    
    async def send_payload(
        self,
        target: ScanTarget,
        parameter: str,
        payload: str,
        location: str = "query"
    ) -> Dict[str, Any]:
        """
        Send payload to target by injecting into specified parameter.
        
        Args:
            target: Base target configuration
            parameter: Parameter name to inject into
            payload: Payload string to inject
            location: Where the parameter is located (query, body, header, cookie)
            
        Returns:
            Response dictionary with status_code, body, headers, elapsed_ms
        """
        await self.rate_limiter.acquire()
        
        headers = dict(target.headers)
        cookies = dict(target.cookies)
        params = dict(target.parameters)
        data = None
        
        if location == "query":
            params[parameter] = payload
        elif location == "body":
            params[parameter] = payload
            data = params
            params = {}
        elif location == "header":
            headers[parameter] = payload
        elif location == "cookie":
            cookies[parameter] = payload
        
        try:
            if target.method.upper() == "GET":
                response = await self.http_client.get(
                    target.url,
                    params=params,
                    headers=headers,
                    cookies=cookies
                )
            else:
                response = await self.http_client.post(
                    target.url,
                    params=params if target.method.upper() == "GET" else None,
                    data=data,
                    headers=headers,
                    cookies=cookies
                )
            
            return response
            
        except Exception as e:
            logger.warning(f"Payload delivery failed: {parameter}={payload[:50]}... - {e}")
            return {
                "status_code": 0,
                "headers": {},
                "body": "",
                "elapsed_ms": 0,
                "error": str(e)
            }
    
    def format_request(self, target: ScanTarget, payload: str, parameter: str) -> str:
        """Format request for evidence logging."""
        lines = [
            f"{target.method} {target.url}",
            f"Parameter: {parameter}",
            f"Payload: {payload}"
        ]
        if target.headers:
            lines.append("Headers: " + str(dict(list(target.headers.items())[:5])))
        return "\n".join(lines)
    
    def format_response(self, response: Dict[str, Any], max_body: int = 1000) -> str:
        """Format response for evidence logging."""
        status = response.get("status_code", "N/A")
        body = response.get("body", "")[:max_body]
        elapsed = response.get("elapsed_ms", 0)
        return f"Status: {status}\nTime: {elapsed}ms\n\n{body}"
    
    def create_result(
        self,
        target: ScanTarget,
        parameter: str,
        payload: str,
        response: Dict[str, Any],
        severity: Severity,
        confidence: float,
        title: str,
        description: str,
        indicator: str,
        remediation: str,
        cvss_score: float = None,
        cwe_id: str = None
    ) -> VulnerabilityResult:
        """Create standardized vulnerability result."""
        
        evidence = Evidence(
            request=self.format_request(target, payload, parameter),
            response=self.format_response(response),
            payload=payload,
            response_time_ms=response.get("elapsed_ms", 0),
            indicator=indicator
        )
        
        return VulnerabilityResult(
            found=True,
            vulnerability_type=self.vulnerability_type,
            severity=severity,
            confidence=confidence,
            title=title,
            description=description,
            url=target.url,
            parameter=parameter,
            method=target.method,
            evidence=evidence,
            remediation=remediation,
            cvss_score=cvss_score,
            cwe_id=cwe_id
        )
