"""
Security assessment report generator.
"""

from typing import List, Dict, Any
from datetime import datetime
from loguru import logger
from src.scanners.base_scanner import VulnerabilityResult, Severity


class ReportGenerator:
    """
    Generate security assessment reports.
    
    Produces:
    - Executive summary for stakeholders
    - Technical report for developers
    - Remediation priority matrix
    """
    
    @staticmethod
    def generate_executive_summary(
        target_url: str,
        vulnerabilities: List[VulnerabilityResult],
        scan_duration_seconds: int
    ) -> str:
        """Generate executive summary for non-technical stakeholders."""
        
        total = len(vulnerabilities)
        critical = sum(1 for v in vulnerabilities if v.severity == Severity.CRITICAL)
        high = sum(1 for v in vulnerabilities if v.severity == Severity.HIGH)
        medium = sum(1 for v in vulnerabilities if v.severity == Severity.MEDIUM)
        low = sum(1 for v in vulnerabilities if v.severity == Severity.LOW)
        
        risk_level = "Critical" if critical > 0 else "High" if high > 0 else "Medium" if medium > 0 else "Low"
        
        summary = f"""# Security Assessment - Executive Summary

**Target:** {target_url}
**Date:** {datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')}
**Duration:** {scan_duration_seconds} seconds

## Risk Overview

**Overall Risk Level:** {risk_level}

| Severity | Count |
|----------|-------|
| Critical | {critical} |
| High | {high} |
| Medium | {medium} |
| Low | {low} |
| **Total** | **{total}** |

## Key Findings

"""
        
        if critical > 0:
            summary += "### Critical Issues Requiring Immediate Attention\n\n"
            for v in vulnerabilities:
                if v.severity == Severity.CRITICAL:
                    summary += f"- **{v.title}**: {v.description[:150]}...\n"
            summary += "\n"
        
        if high > 0:
            summary += "### High Priority Issues\n\n"
            for v in vulnerabilities:
                if v.severity == Severity.HIGH:
                    summary += f"- **{v.title}**: {v.description[:150]}...\n"
            summary += "\n"
        
        summary += """## Recommendations

1. Address all critical and high severity findings immediately
2. Implement input validation and output encoding
3. Review access control mechanisms
4. Enable security headers and CSP
5. Schedule follow-up assessment after remediation
"""
        
        return summary
    
    @staticmethod
    def generate_technical_report(
        target_url: str,
        vulnerabilities: List[VulnerabilityResult],
        tech_stack: Dict[str, Any] = None
    ) -> str:
        """Generate detailed technical report for development team."""
        
        report = f"""# Technical Security Assessment Report

**Target:** {target_url}
**Date:** {datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')}
**Total Findings:** {len(vulnerabilities)}

"""
        
        if tech_stack:
            report += f"""## Technology Stack

- Server: {tech_stack.get('server', 'Unknown')}
- Framework: {tech_stack.get('framework', 'Unknown')}
- CMS: {tech_stack.get('cms', 'None')}
- WAF: {tech_stack.get('waf', 'None')}

"""
        
        report += "## Vulnerability Details\n\n"
        
        # Sort by severity
        severity_order = {
            Severity.CRITICAL: 0,
            Severity.HIGH: 1,
            Severity.MEDIUM: 2,
            Severity.LOW: 3,
            Severity.INFO: 4
        }
        
        sorted_vulns = sorted(
            vulnerabilities, 
            key=lambda v: severity_order.get(v.severity, 5)
        )
        
        for i, vuln in enumerate(sorted_vulns, 1):
            report += f"""### {i}. {vuln.title}

**Severity:** {vuln.severity.value.upper()}
**Type:** {vuln.vulnerability_type.value}
**CVSS Score:** {vuln.cvss_score or 'N/A'}
**CWE:** {vuln.cwe_id or 'N/A'}
**Confidence:** {vuln.confidence * 100:.0f}%

**Affected Endpoint:**
- URL: `{vuln.url}`
- Method: {vuln.method}
- Parameter: `{vuln.parameter}`

**Description:**
{vuln.description}

**Proof of Concept:**
```
{vuln.evidence.payload}
```

**Detection Indicator:**
{vuln.evidence.indicator}

**Remediation:**
{vuln.remediation}

---

"""
        
        return report
    
    @staticmethod
    def generate_remediation_plan(
        vulnerabilities: List[VulnerabilityResult]
    ) -> Dict[str, Any]:
        """Generate prioritized remediation plan."""
        
        plan = {
            "immediate": [],
            "short_term": [],
            "medium_term": [],
            "long_term": [],
            "summary": {}
        }
        
        for vuln in vulnerabilities:
            item = {
                "title": vuln.title,
                "type": vuln.vulnerability_type.value,
                "parameter": vuln.parameter,
                "url": vuln.url,
                "remediation": vuln.remediation,
                "cwe": vuln.cwe_id
            }
            
            if vuln.severity == Severity.CRITICAL:
                plan["immediate"].append(item)
            elif vuln.severity == Severity.HIGH:
                plan["short_term"].append(item)
            elif vuln.severity == Severity.MEDIUM:
                plan["medium_term"].append(item)
            else:
                plan["long_term"].append(item)
        
        plan["summary"] = {
            "immediate_count": len(plan["immediate"]),
            "short_term_count": len(plan["short_term"]),
            "medium_term_count": len(plan["medium_term"]),
            "long_term_count": len(plan["long_term"]),
            "total": len(vulnerabilities)
        }
        
        return plan
    
    @staticmethod
    def generate_json_report(
        target_url: str,
        vulnerabilities: List[VulnerabilityResult],
        scan_metadata: Dict[str, Any] = None
    ) -> Dict[str, Any]:
        """Generate machine-readable JSON report."""
        
        return {
            "metadata": {
                "target": target_url,
                "scan_date": datetime.utcnow().isoformat(),
                "scanner_version": "1.0.0",
                **(scan_metadata or {})
            },
            "summary": {
                "total_vulnerabilities": len(vulnerabilities),
                "by_severity": {
                    "critical": sum(1 for v in vulnerabilities if v.severity == Severity.CRITICAL),
                    "high": sum(1 for v in vulnerabilities if v.severity == Severity.HIGH),
                    "medium": sum(1 for v in vulnerabilities if v.severity == Severity.MEDIUM),
                    "low": sum(1 for v in vulnerabilities if v.severity == Severity.LOW),
                    "info": sum(1 for v in vulnerabilities if v.severity == Severity.INFO)
                },
                "by_type": {}
            },
            "vulnerabilities": [v.to_dict() for v in vulnerabilities]
        }
