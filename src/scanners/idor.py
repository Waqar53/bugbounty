"""
Insecure Direct Object Reference (IDOR) vulnerability scanner.

Detects unauthorized access to resources through ID manipulation.
"""

import re
from typing import List, Optional, Dict, Any
from loguru import logger
from src.scanners.base_scanner import (
    BaseScanner, ScanTarget, VulnerabilityResult,
    VulnerabilityType, Severity
)


class IDORScanner(BaseScanner):
    """
    Production IDOR scanner for access control testing.
    
    Detects:
    - Sequential ID enumeration
    - UUID/GUID prediction
    - Horizontal privilege escalation
    - Vertical privilege escalation patterns
    """
    
    vulnerability_type = VulnerabilityType.IDOR
    
    # Patterns indicating ID-like parameters
    ID_PATTERNS = [
        r'(?i)^id$',
        r'(?i).*_id$',
        r'(?i).*Id$',
        r'(?i)^user.*',
        r'(?i)^account.*',
        r'(?i)^profile.*',
        r'(?i)^order.*',
        r'(?i)^invoice.*',
        r'(?i)^document.*',
        r'(?i)^file.*',
        r'(?i)^record.*',
        r'(?i)^key$',
        r'(?i)^ref$',
        r'(?i)^uuid$',
        r'(?i)^guid$',
    ]
    
    # Common data indicators in responses
    SENSITIVE_PATTERNS = [
        r'email["\s:]+["\']?[\w\.-]+@[\w\.-]+',
        r'phone["\s:]+["\']?[\d\-\+\(\)\s]+',
        r'address["\s:]+["\']?[\w\s,\.-]+',
        r'ssn["\s:]+["\']?[\d\-]+',
        r'credit["\s:]+["\']?[\d\-\s]+',
        r'password["\s:]+',
        r'secret["\s:]+',
        r'token["\s:]+',
        r'api[_-]?key["\s:]+',
        r'balance["\s:]+["\']?[\d\.,]+',
    ]
    
    async def scan(self, target: ScanTarget) -> List[VulnerabilityResult]:
        """Execute IDOR vulnerability scan."""
        
        logger.info(f"IDOR scan: {target.url}")
        
        results = []
        parameters = target.get_all_parameters()
        
        # Find ID-like parameters
        id_params = self._identify_id_parameters(parameters)
        
        if not id_params:
            logger.debug("No ID-like parameters identified")
            return results
        
        for param in id_params:
            # Test based on value type
            if self._is_numeric(param.value):
                result = await self._test_sequential_ids(target, param)
            elif self._is_uuid(param.value):
                result = await self._test_uuid_manipulation(target, param)
            else:
                result = await self._test_enumeration(target, param)
            
            if result:
                results.append(result)
        
        logger.info(f"IDOR scan complete: {len(results)} findings")
        return results
    
    def _identify_id_parameters(self, parameters) -> List:
        """Identify parameters that likely represent object IDs."""
        
        id_params = []
        
        for param in parameters:
            # Check parameter name
            for pattern in self.ID_PATTERNS:
                if re.match(pattern, param.name):
                    id_params.append(param)
                    break
            else:
                # Check if value looks like an ID
                if self._is_numeric(param.value) or self._is_uuid(param.value):
                    id_params.append(param)
        
        return id_params
    
    def _is_numeric(self, value: str) -> bool:
        """Check if value is numeric."""
        return value.isdigit()
    
    def _is_uuid(self, value: str) -> bool:
        """Check if value matches UUID format."""
        uuid_pattern = r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
        return bool(re.match(uuid_pattern, value, re.IGNORECASE))
    
    async def _test_sequential_ids(
        self,
        target: ScanTarget,
        param
    ) -> Optional[VulnerabilityResult]:
        """Test for IDOR via sequential ID manipulation."""
        
        original_id = int(param.value)
        
        # Get baseline response
        baseline = await self.send_payload(target, param.name, param.value, param.location)
        
        if baseline.get("status_code") not in [200, 201, 202, 204]:
            return None
        
        baseline_body = baseline.get("body", "")
        baseline_len = len(baseline_body)
        
        # Extract any identifying info from baseline
        baseline_markers = self._extract_identifiers(baseline_body)
        
        # Test different IDs
        test_ids = []
        
        # Previous IDs
        for i in [1, 2, 5, 10]:
            if original_id - i > 0:
                test_ids.append(original_id - i)
        
        # Next IDs
        for i in [1, 2, 5, 10]:
            test_ids.append(original_id + i)
        
        # Common test IDs
        test_ids.extend([1, 2, 0, 100, 1000])
        
        # Remove duplicates and original
        test_ids = list(set(test_ids))
        if original_id in test_ids:
            test_ids.remove(original_id)
        
        unauthorized_access = []
        
        for test_id in test_ids[:10]:  # Limit to 10 tests
            response = await self.send_payload(
                target, param.name, str(test_id), param.location
            )
            
            status = response.get("status_code")
            body = response.get("body", "")
            body_len = len(body)
            
            # Check for successful unauthorized access
            if status in [200, 201] and body_len > 100:
                # Check if response contains different data
                response_markers = self._extract_identifiers(body)
                
                # Different content indicates IDOR
                if self._is_different_resource(baseline_markers, response_markers, baseline_body, body):
                    # Check for sensitive data
                    has_sensitive = self._contains_sensitive_data(body)
                    
                    unauthorized_access.append({
                        "id": test_id,
                        "status": status,
                        "length": body_len,
                        "sensitive": has_sensitive
                    })
        
        if unauthorized_access:
            has_sensitive = any(a["sensitive"] for a in unauthorized_access)
            severity = Severity.CRITICAL if has_sensitive else Severity.HIGH
            
            return self.create_result(
                target=target,
                parameter=param.name,
                payload=f"Tested IDs: {[a['id'] for a in unauthorized_access[:5]]}",
                response=baseline,
                severity=severity,
                confidence=0.85,
                title=f"IDOR Vulnerability: {param.name}",
                description=(
                    f"The parameter '{param.name}' allows unauthorized access to resources "
                    f"belonging to other users. {len(unauthorized_access)} different resources "
                    f"were accessible by modifying the ID value."
                    + (" Sensitive data was exposed." if has_sensitive else "")
                ),
                indicator=f"Accessed {len(unauthorized_access)} unauthorized resources",
                remediation=(
                    "Implement proper authorization checks. Verify the requesting user "
                    "has permission to access each resource. Use indirect object references "
                    "or implement access control lists."
                ),
                cvss_score=8.6 if has_sensitive else 7.5,
                cwe_id="CWE-639"
            )
        
        return None
    
    async def _test_uuid_manipulation(
        self,
        target: ScanTarget,
        param
    ) -> Optional[VulnerabilityResult]:
        """Test for IDOR via UUID manipulation."""
        
        # Get baseline
        baseline = await self.send_payload(target, param.name, param.value, param.location)
        
        if baseline.get("status_code") not in [200, 201]:
            return None
        
        # Try common test UUIDs
        test_uuids = [
            "00000000-0000-0000-0000-000000000000",
            "11111111-1111-1111-1111-111111111111",
            "ffffffff-ffff-ffff-ffff-ffffffffffff",
            # Modify last character
            param.value[:-1] + ("0" if param.value[-1] != "0" else "1"),
        ]
        
        for test_uuid in test_uuids:
            response = await self.send_payload(
                target, param.name, test_uuid, param.location
            )
            
            status = response.get("status_code")
            body = response.get("body", "")
            
            if status in [200, 201] and len(body) > 100:
                if body != baseline.get("body", ""):
                    return self.create_result(
                        target=target,
                        parameter=param.name,
                        payload=test_uuid,
                        response=response,
                        severity=Severity.HIGH,
                        confidence=0.75,
                        title=f"IDOR via UUID: {param.name}",
                        description=(
                            f"The parameter '{param.name}' allows access to other resources "
                            f"using predictable or guessable UUID values."
                        ),
                        indicator=f"Accessed different resource with UUID: {test_uuid}",
                        remediation=(
                            "Use truly random UUIDs (v4). Implement proper authorization "
                            "checks regardless of ID format."
                        ),
                        cvss_score=7.5,
                        cwe_id="CWE-639"
                    )
        
        return None
    
    async def _test_enumeration(
        self,
        target: ScanTarget,
        param
    ) -> Optional[VulnerabilityResult]:
        """Test for IDOR via general enumeration."""
        
        baseline = await self.send_payload(target, param.name, param.value, param.location)
        
        if baseline.get("status_code") not in [200, 201]:
            return None
        
        # Try common test values
        test_values = ["admin", "user", "test", "1", "guest"]
        
        for test_val in test_values:
            if test_val == param.value:
                continue
            
            response = await self.send_payload(target, param.name, test_val, param.location)
            
            if response.get("status_code") in [200, 201]:
                body = response.get("body", "")
                if len(body) > 100 and body != baseline.get("body", ""):
                    return self.create_result(
                        target=target,
                        parameter=param.name,
                        payload=test_val,
                        response=response,
                        severity=Severity.HIGH,
                        confidence=0.70,
                        title=f"IDOR via Enumeration: {param.name}",
                        description=(
                            f"The parameter '{param.name}' allows access to resources "
                            f"using enumerable identifiers."
                        ),
                        indicator=f"Accessed resource with value: {test_val}",
                        remediation="Implement proper authorization checks.",
                        cvss_score=7.5,
                        cwe_id="CWE-639"
                    )
        
        return None
    
    def _extract_identifiers(self, body: str) -> Dict[str, Any]:
        """Extract identifying information from response."""
        
        markers = {}
        
        email_match = re.search(r'[\w\.-]+@[\w\.-]+\.\w+', body)
        if email_match:
            markers["email"] = email_match.group()
        
        id_match = re.search(r'"id"\s*:\s*(\d+)', body)
        if id_match:
            markers["id"] = id_match.group(1)
        
        name_match = re.search(r'"name"\s*:\s*"([^"]+)"', body)
        if name_match:
            markers["name"] = name_match.group(1)
        
        return markers
    
    def _is_different_resource(
        self,
        baseline_markers: Dict,
        response_markers: Dict,
        baseline_body: str,
        response_body: str
    ) -> bool:
        """Determine if responses represent different resources."""
        
        # Check if any identifiers differ
        for key in baseline_markers:
            if key in response_markers and baseline_markers[key] != response_markers[key]:
                return True
        
        # Check content length difference
        len_diff = abs(len(baseline_body) - len(response_body))
        if len_diff > 100:
            return True
        
        # Check if bodies are different
        if baseline_body != response_body and len(response_body) > 50:
            return True
        
        return False
    
    def _contains_sensitive_data(self, body: str) -> bool:
        """Check if response contains sensitive data patterns."""
        
        for pattern in self.SENSITIVE_PATTERNS:
            if re.search(pattern, body, re.IGNORECASE):
                return True
        return False
