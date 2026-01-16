"""
Reconnaissance agent for target discovery and attack surface mapping.
"""

from typing import List, Dict, Any, Set
import re
from urllib.parse import urljoin, urlparse, parse_qs, urlencode
from loguru import logger
from bs4 import BeautifulSoup
from src.utils.http_client import HTTPClient
from src.utils.rate_limiter import RateLimiter


class ReconnaissanceAgent:
    """
    Target reconnaissance and attack surface discovery.
    
    Performs:
    - Endpoint crawling and discovery
    - Parameter extraction (URL, form, cookie, header)
    - Technology fingerprinting
    - Attack surface mapping
    """
    
    def __init__(self, requests_per_second: int = 5):
        self.rate_limiter = RateLimiter(requests_per_second=requests_per_second)
        self.visited_urls: Set[str] = set()
        self.discovered_endpoints: List[Dict[str, Any]] = []
        
    async def crawl(
        self,
        base_url: str,
        max_depth: int = 3,
        max_urls: int = 100
    ) -> List[Dict[str, Any]]:
        """
        Crawl target application to discover endpoints.
        
        Args:
            base_url: Starting URL for crawl
            max_depth: Maximum crawl depth
            max_urls: Maximum URLs to process
            
        Returns:
            List of discovered endpoints with parameters
        """
        
        logger.info(f"Starting crawl: {base_url}")
        
        # Ensure URL has scheme
        if not base_url.startswith(('http://', 'https://')):
            base_url = 'https://' + base_url
        
        to_visit = [(base_url, 0)]
        endpoints = []
        
        async with HTTPClient() as client:
            while to_visit and len(endpoints) < max_urls:
                current_url, depth = to_visit.pop(0)
                
                # Skip if already visited or too deep
                normalized_url = self._normalize_url(current_url)
                if normalized_url in self.visited_urls or depth > max_depth:
                    continue
                
                self.visited_urls.add(normalized_url)
                
                try:
                    await self.rate_limiter.acquire()
                    response = await client.get(current_url)
                    
                    if response.get("error"):
                        logger.debug(f"Failed to fetch: {current_url} - {response.get('error')}")
                        continue
                    
                    # Parse response
                    endpoint = self._parse_response(current_url, response)
                    endpoints.append(endpoint)
                    
                    # Extract new URLs if not at max depth
                    if depth < max_depth:
                        new_urls = self._extract_urls(response.get("body", ""), base_url)
                        for url in new_urls:
                            if self._normalize_url(url) not in self.visited_urls:
                                to_visit.append((url, depth + 1))
                                
                except Exception as e:
                    logger.debug(f"Error crawling {current_url}: {e}")
        
        self.discovered_endpoints = endpoints
        logger.info(f"Crawl complete: {len(endpoints)} endpoints discovered")
        return endpoints
    
    def _normalize_url(self, url: str) -> str:
        """Normalize URL for deduplication."""
        parsed = urlparse(url)
        # Remove fragment and normalize
        return f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
    
    def _parse_response(self, url: str, response: Dict[str, Any]) -> Dict[str, Any]:
        """Parse HTTP response to extract endpoint information."""
        
        body = response.get("body", "")
        headers = response.get("headers", {})
        parsed = urlparse(url)
        
        # Extract URL parameters
        query_params = parse_qs(parsed.query)
        parameters = {k: v[0] if v else "" for k, v in query_params.items()}
        
        # Parse HTML for forms and additional data
        soup = BeautifulSoup(body, "html.parser") if body else None
        
        forms = []
        if soup:
            forms = self._extract_forms(soup, url)
        
        # Extract cookies from response
        cookies = self._extract_cookies(headers)
        
        return {
            "url": url,
            "method": "GET",
            "parameters": parameters,
            "forms": forms,
            "cookies": cookies,
            "headers": {},
            "status_code": response.get("status_code"),
            "content_length": len(body),
            "content_type": headers.get("Content-Type", "")
        }
    
    def _extract_forms(self, soup: BeautifulSoup, base_url: str) -> List[Dict]:
        """Extract form data from HTML."""
        
        forms = []
        
        for form in soup.find_all("form"):
            action = form.get("action", "")
            action_url = urljoin(base_url, action) if action else base_url
            method = form.get("method", "GET").upper()
            
            inputs = {}
            for element in form.find_all(["input", "textarea", "select"]):
                name = element.get("name")
                if name:
                    input_type = element.get("type", "text")
                    value = element.get("value", "")
                    inputs[name] = {
                        "type": input_type,
                        "value": value
                    }
            
            if inputs:
                forms.append({
                    "action": action_url,
                    "method": method,
                    "inputs": inputs
                })
        
        return forms
    
    def _extract_urls(self, html: str, base_url: str) -> List[str]:
        """Extract URLs from HTML content."""
        
        urls = set()
        base_domain = urlparse(base_url).netloc
        
        if not html:
            return []
        
        soup = BeautifulSoup(html, "html.parser")
        
        # Extract from href attributes
        for tag in soup.find_all(["a", "link"], href=True):
            href = tag.get("href", "")
            if href and not href.startswith(("#", "javascript:", "mailto:", "tel:")):
                full_url = urljoin(base_url, href)
                if urlparse(full_url).netloc == base_domain:
                    urls.add(full_url)
        
        # Extract from form actions
        for form in soup.find_all("form", action=True):
            action = form.get("action", "")
            if action:
                full_url = urljoin(base_url, action)
                if urlparse(full_url).netloc == base_domain:
                    urls.add(full_url)
        
        return list(urls)
    
    def _extract_cookies(self, headers: Dict[str, str]) -> Dict[str, str]:
        """Extract cookies from response headers."""
        
        cookies = {}
        set_cookie = headers.get("Set-Cookie", "")
        
        if set_cookie:
            # Handle multiple cookies
            cookie_parts = set_cookie.split(",")
            for part in cookie_parts:
                if "=" in part:
                    # Extract name=value, ignore attributes
                    cookie_data = part.split(";")[0].strip()
                    if "=" in cookie_data:
                        name, value = cookie_data.split("=", 1)
                        cookies[name.strip()] = value.strip()
        
        return cookies
    
    async def fingerprint(self, url: str) -> Dict[str, Any]:
        """
        Fingerprint target technology stack.
        
        Returns:
            Technology information including server, framework, CMS
        """
        
        async with HTTPClient() as client:
            response = await client.get(url)
            
            if response.get("error"):
                return {"error": response.get("error")}
            
            headers = response.get("headers", {})
            body = response.get("body", "")
            
            return {
                "server": self._detect_server(headers),
                "framework": self._detect_framework(headers, body),
                "cms": self._detect_cms(body),
                "waf": self._detect_waf(headers, body),
                "technologies": self._detect_technologies(headers, body)
            }
    
    def _detect_server(self, headers: Dict) -> str:
        """Detect web server from headers."""
        return headers.get("Server", "Unknown")
    
    def _detect_framework(self, headers: Dict, body: str) -> str:
        """Detect web framework."""
        
        powered_by = headers.get("X-Powered-By", "").lower()
        
        framework_patterns = {
            "ASP.NET": [r"asp\.net", r"__viewstate", r"\.aspx"],
            "PHP": [r"x-powered-by.*php", r"\.php"],
            "Django": [r"csrfmiddlewaretoken", r"django"],
            "Rails": [r"x-powered-by.*phusion", r"rails"],
            "Express": [r"x-powered-by.*express"],
            "Laravel": [r"laravel", r"x-csrf"],
            "Spring": [r"x-application-context", r"spring"],
            "Flask": [r"werkzeug"],
        }
        
        combined = powered_by + " " + body.lower()
        
        for framework, patterns in framework_patterns.items():
            for pattern in patterns:
                if re.search(pattern, combined, re.IGNORECASE):
                    return framework
        
        return "Unknown"
    
    def _detect_cms(self, body: str) -> str:
        """Detect content management system."""
        
        cms_patterns = {
            "WordPress": [r"wp-content", r"wp-includes", r"wordpress"],
            "Drupal": [r"drupal", r"sites/all", r"sites/default"],
            "Joomla": [r"joomla", r"/components/com_"],
            "Magento": [r"magento", r"/skin/frontend/"],
            "Shopify": [r"shopify", r"cdn\.shopify\.com"],
        }
        
        body_lower = body.lower()
        
        for cms, patterns in cms_patterns.items():
            for pattern in patterns:
                if re.search(pattern, body_lower):
                    return cms
        
        return "None"
    
    def _detect_waf(self, headers: Dict, body: str) -> str:
        """Detect web application firewall."""
        
        waf_indicators = {
            "Cloudflare": ["cf-ray", "cloudflare"],
            "AWS WAF": ["x-amzn-requestid", "awselb"],
            "Akamai": ["akamai", "x-akamai"],
            "Imperva": ["incap_ses", "visid_incap"],
            "Sucuri": ["sucuri", "x-sucuri-id"],
            "ModSecurity": ["mod_security", "modsecurity"],
        }
        
        headers_str = str(headers).lower()
        
        for waf, indicators in waf_indicators.items():
            for indicator in indicators:
                if indicator in headers_str:
                    return waf
        
        return "None"
    
    def _detect_technologies(self, headers: Dict, body: str) -> List[str]:
        """Detect additional technologies."""
        
        technologies = []
        
        tech_patterns = {
            "jQuery": r"jquery",
            "React": r"react",
            "Angular": r"ng-app|angular",
            "Vue.js": r"vue\.js|v-bind|v-model",
            "Bootstrap": r"bootstrap",
            "Google Analytics": r"google-analytics|gtag",
        }
        
        for tech, pattern in tech_patterns.items():
            if re.search(pattern, body, re.IGNORECASE):
                technologies.append(tech)
        
        return technologies
    
    def get_scan_targets(self) -> List:
        """
        Convert discovered endpoints to scan targets.
        
        Returns:
            List of ScanTarget objects ready for vulnerability scanning
        """
        
        from src.scanners.base_scanner import ScanTarget
        
        targets = []
        
        for endpoint in self.discovered_endpoints:
            # Main endpoint target
            if endpoint.get("parameters"):
                target = ScanTarget(
                    url=endpoint["url"].split("?")[0],
                    method="GET",
                    parameters=endpoint["parameters"],
                    headers={},
                    cookies=endpoint.get("cookies", {})
                )
                targets.append(target)
            
            # Form targets
            for form in endpoint.get("forms", []):
                form_params = {
                    k: v.get("value", "") 
                    for k, v in form.get("inputs", {}).items()
                }
                
                if form_params:
                    target = ScanTarget(
                        url=form["action"],
                        method=form["method"],
                        parameters=form_params,
                        headers={},
                        cookies=endpoint.get("cookies", {})
                    )
                    targets.append(target)
        
        return targets
