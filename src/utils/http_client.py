"""
Production-grade HTTP client with comprehensive error handling.
"""

import asyncio
import ssl
from typing import Dict, Optional, Any, List
from urllib.parse import urlparse, urljoin
import aiohttp
from loguru import logger
from tenacity import retry, stop_after_attempt, wait_exponential, retry_if_exception_type


class HTTPClientError(Exception):
    """Base exception for HTTP client errors."""
    pass


class ConnectionError(HTTPClientError):
    """Connection failed."""
    pass


class TimeoutError(HTTPClientError):
    """Request timed out."""
    pass


class HTTPClient:
    """
    Production HTTP client with retry logic, SSL handling, and comprehensive error management.
    """
    
    DEFAULT_HEADERS = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.5",
        "Accept-Encoding": "gzip, deflate",
        "Connection": "keep-alive",
        "Upgrade-Insecure-Requests": "1",
    }
    
    def __init__(
        self,
        timeout: int = 30,
        max_retries: int = 3,
        verify_ssl: bool = False,
        follow_redirects: bool = True,
        max_redirects: int = 10
    ):
        self.timeout = aiohttp.ClientTimeout(total=timeout, connect=10)
        self.max_retries = max_retries
        self.verify_ssl = verify_ssl
        self.follow_redirects = follow_redirects
        self.max_redirects = max_redirects
        self.session: Optional[aiohttp.ClientSession] = None
        self._ssl_context = self._create_ssl_context()
        
    def _create_ssl_context(self) -> ssl.SSLContext:
        """Create SSL context that handles certificate issues gracefully."""
        ctx = ssl.create_default_context()
        if not self.verify_ssl:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        return ctx
        
    async def __aenter__(self):
        connector = aiohttp.TCPConnector(
            ssl=self._ssl_context,
            limit=100,
            limit_per_host=10,
            enable_cleanup_closed=True
        )
        self.session = aiohttp.ClientSession(
            timeout=self.timeout,
            connector=connector,
            headers=self.DEFAULT_HEADERS
        )
        return self
        
    async def __aexit__(self, exc_type, exc_val, exc_tb):
        if self.session:
            await self.session.close()
            await asyncio.sleep(0.25)
    
    @retry(
        stop=stop_after_attempt(3),
        wait=wait_exponential(multiplier=1, min=1, max=10),
        retry=retry_if_exception_type((aiohttp.ClientError, asyncio.TimeoutError))
    )
    async def request(
        self,
        method: str,
        url: str,
        headers: Optional[Dict[str, str]] = None,
        data: Optional[Any] = None,
        json_data: Optional[Dict] = None,
        params: Optional[Dict] = None,
        cookies: Optional[Dict] = None
    ) -> Dict[str, Any]:
        """
        Execute HTTP request with comprehensive error handling.
        
        Returns:
            Dictionary containing status_code, headers, body, url, method, elapsed_ms, and error if any.
        """
        
        if not self.session:
            raise RuntimeError("HTTP client not initialized. Use async context manager.")
        
        # Ensure URL has scheme
        if not url.startswith(('http://', 'https://')):
            url = 'https://' + url
        
        # Merge headers
        request_headers = dict(self.DEFAULT_HEADERS)
        if headers:
            request_headers.update(headers)
        
        import time
        start_time = time.time()
        
        try:
            async with self.session.request(
                method=method.upper(),
                url=url,
                headers=request_headers,
                data=data,
                json=json_data,
                params=params,
                cookies=cookies,
                allow_redirects=self.follow_redirects,
                max_redirects=self.max_redirects
            ) as response:
                
                elapsed_ms = int((time.time() - start_time) * 1000)
                
                try:
                    body = await response.text(errors='replace')
                except Exception:
                    body = ""
                
                return {
                    "status_code": response.status,
                    "headers": dict(response.headers),
                    "body": body,
                    "url": str(response.url),
                    "method": method.upper(),
                    "elapsed_ms": elapsed_ms,
                    "error": None,
                    "final_url": str(response.url),
                    "redirected": str(response.url) != url
                }
                
        except asyncio.TimeoutError:
            logger.debug(f"Request timeout: {method} {url}")
            return self._error_response(url, method, "Request timed out")
            
        except aiohttp.ClientSSLError as e:
            logger.debug(f"SSL error: {method} {url} - {e}")
            return self._error_response(url, method, f"SSL certificate error: {str(e)}")
            
        except aiohttp.ClientConnectorError as e:
            logger.debug(f"Connection error: {method} {url} - {e}")
            return self._error_response(url, method, f"Connection failed: {str(e)}")
            
        except aiohttp.ClientResponseError as e:
            logger.debug(f"Response error: {method} {url} - {e}")
            return self._error_response(url, method, f"Response error: {e.status}")
            
        except Exception as e:
            logger.debug(f"Request failed: {method} {url} - {type(e).__name__}: {e}")
            return self._error_response(url, method, str(e))
    
    def _error_response(self, url: str, method: str, error: str) -> Dict[str, Any]:
        """Create standardized error response."""
        return {
            "status_code": 0,
            "headers": {},
            "body": "",
            "url": url,
            "method": method,
            "elapsed_ms": 0,
            "error": error,
            "final_url": url,
            "redirected": False
        }
    
    async def get(self, url: str, **kwargs) -> Dict[str, Any]:
        return await self.request("GET", url, **kwargs)
    
    async def post(self, url: str, **kwargs) -> Dict[str, Any]:
        return await self.request("POST", url, **kwargs)
    
    async def put(self, url: str, **kwargs) -> Dict[str, Any]:
        return await self.request("PUT", url, **kwargs)
    
    async def delete(self, url: str, **kwargs) -> Dict[str, Any]:
        return await self.request("DELETE", url, **kwargs)
    
    async def head(self, url: str, **kwargs) -> Dict[str, Any]:
        return await self.request("HEAD", url, **kwargs)
    
    async def options(self, url: str, **kwargs) -> Dict[str, Any]:
        return await self.request("OPTIONS", url, **kwargs)
