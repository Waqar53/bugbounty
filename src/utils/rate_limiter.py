"""Rate limiter for controlling request rates"""

import time
import asyncio
from collections import deque
from typing import Optional
from loguru import logger


class RateLimiter:
    """Token bucket rate limiter for controlling request rates"""
    
    def __init__(self, requests_per_second: int = 5, burst: Optional[int] = None):
        self.rate = requests_per_second
        self.burst = burst or requests_per_second
        self.tokens = self.burst
        self.last_update = time.time()
        self.lock = asyncio.Lock()
        
    async def acquire(self):
        """Acquire a token, waiting if necessary"""
        async with self.lock:
            while self.tokens < 1:
                await self._refill_tokens()
                if self.tokens < 1:
                    await asyncio.sleep(0.1)
            
            self.tokens -= 1
            
    async def _refill_tokens(self):
        """Refill tokens based on time elapsed"""
        now = time.time()
        elapsed = now - self.last_update
        
        # Add tokens based on time elapsed
        new_tokens = elapsed * self.rate
        self.tokens = min(self.burst, self.tokens + new_tokens)
        self.last_update = now


class SlidingWindowRateLimiter:
    """Sliding window rate limiter for more precise control"""
    
    def __init__(self, max_requests: int = 100, window_seconds: int = 60):
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self.requests = deque()
        self.lock = asyncio.Lock()
        
    async def acquire(self):
        """Acquire permission to make a request"""
        async with self.lock:
            now = time.time()
            
            # Remove old requests outside the window
            while self.requests and self.requests[0] < now - self.window_seconds:
                self.requests.popleft()
            
            # Check if we can make a request
            if len(self.requests) >= self.max_requests:
                # Calculate wait time
                oldest_request = self.requests[0]
                wait_time = (oldest_request + self.window_seconds) - now
                
                if wait_time > 0:
                    logger.debug(f"Rate limit reached, waiting {wait_time:.2f}s")
                    await asyncio.sleep(wait_time)
                    return await self.acquire()
            
            # Add current request
            self.requests.append(now)
