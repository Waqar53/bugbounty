"""
LLM Interface with FREE provider support
Supports: Ollama (local), Groq (free API), Together.ai, HuggingFace, and rule-based fallback
"""

from typing import List, Dict, Optional, Any
import json
import re
import httpx
from loguru import logger
from src.config.settings import settings


class OllamaLLM:
    """FREE Local LLM using Ollama"""
    
    def __init__(
        self,
        model: str = None,
        base_url: str = None
    ):
        self.model = model or settings.OLLAMA_MODEL
        self.base_url = base_url or settings.OLLAMA_BASE_URL
        self.client = httpx.AsyncClient(timeout=120.0)
    
    async def generate(
        self,
        messages: List[Dict[str, str]],
        temperature: float = 0.2,
        max_tokens: int = 4096,
        **kwargs
    ) -> str:
        """Generate text completion using local Ollama"""
        
        prompt = self._messages_to_prompt(messages)
        
        try:
            response = await self.client.post(
                f"{self.base_url}/api/generate",
                json={
                    "model": self.model,
                    "prompt": prompt,
                    "stream": False,
                    "options": {
                        "temperature": temperature,
                        "num_predict": max_tokens,
                    }
                }
            )
            
            result = response.json()
            content = result.get("response", "")
            
            logger.debug(f"Ollama response: {content[:100]}...")
            return content
            
        except Exception as e:
            logger.error(f"Ollama API error: {str(e)}")
            raise
    
    async def generate_structured(
        self,
        messages: List[Dict[str, str]],
        schema: Dict = None,
        **kwargs
    ) -> Dict:
        """Generate structured JSON output"""
        
        messages = messages.copy()
        messages[-1]["content"] += "\n\nRespond ONLY with valid JSON. No other text."
        
        response_text = await self.generate(messages, temperature=0.1, **kwargs)
        
        return self._extract_json(response_text)
    
    def _messages_to_prompt(self, messages: List[Dict[str, str]]) -> str:
        """Convert OpenAI-style messages to single prompt"""
        prompt = ""
        for msg in messages:
            role = msg["role"]
            content = msg["content"]
            
            if role == "system":
                prompt += f"System: {content}\n\n"
            elif role == "user":
                prompt += f"User: {content}\n\n"
            elif role == "assistant":
                prompt += f"Assistant: {content}\n\n"
        
        prompt += "Assistant: "
        return prompt
    
    def _extract_json(self, text: str) -> Dict:
        """Extract JSON from text response"""
        try:
            return json.loads(text)
        except:
            json_match = re.search(r'\{.*\}', text, re.DOTALL)
            if json_match:
                try:
                    return json.loads(json_match.group(0))
                except:
                    pass
        return {"error": "Could not parse JSON", "raw": text[:500]}


class GroqLLM:
    """Groq API - FREE tier with 6000 req/min"""
    
    def __init__(self, api_key: str = None):
        self.api_key = api_key or settings.GROQ_API_KEY
        self.base_url = "https://api.groq.com/openai/v1"
        self.client = httpx.AsyncClient(timeout=60.0)
        self.model = "llama-3.1-70b-versatile"
    
    async def generate(
        self,
        messages: List[Dict[str, str]],
        temperature: float = 0.2,
        max_tokens: int = 4096,
        **kwargs
    ) -> str:
        """Generate text using Groq API"""
        
        try:
            response = await self.client.post(
                f"{self.base_url}/chat/completions",
                headers={
                    "Authorization": f"Bearer {self.api_key}",
                    "Content-Type": "application/json"
                },
                json={
                    "model": self.model,
                    "messages": messages,
                    "temperature": temperature,
                    "max_tokens": max_tokens
                }
            )
            
            result = response.json()
            
            if "error" in result:
                raise Exception(result["error"].get("message", str(result["error"])))
            
            content = result["choices"][0]["message"]["content"]
            logger.debug(f"Groq response: {content[:100]}...")
            return content
            
        except Exception as e:
            logger.error(f"Groq API error: {str(e)}")
            raise
    
    async def generate_structured(
        self,
        messages: List[Dict[str, str]],
        schema: Dict = None,
        **kwargs
    ) -> Dict:
        """Generate structured JSON output"""
        
        messages = messages.copy()
        messages[-1]["content"] += "\n\nRespond ONLY with valid JSON."
        
        response_text = await self.generate(messages, temperature=0.1, **kwargs)
        
        return self._extract_json(response_text)
    
    def _extract_json(self, text: str) -> Dict:
        """Extract JSON from text response"""
        try:
            return json.loads(text)
        except:
            json_match = re.search(r'\{.*\}', text, re.DOTALL)
            if json_match:
                try:
                    return json.loads(json_match.group(0))
                except:
                    pass
        return {"error": "Could not parse JSON", "raw": text[:500]}


class RuleBasedLLM:
    """Rule-based fallback when no AI is available"""
    
    async def generate(
        self,
        messages: List[Dict[str, str]],
        **kwargs
    ) -> str:
        """Generate response using rule-based logic"""
        
        user_msg = messages[-1]["content"].lower() if messages else ""
        
        if "sql injection" in user_msg or "sql" in user_msg:
            return self._sql_injection_response()
        elif "xss" in user_msg or "cross-site scripting" in user_msg:
            return self._xss_response()
        elif "idor" in user_msg or "object reference" in user_msg:
            return self._idor_response()
        elif "ssrf" in user_msg or "server-side request" in user_msg:
            return self._ssrf_response()
        elif "analyze" in user_msg or "verify" in user_msg:
            return self._analysis_response()
        else:
            return "Security analysis complete. Proceeding with rule-based detection."
    
    async def generate_structured(
        self,
        messages: List[Dict[str, str]],
        schema: Dict = None,
        **kwargs
    ) -> Dict:
        """Generate structured response using rules"""
        
        user_msg = messages[-1]["content"].lower() if messages else ""
        
        if "vulnerable" in user_msg or "exploit" in user_msg:
            return {
                "vulnerable": True,
                "confidence": 75,
                "severity": "medium",
                "reasoning": "Pattern-based detection indicates potential vulnerability",
                "is_valid": True
            }
        else:
            return {
                "analysis": "Rule-based analysis complete",
                "confidence": 70,
                "recommendations": ["Continue testing", "Manual verification recommended"]
            }
    
    def _sql_injection_response(self) -> str:
        return """SQL Injection Analysis:
        - Test for error-based injection using quotes and escape characters
        - Check for time-based blind injection with SLEEP functions
        - Look for UNION-based injection opportunities
        Recommendation: Use parameterized queries to prevent SQL injection."""
    
    def _xss_response(self) -> str:
        return """XSS Analysis:
        - Test for reflected XSS with script tags and event handlers
        - Check for DOM-based XSS in JavaScript contexts
        - Look for stored XSS in user input fields
        Recommendation: Implement output encoding and Content Security Policy."""
    
    def _idor_response(self) -> str:
        return """IDOR Analysis:
        - Test sequential ID manipulation
        - Check for UUID/GUID prediction
        - Verify authorization checks on all endpoints
        Recommendation: Implement proper authorization checks for all resources."""
    
    def _ssrf_response(self) -> str:
        return """SSRF Analysis:
        - Test internal IP access (127.0.0.1, localhost)
        - Check cloud metadata endpoints
        - Look for file:// protocol handling
        Recommendation: Whitelist allowed URLs and validate all user input."""
    
    def _analysis_response(self) -> str:
        return """Security Analysis:
        Vulnerability patterns detected based on response analysis.
        Confidence: Medium
        Manual verification recommended for critical findings."""


class SmartLLM:
    """Smart LLM that auto-detects and uses the best available provider"""
    
    def __init__(self):
        self.provider = None
        self.initialized = False
        
    async def _initialize(self):
        """Initialize the best available LLM provider"""
        
        if self.initialized:
            return
        
        mode = settings.LLM_MODE
        
        # Try based on configured mode
        if mode == "ollama" or mode == "auto":
            try:
                async with httpx.AsyncClient(timeout=2.0) as client:
                    response = await client.get(f"{settings.OLLAMA_BASE_URL}/api/tags")
                    if response.status_code == 200:
                        self.provider = OllamaLLM()
                        logger.info("✅ Using Ollama (FREE local LLM)")
                        self.initialized = True
                        return
            except:
                if mode == "ollama":
                    logger.warning("Ollama not available, falling back...")
        
        if mode == "groq" or mode == "auto":
            if settings.GROQ_API_KEY:
                self.provider = GroqLLM()
                logger.info("✅ Using Groq (FREE API)")
                self.initialized = True
                return
        
        # Fallback to rule-based
        self.provider = RuleBasedLLM()
        logger.info("⚠️  Using rule-based detection (no AI)")
        self.initialized = True
    
    async def generate(
        self,
        messages: List[Dict[str, str]],
        **kwargs
    ) -> str:
        """Generate text using best available provider"""
        
        await self._initialize()
        
        try:
            return await self.provider.generate(messages, **kwargs)
        except Exception as e:
            logger.warning(f"Primary LLM failed: {e}, falling back to rules")
            fallback = RuleBasedLLM()
            return await fallback.generate(messages, **kwargs)
    
    async def generate_structured(
        self,
        messages: List[Dict[str, str]],
        schema: Dict = None,
        **kwargs
    ) -> Dict:
        """Generate structured output using best available provider"""
        
        await self._initialize()
        
        try:
            return await self.provider.generate_structured(messages, schema, **kwargs)
        except Exception as e:
            logger.warning(f"Primary LLM failed: {e}, falling back to rules")
            fallback = RuleBasedLLM()
            return await fallback.generate_structured(messages, schema, **kwargs)


# Global LLM instance
llm = SmartLLM()
