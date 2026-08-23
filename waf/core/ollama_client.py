import asyncio
import logging
from typing import Dict, Any, Optional, List, Union

import aiohttp
from waf.config import settings


logger = logging.getLogger(__name__)


class OllamaClient:
    """عميل Ollama محلي للذكاء الاصطناعي"""

    def __init__(self):
        # الإعدادات تُقرأ ديناميكياً عبر properties حتى تتفاعل مع تحديثات لوحة الإدارة دون إعادة تشغيل.
        logger.info("Ollama client initialized for model %s", self.model)

    @property
    def base_url(self) -> str:
        return settings.OLLAMA_BASE_URL.rstrip('/')

    @property
    def model(self) -> str:
        # LLM_MODEL_NAME قابل للضبط من لوحة الإدارة ويغطي حالة Ollama
        return (settings.LLM_MODEL_NAME or settings.OLLAMA_MODEL).strip()

    @property
    def timeout(self) -> float:
        return float(settings.LLM_TIMEOUT_SECONDS)
    
    async def _make_request(self, endpoint: str, data: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """إرسال طلب إلى Ollama API"""
        url = f"{self.base_url}{endpoint}"
        
        try:
            async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=self.timeout)) as session:
                async with session.post(url, json=data) as response:
                    if response.status == 200:
                        return await response.json()
                    else:
                        logger.warning("Ollama returned HTTP %s", response.status)
                        return None
        except asyncio.TimeoutError:
            logger.warning("Ollama request timed out")
            return None
        except (aiohttp.ClientError, ValueError) as exc:
            logger.warning("Ollama request failed: %s", type(exc).__name__)
            return None
    
    def _format_messages(self, messages: List[Union[str, Dict]]) -> List[Dict[str, str]]:
        """تحويل الرسائل إلى التنسيق الصحيح لـ Ollama"""
        formatted = []
        for msg in messages:
            if isinstance(msg, dict):
                if "role" in msg and "content" in msg:
                    formatted.append(msg)
                else:
                    content = msg.get("content", str(msg))
                    role = msg.get("role", "user")
                    formatted.append({"role": role, "content": content})
            else:
                formatted.append({"role": "user", "content": str(msg)})
        
        if not formatted:
            formatted.append({"role": "user", "content": "Analyze this request"})
        
        return formatted
    
    async def chat_completion(self, messages: List[Union[str, Dict]], temperature: float = 0.1) -> Optional[str]:
        """إرسال طلب chat completion إلى Ollama"""
        
        formatted_messages = self._format_messages(messages)
        
        data = {
            "model": self.model,  # استخدام النموذج من الإعدادات
            "messages": formatted_messages,
            "stream": False,
            "options": {
                "temperature": temperature,
                "top_p": 0.9,
                "num_predict": 1000
            }
        }
        
        logger.debug("Sending %s messages to Ollama model %s", len(formatted_messages), self.model)

        response = await self._make_request("/api/chat", data)
        if response and "message" in response:
            return response["message"]["content"]
        return None
    
    async def is_available(self) -> bool:
        """التحقق من أن Ollama متاح"""
        try:
            async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=5)) as session:
                async with session.get(f"{self.base_url}/api/tags") as response:
                    return response.status == 200
        except (aiohttp.ClientError, asyncio.TimeoutError, ValueError):
            return False
    
    async def is_model_available(self) -> bool:
        """التحقق من أن النموذج متاح"""
        try:
            async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=5)) as session:
                async with session.get(f"{self.base_url}/api/tags") as response:
                    if response.status == 200:
                        data = await response.json()
                        models = [model["name"] for model in data.get("models", [])]
                        return self.model in models
                    return False
        except (aiohttp.ClientError, asyncio.TimeoutError, ValueError):
            return False


# إنشاء نسخة عميل عامة
ollama_client = OllamaClient()
