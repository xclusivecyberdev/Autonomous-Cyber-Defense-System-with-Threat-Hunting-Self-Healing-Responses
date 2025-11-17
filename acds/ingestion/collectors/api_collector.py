"""
API-based Log Collector
Collects logs from SaaS APIs (Okta, Office365, etc.)
"""

import asyncio
from datetime import datetime
from typing import Any, Callable, Dict, List

import httpx
from loguru import logger

from acds.ingestion.collectors.base_collector import BaseCollector


class APICollector(BaseCollector):
    """Generic API-based log collector"""

    def __init__(self, config: Dict[str, Any], callback: Callable):
        super().__init__(config, callback)
        self.endpoints = config.get("endpoints", [])
        self.client = httpx.AsyncClient(timeout=30.0)

    async def start(self):
        """Start API collection"""
        self.running = True
        logger.info(f"API collector started for {len(self.endpoints)} endpoints")

        # Start collection tasks for each endpoint
        tasks = [self._collect_endpoint(endpoint) for endpoint in self.endpoints]
        await asyncio.gather(*tasks)

    async def stop(self):
        """Stop API collection"""
        self.running = False
        await self.client.aclose()
        logger.info("API collector stopped")

    async def _collect_endpoint(self, endpoint: Dict[str, Any]):
        """
        Collect from specific API endpoint

        Args:
            endpoint: Endpoint configuration
        """
        name = endpoint.get("name")
        url = endpoint.get("url")
        interval = endpoint.get("interval", 300)
        auth_type = endpoint.get("auth_type", "token")

        while self.running:
            try:
                # Prepare authentication
                headers = self._prepare_auth(endpoint, auth_type)

                # Make API request
                response = await self.client.get(url, headers=headers)

                if response.status_code == 200:
                    data = response.json()
                    await self._process_api_response(name, data)
                else:
                    logger.warning(f"API {name} returned status {response.status_code}")

            except Exception as e:
                logger.error(f"API collection error for {name}: {e}")

            await asyncio.sleep(interval)

    def _prepare_auth(self, endpoint: Dict[str, Any], auth_type: str) -> Dict[str, str]:
        """
        Prepare authentication headers

        Args:
            endpoint: Endpoint configuration
            auth_type: Authentication type

        Returns:
            Headers dictionary
        """
        headers = {}

        if auth_type == "token":
            token = endpoint.get("api_token") or endpoint.get("api_key")
            if token:
                headers["Authorization"] = f"Bearer {token}"

        elif auth_type == "api_key":
            api_key = endpoint.get("api_key")
            key_header = endpoint.get("api_key_header", "X-API-Key")
            if api_key:
                headers[key_header] = api_key

        return headers

    async def _process_api_response(self, name: str, data: Any):
        """
        Process API response data

        Args:
            name: Endpoint name
            data: Response data
        """
        # Handle different response formats
        if isinstance(data, list):
            events = data
        elif isinstance(data, dict) and "events" in data:
            events = data["events"]
        elif isinstance(data, dict) and "logs" in data:
            events = data["logs"]
        else:
            events = [data]

        for event in events:
            await self._process_api_event(name, event)

    async def _process_api_event(self, source_name: str, event: Dict[str, Any]):
        """
        Process individual API event

        Args:
            source_name: API source name
            event: Event data
        """
        event_data = {
            "source": {
                "type": "api",
                "name": source_name,
            },
            "timestamp": event.get("timestamp") or event.get("created") or datetime.utcnow().isoformat(),
            "message": event.get("message") or str(event),
            "raw": str(event),
        }

        # Merge additional fields
        event_data.update(event)

        await self.emit_event(event_data)
