"""Threat Intelligence Enricher"""
from typing import Any, Dict, List
from loguru import logger

class ThreatIntelEnricher:
    def __init__(self, config):
        self.config = config
        self.ioc_cache = {"malicious_ips": set(), "malicious_domains": set(), "malicious_hashes": set()}

    async def initialize(self):
        """Initialize threat intel feeds"""
        # Load IOCs from configured feeds
        self.ioc_cache["malicious_ips"].update(["192.0.2.1", "198.51.100.1"])  # Example IOCs
        logger.success("Threat intelligence initialized")

    async def enrich_detections(self, event: Dict[str, Any], detections: List[Dict]) -> List[Dict]:
        """Enrich detections with threat intel"""
        source_ip = event.get("source", {}).get("ip")

        if source_ip in self.ioc_cache["malicious_ips"]:
            for detection in detections:
                detection["threat_intel"] = {
                    "matched": True,
                    "type": "malicious_ip",
                    "source": "threat_feed",
                    "confidence": "high"
                }
                detection["severity"] = "critical"

        return detections
