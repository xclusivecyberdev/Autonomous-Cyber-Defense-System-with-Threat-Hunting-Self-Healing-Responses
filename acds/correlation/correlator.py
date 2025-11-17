"""
Correlation Engine
Correlates events across systems and maps to MITRE ATT&CK
"""
import asyncio
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Any, Dict, List
from loguru import logger

class CorrelationEngine:
    def __init__(self, config):
        self.config = config
        self.correlation_config = config.correlation
        self.time_window = self.correlation_config.get("time_window", 300)
        self.event_buffer = []
        self.attack_chains = defaultdict(list)
        self.mitre_mapping = self._load_mitre_mapping()

    def _load_mitre_mapping(self) -> Dict:
        """Load MITRE ATT&CK mappings"""
        return {
            "lateral_movement": ["T1021", "T1080", "T1091"],
            "privilege_escalation": ["T1068", "T1134", "T1548"],
            "data_exfiltration": ["T1020", "T1030", "T1048"],
            "brute_force": ["T1110", "T1589"],
            "unusual_process": ["T1059", "T1106"]
        }

    async def start(self):
        """Start correlation engine"""
        logger.success("Correlation engine started")
        asyncio.create_task(self._correlation_loop())

    async def stop(self):
        """Stop correlation engine"""
        logger.info("Correlation engine stopped")

    async def correlate_detection(self, detection: Dict[str, Any]) -> Optional[Dict]:
        """Correlate detection with historical events"""
        self.event_buffer.append(detection)

        # Keep only events within time window
        cutoff = datetime.utcnow() - timedelta(seconds=self.time_window)
        self.event_buffer = [e for e in self.event_buffer
                            if datetime.fromisoformat(e.get("timestamp", "")) > cutoff]

        # Check for attack chains
        threat_type = detection.get("threat_type")
        if threat_type in self.mitre_mapping:
            tactics = self.mitre_mapping[threat_type]
            detection["mitre_attack"] = {
                "tactics": tactics,
                "technique": tactics[0] if tactics else "unknown"
            }

        # Look for multi-stage attacks
        if len(self.event_buffer) >= 3:
            return self._detect_attack_chain()

        return None

    def _detect_attack_chain(self) -> Optional[Dict]:
        """Detect multi-stage attack patterns"""
        threat_types = [e.get("threat_type") for e in self.event_buffer[-5:]]

        # Example: Initial access -> Execution -> Persistence
        if len(set(threat_types)) >= 3:
            return {
                "type": "attack_chain",
                "severity": "critical",
                "description": "Multi-stage attack detected",
                "stages": threat_types,
                "recommendation": "Immediate incident response required"
            }
        return None

    async def _correlation_loop(self):
        """Background correlation task"""
        while True:
            await asyncio.sleep(60)
            # Periodic correlation analysis
            logger.debug(f"Correlation buffer: {len(self.event_buffer)} events")
