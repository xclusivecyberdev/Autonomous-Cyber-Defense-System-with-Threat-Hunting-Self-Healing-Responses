"""
Audit Logger
Comprehensive logging of all automated actions
"""
import json
from datetime import datetime
from pathlib import Path
from typing import Any, Dict
from loguru import logger
import uuid

class AuditLogger:
    def __init__(self, config):
        self.config = config
        self.audit_path = Path("logs/audit")
        self.audit_path.mkdir(parents=True, exist_ok=True)

    async def log_action(self, action_type: str, parameters: Dict, detection: Dict, result: Dict):
        """Log successful action"""
        audit_entry = {
            "id": str(uuid.uuid4()),
            "timestamp": datetime.utcnow().isoformat(),
            "action_type": action_type,
            "parameters": parameters,
            "detection": {
                "threat_type": detection.get("threat_type"),
                "severity": detection.get("severity"),
                "confidence": detection.get("confidence"),
            },
            "result": result,
            "status": "success",
        }

        await self._write_audit_log(audit_entry)
        logger.info(f"Audit: Action {action_type} logged with ID {audit_entry['id']}")

    async def log_action_blocked(self, action_type: str, parameters: Dict, detection: Dict, reason: str):
        """Log blocked action"""
        audit_entry = {
            "id": str(uuid.uuid4()),
            "timestamp": datetime.utcnow().isoformat(),
            "action_type": action_type,
            "parameters": parameters,
            "detection": {"threat_type": detection.get("threat_type")},
            "status": "blocked",
            "reason": reason,
        }

        await self._write_audit_log(audit_entry)

    async def log_action_failed(self, action_type: str, parameters: Dict, detection: Dict, error: str):
        """Log failed action"""
        audit_entry = {
            "id": str(uuid.uuid4()),
            "timestamp": datetime.utcnow().isoformat(),
            "action_type": action_type,
            "parameters": parameters,
            "detection": {"threat_type": detection.get("threat_type")},
            "status": "failed",
            "error": error,
        }

        await self._write_audit_log(audit_entry)

    async def _write_audit_log(self, entry: Dict):
        """Write audit entry to file"""
        date_str = datetime.utcnow().strftime("%Y-%m-%d")
        audit_file = self.audit_path / f"audit_{date_str}.jsonl"

        with open(audit_file, "a") as f:
            f.write(json.dumps(entry) + "\n")
