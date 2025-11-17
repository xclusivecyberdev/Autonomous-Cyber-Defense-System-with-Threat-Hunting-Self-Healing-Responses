"""Unusual Process Execution Detector"""
from typing import Any, Dict, Optional
import numpy as np
from acds.detection.ml_models.base_detector import BaseMLDetector

class UnusualProcessDetector(BaseMLDetector):
    def __init__(self, config, model_path):
        super().__init__(config, model_path)
        self.load_model("unusual_process")

    def is_applicable(self, event: Dict[str, Any]) -> bool:
        return "process" in event.get("event", {}).get("category", [])

    def extract_features(self, event: Dict[str, Any]) -> np.ndarray:
        process = self._safe_get(event, "process.name", "").lower()
        cmdline = self._safe_get(event, "process.command_line", "").lower()
        suspicious_keywords = ["powershell", "cmd.exe", "wscript", "cscript", "mshta", "regsvr32"]
        has_suspicious = any(k in process or k in cmdline for k in suspicious_keywords)
        return np.array([1.0 if has_suspicious else 0.0, 0.5, 0.5, 0.5, 0.5, 0.5, 0.5, 0.5, 0.5, 0.5]).reshape(1, -1)

    async def predict(self, event: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        self.stats["predictions"] += 1
        features = self.extract_features(event)
        confidence = 0.79 if features[0][0] > 0.5 else 0.1

        if confidence >= self.config.detection.ml_models.get("confidence_threshold", 0.75):
            self.stats["detections"] += 1
            return {
                "confidence": confidence,
                "threat_type": "unusual_process",
                "severity": "medium",
                "description": "Unusual process execution detected",
                "features": {"process": self._safe_get(event, "process.name"), "command_line": self._safe_get(event, "process.command_line")},
                "recommendations": ["Terminate suspicious process", "Quarantine endpoint", "Analyze process behavior"]
            }
        return None
