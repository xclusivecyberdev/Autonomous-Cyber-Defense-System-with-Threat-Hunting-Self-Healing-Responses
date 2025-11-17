"""Privilege Escalation Detector"""
from typing import Any, Dict, Optional
import numpy as np
from acds.detection.ml_models.base_detector import BaseMLDetector

class PrivilegeEscalationDetector(BaseMLDetector):
    def __init__(self, config, model_path):
        super().__init__(config, model_path)
        self.load_model("privilege_escalation")

    def is_applicable(self, event: Dict[str, Any]) -> bool:
        cats = event.get("event", {}).get("category", [])
        return "process" in cats or "iam" in cats

    def extract_features(self, event: Dict[str, Any]) -> np.ndarray:
        process = self._safe_get(event, "process.name", "").lower()
        is_priv_proc = any(p in process for p in ["sudo", "runas", "psexec", "powershell"])
        return np.array([1.0 if is_priv_proc else 0.0, 0.5, 0.5, 0.5, 0.5, 0.5, 0.5, 0.5, 0.5, 0.5]).reshape(1, -1)

    async def predict(self, event: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        self.stats["predictions"] += 1
        features = self.extract_features(event)
        confidence = 0.82 if features[0][0] > 0.5 else 0.1

        if confidence >= self.config.detection.ml_models.get("confidence_threshold", 0.75):
            self.stats["detections"] += 1
            return {
                "confidence": confidence,
                "threat_type": "privilege_escalation",
                "severity": "critical",
                "description": "Privilege escalation attempt detected",
                "features": {"process": self._safe_get(event, "process.name"), "user": self._safe_get(event, "user.name")},
                "recommendations": ["Disable user account", "Review sudo/admin logs", "Investigate process execution"]
            }
        return None
