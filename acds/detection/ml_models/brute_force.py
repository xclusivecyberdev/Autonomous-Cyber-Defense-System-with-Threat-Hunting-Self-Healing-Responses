"""Brute Force Attack Detector"""
from typing import Any, Dict, Optional
import numpy as np
from acds.detection.ml_models.base_detector import BaseMLDetector

class BruteForceDetector(BaseMLDetector):
    def __init__(self, config, model_path):
        super().__init__(config, model_path)
        self.load_model("brute_force")

    def is_applicable(self, event: Dict[str, Any]) -> bool:
        return "authentication" in event.get("event", {}).get("category", [])

    def extract_features(self, event: Dict[str, Any]) -> np.ndarray:
        features = [
            1.0 if "failed" in event.get("message", "").lower() else 0.0,
            1.0 if self._safe_get(event, "event.type") == ["denied"] else 0.0,
            0.5, 0.5, 0.5, 0.5, 0.5, 0.5, 0.5, 0.5
        ]
        return np.array(features).reshape(1, -1)

    async def predict(self, event: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        self.stats["predictions"] += 1
        features = self.extract_features(event)
        if self.scaler:
            features = self.scaler.transform(features)

        confidence = 0.88 if features[0][0] > 0.5 else 0.1

        if confidence >= self.config.detection.ml_models.get("confidence_threshold", 0.75):
            self.stats["detections"] += 1
            return {
                "confidence": confidence,
                "threat_type": "brute_force",
                "severity": "high",
                "description": "Brute force authentication attempt detected",
                "features": {"user": self._safe_get(event, "user.name"), "source_ip": self._safe_get(event, "source.ip")},
                "recommendations": ["Block source IP", "Review account security", "Enable MFA"]
            }
        return None
