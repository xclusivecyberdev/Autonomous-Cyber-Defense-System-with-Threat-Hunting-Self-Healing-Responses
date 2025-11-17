"""
Lateral Movement Detector
Detects lateral movement attempts across network
"""

from typing import Any, Dict, Optional

import numpy as np
from loguru import logger

from acds.detection.ml_models.base_detector import BaseMLDetector


class LateralMovementDetector(BaseMLDetector):
    """Detects lateral movement patterns"""

    def __init__(self, config, model_path):
        super().__init__(config, model_path)
        self.load_model("lateral_movement")

    def is_applicable(self, event: Dict[str, Any]) -> bool:
        """Check if event is relevant for lateral movement detection"""
        event_categories = event.get("event", {}).get("category", [])

        # Look for authentication, network, or process events
        relevant = any(cat in event_categories for cat in
                      ["authentication", "network", "process"])

        return relevant

    def extract_features(self, event: Dict[str, Any]) -> np.ndarray:
        """
        Extract features for lateral movement detection

        Features:
        - Authentication failures
        - Unusual login times
        - Multiple source IPs
        - RDP/SMB connections
        - Admin account usage
        - Cross-subnet activity
        """
        features = []

        # Source/destination info
        source_ip = self._safe_get(event, "source.ip", "")
        dest_ip = self._safe_get(event, "destination.ip", "")

        # Feature 1: Is authentication event
        event_cats = event.get("event", {}).get("category", [])
        features.append(1.0 if "authentication" in event_cats else 0.0)

        # Feature 2: Is network connection
        features.append(1.0 if "network" in event_cats else 0.0)

        # Feature 3: Uses privileged account
        user = self._safe_get(event, "user.name", "").lower()
        is_admin = any(admin in user for admin in ["admin", "root", "system"])
        features.append(1.0 if is_admin else 0.0)

        # Feature 4: RDP/SMB port
        dest_port = self._safe_get(event, "destination.port", 0)
        is_lateral_port = dest_port in [445, 3389, 5985, 5986]  # SMB, RDP, WinRM
        features.append(1.0 if is_lateral_port else 0.0)

        # Feature 5: Cross-subnet (simplified check)
        if source_ip and dest_ip:
            src_parts = source_ip.split(".")[:2]
            dst_parts = dest_ip.split(".")[:2]
            cross_subnet = src_parts != dst_parts
            features.append(1.0 if cross_subnet else 0.0)
        else:
            features.append(0.0)

        # Feature 6-10: Placeholder features (would use historical context)
        features.extend([0.5, 0.5, 0.5, 0.5, 0.5])

        return np.array(features).reshape(1, -1)

    async def predict(self, event: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """
        Predict if event indicates lateral movement

        Args:
            event: Event to analyze

        Returns:
            Detection result or None
        """
        try:
            self.stats["predictions"] += 1

            # Extract features
            features = self.extract_features(event)

            # Scale features
            if self.scaler:
                features_scaled = self.scaler.transform(features)
            else:
                features_scaled = features

            # Predict
            if hasattr(self.model, "predict_proba"):
                probabilities = self.model.predict_proba(features_scaled)[0]
                confidence = float(probabilities[1])  # Probability of malicious class
            else:
                prediction = self.model.predict(features_scaled)[0]
                confidence = 0.9 if prediction == 1 else 0.1

            # Check threshold
            threshold = self.config.detection.ml_models.get("confidence_threshold", 0.75)

            if confidence >= threshold:
                self.stats["detections"] += 1
                self.stats["avg_confidence"] = (
                    (self.stats["avg_confidence"] * (self.stats["detections"] - 1) + confidence)
                    / self.stats["detections"]
                )

                return {
                    "confidence": confidence,
                    "threat_type": "lateral_movement",
                    "severity": "high" if confidence > 0.9 else "medium",
                    "description": f"Potential lateral movement detected with {confidence:.2%} confidence",
                    "features": {
                        "source_ip": self._safe_get(event, "source.ip"),
                        "destination_ip": self._safe_get(event, "destination.ip"),
                        "user": self._safe_get(event, "user.name"),
                        "process": self._safe_get(event, "process.name"),
                    },
                    "recommendations": [
                        "Review user account activity",
                        "Check for unauthorized access attempts",
                        "Verify source and destination hosts",
                        "Consider isolating affected systems",
                    ],
                }

            return None

        except Exception as e:
            logger.error(f"Lateral movement detection error: {e}")
            return None
