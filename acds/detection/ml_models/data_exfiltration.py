"""
Data Exfiltration Detector
Detects unusual data transfer patterns indicating exfiltration
"""

from typing import Any, Dict, Optional

import numpy as np
from loguru import logger

from acds.detection.ml_models.base_detector import BaseMLDetector


class DataExfiltrationDetector(BaseMLDetector):
    """Detects data exfiltration attempts"""

    def __init__(self, config, model_path):
        super().__init__(config, model_path)
        self.load_model("data_exfiltration")

    def is_applicable(self, event: Dict[str, Any]) -> bool:
        """Check if event is relevant for exfiltration detection"""
        event_categories = event.get("event", {}).get("category", [])

        # Look for network, file, or cloud events
        relevant = any(cat in event_categories for cat in
                      ["network", "file", "cloud"])

        # Also check for large data transfers
        bytes_sent = self._safe_get(event, "network.bytes", 0)
        if bytes_sent > 1000000:  # > 1MB
            return True

        return relevant

    def extract_features(self, event: Dict[str, Any]) -> np.ndarray:
        """
        Extract features for exfiltration detection

        Features:
        - Data volume (bytes transferred)
        - Transfer rate
        - Unusual destination
        - Unusual time
        - File operations
        - Cloud uploads
        - Compression/encryption
        """
        features = []

        # Feature 1: Log of bytes transferred
        bytes_val = self._safe_get(event, "network.bytes", 0)
        features.append(np.log1p(bytes_val))

        # Feature 2: Is external destination
        dest_ip = self._safe_get(event, "destination.ip", "")
        is_external = not (dest_ip.startswith("10.") or
                          dest_ip.startswith("192.168.") or
                          dest_ip.startswith("172."))
        features.append(1.0 if is_external else 0.0)

        # Feature 3: Is file operation
        event_cats = event.get("event", {}).get("category", [])
        features.append(1.0 if "file" in event_cats else 0.0)

        # Feature 4: Is cloud upload
        dest_port = self._safe_get(event, "destination.port", 0)
        is_https = dest_port == 443
        features.append(1.0 if is_https else 0.0)

        # Feature 5: Unusual hour (simplified - would use ML)
        features.append(0.5)

        # Features 6-10: Additional context features
        features.extend([0.5, 0.5, 0.5, 0.5, 0.5])

        return np.array(features).reshape(1, -1)

    async def predict(self, event: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """
        Predict if event indicates data exfiltration

        Args:
            event: Event to analyze

        Returns:
            Detection result or None
        """
        try:
            self.stats["predictions"] += 1

            # Extract features
            features = self.extract_features(event)

            # Scale and predict
            if self.scaler:
                features_scaled = self.scaler.transform(features)
            else:
                features_scaled = features

            if hasattr(self.model, "predict_proba"):
                probabilities = self.model.predict_proba(features_scaled)[0]
                confidence = float(probabilities[1])
            else:
                prediction = self.model.predict(features_scaled)[0]
                confidence = 0.85 if prediction == 1 else 0.15

            threshold = self.config.detection.ml_models.get("confidence_threshold", 0.75)

            if confidence >= threshold:
                self.stats["detections"] += 1

                bytes_val = self._safe_get(event, "network.bytes", 0)
                severity = "critical" if bytes_val > 100000000 else "high"  # 100MB

                return {
                    "confidence": confidence,
                    "threat_type": "data_exfiltration",
                    "severity": severity,
                    "description": f"Potential data exfiltration detected ({bytes_val / 1024 / 1024:.2f} MB transferred)",
                    "features": {
                        "bytes_transferred": bytes_val,
                        "destination_ip": self._safe_get(event, "destination.ip"),
                        "user": self._safe_get(event, "user.name"),
                        "file_path": self._safe_get(event, "file.path"),
                    },
                    "recommendations": [
                        "Block outbound connection immediately",
                        "Investigate user account activity",
                        "Review file access logs",
                        "Check for data loss prevention policy violations",
                    ],
                }

            return None

        except Exception as e:
            logger.error(f"Data exfiltration detection error: {e}")
            return None
