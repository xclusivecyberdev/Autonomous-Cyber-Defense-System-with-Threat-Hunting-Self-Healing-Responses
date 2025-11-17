"""
Anomaly Detection Engine
Unsupervised anomaly detection using statistical and ML methods
"""
from typing import Any, Dict, List, Optional
import numpy as np
from loguru import logger
from sklearn.ensemble import IsolationForest
from sklearn.neighbors import LocalOutlierFactor

class AnomalyDetector:
    """Unsupervised anomaly detector"""

    def __init__(self, config):
        self.config = config
        self.anomaly_config = config.detection.anomaly_detection
        self.sensitivity = self.anomaly_config.get("sensitivity", "medium")
        self.contamination = {"low": 0.05, "medium": 0.1, "high": 0.2}[self.sensitivity]
        self.models = {}
        self.baseline_data = []

    async def initialize(self):
        """Initialize anomaly detection models"""
        algos = self.anomaly_config.get("algorithms", ["isolation_forest"])

        if "isolation_forest" in algos:
            self.models["isolation_forest"] = IsolationForest(
                contamination=self.contamination, random_state=42, n_estimators=100
            )

        if "local_outlier_factor" in algos:
            self.models["lof"] = LocalOutlierFactor(contamination=self.contamination, novelty=True)

        logger.success(f"Anomaly detector initialized with {len(self.models)} algorithms")

    async def detect(self, event: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Detect anomalies in event"""
        detections = []

        try:
            features = self._extract_anomaly_features(event)

            if len(self.baseline_data) < 100:
                self.baseline_data.append(features)
                if len(self.baseline_data) == 100:
                    self._train_models()
                return []

            for model_name, model in self.models.items():
                if hasattr(model, "predict"):
                    prediction = model.predict([features])[0]

                    if prediction == -1:  # Anomaly
                        score = abs(model.score_samples([features])[0])
                        detections.append({
                            "type": "anomaly_detection",
                            "detector": model_name,
                            "confidence": min(score, 1.0),
                            "threat_type": "anomaly",
                            "severity": "medium",
                            "description": f"Statistical anomaly detected using {model_name}",
                            "timestamp": event.get("@timestamp"),
                            "event_id": event.get("event", {}).get("id"),
                            "recommendations": ["Investigate unusual behavior", "Review event context"]
                        })

        except Exception as e:
            logger.error(f"Anomaly detection error: {e}")

        return detections

    def _extract_anomaly_features(self, event: Dict[str, Any]) -> List[float]:
        """Extract numerical features for anomaly detection"""
        return [
            float(event.get("source", {}).get("port", 0)),
            float(event.get("destination", {}).get("port", 0)),
            float(event.get("network", {}).get("bytes", 0)),
            float(len(event.get("message", ""))),
            float(len(event.get("event", {}).get("category", []))),
            0.5, 0.5, 0.5, 0.5, 0.5
        ]

    def _train_models(self):
        """Train models on baseline data"""
        X = np.array(self.baseline_data)
        for name, model in self.models.items():
            try:
                model.fit(X)
                logger.info(f"Trained {name} on {len(X)} baseline events")
            except Exception as e:
                logger.error(f"Error training {name}: {e}")
