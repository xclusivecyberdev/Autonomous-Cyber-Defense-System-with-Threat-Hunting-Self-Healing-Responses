"""
ML-based Threat Detector
Manages multiple ML models for different threat types
"""

import asyncio
import os
import pickle
from pathlib import Path
from typing import Any, Dict, List, Optional

import numpy as np
from loguru import logger

from acds.detection.ml_models.lateral_movement import LateralMovementDetector
from acds.detection.ml_models.data_exfiltration import DataExfiltrationDetector
from acds.detection.ml_models.brute_force import BruteForceDetector
from acds.detection.ml_models.privilege_escalation import PrivilegeEscalationDetector
from acds.detection.ml_models.unusual_process import UnusualProcessDetector


class MLDetector:
    """Machine learning-based threat detector"""

    def __init__(self, config):
        """
        Initialize ML detector

        Args:
            config: ACDS configuration
        """
        self.config = config
        self.ml_config = config.detection.ml_models
        self.model_path = Path(self.ml_config.get("model_path", "detection/ml_models/trained"))
        self.confidence_threshold = self.ml_config.get("confidence_threshold", 0.75)

        self.detectors = {}
        self.feature_extractors = {}

    async def load_models(self):
        """Load all ML models"""
        logger.info(f"Loading ML models from {self.model_path}")

        # Initialize detectors for each threat type
        model_configs = self.ml_config.get("models", [])

        for model_config in model_configs:
            if not model_config.get("enabled", True):
                continue

            model_name = model_config.get("name")
            model_type = model_config.get("type")

            try:
                detector = self._create_detector(model_name, model_type)
                if detector:
                    self.detectors[model_name] = detector
                    logger.success(f"Loaded {model_name} detector ({model_type})")

            except Exception as e:
                logger.error(f"Failed to load {model_name} model: {e}")

        if not self.detectors:
            logger.warning("No ML models loaded")

    def _create_detector(self, name: str, model_type: str):
        """
        Create detector instance

        Args:
            name: Model name
            model_type: Model type

        Returns:
            Detector instance
        """
        if name == "lateral_movement":
            return LateralMovementDetector(self.config, self.model_path)
        elif name == "data_exfiltration":
            return DataExfiltrationDetector(self.config, self.model_path)
        elif name == "brute_force":
            return BruteForceDetector(self.config, self.model_path)
        elif name == "privilege_escalation":
            return PrivilegeEscalationDetector(self.config, self.model_path)
        elif name == "unusual_process":
            return UnusualProcessDetector(self.config, self.model_path)
        else:
            logger.warning(f"Unknown detector type: {name}")
            return None

    async def detect(self, event: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        Run ML detection on event

        Args:
            event: Normalized event

        Returns:
            List of detections
        """
        detections = []

        # Run all applicable detectors
        for detector_name, detector in self.detectors.items():
            try:
                if detector.is_applicable(event):
                    result = await detector.predict(event)

                    if result and result.get("confidence", 0) >= self.confidence_threshold:
                        detection = {
                            "type": "ml_detection",
                            "detector": detector_name,
                            "confidence": result.get("confidence"),
                            "threat_type": result.get("threat_type"),
                            "severity": result.get("severity", "medium"),
                            "description": result.get("description", ""),
                            "timestamp": event.get("@timestamp"),
                            "event_id": event.get("event", {}).get("id"),
                            "features": result.get("features", {}),
                            "recommendations": result.get("recommendations", []),
                        }
                        detections.append(detection)

            except Exception as e:
                logger.error(f"Error in {detector_name} detector: {e}")

        return detections

    def get_detector_stats(self) -> Dict[str, Any]:
        """Get statistics for all detectors"""
        stats = {}
        for name, detector in self.detectors.items():
            if hasattr(detector, "get_stats"):
                stats[name] = detector.get_stats()
        return stats
