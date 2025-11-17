"""
Threat Detection Engine
Orchestrates ML models, anomaly detection, and rule-based detection
"""

import asyncio
from datetime import datetime
from typing import Any, Dict, List, Optional

from loguru import logger

from acds.detection.ml_models.detector import MLDetector
from acds.detection.anomaly.detector import AnomalyDetector
from acds.detection.rules.sigma_engine import SigmaRuleEngine
from acds.detection.threat_intel.enricher import ThreatIntelEnricher


class DetectionEngine:
    """Main threat detection orchestrator"""

    def __init__(self, config):
        """
        Initialize detection engine

        Args:
            config: ACDS configuration
        """
        self.config = config
        self.detection_config = config.detection
        self.running = False

        # Initialize detectors
        self.ml_detector = None
        self.anomaly_detector = None
        self.rule_engine = None
        self.threat_intel = None

        self.stats = {
            "events_processed": 0,
            "detections": 0,
            "ml_detections": 0,
            "anomaly_detections": 0,
            "rule_detections": 0,
            "false_positives": 0,
        }

    async def load_models(self):
        """Load and initialize all detection components"""
        logger.info("Loading detection models...")

        # Initialize ML detector
        if self.detection_config.ml_models.get("enabled"):
            logger.info("Initializing ML detector...")
            self.ml_detector = MLDetector(self.config)
            await self.ml_detector.load_models()

        # Initialize anomaly detector
        if self.detection_config.anomaly_detection.get("enabled"):
            logger.info("Initializing anomaly detector...")
            self.anomaly_detector = AnomalyDetector(self.config)
            await self.anomaly_detector.initialize()

        # Initialize rule engine
        if self.detection_config.rules.get("enabled"):
            logger.info("Initializing rule engine...")
            self.rule_engine = SigmaRuleEngine(self.config)
            await self.rule_engine.load_rules()

        # Initialize threat intelligence
        if self.detection_config.threat_intel.get("enabled"):
            logger.info("Initializing threat intelligence...")
            self.threat_intel = ThreatIntelEnricher(self.config)
            await self.threat_intel.initialize()

        logger.success("All detection components loaded")

    async def start(self):
        """Start detection engine"""
        self.running = True
        logger.success("Detection engine started")

    async def stop(self):
        """Stop detection engine"""
        self.running = False
        logger.info("Detection engine stopped")

    async def analyze_event(self, event: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        Analyze event through all detection methods

        Args:
            event: Normalized event

        Returns:
            List of detections
        """
        if not self.running:
            return []

        self.stats["events_processed"] += 1
        detections = []

        try:
            # Run all detections in parallel
            tasks = []

            if self.ml_detector:
                tasks.append(self._detect_ml(event))

            if self.anomaly_detector:
                tasks.append(self._detect_anomaly(event))

            if self.rule_engine:
                tasks.append(self._detect_rules(event))

            # Execute all detection methods
            results = await asyncio.gather(*tasks, return_exceptions=True)

            # Collect detections
            for result in results:
                if isinstance(result, list):
                    detections.extend(result)
                elif isinstance(result, Exception):
                    logger.error(f"Detection error: {result}")

            # Enrich with threat intelligence
            if self.threat_intel and detections:
                detections = await self.threat_intel.enrich_detections(event, detections)

            # Update stats
            if detections:
                self.stats["detections"] += len(detections)

            return detections

        except Exception as e:
            logger.error(f"Error analyzing event: {e}")
            return []

    async def _detect_ml(self, event: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        Run ML-based detection

        Args:
            event: Event to analyze

        Returns:
            List of ML detections
        """
        try:
            detections = await self.ml_detector.detect(event)
            if detections:
                self.stats["ml_detections"] += len(detections)
            return detections
        except Exception as e:
            logger.error(f"ML detection error: {e}")
            return []

    async def _detect_anomaly(self, event: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        Run anomaly detection

        Args:
            event: Event to analyze

        Returns:
            List of anomaly detections
        """
        try:
            detections = await self.anomaly_detector.detect(event)
            if detections:
                self.stats["anomaly_detections"] += len(detections)
            return detections
        except Exception as e:
            logger.error(f"Anomaly detection error: {e}")
            return []

    async def _detect_rules(self, event: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        Run rule-based detection

        Args:
            event: Event to analyze

        Returns:
            List of rule-based detections
        """
        try:
            detections = await self.rule_engine.match(event)
            if detections:
                self.stats["rule_detections"] += len(detections)
            return detections
        except Exception as e:
            logger.error(f"Rule detection error: {e}")
            return []

    def get_stats(self) -> Dict[str, int]:
        """Get detection statistics"""
        return self.stats.copy()
