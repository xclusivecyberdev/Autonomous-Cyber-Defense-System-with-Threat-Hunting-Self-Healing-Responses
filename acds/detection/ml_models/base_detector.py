"""
Base ML Detector
Abstract base class for all ML-based threat detectors
"""

import pickle
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any, Dict, List, Optional

import numpy as np
from loguru import logger


class BaseMLDetector(ABC):
    """Abstract base class for ML detectors"""

    def __init__(self, config, model_path: Path):
        """
        Initialize base detector

        Args:
            config: ACDS configuration
            model_path: Path to trained models
        """
        self.config = config
        self.model_path = model_path
        self.model = None
        self.scaler = None
        self.feature_names = []
        self.stats = {
            "predictions": 0,
            "detections": 0,
            "avg_confidence": 0.0,
        }

    @abstractmethod
    def is_applicable(self, event: Dict[str, Any]) -> bool:
        """
        Check if detector is applicable to this event

        Args:
            event: Event to check

        Returns:
            True if detector should run on this event
        """
        pass

    @abstractmethod
    def extract_features(self, event: Dict[str, Any]) -> np.ndarray:
        """
        Extract features from event for ML model

        Args:
            event: Event to extract features from

        Returns:
            Feature array
        """
        pass

    @abstractmethod
    async def predict(self, event: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """
        Make prediction on event

        Args:
            event: Event to analyze

        Returns:
            Detection result or None
        """
        pass

    def load_model(self, model_name: str):
        """
        Load trained model from disk

        Args:
            model_name: Name of model file
        """
        model_file = self.model_path / f"{model_name}.pkl"

        if not model_file.exists():
            logger.warning(f"Model file not found: {model_file}")
            # Create dummy model for demo purposes
            self._create_dummy_model()
            return

        try:
            with open(model_file, "rb") as f:
                model_data = pickle.load(f)
                self.model = model_data.get("model")
                self.scaler = model_data.get("scaler")
                self.feature_names = model_data.get("feature_names", [])
            logger.success(f"Loaded model: {model_name}")
        except Exception as e:
            logger.error(f"Failed to load model {model_name}: {e}")
            self._create_dummy_model()

    def _create_dummy_model(self):
        """Create a simple dummy model for demonstration"""
        from sklearn.ensemble import RandomForestClassifier
        from sklearn.preprocessing import StandardScaler

        # Create simple model
        self.model = RandomForestClassifier(n_estimators=10, random_state=42)
        self.scaler = StandardScaler()

        # Fit with dummy data
        dummy_X = np.random.randn(100, 10)
        dummy_y = np.random.randint(0, 2, 100)

        self.scaler.fit(dummy_X)
        self.model.fit(self.scaler.transform(dummy_X), dummy_y)

        self.feature_names = [f"feature_{i}" for i in range(10)]
        logger.warning("Using dummy model for demonstration")

    def _safe_get(self, data: Dict, path: str, default: Any = 0) -> Any:
        """
        Safely get nested dictionary value

        Args:
            data: Dictionary
            path: Dot-separated path
            default: Default value

        Returns:
            Value or default
        """
        keys = path.split(".")
        value = data
        for key in keys:
            if isinstance(value, dict):
                value = value.get(key)
                if value is None:
                    return default
            else:
                return default
        return value if value is not None else default

    def get_stats(self) -> Dict[str, Any]:
        """Get detector statistics"""
        return self.stats.copy()
