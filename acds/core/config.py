"""
Configuration Management for ACDS
Handles loading and validation of system configuration
"""

import os
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml
from pydantic import BaseModel, Field, validator
from pydantic_settings import BaseSettings


class SystemConfig(BaseModel):
    """System-level configuration"""
    name: str = "ACDS"
    version: str = "1.0.0"
    environment: str = "production"
    timezone: str = "UTC"
    log_level: str = "INFO"


class IngestionConfig(BaseModel):
    """Log ingestion configuration"""
    enabled: bool = True
    batch_size: int = 1000
    flush_interval: int = 5
    sources: List[Dict[str, Any]] = []


class StreamingConfig(BaseModel):
    """Streaming and messaging configuration"""
    backend: str = "kafka"
    kafka: Optional[Dict[str, Any]] = None
    redis: Optional[Dict[str, Any]] = None


class DetectionConfig(BaseModel):
    """Threat detection configuration"""
    ml_models: Dict[str, Any] = {}
    anomaly_detection: Dict[str, Any] = {}
    rules: Dict[str, Any] = {}
    threat_intel: Dict[str, Any] = {}


class CorrelationConfig(BaseModel):
    """Event correlation configuration"""
    enabled: bool = True
    time_window: int = 300
    max_events: int = 10000
    rules: List[Dict[str, Any]] = []
    mitre_attack: Dict[str, Any] = {}


class ResponseConfig(BaseModel):
    """Automated response configuration"""
    mode: str = "automatic"
    kill_switch: Dict[str, Any] = {}
    safety: Dict[str, Any] = {}
    actions: Dict[str, Any] = {}
    notifications: Dict[str, Any] = {}


class PlaybooksConfig(BaseModel):
    """Playbook automation configuration"""
    enabled: bool = True
    path: str = "response/playbooks"
    execution_timeout: int = 300
    parallel_execution: bool = True
    max_concurrent: int = 5


class AuditConfig(BaseModel):
    """Audit and rollback configuration"""
    enabled: bool = True
    storage: str = "postgresql"
    retention_days: int = 365
    rollback: Dict[str, Any] = {}


class DashboardConfig(BaseModel):
    """Dashboard configuration"""
    enabled: bool = True
    host: str = "0.0.0.0"
    port: int = 8080
    api_port: int = 8000
    features: Dict[str, bool] = {}
    refresh_interval: int = 5
    max_alerts_display: int = 100


class DatabaseConfig(BaseModel):
    """Database configuration"""
    timeseries: Dict[str, Any] = {}
    events: Dict[str, Any] = {}
    config: Dict[str, Any] = {}


class TrainingConfig(BaseModel):
    """ML training configuration"""
    enabled: bool = True
    auto_retrain: bool = True
    retrain_interval: int = 604800
    min_samples: int = 10000
    validation_split: float = 0.2
    data_sources: List[str] = []
    models_to_train: List[str] = []


class MonitoringConfig(BaseModel):
    """Monitoring and metrics configuration"""
    enabled: bool = True
    prometheus: Dict[str, Any] = {}
    metrics: List[str] = []
    health_check: Dict[str, Any] = {}


class APIConfig(BaseModel):
    """API configuration"""
    enabled: bool = True
    host: str = "0.0.0.0"
    port: int = 8000
    cors_origins: List[str] = []
    rate_limit: str = "100/minute"
    authentication: Dict[str, Any] = {}


class IntegrationsConfig(BaseModel):
    """External integrations configuration"""
    active_directory: Dict[str, Any] = {}
    firewall: Dict[str, Any] = {}
    siem: Dict[str, Any] = {}


class FeaturesConfig(BaseModel):
    """Feature flags"""
    enable_experimental_ml: bool = False
    enable_auto_tuning: bool = True
    enable_threat_hunting: bool = True
    enable_deception: bool = False
    enable_forensics_capture: bool = True


class ACDSConfig(BaseModel):
    """Main ACDS configuration"""
    system: SystemConfig
    ingestion: IngestionConfig
    streaming: StreamingConfig
    normalization: Dict[str, Any] = {}
    detection: DetectionConfig
    correlation: CorrelationConfig
    response: ResponseConfig
    playbooks: PlaybooksConfig
    audit: AuditConfig
    dashboard: DashboardConfig
    database: DatabaseConfig
    training: TrainingConfig
    monitoring: MonitoringConfig
    api: APIConfig
    integrations: IntegrationsConfig
    features: FeaturesConfig


def load_config(config_path: str = "config/acds_config.yaml") -> ACDSConfig:
    """
    Load and validate ACDS configuration from YAML file

    Args:
        config_path: Path to configuration file

    Returns:
        ACDSConfig: Validated configuration object

    Raises:
        FileNotFoundError: If config file doesn't exist
        ValueError: If configuration is invalid
    """
    config_file = Path(config_path)

    if not config_file.exists():
        raise FileNotFoundError(f"Configuration file not found: {config_path}")

    with open(config_file, "r") as f:
        config_data = yaml.safe_load(f)

    # Override with environment variables
    _apply_env_overrides(config_data)

    # Validate and create config object
    try:
        config = ACDSConfig(**config_data)
        return config
    except Exception as e:
        raise ValueError(f"Invalid configuration: {e}")


def _apply_env_overrides(config_data: Dict[str, Any]):
    """Apply environment variable overrides to configuration"""
    env_mappings = {
        "LOG_LEVEL": ("system", "log_level"),
        "ENVIRONMENT": ("system", "environment"),
        "KAFKA_BOOTSTRAP_SERVERS": ("streaming", "kafka", "bootstrap_servers"),
        "REDIS_HOST": ("streaming", "redis", "host"),
        "REDIS_PORT": ("streaming", "redis", "port"),
        "ML_CONFIDENCE_THRESHOLD": ("detection", "ml_models", "confidence_threshold"),
        "KILL_SWITCH_ENABLED": ("response", "kill_switch", "enabled"),
        "DASHBOARD_PORT": ("dashboard", "port"),
        "API_PORT": ("api", "port"),
    }

    for env_var, config_path in env_mappings.items():
        value = os.getenv(env_var)
        if value is not None:
            # Navigate to nested dict and set value
            current = config_data
            for key in config_path[:-1]:
                if key not in current:
                    current[key] = {}
                current = current[key]

            # Type conversion
            if env_var.endswith("_PORT"):
                value = int(value)
            elif env_var.endswith("_ENABLED"):
                value = value.lower() in ("true", "1", "yes")
            elif env_var == "ML_CONFIDENCE_THRESHOLD":
                value = float(value)

            current[config_path[-1]] = value


def save_config(config: ACDSConfig, output_path: str):
    """
    Save configuration to YAML file

    Args:
        config: Configuration object
        output_path: Output file path
    """
    config_dict = config.dict()

    with open(output_path, "w") as f:
        yaml.dump(config_dict, f, default_flow_style=False, sort_keys=False)
