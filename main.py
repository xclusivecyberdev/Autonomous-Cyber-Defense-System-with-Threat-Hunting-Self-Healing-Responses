#!/usr/bin/env python3
"""
Autonomous Cyber Defense System (ACDS) - Main Entry Point
Enterprise-grade AI-powered threat detection and autonomous response platform
"""

import asyncio
import signal
import sys
from pathlib import Path
from typing import Optional

from loguru import logger

from acds.core.config import load_config
from acds.ingestion.pipeline import IngestionPipeline
from acds.streaming.kafka_handler import KafkaStreamHandler
from acds.detection.engine import DetectionEngine
from acds.correlation.correlator import CorrelationEngine
from acds.response.orchestrator import ResponseOrchestrator
from acds.dashboard.api import start_api_server
from acds.dashboard.web import start_dashboard
from acds.monitoring.health import HealthMonitor


class ACDSSystem:
    """Main Autonomous Cyber Defense System orchestrator"""

    def __init__(self, config_path: str = "config/acds_config.yaml"):
        """Initialize ACDS system with configuration"""
        self.config = load_config(config_path)
        self.running = False
        self.components = {}

        # Setup logging
        self._setup_logging()

        logger.info(f"Initializing ACDS v{self.config.system.version}")

    def _setup_logging(self):
        """Configure structured logging"""
        log_level = self.config.system.log_level

        # Remove default logger
        logger.remove()

        # Console logging
        logger.add(
            sys.stdout,
            format="<green>{time:YYYY-MM-DD HH:mm:ss}</green> | <level>{level: <8}</level> | <cyan>{name}</cyan>:<cyan>{function}</cyan>:<cyan>{line}</cyan> - <level>{message}</level>",
            level=log_level,
            colorize=True,
        )

        # File logging
        logger.add(
            "logs/acds_{time}.log",
            rotation="500 MB",
            retention="30 days",
            level=log_level,
            format="{time:YYYY-MM-DD HH:mm:ss} | {level: <8} | {name}:{function}:{line} - {message}",
        )

        # JSON logging for SIEM integration
        logger.add(
            "logs/acds_json_{time}.log",
            rotation="500 MB",
            retention="30 days",
            level="INFO",
            serialize=True,
        )

    async def initialize_components(self):
        """Initialize all ACDS components"""
        logger.info("Initializing system components...")

        try:
            # Initialize streaming backend
            if self.config.streaming.backend == "kafka":
                logger.info("Initializing Kafka stream handler...")
                self.components["stream_handler"] = KafkaStreamHandler(self.config)
                await self.components["stream_handler"].initialize()

            # Initialize ingestion pipeline
            if self.config.ingestion.enabled:
                logger.info("Initializing ingestion pipeline...")
                self.components["ingestion"] = IngestionPipeline(
                    self.config, self.components["stream_handler"]
                )
                await self.components["ingestion"].start()

            # Initialize detection engine
            if self.config.detection.ml_models.enabled or self.config.detection.rules.enabled:
                logger.info("Initializing detection engine...")
                self.components["detection"] = DetectionEngine(self.config)
                await self.components["detection"].load_models()
                await self.components["detection"].start()

            # Initialize correlation engine
            if self.config.correlation.enabled:
                logger.info("Initializing correlation engine...")
                self.components["correlation"] = CorrelationEngine(self.config)
                await self.components["correlation"].start()

            # Initialize response orchestrator
            if self.config.response.mode in ["automatic", "semi-automatic"]:
                logger.info("Initializing response orchestrator...")
                self.components["response"] = ResponseOrchestrator(self.config)
                await self.components["response"].start()

            # Initialize health monitor
            logger.info("Initializing health monitor...")
            self.components["health"] = HealthMonitor(self.config, self.components)
            await self.components["health"].start()

            # Initialize API server
            if self.config.api.enabled:
                logger.info("Initializing API server...")
                self.components["api"] = await start_api_server(
                    self.config, self.components
                )

            # Initialize dashboard
            if self.config.dashboard.enabled:
                logger.info("Initializing dashboard...")
                self.components["dashboard"] = await start_dashboard(
                    self.config, self.components
                )

            logger.success("All components initialized successfully!")

        except Exception as e:
            logger.error(f"Failed to initialize components: {e}")
            raise

    async def start(self):
        """Start the ACDS system"""
        logger.info("=" * 80)
        logger.info("Starting Autonomous Cyber Defense System (ACDS)")
        logger.info("=" * 80)

        self.running = True

        await self.initialize_components()

        logger.info("ACDS is now running and monitoring for threats...")
        logger.info(f"Dashboard: http://localhost:{self.config.dashboard.port}")
        logger.info(f"API: http://localhost:{self.config.api.port}/docs")
        logger.info("Press Ctrl+C to stop")

        # Main event loop
        while self.running:
            try:
                await asyncio.sleep(1)
            except KeyboardInterrupt:
                logger.info("Received shutdown signal...")
                break

    async def stop(self):
        """Gracefully stop all components"""
        logger.info("Shutting down ACDS...")
        self.running = False

        # Stop components in reverse order
        for component_name in reversed(list(self.components.keys())):
            try:
                component = self.components[component_name]
                if hasattr(component, "stop"):
                    logger.info(f"Stopping {component_name}...")
                    await component.stop()
            except Exception as e:
                logger.error(f"Error stopping {component_name}: {e}")

        logger.success("ACDS stopped successfully")

    def signal_handler(self, sig, frame):
        """Handle termination signals"""
        logger.warning(f"Received signal {sig}")
        self.running = False


async def main():
    """Main entry point"""
    # Ensure required directories exist
    Path("logs").mkdir(exist_ok=True)
    Path("data").mkdir(exist_ok=True)
    Path("detection/ml_models/trained").mkdir(parents=True, exist_ok=True)

    # Initialize system
    acds = ACDSSystem()

    # Setup signal handlers
    signal.signal(signal.SIGINT, acds.signal_handler)
    signal.signal(signal.SIGTERM, acds.signal_handler)

    try:
        await acds.start()
    except Exception as e:
        logger.critical(f"Fatal error: {e}")
        sys.exit(1)
    finally:
        await acds.stop()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        logger.info("Interrupted by user")
        sys.exit(0)
    except Exception as e:
        logger.critical(f"Unexpected error: {e}")
        sys.exit(1)
