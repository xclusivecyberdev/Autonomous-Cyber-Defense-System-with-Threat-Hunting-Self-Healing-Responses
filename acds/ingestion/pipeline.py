"""
Log Ingestion Pipeline
Collects logs from multiple sources and forwards to streaming backend
"""

import asyncio
from datetime import datetime
from typing import Any, Dict, List, Optional

from loguru import logger

from acds.ingestion.collectors.syslog_collector import SyslogCollector
from acds.ingestion.collectors.file_collector import FileCollector
from acds.ingestion.collectors.windows_collector import WindowsEventCollector
from acds.ingestion.collectors.cloud_collector import CloudCollector
from acds.ingestion.collectors.api_collector import APICollector
from acds.ingestion.parsers.normalizer import LogNormalizer


class IngestionPipeline:
    """Main ingestion pipeline orchestrator"""

    def __init__(self, config, stream_handler):
        """
        Initialize ingestion pipeline

        Args:
            config: ACDS configuration object
            stream_handler: Stream handler for forwarding events
        """
        self.config = config
        self.stream_handler = stream_handler
        self.collectors = []
        self.normalizer = LogNormalizer(config)
        self.running = False
        self.stats = {
            "events_ingested": 0,
            "events_normalized": 0,
            "events_dropped": 0,
            "errors": 0,
        }

    async def start(self):
        """Start all configured collectors"""
        logger.info("Starting ingestion pipeline...")

        self.running = True

        # Initialize collectors based on configuration
        for source_config in self.config.ingestion.sources:
            collector = self._create_collector(source_config)
            if collector:
                self.collectors.append(collector)
                asyncio.create_task(self._run_collector(collector))

        logger.success(f"Started {len(self.collectors)} collectors")

    async def stop(self):
        """Stop all collectors"""
        logger.info("Stopping ingestion pipeline...")
        self.running = False

        for collector in self.collectors:
            try:
                await collector.stop()
            except Exception as e:
                logger.error(f"Error stopping collector: {e}")

        logger.success("Ingestion pipeline stopped")

    def _create_collector(self, source_config: Dict[str, Any]):
        """
        Create collector instance based on source type

        Args:
            source_config: Source configuration dictionary

        Returns:
            Collector instance or None
        """
        if not source_config.get("enabled", True):
            return None

        source_type = source_config.get("type")

        try:
            if source_type == "syslog":
                return SyslogCollector(source_config, self._on_event)

            elif source_type == "filebeat":
                return FileCollector(source_config, self._on_event)

            elif source_type == "windows_events":
                return WindowsEventCollector(source_config, self._on_event)

            elif source_type in ["aws_cloudtrail", "azure_monitor", "gcp_logging"]:
                return CloudCollector(source_config, self._on_event)

            elif source_type in ["firewall", "ids", "endpoint"]:
                return FileCollector(source_config, self._on_event)

            elif source_type == "api_collector":
                return APICollector(source_config, self._on_event)

            else:
                logger.warning(f"Unknown collector type: {source_type}")
                return None

        except Exception as e:
            logger.error(f"Failed to create collector for {source_type}: {e}")
            return None

    async def _run_collector(self, collector):
        """
        Run a collector in a loop

        Args:
            collector: Collector instance
        """
        collector_name = collector.__class__.__name__

        try:
            logger.info(f"Starting {collector_name}...")
            await collector.start()

            while self.running:
                await asyncio.sleep(1)

        except Exception as e:
            logger.error(f"{collector_name} error: {e}")
            self.stats["errors"] += 1

    async def _on_event(self, raw_event: Dict[str, Any]):
        """
        Callback for processing collected events

        Args:
            raw_event: Raw event from collector
        """
        try:
            self.stats["events_ingested"] += 1

            # Normalize event to ECS format
            normalized_event = await self.normalizer.normalize(raw_event)

            if normalized_event:
                self.stats["events_normalized"] += 1

                # Forward to streaming backend
                await self.stream_handler.publish(
                    topic="acds-normalized-events",
                    event=normalized_event
                )
            else:
                self.stats["events_dropped"] += 1

        except Exception as e:
            logger.error(f"Error processing event: {e}")
            self.stats["errors"] += 1

    def get_stats(self) -> Dict[str, int]:
        """Get ingestion statistics"""
        return self.stats.copy()
