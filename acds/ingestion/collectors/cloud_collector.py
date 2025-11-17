"""
Cloud Audit Log Collector
Collects logs from cloud providers (AWS, Azure, GCP)
"""

import asyncio
from datetime import datetime, timedelta
from typing import Any, Callable, Dict

from loguru import logger

from acds.ingestion.collectors.base_collector import BaseCollector


class CloudCollector(BaseCollector):
    """Multi-cloud audit log collector"""

    def __init__(self, config: Dict[str, Any], callback: Callable):
        super().__init__(config, callback)
        self.cloud_type = config.get("type")
        self.poll_interval = config.get("poll_interval", 300)  # 5 minutes
        self.last_poll_time = None

    async def start(self):
        """Start cloud log collection"""
        self.running = True
        self.last_poll_time = datetime.utcnow() - timedelta(hours=1)

        logger.info(f"Cloud collector started for {self.cloud_type}")

        # Start polling loop
        await self._poll_loop()

    async def stop(self):
        """Stop cloud log collection"""
        self.running = False
        logger.info(f"Cloud collector stopped for {self.cloud_type}")

    async def _poll_loop(self):
        """Main polling loop"""
        while self.running:
            try:
                if self.cloud_type == "aws_cloudtrail":
                    await self._collect_aws_cloudtrail()
                elif self.cloud_type == "azure_monitor":
                    await self._collect_azure_monitor()
                elif self.cloud_type == "gcp_logging":
                    await self._collect_gcp_logging()

                self.last_poll_time = datetime.utcnow()

            except Exception as e:
                logger.error(f"Cloud collection error: {e}")

            await asyncio.sleep(self.poll_interval)

    async def _collect_aws_cloudtrail(self):
        """Collect AWS CloudTrail logs"""
        try:
            import boto3

            region = self.config.get("region", "us-east-1")
            bucket = self.config.get("bucket")

            if not bucket:
                logger.warning("AWS CloudTrail bucket not configured")
                return

            client = boto3.client("cloudtrail", region_name=region)

            # Lookup events since last poll
            response = client.lookup_events(
                StartTime=self.last_poll_time,
                EndTime=datetime.utcnow(),
                MaxResults=50
            )

            for event in response.get("Events", []):
                await self._process_aws_event(event)

        except ImportError:
            logger.error("boto3 not installed. AWS collection disabled.")
        except Exception as e:
            logger.error(f"AWS CloudTrail error: {e}")

    async def _process_aws_event(self, event: Dict[str, Any]):
        """Process AWS CloudTrail event"""
        event_data = {
            "source": {
                "type": "aws_cloudtrail",
            },
            "timestamp": event.get("EventTime", datetime.utcnow()).isoformat(),
            "event": {
                "action": event.get("EventName"),
                "category": "iam",
            },
            "cloud": {
                "provider": "aws",
                "region": event.get("AwsRegion"),
                "account": {
                    "id": event.get("AccountId"),
                },
            },
            "user": {
                "name": event.get("Username"),
            },
            "source_ip": event.get("SourceIPAddress"),
            "message": event.get("EventName", ""),
            "raw": str(event),
        }

        await self.emit_event(event_data)

    async def _collect_azure_monitor(self):
        """Collect Azure Monitor logs"""
        try:
            from azure.identity import DefaultAzureCredential
            from azure.monitor.query import LogsQueryClient

            workspace_id = self.config.get("workspace_id")

            if not workspace_id:
                logger.warning("Azure workspace_id not configured")
                return

            credential = DefaultAzureCredential()
            client = LogsQueryClient(credential)

            # Query for recent activity
            query = f"""
            AzureActivity
            | where TimeGenerated > ago(5m)
            | project TimeGenerated, OperationName, Caller, ResourceGroup, Level
            """

            response = client.query_workspace(
                workspace_id,
                query,
                timespan=timedelta(minutes=5)
            )

            for row in response.tables[0].rows:
                await self._process_azure_event(row)

        except ImportError:
            logger.error("Azure SDK not installed. Azure collection disabled.")
        except Exception as e:
            logger.error(f"Azure Monitor error: {e}")

    async def _process_azure_event(self, row):
        """Process Azure Monitor event"""
        event_data = {
            "source": {
                "type": "azure_monitor",
            },
            "timestamp": row[0].isoformat() if row[0] else datetime.utcnow().isoformat(),
            "event": {
                "action": row[1] if len(row) > 1 else "",
            },
            "cloud": {
                "provider": "azure",
            },
            "user": {
                "name": row[2] if len(row) > 2 else "",
            },
            "message": row[1] if len(row) > 1 else "",
        }

        await self.emit_event(event_data)

    async def _collect_gcp_logging(self):
        """Collect GCP Cloud Logging"""
        try:
            from google.cloud import logging as gcp_logging

            project_id = self.config.get("project_id")

            if not project_id:
                logger.warning("GCP project_id not configured")
                return

            client = gcp_logging.Client(project=project_id)

            # Fetch recent logs
            filter_str = f'timestamp >= "{self.last_poll_time.isoformat()}Z"'
            entries = client.list_entries(filter_=filter_str, page_size=100)

            for entry in entries:
                await self._process_gcp_event(entry)

        except ImportError:
            logger.error("GCP SDK not installed. GCP collection disabled.")
        except Exception as e:
            logger.error(f"GCP Logging error: {e}")

    async def _process_gcp_event(self, entry):
        """Process GCP log entry"""
        event_data = {
            "source": {
                "type": "gcp_logging",
            },
            "timestamp": entry.timestamp.isoformat() if entry.timestamp else datetime.utcnow().isoformat(),
            "event": {
                "action": entry.log_name,
            },
            "cloud": {
                "provider": "gcp",
                "project": {
                    "id": entry.resource.labels.get("project_id", ""),
                },
            },
            "message": entry.payload if isinstance(entry.payload, str) else str(entry.payload),
            "severity": entry.severity,
        }

        await self.emit_event(event_data)
