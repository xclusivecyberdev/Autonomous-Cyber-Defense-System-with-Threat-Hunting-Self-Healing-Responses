"""
Windows Event Log Collector
Collects Windows Event Logs (Security, System, Application, etc.)
"""

import asyncio
import sys
from datetime import datetime
from typing import Any, Callable, Dict

from loguru import logger

from acds.ingestion.collectors.base_collector import BaseCollector


class WindowsEventCollector(BaseCollector):
    """Windows Event Log collector"""

    def __init__(self, config: Dict[str, Any], callback: Callable):
        super().__init__(config, callback)
        self.channels = config.get("channels", ["Security", "System", "Application"])
        self.poll_interval = config.get("poll_interval", 5)

        # Check if running on Windows
        self.is_windows = sys.platform == "win32"

        if self.is_windows:
            try:
                import win32evtlog
                import win32con
                self.win32evtlog = win32evtlog
                self.win32con = win32con
            except ImportError:
                logger.warning("pywin32 not installed. Windows event collection disabled.")
                self.is_windows = False

    async def start(self):
        """Start collecting Windows events"""
        if not self.is_windows:
            logger.warning("Windows Event Collector only works on Windows systems")
            return

        self.running = True
        logger.info(f"Windows Event collector started for channels: {self.channels}")

        # Start collection tasks for each channel
        tasks = [self._collect_channel(channel) for channel in self.channels]
        await asyncio.gather(*tasks)

    async def stop(self):
        """Stop collecting Windows events"""
        self.running = False
        logger.info("Windows Event collector stopped")

    async def _collect_channel(self, channel: str):
        """
        Collect events from specific channel

        Args:
            channel: Windows Event Log channel name
        """
        if not self.is_windows:
            return

        try:
            # Open event log
            hand = self.win32evtlog.OpenEventLog(None, channel)
            flags = self.win32evtlog.EVENTLOG_BACKWARDS_READ | \
                    self.win32evtlog.EVENTLOG_SEQUENTIAL_READ

            while self.running:
                events = self.win32evtlog.ReadEventLog(hand, flags, 0)

                if events:
                    for event in events:
                        await self._process_event(channel, event)

                await asyncio.sleep(self.poll_interval)

            self.win32evtlog.CloseEventLog(hand)

        except Exception as e:
            logger.error(f"Error collecting from channel {channel}: {e}")

    async def _process_event(self, channel: str, event):
        """
        Process Windows event

        Args:
            channel: Event log channel
            event: PyWin32 event object
        """
        try:
            event_data = {
                "source": {
                    "type": "windows_event",
                    "channel": channel,
                },
                "timestamp": datetime.utcnow().isoformat(),
                "event": {
                    "id": event.EventID,
                    "category": event.EventCategory,
                    "type": event.EventType,
                    "source": event.SourceName,
                },
                "winlog": {
                    "channel": channel,
                    "event_id": event.EventID,
                    "record_id": event.RecordNumber,
                    "computer_name": event.ComputerName,
                },
                "message": str(event.StringInserts) if event.StringInserts else "",
            }

            await self.emit_event(event_data)

        except Exception as e:
            logger.error(f"Error processing Windows event: {e}")
