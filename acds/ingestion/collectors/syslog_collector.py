"""
Syslog Collector
Collects logs via Syslog protocol (UDP/TCP)
"""

import asyncio
import socket
from datetime import datetime
from typing import Any, Callable, Dict

from loguru import logger

from acds.ingestion.collectors.base_collector import BaseCollector


class SyslogCollector(BaseCollector):
    """Syslog protocol collector (RFC 5424)"""

    def __init__(self, config: Dict[str, Any], callback: Callable):
        super().__init__(config, callback)
        self.protocol = config.get("protocol", "udp").lower()
        self.port = config.get("port", 514)
        self.buffer_size = config.get("buffer_size", 65535)
        self.server = None
        self.transport = None

    async def start(self):
        """Start syslog server"""
        self.running = True

        if self.protocol == "udp":
            await self._start_udp_server()
        elif self.protocol == "tcp":
            await self._start_tcp_server()
        else:
            raise ValueError(f"Unsupported protocol: {self.protocol}")

        logger.info(f"Syslog collector started on {self.protocol.upper()}:{self.port}")

    async def stop(self):
        """Stop syslog server"""
        self.running = False
        if self.transport:
            self.transport.close()
        if self.server:
            self.server.close()
            await self.server.wait_closed()
        logger.info("Syslog collector stopped")

    async def _start_udp_server(self):
        """Start UDP syslog server"""
        loop = asyncio.get_event_loop()

        class SyslogUDPProtocol(asyncio.DatagramProtocol):
            def __init__(self, collector):
                self.collector = collector

            def datagram_received(self, data, addr):
                asyncio.create_task(
                    self.collector._process_syslog_message(data, addr)
                )

        self.transport, _ = await loop.create_datagram_endpoint(
            lambda: SyslogUDPProtocol(self),
            local_addr=("0.0.0.0", self.port)
        )

    async def _start_tcp_server(self):
        """Start TCP syslog server"""
        self.server = await asyncio.start_server(
            self._handle_tcp_client,
            "0.0.0.0",
            self.port
        )

    async def _handle_tcp_client(self, reader, writer):
        """Handle TCP client connection"""
        addr = writer.get_extra_info("peername")

        try:
            while self.running:
                data = await reader.read(self.buffer_size)
                if not data:
                    break

                await self._process_syslog_message(data, addr)

        except Exception as e:
            logger.error(f"TCP client error from {addr}: {e}")
        finally:
            writer.close()
            await writer.wait_closed()

    async def _process_syslog_message(self, data: bytes, addr: tuple):
        """
        Parse and process syslog message

        Args:
            data: Raw syslog message
            addr: Source address (ip, port)
        """
        try:
            message = data.decode("utf-8", errors="ignore").strip()

            if not message:
                return

            # Parse syslog components (simplified)
            event = {
                "source": {
                    "type": "syslog",
                    "ip": addr[0],
                    "port": addr[1] if len(addr) > 1 else None,
                },
                "timestamp": datetime.utcnow().isoformat(),
                "message": message,
                "raw": message,
            }

            # Basic syslog parsing (priority, timestamp, hostname, message)
            parsed = self._parse_rfc5424(message)
            event.update(parsed)

            await self.emit_event(event)

        except Exception as e:
            logger.error(f"Error processing syslog message: {e}")

    def _parse_rfc5424(self, message: str) -> Dict[str, Any]:
        """
        Parse RFC 5424 syslog message format

        Args:
            message: Syslog message string

        Returns:
            Dictionary with parsed fields
        """
        parsed = {}

        try:
            # Extract priority
            if message.startswith("<"):
                pri_end = message.find(">")
                if pri_end > 0:
                    priority = int(message[1:pri_end])
                    parsed["syslog"] = {
                        "priority": priority,
                        "facility": priority // 8,
                        "severity": priority % 8,
                    }
                    message = message[pri_end + 1:]

            # Split remaining message
            parts = message.split(None, 4)

            if len(parts) >= 1:
                parsed["@timestamp"] = parts[0]
            if len(parts) >= 2:
                parsed["host"] = {"hostname": parts[1]}
            if len(parts) >= 3:
                parsed["process"] = {"name": parts[2]}
            if len(parts) >= 4:
                parsed["process"] = parsed.get("process", {})
                parsed["process"]["pid"] = parts[3].strip("[]:")
            if len(parts) >= 5:
                parsed["message"] = parts[4]

        except Exception as e:
            logger.debug(f"Syslog parsing error: {e}")

        return parsed
