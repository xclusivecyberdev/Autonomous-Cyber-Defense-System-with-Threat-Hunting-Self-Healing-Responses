"""
Log Normalizer
Normalizes logs to Elastic Common Schema (ECS) format
"""

import hashlib
import json
import re
from datetime import datetime
from typing import Any, Dict, Optional
from ipaddress import ip_address, IPv4Address, IPv6Address

from loguru import logger


class LogNormalizer:
    """Normalizes diverse log formats to ECS schema"""

    def __init__(self, config):
        """
        Initialize normalizer

        Args:
            config: ACDS configuration
        """
        self.config = config
        self.enrichment_enabled = config.normalization.get("enrichment", {})

        # Initialize GeoIP if enabled
        self.geoip_reader = None
        if self.enrichment_enabled.get("geoip", {}).get("enabled"):
            self._init_geoip()

    def _init_geoip(self):
        """Initialize GeoIP database"""
        try:
            import geoip2.database

            db_path = self.enrichment_enabled["geoip"].get("database")
            if db_path:
                self.geoip_reader = geoip2.database.Reader(db_path)
                logger.info("GeoIP enrichment enabled")
        except Exception as e:
            logger.warning(f"GeoIP initialization failed: {e}")

    async def normalize(self, raw_event: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """
        Normalize raw event to ECS format

        Args:
            raw_event: Raw event from collector

        Returns:
            Normalized event or None if invalid
        """
        try:
            # Create base ECS event
            normalized = {
                "@timestamp": self._normalize_timestamp(raw_event.get("timestamp")),
                "ecs": {
                    "version": "8.0.0"
                },
                "event": {
                    "created": datetime.utcnow().isoformat(),
                    "kind": "event",
                    "category": self._categorize_event(raw_event),
                    "type": self._determine_event_type(raw_event),
                    "dataset": raw_event.get("source", {}).get("type", "unknown"),
                },
                "message": raw_event.get("message", ""),
                "tags": [],
            }

            # Add event ID
            normalized["event"]["id"] = self._generate_event_id(raw_event)

            # Extract and normalize source information
            source_info = self._extract_source(raw_event)
            if source_info:
                normalized["source"] = source_info

            # Extract and normalize destination information
            dest_info = self._extract_destination(raw_event)
            if dest_info:
                normalized["destination"] = dest_info

            # Extract user information
            user_info = self._extract_user(raw_event)
            if user_info:
                normalized["user"] = user_info

            # Extract process information
            process_info = self._extract_process(raw_event)
            if process_info:
                normalized["process"] = process_info

            # Extract file information
            file_info = self._extract_file(raw_event)
            if file_info:
                normalized["file"] = file_info

            # Extract network information
            network_info = self._extract_network(raw_event)
            if network_info:
                normalized["network"] = network_info

            # Extract host information
            host_info = self._extract_host(raw_event)
            if host_info:
                normalized["host"] = host_info

            # Add original source type
            normalized["observer"] = {
                "type": raw_event.get("source", {}).get("type", "unknown"),
                "name": "acds",
            }

            # Preserve original event
            normalized["original"] = raw_event

            # Enrich with GeoIP
            if self.geoip_reader and "source" in normalized and "ip" in normalized["source"]:
                geo_data = self._enrich_geoip(normalized["source"]["ip"])
                if geo_data:
                    normalized["source"]["geo"] = geo_data

            return normalized

        except Exception as e:
            logger.error(f"Normalization error: {e}")
            return None

    def _normalize_timestamp(self, timestamp: Any) -> str:
        """Normalize timestamp to ISO format"""
        if isinstance(timestamp, str):
            try:
                dt = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
                return dt.isoformat()
            except:
                pass

        return datetime.utcnow().isoformat()

    def _categorize_event(self, event: Dict[str, Any]) -> list:
        """Determine ECS event category"""
        message = event.get("message", "").lower()
        source_type = event.get("source", {}).get("type", "")

        categories = []

        # Authentication
        if any(word in message for word in ["login", "logon", "auth", "authentication"]):
            categories.append("authentication")

        # Network
        if any(word in message for word in ["connection", "network", "socket", "firewall"]):
            categories.append("network")

        # Process
        if any(word in message for word in ["process", "exec", "command"]):
            categories.append("process")

        # File
        if any(word in message for word in ["file", "write", "read", "delete"]):
            categories.append("file")

        # Malware
        if any(word in message for word in ["virus", "malware", "trojan", "ransomware"]):
            categories.append("malware")

        # Intrusion detection
        if source_type in ["ids", "firewall"]:
            categories.append("intrusion_detection")

        return categories or ["other"]

    def _determine_event_type(self, event: Dict[str, Any]) -> list:
        """Determine ECS event type"""
        message = event.get("message", "").lower()
        types = []

        if "start" in message:
            types.append("start")
        if "end" in message or "stop" in message:
            types.append("end")
        if "denied" in message or "blocked" in message:
            types.append("denied")
        if "allowed" in message:
            types.append("allowed")
        if "error" in message:
            types.append("error")

        return types or ["info"]

    def _extract_source(self, event: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Extract source IP/host information"""
        source = {}

        # Try to extract IP from various fields
        for field in ["source_ip", "src_ip", "source.ip", "client_ip"]:
            ip = self._find_nested(event, field)
            if ip and self._is_valid_ip(ip):
                source["ip"] = ip
                break

        # Extract port
        for field in ["source_port", "src_port", "source.port"]:
            port = self._find_nested(event, field)
            if port:
                source["port"] = int(port)
                break

        return source if source else None

    def _extract_destination(self, event: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Extract destination IP/host information"""
        destination = {}

        # Try to extract IP
        for field in ["destination_ip", "dst_ip", "destination.ip", "server_ip"]:
            ip = self._find_nested(event, field)
            if ip and self._is_valid_ip(ip):
                destination["ip"] = ip
                break

        # Extract port
        for field in ["destination_port", "dst_port", "destination.port"]:
            port = self._find_nested(event, field)
            if port:
                destination["port"] = int(port)
                break

        return destination if destination else None

    def _extract_user(self, event: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Extract user information"""
        user = {}

        # Extract username
        for field in ["user", "username", "user.name", "account"]:
            username = self._find_nested(event, field)
            if username:
                user["name"] = username
                break

        # Extract user ID
        for field in ["user_id", "uid", "user.id"]:
            user_id = self._find_nested(event, field)
            if user_id:
                user["id"] = str(user_id)
                break

        # Extract domain
        for field in ["domain", "user.domain"]:
            domain = self._find_nested(event, field)
            if domain:
                user["domain"] = domain
                break

        return user if user else None

    def _extract_process(self, event: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Extract process information"""
        process = {}

        # Extract process name
        for field in ["process", "process_name", "process.name"]:
            name = self._find_nested(event, field)
            if name:
                process["name"] = name
                break

        # Extract PID
        for field in ["pid", "process_id", "process.pid"]:
            pid = self._find_nested(event, field)
            if pid:
                process["pid"] = int(pid)
                break

        # Extract command line
        for field in ["command", "cmdline", "process.command_line"]:
            cmd = self._find_nested(event, field)
            if cmd:
                process["command_line"] = cmd
                break

        return process if process else None

    def _extract_file(self, event: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Extract file information"""
        file_info = {}

        # Extract file path
        for field in ["file", "file_path", "file.path", "path"]:
            path = self._find_nested(event, field)
            if path:
                file_info["path"] = path
                break

        # Extract file name
        for field in ["file_name", "file.name", "name"]:
            name = self._find_nested(event, field)
            if name:
                file_info["name"] = name
                break

        return file_info if file_info else None

    def _extract_network(self, event: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Extract network information"""
        network = {}

        # Extract protocol
        for field in ["protocol", "network.protocol"]:
            protocol = self._find_nested(event, field)
            if protocol:
                network["protocol"] = protocol.lower()
                break

        # Extract bytes transferred
        for field in ["bytes", "network.bytes"]:
            bytes_val = self._find_nested(event, field)
            if bytes_val:
                network["bytes"] = int(bytes_val)
                break

        return network if network else None

    def _extract_host(self, event: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Extract host information"""
        host = {}

        # Extract hostname
        for field in ["host", "hostname", "host.name", "computer"]:
            hostname = self._find_nested(event, field)
            if hostname:
                host["name"] = hostname
                break

        # Extract OS
        for field in ["os", "host.os.name"]:
            os_name = self._find_nested(event, field)
            if os_name:
                host["os"] = {"name": os_name}
                break

        return host if host else None

    def _enrich_geoip(self, ip: str) -> Optional[Dict[str, Any]]:
        """Enrich IP with GeoIP data"""
        if not self.geoip_reader:
            return None

        try:
            response = self.geoip_reader.city(ip)
            return {
                "country_name": response.country.name,
                "country_iso_code": response.country.iso_code,
                "city_name": response.city.name,
                "location": {
                    "lat": response.location.latitude,
                    "lon": response.location.longitude,
                },
            }
        except Exception:
            return None

    def _is_valid_ip(self, ip: str) -> bool:
        """Check if string is valid IP address"""
        try:
            ip_address(ip)
            return True
        except:
            return False

    def _find_nested(self, data: Dict, path: str) -> Any:
        """Find value in nested dictionary using dot notation"""
        keys = path.split(".")
        value = data
        for key in keys:
            if isinstance(value, dict):
                value = value.get(key)
                if value is None:
                    return None
            else:
                return None
        return value

    def _generate_event_id(self, event: Dict[str, Any]) -> str:
        """Generate unique event ID"""
        # Create hash from event content
        event_str = json.dumps(event, sort_keys=True)
        return hashlib.sha256(event_str.encode()).hexdigest()[:16]
