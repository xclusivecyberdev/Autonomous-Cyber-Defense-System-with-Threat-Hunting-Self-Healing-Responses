"""
File-based Log Collector
Monitors and tails log files (similar to Filebeat)
"""

import asyncio
import os
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Dict, List

from loguru import logger
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler, FileModifiedEvent

from acds.ingestion.collectors.base_collector import BaseCollector


class LogFileHandler(FileSystemEventHandler):
    """File system event handler for log files"""

    def __init__(self, collector):
        self.collector = collector

    def on_modified(self, event):
        if not event.is_directory:
            asyncio.create_task(self.collector._read_file_updates(event.src_path))


class FileCollector(BaseCollector):
    """File-based log collector with tail functionality"""

    def __init__(self, config: Dict[str, Any], callback: Callable):
        super().__init__(config, callback)
        self.paths = config.get("paths", [])
        self.scan_frequency = config.get("scan_frequency", 10)
        self.file_positions = {}  # Track read positions
        self.observer = None

    async def start(self):
        """Start monitoring log files"""
        self.running = True

        # Initial read of all files
        await self._initial_read()

        # Start file watcher
        self.observer = Observer()
        handler = LogFileHandler(self)

        for path_pattern in self.paths:
            # Expand glob patterns
            matching_files = self._expand_path(path_pattern)
            for file_path in matching_files:
                watch_dir = str(Path(file_path).parent)
                if os.path.exists(watch_dir):
                    self.observer.schedule(handler, watch_dir, recursive=False)

        self.observer.start()

        logger.info(f"File collector started monitoring {len(self.paths)} paths")

    async def stop(self):
        """Stop file monitoring"""
        self.running = False
        if self.observer:
            self.observer.stop()
            self.observer.join()
        logger.info("File collector stopped")

    def _expand_path(self, path_pattern: str) -> List[str]:
        """
        Expand glob pattern to actual file paths

        Args:
            path_pattern: File path or glob pattern

        Returns:
            List of matching file paths
        """
        from glob import glob
        return glob(path_pattern, recursive=True)

    async def _initial_read(self):
        """Initial read of all log files"""
        for path_pattern in self.paths:
            matching_files = self._expand_path(path_pattern)
            for file_path in matching_files:
                if os.path.isfile(file_path):
                    # Start from end of file (tail mode)
                    try:
                        file_size = os.path.getsize(file_path)
                        self.file_positions[file_path] = file_size
                    except Exception as e:
                        logger.error(f"Error reading {file_path}: {e}")

    async def _read_file_updates(self, file_path: str):
        """
        Read new lines from updated file

        Args:
            file_path: Path to log file
        """
        try:
            if file_path not in self.file_positions:
                self.file_positions[file_path] = 0

            with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                # Seek to last read position
                f.seek(self.file_positions[file_path])

                # Read new lines
                new_lines = f.readlines()

                # Update position
                self.file_positions[file_path] = f.tell()

                # Process each line
                for line in new_lines:
                    line = line.strip()
                    if line:
                        await self._process_log_line(file_path, line)

        except Exception as e:
            logger.error(f"Error reading file {file_path}: {e}")

    async def _process_log_line(self, file_path: str, line: str):
        """
        Process a single log line

        Args:
            file_path: Source file path
            line: Log line content
        """
        event = {
            "source": {
                "type": "file",
                "path": file_path,
                "name": os.path.basename(file_path),
            },
            "timestamp": datetime.utcnow().isoformat(),
            "message": line,
            "raw": line,
            "file": {
                "path": file_path,
            },
        }

        await self.emit_event(event)
