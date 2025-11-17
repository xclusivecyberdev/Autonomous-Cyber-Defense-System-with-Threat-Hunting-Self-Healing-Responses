"""
Base Collector Class
Abstract base class for all log collectors
"""

from abc import ABC, abstractmethod
from typing import Any, Callable, Dict


class BaseCollector(ABC):
    """Abstract base class for log collectors"""

    def __init__(self, config: Dict[str, Any], callback: Callable):
        """
        Initialize collector

        Args:
            config: Collector-specific configuration
            callback: Async callback function for events
        """
        self.config = config
        self.callback = callback
        self.running = False

    @abstractmethod
    async def start(self):
        """Start collecting logs"""
        pass

    @abstractmethod
    async def stop(self):
        """Stop collecting logs"""
        pass

    async def emit_event(self, event: Dict[str, Any]):
        """
        Emit collected event to callback

        Args:
            event: Event dictionary
        """
        if self.callback:
            await self.callback(event)
