"""Base Response Action"""
from abc import ABC, abstractmethod
from typing import Any, Dict

class BaseAction(ABC):
    def __init__(self, config):
        self.config = config

    @abstractmethod
    async def execute(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Execute the action"""
        pass

    @abstractmethod
    async def rollback(self, execution_id: str) -> bool:
        """Rollback the action"""
        pass
