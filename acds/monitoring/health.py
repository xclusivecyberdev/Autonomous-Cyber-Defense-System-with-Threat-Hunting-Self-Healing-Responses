"""Health Monitor"""
import asyncio
from loguru import logger

class HealthMonitor:
    def __init__(self, config, components):
        self.config = config
        self.components = components
        self.running = False

    async def start(self):
        """Start health monitoring"""
        self.running = True
        asyncio.create_task(self._health_check_loop())
        logger.success("Health monitor started")

    async def stop(self):
        """Stop health monitoring"""
        self.running = False

    async def _health_check_loop(self):
        """Periodic health checks"""
        while self.running:
            try:
                for name, component in self.components.items():
                    if hasattr(component, "get_stats"):
                        stats = component.get_stats()
                        logger.debug(f"{name} stats: {stats}")
            except Exception as e:
                logger.error(f"Health check error: {e}")

            await asyncio.sleep(30)

    def get_system_health(self) -> dict:
        """Get overall system health"""
        return {
            "status": "healthy" if self.running else "unhealthy",
            "components": {name: "running" for name in self.components.keys()}
        }
