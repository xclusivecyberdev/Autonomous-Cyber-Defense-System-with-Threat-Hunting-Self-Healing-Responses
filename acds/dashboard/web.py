"""Dashboard web interface"""
from loguru import logger

async def start_dashboard(config, components):
    """Start web dashboard"""
    logger.info(f"Dashboard would start on port {config.dashboard.port}")
    return {"status": "dashboard_initialized"}
