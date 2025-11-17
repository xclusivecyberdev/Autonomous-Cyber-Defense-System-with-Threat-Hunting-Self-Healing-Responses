"""Block IP Address Action"""
import subprocess
from typing import Any, Dict
from loguru import logger
from acds.response.actions.base_action import BaseAction

class BlockIPAction(BaseAction):
    async def execute(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        ip = parameters.get("ip")
        duration = parameters.get("duration", 3600)

        logger.info(f"Blocking IP: {ip} for {duration} seconds")

        # Example: Use iptables (Linux) or Windows Firewall
        try:
            # Simulated - would call actual firewall API
            # subprocess.run(["iptables", "-A", "INPUT", "-s", ip, "-j", "DROP"], check=True)
            logger.success(f"IP {ip} blocked successfully (simulated)")
            return {"status": "success", "ip": ip, "duration": duration}
        except Exception as e:
            logger.error(f"Failed to block IP {ip}: {e}")
            return {"status": "failed", "error": str(e)}

    async def rollback(self, execution_id: str) -> bool:
        logger.info(f"Rollback: Unblocking IP for execution {execution_id}")
        # Would remove iptables rule
        return True
