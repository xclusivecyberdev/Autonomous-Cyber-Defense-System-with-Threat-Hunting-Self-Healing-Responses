"""Disable User Account Action"""
from typing import Any, Dict
from loguru import logger
from acds.response.actions.base_action import BaseAction

class DisableAccountAction(BaseAction):
    async def execute(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        username = parameters.get("username")
        logger.warning(f"Disabling user account: {username}")

        try:
            # Simulated - would call AD/LDAP API
            # ldap_client.disable_user(username)
            logger.success(f"Account {username} disabled successfully (simulated)")
            return {"status": "success", "username": username}
        except Exception as e:
            logger.error(f"Failed to disable account {username}: {e}")
            return {"status": "failed", "error": str(e)}

    async def rollback(self, execution_id: str) -> bool:
        logger.info(f"Rollback: Re-enabling account for execution {execution_id}")
        return True
