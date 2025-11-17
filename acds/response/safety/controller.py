"""
Safety Controller
Implements safety controls and rate limiting for automated actions
"""
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Any, Dict
from loguru import logger

class SafetyController:
    def __init__(self, config):
        self.config = config
        self.safety_config = config.response.safety
        self.action_history = defaultdict(list)
        self.protected_assets = self.safety_config.get("protected_assets", {})

    def is_action_allowed(self, action_type: str, parameters: Dict[str, Any]) -> bool:
        """
        Check if action is allowed by safety controls

        Args:
            action_type: Type of action
            parameters: Action parameters

        Returns:
            True if allowed, False otherwise
        """
        # Check if action requires approval
        requires_approval = self.safety_config.get("require_approval_for", [])
        if action_type in requires_approval:
            logger.warning(f"Action {action_type} requires manual approval")
            return False

        # Check protected assets
        if not self._check_protected_assets(action_type, parameters):
            return False

        # Check rate limits
        if not self._check_rate_limits(action_type):
            return False

        return True

    def _check_protected_assets(self, action_type: str, parameters: Dict) -> bool:
        """Check if action targets protected assets"""
        if action_type == "block_ip":
            ip = parameters.get("ip")
            protected_ips = self.protected_assets.get("ips", [])
            if ip in protected_ips:
                logger.warning(f"Cannot block protected IP: {ip}")
                return False

        elif action_type == "disable_account":
            username = parameters.get("username")
            protected_accounts = self.protected_assets.get("accounts", [])
            if username in protected_accounts:
                logger.warning(f"Cannot disable protected account: {username}")
                return False

        return True

    def _check_rate_limits(self, action_type: str) -> bool:
        """Check action rate limits"""
        max_per_minute = self.safety_config.get("max_actions_per_minute", 10)

        # Clean old entries
        cutoff = datetime.utcnow() - timedelta(minutes=1)
        self.action_history[action_type] = [
            ts for ts in self.action_history[action_type] if ts > cutoff
        ]

        # Check limit
        if len(self.action_history[action_type]) >= max_per_minute:
            logger.warning(f"Rate limit exceeded for {action_type}")
            return False

        # Record action
        self.action_history[action_type].append(datetime.utcnow())
        return True
