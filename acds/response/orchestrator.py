"""
Response Orchestrator
Manages automated response actions with safety controls and kill-switch
"""
import asyncio
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional
from loguru import logger

from acds.response.actions.block_ip import BlockIPAction
from acds.response.actions.disable_account import DisableAccountAction
from acds.response.actions.quarantine_endpoint import QuarantineEndpointAction
from acds.response.actions.notify import NotifyAction
from acds.response.playbooks.engine import PlaybookEngine
from acds.response.safety.controller import SafetyController
from acds.audit.logger import AuditLogger

class ResponseOrchestrator:
    """Orchestrates automated threat response"""

    def __init__(self, config):
        self.config = config
        self.response_config = config.response
        self.mode = self.response_config.get("mode", "automatic")
        self.running = False

        # Initialize components
        self.actions = {}
        self.playbook_engine = PlaybookEngine(config)
        self.safety_controller = SafetyController(config)
        self.audit_logger = AuditLogger(config)

        self.stats = {"actions_executed": 0, "actions_blocked": 0, "actions_failed": 0}

    async def start(self):
        """Start response orchestrator"""
        logger.info("Initializing response orchestrator...")

        # Initialize response actions
        self.actions = {
            "block_ip": BlockIPAction(self.config),
            "disable_account": DisableAccountAction(self.config),
            "quarantine_endpoint": QuarantineEndpointAction(self.config),
            "notify": NotifyAction(self.config),
        }

        await self.playbook_engine.load_playbooks()
        self.running = True
        logger.success(f"Response orchestrator started in {self.mode} mode")

    async def stop(self):
        """Stop response orchestrator"""
        self.running = False
        logger.info("Response orchestrator stopped")

    async def handle_detection(self, detection: Dict[str, Any]):
        """
        Handle a threat detection and execute appropriate response

        Args:
            detection: Detection event
        """
        if not self.running:
            return

        try:
            logger.info(f"Handling detection: {detection.get('threat_type')} (severity: {detection.get('severity')})")

            # Check kill-switch mode
            kill_switch_enabled = self.response_config.kill_switch.get("enabled", False)
            severity = detection.get("severity", "medium")

            if kill_switch_enabled and severity in ["critical", "high"]:
                await self._execute_kill_switch(detection)
                return

            # Find and execute matching playbooks
            playbooks = await self.playbook_engine.find_matching_playbooks(detection)

            if playbooks:
                for playbook in playbooks:
                    await self._execute_playbook(playbook, detection)
            else:
                # Default response based on threat type
                await self._execute_default_response(detection)

        except Exception as e:
            logger.error(f"Error handling detection: {e}")

    async def _execute_playbook(self, playbook: Dict, detection: Dict):
        """Execute a response playbook"""
        logger.info(f"Executing playbook: {playbook.get('name')}")

        actions = playbook.get("actions", [])

        for action_spec in actions:
            action_type = action_spec.get("action")
            parameters = action_spec.get("parameters", {})

            # Substitute variables from detection
            parameters = self._substitute_variables(parameters, detection)

            await self._execute_action(action_type, parameters, detection)

    async def _execute_default_response(self, detection: Dict):
        """Execute default response for threat type"""
        threat_type = detection.get("threat_type")
        severity = detection.get("severity", "medium")

        # Always notify
        await self._execute_action("notify", {
            "message": f"Threat detected: {threat_type}",
            "severity": severity
        }, detection)

        # Additional actions based on threat type
        if threat_type == "brute_force":
            source_ip = detection.get("features", {}).get("source_ip")
            if source_ip:
                await self._execute_action("block_ip", {"ip": source_ip, "duration": 3600}, detection)

        elif threat_type == "lateral_movement" and severity == "high":
            user = detection.get("features", {}).get("user")
            if user:
                await self._execute_action("disable_account", {"username": user}, detection)

    async def _execute_kill_switch(self, detection: Dict):
        """Execute aggressive autonomous response (Kill-Switch Mode)"""
        logger.warning("KILL-SWITCH MODE ACTIVATED - Executing aggressive response")

        threat_type = detection.get("threat_type")
        features = detection.get("features", {})

        # Block IP if available
        if features.get("source_ip"):
            await self._execute_action("block_ip", {"ip": features["source_ip"], "duration": 86400}, detection)

        # Disable compromised account
        if features.get("user"):
            await self._execute_action("disable_account", {"username": features["user"]}, detection)

        # Quarantine endpoint
        if features.get("hostname"):
            await self._execute_action("quarantine_endpoint", {"hostname": features["hostname"]}, detection)

        # Escalate notification
        await self._execute_action("notify", {
            "message": f"CRITICAL: Kill-switch activated for {threat_type}",
            "severity": "critical",
            "channel": "all"
        }, detection)

    async def _execute_action(self, action_type: str, parameters: Dict, detection: Dict):
        """
        Execute a response action with safety checks

        Args:
            action_type: Type of action
            parameters: Action parameters
            detection: Detection that triggered action
        """
        # Safety check
        if not self.safety_controller.is_action_allowed(action_type, parameters):
            logger.warning(f"Action {action_type} blocked by safety controller")
            self.stats["actions_blocked"] += 1
            await self.audit_logger.log_action_blocked(action_type, parameters, detection, "safety_check_failed")
            return

        # Get action handler
        action_handler = self.actions.get(action_type)
        if not action_handler:
            logger.error(f"Unknown action type: {action_type}")
            return

        try:
            # Execute action
            logger.info(f"Executing action: {action_type} with params {parameters}")
            result = await action_handler.execute(parameters)

            self.stats["actions_executed"] += 1

            # Audit log
            await self.audit_logger.log_action(action_type, parameters, detection, result)

            logger.success(f"Action {action_type} executed successfully")

        except Exception as e:
            logger.error(f"Action {action_type} failed: {e}")
            self.stats["actions_failed"] += 1
            await self.audit_logger.log_action_failed(action_type, parameters, detection, str(e))

    def _substitute_variables(self, params: Dict, detection: Dict) -> Dict:
        """Substitute template variables in parameters"""
        import re

        result = {}
        for key, value in params.items():
            if isinstance(value, str) and "{{" in value:
                # Extract variable name
                match = re.search(r'\{\{\s*(\S+)\s*\}\}', value)
                if match:
                    var_path = match.group(1)
                    var_value = self._get_nested(detection, var_path)
                    result[key] = var_value
                else:
                    result[key] = value
            else:
                result[key] = value

        return result

    def _get_nested(self, data: Dict, path: str) -> Any:
        """Get nested dictionary value"""
        keys = path.split(".")
        value = data
        for key in keys:
            if isinstance(value, dict):
                value = value.get(key)
            else:
                return None
        return value

    def get_stats(self) -> Dict[str, int]:
        """Get response statistics"""
        return self.stats.copy()
