"""
Playbook Automation Engine
Loads and executes YAML-based response playbooks
"""
import yaml
from pathlib import Path
from typing import Any, Dict, List
from loguru import logger

class PlaybookEngine:
    def __init__(self, config):
        self.config = config
        self.playbooks_path = Path(config.playbooks.get("path", "response/playbooks"))
        self.playbooks = []

    async def load_playbooks(self):
        """Load playbooks from disk"""
        self.playbooks_path.mkdir(parents=True, exist_ok=True)

        # Create sample playbook if none exist
        if not list(self.playbooks_path.glob("*.yml")):
            self._create_sample_playbooks()

        for playbook_file in self.playbooks_path.glob("*.yml"):
            try:
                with open(playbook_file) as f:
                    playbook = yaml.safe_load(f)
                    self.playbooks.append(playbook)
                logger.success(f"Loaded playbook: {playbook.get('name')}")
            except Exception as e:
                logger.error(f"Failed to load playbook {playbook_file}: {e}")

        logger.info(f"Loaded {len(self.playbooks)} playbooks")

    async def find_matching_playbooks(self, detection: Dict[str, Any]) -> List[Dict]:
        """Find playbooks matching detection"""
        matching = []

        for playbook in self.playbooks:
            if self._matches_triggers(playbook, detection):
                if self._check_conditions(playbook, detection):
                    matching.append(playbook)

        return matching

    def _matches_triggers(self, playbook: Dict, detection: Dict) -> bool:
        """Check if detection matches playbook triggers"""
        triggers = playbook.get("triggers", [])

        for trigger in triggers:
            event_type = trigger.get("event_type")
            if event_type == detection.get("threat_type"):
                return True

        return False

    def _check_conditions(self, playbook: Dict, detection: Dict) -> bool:
        """Check playbook conditions"""
        conditions = playbook.get("conditions", [])

        if not conditions:
            return True

        for condition in conditions:
            field = condition.get("field")
            operator = condition.get("operator")
            value = condition.get("value")

            # Simplified condition checking
            detection_value = self._get_nested(detection, field)

            if operator == "not_in" and detection_value not in value:
                continue
            elif operator == "equals" and detection_value == value:
                continue
            elif operator == "greater_than" and detection_value > value:
                continue
            else:
                return False

        return True

    def _get_nested(self, data: Dict, path: str) -> Any:
        """Get nested value"""
        keys = path.split(".")
        value = data
        for key in keys:
            if isinstance(value, dict):
                value = value.get(key)
            else:
                return None
        return value

    def _create_sample_playbooks(self):
        """Create sample playbooks"""
        playbooks = [
            {
                "name": "Brute Force Attack Response",
                "description": "Automated response to brute force attacks",
                "triggers": [{"event_type": "brute_force", "threshold": 5, "time_window": "60s"}],
                "conditions": [{"field": "source.ip", "operator": "not_in", "value": "whitelist"}],
                "actions": [
                    {"action": "block_ip", "parameters": {"ip": "{{ source.ip }}", "duration": 3600, "scope": "firewall"}},
                    {"action": "notify", "parameters": {"channel": "slack", "severity": "high"}},
                ],
                "rollback": [{"action": "unblock_ip", "condition": "manual_approval"}]
            },
            {
                "name": "Lateral Movement Response",
                "description": "Response to detected lateral movement",
                "triggers": [{"event_type": "lateral_movement"}],
                "conditions": [],
                "actions": [
                    {"action": "disable_account", "parameters": {"username": "{{ features.user }}"}},
                    {"action": "quarantine_endpoint", "parameters": {"hostname": "{{ features.hostname }}"}},
                    {"action": "notify", "parameters": {"severity": "critical", "channel": "all"}},
                ]
            }
        ]

        for i, playbook in enumerate(playbooks):
            playbook_file = self.playbooks_path / f"{playbook['name'].lower().replace(' ', '_')}.yml"
            with open(playbook_file, "w") as f:
                yaml.dump(playbook, f, default_flow_style=False)
