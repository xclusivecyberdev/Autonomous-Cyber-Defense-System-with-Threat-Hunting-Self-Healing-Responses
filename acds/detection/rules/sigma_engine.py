"""Sigma Rule Engine for signature-based detection"""
import yaml
from pathlib import Path
from typing import Any, Dict, List
from loguru import logger

class SigmaRuleEngine:
    def __init__(self, config):
        self.config = config
        self.rules_path = Path(config.detection.rules.get("path", "detection/rules/sigma"))
        self.rules = []

    async def load_rules(self):
        """Load Sigma rules from disk"""
        self.rules_path.mkdir(parents=True, exist_ok=True)

        # Create sample rule if none exist
        if not list(self.rules_path.glob("*.yml")):
            self._create_sample_rules()

        for rule_file in self.rules_path.glob("*.yml"):
            try:
                with open(rule_file) as f:
                    rule = yaml.safe_load(f)
                    self.rules.append(rule)
            except Exception as e:
                logger.error(f"Failed to load rule {rule_file}: {e}")

        logger.success(f"Loaded {len(self.rules)} Sigma rules")

    async def match(self, event: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Match event against all rules"""
        detections = []
        for rule in self.rules:
            if self._evaluate_rule(rule, event):
                detections.append({
                    "type": "rule_detection",
                    "rule_id": rule.get("id", "unknown"),
                    "rule_name": rule.get("title", "Unknown Rule"),
                    "confidence": 1.0,
                    "severity": rule.get("level", "medium"),
                    "description": rule.get("description", ""),
                    "threat_type": "rule_match",
                    "mitre_attack": rule.get("tags", []),
                    "timestamp": event.get("@timestamp"),
                    "recommendations": ["Investigate matched rule", "Review event details"]
                })
        return detections

    def _evaluate_rule(self, rule: Dict, event: Dict) -> bool:
        """Simple rule evaluation logic"""
        detection = rule.get("detection", {})
        condition = detection.get("condition", "")

        # Simplified evaluation - would need full Sigma parser
        for key, patterns in detection.items():
            if key == "condition":
                continue
            if isinstance(patterns, dict):
                for field, value in patterns.items():
                    event_value = str(event.get(field, ""))
                    if str(value).lower() in event_value.lower():
                        return True
        return False

    def _create_sample_rules(self):
        """Create sample Sigma rules"""
        sample_rules = [
            {
                "title": "Suspicious PowerShell Execution",
                "id": "acds-001",
                "description": "Detects suspicious PowerShell command execution",
                "level": "high",
                "detection": {
                    "selection": {"process.name": "powershell.exe"},
                    "condition": "selection"
                },
                "tags": ["attack.execution", "attack.t1059.001"]
            },
            {
                "title": "Multiple Failed Logins",
                "id": "acds-002",
                "description": "Detects brute force attempts",
                "level": "high",
                "detection": {
                    "selection": {"event.category": "authentication"},
                    "condition": "selection"
                },
                "tags": ["attack.credential_access", "attack.t1110"]
            }
        ]

        for i, rule in enumerate(sample_rules):
            rule_file = self.rules_path / f"sample_rule_{i}.yml"
            with open(rule_file, "w") as f:
                yaml.dump(rule, f)
