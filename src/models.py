from dataclasses import dataclass
from datetime import datetime
from typing import Optional, List
from enum import Enum

class Severity(Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

@dataclass
class LogEvent:
    timestamp: datetime
    hostname: str
    service: str
    pid: int
    event_type: str
    user: str
    source_ip: str
    port: Optional[int] = None
    raw_message: str = ""

    def is_failed_login(self) -> bool:
        return "Failed password" in self.event_type

    def is_successful_login(self) -> bool:
        return "Accepted password" in self.event_type

    def is_sudo_command(self) -> bool:
        return self.service == "sudo"

@dataclass
class Alert:
    alert_type: str
    severity: Severity
    timestamp: datetime
    source_ip: str
    description: str
    evidence: List[LogEvent]
    user_accounts: List[str]
    
    def __str__(self) -> str:
        """Human-readable alert format"""
        return (
            f"[{self.severity.value}] {self.alert_type}\n"
            f"Time: {self.timestamp}\n"
            f"Source: {self.source_ip}\n"
            f"Description: {self.description}\n"
            f"Accounts targeted: {', '.join(self.user_accounts)}\n"
            f"Evidence count: {len(self.evidence)} events"
        )