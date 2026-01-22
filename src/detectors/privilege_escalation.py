from typing import List
from src.models import LogEvent, Alert, Severity
from datetime import datetime

class PrivilegeEscalationDetector:    
    # Commands that warrant extra scrutiny
    HIGH_RISK_COMMANDS = {
        '/bin/bash', '/bin/sh', '/bin/zsh',  # Shell access
        'passwd', 'usermod', 'useradd',       # User management
        'chmod', 'chown',                     # Permission changes
        'iptables', 'ufw',                    # Firewall changes
    }
    
    # Hours considered "off-hours" (10 PM to 6 AM)
    OFF_HOURS_START = 22  # 10 PM
    OFF_HOURS_END = 6     # 6 AM
    
    def analyze(self, events: List[LogEvent]) -> List[Alert]:
        """
        Analyze sudo commands for suspicious activity
        
        Args:
            events: List of parsed log events
            
        Returns:
            List of Alert objects for suspicious privilege escalation
        """
        alerts = []
        
        for event in events:
            if not event.is_sudo_command():
                continue
            
            # Check for high-risk commands
            if self._is_high_risk_command(event):
                severity = self._determine_severity(event)
                alert = self._create_alert(event, severity)
                alerts.append(alert)
        
        return alerts
    
    def _is_high_risk_command(self, event: LogEvent) -> bool:
        command = event.event_type.lower()
        
        return any(
            risky_cmd in command 
            for risky_cmd in self.HIGH_RISK_COMMANDS
        )
    
    def _is_off_hours(self, timestamp: datetime) -> bool:
        hour = timestamp.hour
        
        # Off hours: 10 PM to 6 AM
        return hour >= self.OFF_HOURS_START or hour < self.OFF_HOURS_END
    
    def _determine_severity(self, event: LogEvent) -> Severity:
        """
        Calculate severity based on:
        - Command type
        - Time of execution
        - User context
        """
        command = event.event_type.lower()
        is_off_hours = self._is_off_hours(event.timestamp)
        
        # Shell access is always concerning
        if any(shell in command for shell in ['/bin/bash', '/bin/sh', '/bin/zsh']):
            return Severity.HIGH if is_off_hours else Severity.MEDIUM
        
        # User management commands
        if any(cmd in command for cmd in ['passwd', 'usermod', 'useradd', 'userdel']):
            return Severity.HIGH if is_off_hours else Severity.MEDIUM
        
        # File permission changes
        if any(cmd in command for cmd in ['chmod', 'chown']):
            return Severity.MEDIUM if is_off_hours else Severity.LOW
        
        return Severity.LOW
    
    def _create_alert(self, event: LogEvent, severity: Severity) -> Alert:
        """Create alert for suspicious sudo command"""
        
        command = event.event_type.replace("SUDO COMMAND: ", "")
        is_off_hours = self._is_off_hours(event.timestamp)
        
        description = (
            f"User '{event.user}' executed high-risk sudo command: {command}"
        )
        
        if is_off_hours:
            description += " (executed during off-hours)"
        
        return Alert(
            alert_type="Suspicious Privilege Escalation",
            severity=severity,
            timestamp=event.timestamp,
            source_ip=event.source_ip,
            description=description,
            evidence=[event],
            user_accounts=[event.user]
        )