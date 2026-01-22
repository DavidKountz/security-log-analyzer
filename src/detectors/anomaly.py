from typing import List, Set
from collections import defaultdict
from src.models import LogEvent, Alert, Severity
from datetime import datetime

class AnomalyDetector:    
    def __init__(self):
        self.known_ips: Set[str] = set()
        self.user_ip_history: dict = defaultdict(set)
    
    def analyze(self, events: List[LogEvent]) -> List[Alert]:
        """
        Detect anomalous patterns:
        - Off-hours successful logins
        - New/unknown source IPs
        - Users logging in from unusual locations
        
        Args:
            events: List of parsed log events
            
        Returns:
            List of Alert objects for anomalies detected
        """
        alerts = []
        
        self._build_baseline(events)
        
        for event in events:
            if not event.is_successful_login():
                continue
            
            # Check for off hours login
            if self._is_off_hours(event.timestamp):
                alert = self._create_off_hours_alert(event)
                alerts.append(alert)
            
            # Check for new IP for this user
            if self._is_new_ip_for_user(event):
                alert = self._create_new_ip_alert(event)
                alerts.append(alert)
        
        return alerts
    
    def _build_baseline(self, events: List[LogEvent]):
        for event in events:
            if event.is_successful_login():
                self.known_ips.add(event.source_ip)
                self.user_ip_history[event.user].add(event.source_ip)
    
    def _is_off_hours(self, timestamp: datetime) -> bool:
        hour = timestamp.hour
        return hour >= 22 or hour < 6
    
    def _is_new_ip_for_user(self, event: LogEvent) -> bool:
        user_ips = self.user_ip_history.get(event.user, set())
        
        # If user has logged in from multiple IPs, this one is "new"
        return len(user_ips) > 1 and event.source_ip not in user_ips
    
    def _create_off_hours_alert(self, event: LogEvent) -> Alert:
        description = (
            f"User '{event.user}' logged in from {event.source_ip} "
            f"during off-hours ({event.timestamp.strftime('%I:%M %p')})"
        )
        
        return Alert(
            alert_type="Off-Hours Login",
            severity=Severity.MEDIUM,
            timestamp=event.timestamp,
            source_ip=event.source_ip,
            description=description,
            evidence=[event],
            user_accounts=[event.user]
        )
    
    def _create_new_ip_alert(self, event: LogEvent) -> Alert:
        description = (
            f"User '{event.user}' logged in from new IP address: "
            f"{event.source_ip}"
        )
        
        return Alert(
            alert_type="New Source IP",
            severity=Severity.LOW,
            timestamp=event.timestamp,
            source_ip=event.source_ip,
            description=description,
            evidence=[event],
            user_accounts=[event.user]
        )