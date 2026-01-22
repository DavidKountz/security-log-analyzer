from datetime import datetime
from src.models import LogEvent, Alert, Severity

class TestLogEvent:
    
    def test_is_failed_login(self):
        event = LogEvent(
            timestamp=datetime(2026, 1, 15, 14, 15, 30),
            hostname="webserver",
            service="sshd",
            pid=12345,
            event_type="Failed password",
            user="admin",
            source_ip="203.0.113.45",
            port=52000
        )
        
        assert event.is_failed_login() == True
    
    def test_is_successful_login(self):
        event = LogEvent(
            timestamp=datetime(2026, 1, 15, 8, 30, 15),
            hostname="webserver",
            service="sshd",
            pid=10001,
            event_type="Accepted password",
            user="john",
            source_ip="10.0.1.50",
            port=45123
        )
        
        assert event.is_successful_login() == True
        assert event.is_failed_login() == False
    
    def test_is_sudo_command(self):
        event = LogEvent(
            timestamp=datetime(2026, 1, 15, 2, 47, 11),
            hostname="webserver",
            service="sudo",
            pid=10500,
            event_type="SUDO COMMAND: /bin/bash",
            user="john",
            source_ip="localhost"
        )
        
        assert event.is_sudo_command() == True

class TestAlert:
    
    def test_alert_creation(self):

        event = LogEvent(
            timestamp=datetime(2026, 1, 15, 14, 15, 30),
            hostname="webserver",
            service="sshd",
            pid=12345,
            event_type="Failed password",
            user="admin",
            source_ip="203.0.113.45",
            port=52000
        )
        
        alert = Alert(
            alert_type="Test Alert",
            severity=Severity.HIGH,
            timestamp=event.timestamp,
            source_ip=event.source_ip,
            description="Test description",
            evidence=[event],
            user_accounts=["admin"]
        )
        
        assert alert.severity == Severity.HIGH
        assert len(alert.evidence) == 1
        assert "admin" in alert.user_accounts
    
    def test_alert_string_representation(self):
        alert = Alert(
            alert_type="Brute Force Attack",
            severity=Severity.CRITICAL,
            timestamp=datetime(2026, 1, 15, 14, 15, 30),
            source_ip="203.0.113.45",
            description="Test attack",
            evidence=[],
            user_accounts=["root", "admin"]
        )
        
        alert_str = str(alert)
        assert "CRITICAL" in alert_str
        assert "Brute Force Attack" in alert_str
        assert "203.0.113.45" in alert_str