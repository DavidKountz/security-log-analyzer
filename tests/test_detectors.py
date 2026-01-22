from datetime import datetime, timedelta
from src.models import LogEvent, Severity
from src.detectors.brute_force import BruteForceDetector
from src.detectors.privilege_escalation import PrivilegeEscalationDetector
from src.detectors.anomaly import AnomalyDetector

class TestBruteForceDetector:
    
    def test_no_alerts_for_few_attempts(self):
        detector = BruteForceDetector(threshold=5, time_window_seconds=60)
        
        # Only 2 failed attempts - below threshold
        events = [
            LogEvent(
                timestamp=datetime(2026, 1, 15, 14, 15, 30),
                hostname="webserver",
                service="sshd",
                pid=12345,
                event_type="Failed password",
                user="admin",
                source_ip="203.0.113.45",
                port=52000
            ),
            LogEvent(
                timestamp=datetime(2026, 1, 15, 14, 15, 33),
                hostname="webserver",
                service="sshd",
                pid=12346,
                event_type="Failed password",
                user="admin",
                source_ip="203.0.113.45",
                port=52001
            )
        ]
        
        alerts = detector.analyze(events)
        assert len(alerts) == 0
    
    def test_brute_force_detection(self):
        detector = BruteForceDetector(threshold=3, time_window_seconds=60)
        
        # Create 5 failed attempts in 15 seconds
        base_time = datetime(2026, 1, 15, 14, 15, 30)
        events = []
        
        for i in range(5):
            events.append(
                LogEvent(
                    timestamp=base_time + timedelta(seconds=i*3),
                    hostname="webserver",
                    service="sshd",
                    pid=12345 + i,
                    event_type="Failed password",
                    user="admin",
                    source_ip="203.0.113.45",
                    port=52000 + i
                )
            )
        
        alerts = detector.analyze(events)
        
        assert len(alerts) == 1
        assert alerts[0].alert_type == "Brute Force Attack"
        assert alerts[0].source_ip == "203.0.113.45"
        assert len(alerts[0].evidence) == 5
    
    def test_severity_calculation(self):
        detector = BruteForceDetector(threshold=3, time_window_seconds=60)
        
        base_time = datetime(2026, 1, 15, 14, 15, 30)
        events = []
        
        # Create attempts targeting root
        for i in range(5):
            events.append(
                LogEvent(
                    timestamp=base_time + timedelta(seconds=i*3),
                    hostname="webserver",
                    service="sshd",
                    pid=12345 + i,
                    event_type="Failed password",
                    user="root",
                    source_ip="203.0.113.45",
                    port=52000 + i
                )
            )
        
        alerts = detector.analyze(events)
        
        # Should be HIGH severity due to targeting root
        assert alerts[0].severity in [Severity.HIGH, Severity.CRITICAL]

class TestPrivilegeEscalationDetector:
    
    def test_high_risk_command_detection(self):
        detector = PrivilegeEscalationDetector()
        
        event = LogEvent(
            timestamp=datetime(2026, 1, 15, 14, 30, 0),
            hostname="webserver",
            service="sudo",
            pid=10500,
            event_type="SUDO COMMAND: /bin/bash",
            user="john",
            source_ip="localhost"
        )
        
        alerts = detector.analyze([event])
        
        assert len(alerts) == 1
        assert alerts[0].alert_type == "Suspicious Privilege Escalation"
    
    def test_off_hours_increases_severity(self):
        detector = PrivilegeEscalationDetector()
        
        # Same command, different times
        daytime_event = LogEvent(
            timestamp=datetime(2026, 1, 15, 14, 0, 0),  # 2 PM
            hostname="webserver",
            service="sudo",
            pid=10500,
            event_type="SUDO COMMAND: /bin/bash",
            user="john",
            source_ip="localhost"
        )
        
        nighttime_event = LogEvent(
            timestamp=datetime(2026, 1, 15, 2, 0, 0),  # 2 AM
            hostname="webserver",
            service="sudo",
            pid=10501,
            event_type="SUDO COMMAND: /bin/bash",
            user="john",
            source_ip="localhost"
        )
        
        daytime_alerts = detector.analyze([daytime_event])
        nighttime_alerts = detector.analyze([nighttime_event])
        
        # Night should be higher severity
        assert nighttime_alerts[0].severity.value == "HIGH"
        assert daytime_alerts[0].severity.value == "MEDIUM"

class TestAnomalyDetector:
    
    def test_off_hours_detection(self):
        detector = AnomalyDetector()
        
        # Login at 2 AM
        event = LogEvent(
            timestamp=datetime(2026, 1, 15, 2, 0, 0),
            hostname="webserver",
            service="sshd",
            pid=10001,
            event_type="Accepted password",
            user="john",
            source_ip="10.0.1.50",
            port=45123
        )
        
        alerts = detector.analyze([event])
        
        assert len(alerts) == 1
        assert alerts[0].alert_type == "Off-Hours Login"
    
    def test_normal_hours_no_alert(self):
        detector = AnomalyDetector()
        
        # Login at 10 AM
        event = LogEvent(
            timestamp=datetime(2026, 1, 15, 10, 0, 0),
            hostname="webserver",
            service="sshd",
            pid=10001,
            event_type="Accepted password",
            user="john",
            source_ip="10.0.1.50",
            port=45123
        )
        
        alerts = detector.analyze([event])
        
        # Should only get off hours alert if any
        off_hours_alerts = [a for a in alerts if a.alert_type == "Off-Hours Login"]
        assert len(off_hours_alerts) == 0