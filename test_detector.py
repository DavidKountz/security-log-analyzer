from src.parser import LogParser
from src.detectors.brute_force import BruteForceDetector
from src.detectors.privilege_escalation import PrivilegeEscalationDetector
from src.detectors.anomaly import AnomalyDetector

def main():
    # Parse the logs
    parser = LogParser(year=2026)
    events = parser.parse_file('data/sample_logs/auth_test.log')
    print(f"Parsed {len(events)} events\n")
    
    # Run all detectors
    bf_detector = BruteForceDetector(threshold=5, time_window_seconds=60)
    pe_detector = PrivilegeEscalationDetector()
    anomaly_detector = AnomalyDetector()
    
    all_alerts = []
    all_alerts.extend(bf_detector.analyze(events))
    all_alerts.extend(pe_detector.analyze(events))
    all_alerts.extend(anomaly_detector.analyze(events))
    
    # Sort by severity and timestamp
    severity_order = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3}
    all_alerts.sort(
        key=lambda a: (severity_order[a.severity.value], a.timestamp)
    )
    
    print(f"Total Alerts Generated: {len(all_alerts)}\n")
    print("=" * 70)
    
    for i, alert in enumerate(all_alerts, 1):
        print(f"\nAlert #{i}")
        print(alert)
        print("=" * 70)

if __name__ == "__main__":
    main()