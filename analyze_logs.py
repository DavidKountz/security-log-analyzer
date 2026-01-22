from src.parser import LogParser
from src.detectors.brute_force import BruteForceDetector
from src.detectors.privilege_escalation import PrivilegeEscalationDetector
from src.detectors.anomaly import AnomalyDetector
from src.reporting import Reporter

def main():
    print("Starting Security Log Analysis...")
    print("=" * 70)
    
    # Configuration
    LOG_FILE = 'data/sample_logs/auth_test.log'
    
    # Step 1: Parse logs
    print(f"\n[1/4] Parsing log file: {LOG_FILE}")
    parser = LogParser(year=2026)
    events = parser.parse_file(LOG_FILE)
    print(f"      ✓ Parsed {len(events)} events")
    
    # Step 2: Run detectors
    print("\n[2/4] Running threat detection modules...")
    
    bf_detector = BruteForceDetector(threshold=5, time_window_seconds=60)
    pe_detector = PrivilegeEscalationDetector()
    anomaly_detector = AnomalyDetector()
    
    all_alerts = []
    all_alerts.extend(bf_detector.analyze(events))
    all_alerts.extend(pe_detector.analyze(events))
    all_alerts.extend(anomaly_detector.analyze(events))
    
    print(f"      ✓ Brute Force Detector: {len([a for a in all_alerts if a.alert_type == 'Brute Force Attack'])} alerts")
    print(f"      ✓ Privilege Escalation Detector: {len([a for a in all_alerts if a.alert_type == 'Suspicious Privilege Escalation'])} alerts")
    print(f"      ✓ Anomaly Detector: {len([a for a in all_alerts if 'Off-Hours' in a.alert_type or 'New Source' in a.alert_type])} alerts")
    
    # Sort by severity
    severity_order = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3}
    all_alerts.sort(
        key=lambda a: (severity_order[a.severity.value], a.timestamp)
    )
    
    # Step 3: Generate reports
    print("\n[3/4] Generating reports...")
    reporter = Reporter()
    
    text_file = reporter.save_text_report(all_alerts, len(events))
    json_file = reporter.save_json_report(all_alerts, len(events))
    csv_file = reporter.save_csv_report(all_alerts)
    
    print(f"      ✓ Text report: {text_file}")
    print(f"      ✓ JSON report: {json_file}")
    print(f"      ✓ CSV report: {csv_file}")
    
    # Step 4: Display summary
    print("\n[4/4] Analysis Summary")
    print("=" * 70)
    print(f"Total Events Analyzed: {len(events)}")
    print(f"Total Alerts Generated: {len(all_alerts)}")
    print("\nTop Priority Alerts:")
    
    for i, alert in enumerate(all_alerts[:5], 1):
        print(f"\n  {i}. [{alert.severity.value}] {alert.alert_type}")
        print(f"     {alert.description}")
    
    print("\n" + "=" * 70)
    print("Analysis complete! Check the data/outputs/ directory for reports.")

if __name__ == "__main__":
    main()