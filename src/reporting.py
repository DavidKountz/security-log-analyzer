import json
import csv
from typing import List
from datetime import datetime
from pathlib import Path
from src.models import Alert

class Reporter:
    """Generates security analysis reports in multiple formats"""
    
    def __init__(self, output_dir: str = "data/outputs"):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
    
    def generate_summary_report(
        self, 
        alerts: List[Alert], 
        total_events: int
    ) -> str:
        """
        Generate human-readable text summary
        
        Args:
            alerts: List of Alert objects
            total_events: Total number of log events analyzed
            
        Returns:
            Formatted text report
        """
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        
        # Count by severity
        severity_counts = {
            'CRITICAL': 0,
            'HIGH': 0,
            'MEDIUM': 0,
            'LOW': 0
        }
        
        for alert in alerts:
            severity_counts[alert.severity.value] += 1
        
        # Count by type
        type_counts = {}
        for alert in alerts:
            type_counts[alert.alert_type] = type_counts.get(alert.alert_type, 0) + 1
        
        # Build report
        report = []
        report.append("=" * 70)
        report.append("SECURITY LOG ANALYSIS REPORT")
        report.append("=" * 70)
        report.append(f"Generated: {timestamp}")
        report.append(f"Total Events Analyzed: {total_events}")
        report.append(f"Total Alerts Generated: {len(alerts)}")
        report.append("")
        
        # Severity breakdown
        report.append("SEVERITY BREAKDOWN:")
        report.append(f"  CRITICAL: {severity_counts['CRITICAL']}")
        report.append(f"  HIGH:     {severity_counts['HIGH']}")
        report.append(f"  MEDIUM:   {severity_counts['MEDIUM']}")
        report.append(f"  LOW:      {severity_counts['LOW']}")
        report.append("")
        
        # Alert type breakdown
        report.append("ALERT TYPES:")
        for alert_type, count in sorted(type_counts.items()):
            report.append(f"  {alert_type}: {count}")
        report.append("")
        report.append("=" * 70)
        report.append("")
        
        # Detailed alerts
        for i, alert in enumerate(alerts, 1):
            report.append(f"ALERT #{i}")
            report.append(str(alert))
            report.append("")
            report.append("Evidence Details:")
            for j, event in enumerate(alert.evidence, 1):
                report.append(f"  {j}. [{event.timestamp}] {event.event_type} - User: {event.user}")
            report.append("=" * 70)
            report.append("")
        
        return "\n".join(report)
    
    def save_text_report(
        self, 
        alerts: List[Alert], 
        total_events: int, 
        filename: str = None
    ) -> str:
        """Save report as text file"""
        if filename is None:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = f"security_report_{timestamp}.txt"
        
        report_content = self.generate_summary_report(alerts, total_events)
        filepath = self.output_dir / filename
        
        with open(filepath, 'w') as f:
            f.write(report_content)
        
        return str(filepath)
    
    def save_json_report(
        self, 
        alerts: List[Alert], 
        total_events: int,
        filename: str = None
    ) -> str:
        """Save report as JSON for machine processing"""
        if filename is None:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = f"security_report_{timestamp}.json"
        
        # Convert alerts to JSON-serializable format
        report_data = {
            "metadata": {
                "generated": datetime.now().isoformat(),
                "total_events": total_events,
                "total_alerts": len(alerts)
            },
            "alerts": []
        }
        
        for alert in alerts:
            alert_dict = {
                "type": alert.alert_type,
                "severity": alert.severity.value,
                "timestamp": alert.timestamp.isoformat(),
                "source_ip": alert.source_ip,
                "description": alert.description,
                "user_accounts": alert.user_accounts,
                "evidence_count": len(alert.evidence),
                "evidence": [
                    {
                        "timestamp": evt.timestamp.isoformat(),
                        "user": evt.user,
                        "source_ip": evt.source_ip,
                        "event_type": evt.event_type
                    }
                    for evt in alert.evidence
                ]
            }
            report_data["alerts"].append(alert_dict)
        
        filepath = self.output_dir / filename
        
        with open(filepath, 'w') as f:
            json.dump(report_data, f, indent=2)
        
        return str(filepath)
    
    def save_csv_report(
        self, 
        alerts: List[Alert],
        filename: str = None
    ) -> str:
        """Save alerts as CSV for spreadsheet analysis"""
        if filename is None:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = f"security_alerts_{timestamp}.csv"
        
        filepath = self.output_dir / filename
        
        with open(filepath, 'w', newline='') as f:
            writer = csv.writer(f)
            
            # Header
            writer.writerow([
                'Timestamp', 'Severity', 'Alert Type', 
                'Source IP', 'User Accounts', 'Description', 
                'Evidence Count'
            ])
            
            # Data rows
            for alert in alerts:
                writer.writerow([
                    alert.timestamp.isoformat(),
                    alert.severity.value,
                    alert.alert_type,
                    alert.source_ip,
                    ', '.join(alert.user_accounts),
                    alert.description,
                    len(alert.evidence)
                ])
        
        return str(filepath)