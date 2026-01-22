from datetime import timedelta
from typing import List, Dict
from collections import defaultdict
from src.models import LogEvent, Alert, Severity

class BruteForceDetector:    
    def __init__(
        self, 
        threshold: int = 5,
        time_window_seconds: int = 60
    ):
        """
        Args:
            threshold: Number of failed attempts to trigger alert
            time_window_seconds: Time window to group attempts
        """
        self.threshold = threshold
        self.time_window = timedelta(seconds=time_window_seconds)
    
    def analyze(self, events: List[LogEvent]) -> List[Alert]:
        """
        Analyze events for brute force patterns
        
        Args:
            events: List of parsed log events
            
        Returns:
            List of Alert objects for detected brute force attempts
        """
        alerts = []
        
        # Group failed logins by source IP
        failed_by_ip = self._group_failed_logins(events)
        
        # Analyze each IP's failed attempts
        for source_ip, failed_events in failed_by_ip.items():
            # Sort by timestamp
            failed_events.sort(key=lambda e: e.timestamp)
            
            # Look for clusters within time window
            clusters = self._find_clusters(failed_events)
            
            # Generate alerts for suspicious clusters
            for cluster in clusters:
                if len(cluster) >= self.threshold:
                    alert = self._create_alert(source_ip, cluster)
                    alerts.append(alert)
        
        return alerts
    
    def _group_failed_logins(
        self, 
        events: List[LogEvent]
    ) -> Dict[str, List[LogEvent]]:
        failed_by_ip = defaultdict(list)
        
        for event in events:
            if event.is_failed_login():
                failed_by_ip[event.source_ip].append(event)
        
        return failed_by_ip
    
    def _find_clusters(
        self, 
        events: List[LogEvent]
    ) -> List[List[LogEvent]]:
        if not events:
            return []
        
        clusters = []
        current_cluster = [events[0]]
        
        for i in range(1, len(events)):
            time_diff = events[i].timestamp - current_cluster[0].timestamp
            
            if time_diff <= self.time_window:
                # Event is within window, add to current cluster
                current_cluster.append(events[i])
            else:
                # Window exceeded, save cluster if it meets threshold
                if len(current_cluster) >= self.threshold:
                    clusters.append(current_cluster)
                
                # Start new cluster
                current_cluster = [events[i]]
        
        # Don't forget the last cluster
        if len(current_cluster) >= self.threshold:
            clusters.append(current_cluster)
        
        return clusters
    
    def _create_alert(
        self, 
        source_ip: str, 
        cluster: List[LogEvent]
    ) -> Alert:
        
        # Extract unique usernames targeted
        usernames = list(set(event.user for event in cluster))
        
        # Calculate severity based on number of attempts and accounts
        severity = self._calculate_severity(len(cluster), usernames)
        
        # Time of first attempt
        first_attempt = cluster[0].timestamp
        last_attempt = cluster[-1].timestamp
        duration = (last_attempt - first_attempt).total_seconds()
        
        description = (
            f"{len(cluster)} failed login attempts detected from {source_ip} "
            f"targeting {len(usernames)} account(s) over {duration:.0f} seconds"
        )
        
        return Alert(
            alert_type="Brute Force Attack",
            severity=severity,
            timestamp=first_attempt,
            source_ip=source_ip,
            description=description,
            evidence=cluster,
            user_accounts=usernames
        )
    
    def _calculate_severity(
        self, 
        attempt_count: int, 
        usernames: List[str]
    ) -> Severity:
        """
        Determine alert severity based on attack characteristics
        
        Factors:
        - Number of attempts
        - Targeting privileged accounts (root, admin)
        """
        privileged_accounts = {'root', 'admin', 'administrator'}
        has_privileged = any(u in privileged_accounts for u in usernames)
        
        if attempt_count >= 10 and has_privileged:
            return Severity.CRITICAL
        elif attempt_count >= 10 or has_privileged:
            return Severity.HIGH
        elif attempt_count >= 7:
            return Severity.MEDIUM
        else:
            return Severity.LOW