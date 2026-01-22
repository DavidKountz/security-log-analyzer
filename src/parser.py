import re
from datetime import datetime
from typing import List, Optional
from src.models import LogEvent

class LogParser:
    SSH_PATTERN = re.compile(
        r'(?P<month>\w+)\s+(?P<day>\d+)\s+(?P<time>\S+)\s+'
        r'(?P<hostname>\S+)\s+'
        r'(?P<service>\w+)\[(?P<pid>\d+)\]:\s+'
        r'(?P<event_type>Failed password|Accepted password)\s+for\s+'
        r'(?P<user>\S+)\s+from\s+'
        r'(?P<source_ip>\S+)\s+port\s+'
        r'(?P<port>\d+)\s*' 
        r'(?:ssh2)?'         
)

    SUDO_PATTERN = re.compile(
        r'(?P<month>\w+)\s+(?P<day>\d+)\s+(?P<time>\S+)\s+'
        r'(?P<hostname>\S+)\s+'
        r'(?P<service>sudo)\[(?P<pid>\d+)\]:\s+'
        r'(?P<user>\S+)\s+:.*COMMAND=(?P<command>.+)'
    )

    def __init__(self, year: int = 2026) -> None:
        self.year =  year

    def parse_file(self, filepath: str) -> List[LogEvent]:
        events = []

        with open(filepath, 'r') as f:
            for line_num, line in enumerate(f, 1):
                try:
                    event = self.parse_line(line.strip())
                    if event:
                        events.append(event)

                except Exception as e:
                    print(f"Warning: failed to parse line {line_num}: {e}")
                    continue

        return events

    def parse_line(self, line: str) -> Optional[LogEvent]:
        match = self.SSH_PATTERN.match(line)
        if match:
            return self._create_ssh_event(match, line)

        match = self.SUDO_PATTERN.match(line)
        if match:
            return self._create_sudo_event(match, line)
        
        return None
    
    def _create_ssh_event(self, match: re.Match, raw_line: str) -> LogEvent:
        groups = match.groupdict()

        timestamp_str = f"{groups['month']} {groups['day']} {self.year} {groups['time']}"
        timestamp = datetime.strptime(timestamp_str, "%b %d %Y %H:%M:%S")

        return LogEvent(
            timestamp=timestamp,
            hostname=groups['hostname'],
            service=groups['service'],
            pid=int(groups['pid']),
            event_type=groups['event_type'],
            user=groups['user'],
            source_ip=groups['source_ip'],
            port=int(groups['port']),
            raw_message=raw_line
        )

    def _create_sudo_event(self, match: re.Match, raw_line: str) -> LogEvent:
        groups = match.groupdict()

        timestamp_str = f"{groups['month']} {groups['day']} {self.year} {groups['time']}"
        timestamp = datetime.strptime(timestamp_str, "%b %d %Y %H:%M:%S")

        return LogEvent(
            timestamp=timestamp,
            hostname=groups['hostname'],
            service=groups['service'],
            pid=int(groups['pid']),
            event_type=f"SUDO COMMAND: {groups['command']}",
            user=groups['user'],
            source_ip="localhost",
            raw_message=raw_line
        )