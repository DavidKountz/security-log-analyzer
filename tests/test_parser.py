from datetime import datetime
from src.parser import LogParser

class TestLogParser:
    
    def setup_method(self):
        self.parser = LogParser(year=2026)
    
    def test_parse_ssh_success(self):
        line = "Jan 15 08:30:15 webserver sshd[10001]: Accepted password for john from 10.0.1.50 port 45123 ssh2"
        
        event = self.parser.parse_line(line)
        
        assert event is not None
        assert event.user == "john"
        assert event.source_ip == "10.0.1.50"
        assert event.port == 45123
        assert event.is_successful_login() == True
        assert event.timestamp == datetime(2026, 1, 15, 8, 30, 15)
    
    def test_parse_ssh_failure(self):
        line = "Jan 15 14:15:30 webserver sshd[10234]: Failed password for admin from 203.0.113.45 port 52000 ssh2"
        
        event = self.parser.parse_line(line)
        
        assert event is not None
        assert event.user == "admin"
        assert event.source_ip == "203.0.113.45"
        assert event.is_failed_login() == True
    
    def test_parse_sudo_command(self):
        line = "Jan 15 02:47:11 webserver sudo[10500]: john : TTY=pts/0 ; PWD=/home/john ; USER=root ; COMMAND=/bin/bash"
        
        event = self.parser.parse_line(line)
        
        assert event is not None
        assert event.user == "john"
        assert event.is_sudo_command() == True
        assert "/bin/bash" in event.event_type
    
    def test_parse_invalid_line(self):
        line = "This is not a valid log line"
        
        event = self.parser.parse_line(line)
        
        assert event is None
    
    def test_parse_file(self, tmp_path):
        # Create temporary test file
        log_file = tmp_path / "test.log"
        log_file.write_text(
            "Jan 15 08:30:15 webserver sshd[10001]: Accepted password for john from 10.0.1.50 port 45123 ssh2\n"
            "Jan 15 14:15:30 webserver sshd[10234]: Failed password for admin from 203.0.113.45 port 52000 ssh2\n"
            "Invalid line that should be skipped\n"
            "Jan 15 02:47:11 webserver sudo[10500]: john : TTY=pts/0 ; PWD=/home/john ; USER=root ; COMMAND=/bin/bash\n"
        )
        
        events = self.parser.parse_file(str(log_file))
        
        assert len(events) == 3  # Should parse 3 valid lines, skip 1 invalid
        assert events[0].user == "john"
        assert events[1].user == "admin"
        assert events[2].is_sudo_command() == True