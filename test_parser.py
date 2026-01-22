from src.parser import LogParser

def main():
    parser = LogParser(year=2026)
    events =  parser.parse_file('data/sample_logs/auth_test.log')

    print(f"Parsed {len(events)} events\n")

    for event in events:
        print(f"Time: {event.timestamp}")
        print(f"User: {event.user}")
        print(f"IP: {event.source_ip}")
        print(f"Type: {event.event_type}")
        print(f"Failed: {event.is_failed_login()}")
        print(f"-" * 50)

if __name__ == "__main__":
    main()

