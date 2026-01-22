# Security Log Analysis & Threat Detection Tool

A Python based simulation of a miniature SIEM detection engine, developed as a portfolio learning project to demonstrate cybersecurity analytics, automation logic, and structured software design.

---

## Purpose

This project analyzes raw security logs to detect suspicious activities like:

- Brute force authentication attacks  
- Privilege escalation via `sudo`  
- Anomalous or off‑hours logins  

The goal is to mirror real SOC detection workflows and show how automation can augment human analysis.

---

## Features

| Module | Description |
|:--------|:-------------|
| **Log Parser** | Converts raw system logs into structured `LogEvent` objects |
| **Brute Force Detector** | Identifies rapid failed login attempts from the same IP |
| **Privilege Escalation Detector** | Flags risky or off‑hours `sudo` commands |
| **Anomaly Detector** | Detects off hours logins and unusual login IPs |
| **Reporting Engine** | Generates text, JSON, and CSV summaries of all alerts |

Output example:

[HIGH] Brute Force Attack  
Time: 2026‑01‑15 14:15:30  
Source: 203.0.113.45  
Description: 5 failed login attempts detected targeting multiple admin accounts over 12 seconds

---

## Technologies Used

- **Language:** Python 3.10+
- **Libraries:** pandas, pytest, pytest‑cov, datetime, re
- **Environment:** VSCode on Windows (with virtual environment)
- **Version control:** Git

---

## Learning Objectives

This project was built to strengthen understanding of:

- Real world log structures (auth.log, sudo, sshd)
- Threat driven detection
- Python test driven development (pytest)
- Reporting and data structuring for security telemetry
- Automation workflows for SOC analysis

---

## Installation & Setup

Clone the repository:

git clone https://github.com/<your‑username>/security-log-analyzer.git
cd security-log-analyzer

Create a Python virtual environment:

python -m venv venv
.\venv\Scripts\Activate.ps1  # (Windows PowerShell)

Install dependencies:

pip install -r requirements.txt

Verify installation and run tests:

python -m pytest tests/ -v

---

## Usage

Run the main analysis script:

python analyze_logs.py

Output reports will be generated under:
data/outputs/

Example outputs:
- security_report_YYYYMMDD_HHMMSS.txt
- security_report_YYYYMMDD_HHMMSS.json
- security_alerts_YYYYMMDD_HHMMSS.csv

---

## Sample Project Flow

[ Raw Logs (.log) ]
        ↓
[ Parser ]
  → extract metadata (time, user, IP)
        ↓
[ Detection Modules ]
  → analyze patterns of behavior
        ↓
[ Alert Engine ]
  → classify events by severity
        ↓
[ Reporting Module ]
  → text / JSON / CSV summaries

---

## Testing

All modules are covered by unit tests using pytest.

Run all tests with coverage:

pytest tests/ --cov=src --cov-report=term-missing

Expect all tests to pass before any new feature is merged or committed.


---

## Learning Reflection

This project was completed as part of a personal security automation learning path.  
It reinforced:
- How SIEM style detections map to Python logic  
- The value of modular code for security analytics  

---

## License

MIT License — free to modify, use, and learn from.  

---

## Author

**David Kountz**