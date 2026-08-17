# SOC Threat Detection Dashboard

A Python-based Security Operations Center (SOC) dashboard for detecting, correlating, investigating, and monitoring security alerts generated from security log data.

## Project Overview

This project simulates a lightweight SOC workflow:

1. Parse security log data.
2. Apply detection rules.
3. Correlate related security events.
4. Assign severity and risk levels.
5. Store alerts in SQLite.
6. Investigate alerts through a Streamlit dashboard.
7. Update alert status and investigation notes.
8. Acknowledge alerts and record acknowledgement timestamps.

## Features

* Security log parsing
* Rule-based threat detection
* Alert correlation
* Brute-force detection
* Suspicious external login detection
* Privileged account activity detection
* Risk-level classification
* SQLite alert storage
* Alert status management
* Alert acknowledgement tracking
* Investigation notes
* SOC analyst filtering
* Streamlit security dashboard
* Severity, risk, and detection-type summaries

## Technology Stack

* Python
* Pandas
* SQLite
* Streamlit
* Git and GitHub

## Project Structure

```text
SOC-Log-Threat-Detection/
|
+-- dashboard/
|   +-- __init__.py
|   +-- app.py
|   +-- dashboard_data.py
|
+-- database/
|   +-- db_manager.py
|
+-- detection/
|   +-- __init__.py
|   +-- alert_correlation.py
|   +-- detection_rules.py
|
+-- parser/
|   +-- __init__.py
|   +-- log_parser.py
|
+-- data/
|   +-- sample_security_logs.csv
|
+-- README.md
+-- .gitignore
```

## Running the Project

Create and activate the virtual environment:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
```

Install the required dependencies:

```powershell
pip install -r requirements.txt
```

Initialize and verify the SQLite database:

```powershell
python -m database.db_manager
```

Run the Streamlit dashboard:

```powershell
streamlit run dashboard/app.py
```

The dashboard provides an analyst interface for reviewing and investigating stored security alerts.

## Alert Investigation

The dashboard allows analysts to:

* Filter alerts by risk level
* Filter alerts by severity
* Filter alerts by detection type
* Select individual alerts
* Change investigation status
* Acknowledge alerts
* Record investigation notes
* Review first-seen and last-seen timestamps
* Review source IP and event information

## Example Detection Scenarios

The sample dataset contains scenarios including:

* Brute-force login activity
* Suspicious external login activity
* Privileged account activity

Alerts are correlated using common security indicators such as source IP addresses and related event activity.

## Database

The project uses SQLite to persist security alerts.

The database stores:

* Alert type
* Severity
* Source IP
* Event count
* First seen
* Last seen
* Description
* Alert count
* Risk level
* Investigation status
* Investigation notes
* Acknowledgement timestamp

The generated SQLite database is excluded from version control.

## Security Purpose

This project demonstrates practical SOC concepts including detection engineering, alert correlation, analyst investigation workflows, alert triage, and security monitoring.

It is intended as a portfolio project demonstrating foundational cybersecurity and Python development skills.
