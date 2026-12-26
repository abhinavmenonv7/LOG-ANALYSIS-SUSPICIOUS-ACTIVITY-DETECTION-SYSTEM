# Cybersecurity Project 2
## Log Analysis & Suspicious Activity Detection System

**Developed by:** Abhinav V Menon  
**Institution:** VIT Bhopal University  
**Project Domain:** Cybersecurity

---

## 1. Project Overview

The Log Analysis & Suspicious Activity Detection System is a Python-based cybersecurity project designed to analyze system logs and identify potentially suspicious activities.

The system processes CSV log files, extracts relevant information, applies predefined detection rules, and generates security alerts. It also provides an interactive dashboard for visualizing suspicious activity.

## 2. Objectives

- Parse and normalize log records.
- Identify repeated failed login attempts.
- Detect suspicious login patterns.
- Identify repeated access-denied events.
- Detect unusually high request frequency.
- Generate alerts with timestamps and severity levels.
- Visualize security findings through a dashboard.

## 3. Technologies Used

- Python 3.14
- Pandas
- Streamlit
- Plotly
- Matplotlib
- NumPy

## 4. Project Structure

```text
Project2_Log_Analysis/
│
├── app.py
├── requirements.txt
├── README.md
│
├── src/
│   ├── log_parser.py
│   └── detection_engine.py
│
├── data/
│   ├── raw/
│   │   ├── sample_logs.csv
│   │   └── test_logs.csv
│   └── processed/
│
├── screenshots/
│   ├── security_dashboard.png
│   └── test_detection_results.png
│
├── reports/
└── tests/
```

## 5. Detection Rules

The system implements eight detection rules:

1. R1 – Multiple failed login attempts.
2. R2 – Successful login after repeated failures.
3. R3 – Multiple usernames targeted from one IP.
4. R4 – Repeated access-denied events.
5. R5 – High request frequency within 60 seconds.
6. R6 – Repeated server error responses.
7. R7 – Activity outside normal hours.
8. R8 – Activity from configured test IP indicators.

## 6. Installation

Install the required Python libraries:

```powershell
py -m pip install -r requirements.txt
```

## 7. Execution

Run the interactive dashboard:

```powershell
py -m streamlit run app.py
```

Open the local URL displayed in the terminal.

## 8. Testing Results

The separate test dataset contains 22 synthetic log entries.

The detection engine generated 16 alerts and triggered all eight detection rules during testing.

These results demonstrate rule coverage on the designed test dataset. They do not establish real-world detection accuracy.

## 9. Limitations

- Uses synthetic sample log data.
- Detection is based on predefined rules.
- Does not currently use machine learning.
- Does not connect to a live security monitoring platform.
- Configured IP indicators are test values, not a live threat-intelligence feed.

## 10. Future Scope

- Integrate real system log sources.
- Introduce machine-learning-based anomaly detection.
- Add live monitoring and notifications.
- Integrate threat-intelligence feeds.
- Support additional log formats.

## 11. Conclusion

The project demonstrates how Python-based log processing and predefined detection rules can help identify potentially suspicious activity.

The interactive dashboard presents security alerts, timestamps, severity levels, and visual analytics, providing a foundation for further development of security monitoring systems.