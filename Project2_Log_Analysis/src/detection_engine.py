
import pandas as pd


def detect_suspicious_activity(logs):
    alerts = []

    def add_alert(rule, ip, reason, severity, count, timestamp=None):
        alerts.append({
            "rule": rule,
            "timestamp": timestamp,
            "source_ip": ip,
            "reason": reason,
            "severity": severity,
            "event_count": count
        })

    # R1: Multiple failed login attempts
    failed_logins = logs[
        (logs["event_type"] == "login") &
        (logs["status"] == "failed")
    ]

    for ip, group in failed_logins.groupby("source_ip"):
        if len(group) >= 3:
            add_alert(
                "R1", ip,
                "Multiple failed login attempts",
                "High", len(group),
                group["timestamp"].max()
            )

    # R2: Successful login after repeated failures
    login_events = logs[
        logs["event_type"] == "login"
    ].sort_values("timestamp")

    for ip, group in login_events.groupby("source_ip"):
        failed_count = 0

        for _, row in group.iterrows():
            if row["status"] == "failed":
                failed_count += 1

            elif row["status"] == "success":
                if failed_count >= 3:
                    add_alert(
                        "R2", ip,
                        "Successful login after repeated failures",
                        "Critical", failed_count + 1,
                        row["timestamp"]
                    )
                failed_count = 0

    # R3: Multiple usernames targeted from one IP
    for ip, group in failed_logins.groupby("source_ip"):
        if group["username"].nunique() >= 3:
            add_alert(
                "R3", ip,
                "Multiple usernames targeted from one IP",
                "High", len(group),
                group["timestamp"].max()
            )

    # R4: Repeated access denied events
    denied_logs = logs[logs["status"] == "denied"]

    for ip, group in denied_logs.groupby("source_ip"):
        if len(group) >= 3:
            add_alert(
                "R4", ip,
                "Repeated access denied events",
                "Medium", len(group),
                group["timestamp"].max()
            )

    # R5: High request frequency
    requests = logs[logs["event_type"] == "request"]

    for ip, group in requests.groupby("source_ip"):
        group = group.sort_values("timestamp")

        if len(group) >= 5:
            time_difference = (
                group["timestamp"].max() -
                group["timestamp"].min()
            ).total_seconds()

            if time_difference <= 60:
                add_alert(
                    "R5", ip,
                    "High request frequency within 60 seconds",
                    "Medium", len(group),
                    group["timestamp"].max()
                )

    # R6: Repeated server errors
    error_logs = logs[logs["status"] == "error"]

    for ip, group in error_logs.groupby("source_ip"):
        if len(group) >= 3:
            add_alert(
                "R6", ip,
                "Repeated server error responses",
                "Medium", len(group),
                group["timestamp"].max()
            )

    # R7: Unusual login hours
    unusual_hours = logs[
        (logs["timestamp"].dt.hour < 6) |
        (logs["timestamp"].dt.hour >= 22)
    ]

    for ip, group in unusual_hours.groupby("source_ip"):
        add_alert(
            "R7", ip,
            "Activity detected outside normal hours",
            "Medium", len(group),
            group["timestamp"].max()
        )

    # R8: Configured test IP indicators
    flagged_ips = {
        "203.0.113.45",
        "198.51.100.25",
        "192.0.2.55"
    }

    for ip, group in logs.groupby("source_ip"):
        if ip in flagged_ips:
            add_alert(
                "R8", ip,
                "Activity from configured flagged IP",
                "High", len(group),
                group["timestamp"].max()
            )

    return pd.DataFrame(alerts)


if __name__ == "__main__":
    from log_parser import load_logs

    logs = load_logs("data/raw/sample_logs.csv")
    alerts = detect_suspicious_activity(logs)

    print("\n========== DETECTION ENGINE TEST ==========")

    if alerts.empty:
        print("No suspicious activity detected.")
    else:
        print(alerts.to_string(index=False))

    print(f"\nTotal alerts generated: {len(alerts)}")
