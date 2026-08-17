import pandas as pd


def detect_brute_force(
    logs,
    failure_threshold=5,
    time_window_minutes=5
):
    """
    Detect possible brute-force login attacks.

    A brute-force alert is generated when the same source IP
    produces at least 'failure_threshold' failed login attempts
    within the specified time window.
    """

    # Work on a copy so that our original log DataFrame
    # is not modified by the detection function.
    failed_logins = logs[
        (logs["event_type"] == "LOGIN") &
        (logs["status"] == "FAILED")
    ].copy()

    # Store detected alerts in a list.
    alerts = []

    # Check each source IP separately.
    for source_ip, group in failed_logins.groupby("source_ip"):

        # Sort events chronologically so that we can
        # correctly calculate the time between attempts.
        group = group.sort_values("timestamp").reset_index(drop=True)

        # Compare each failed login with the next attempts.
        for start_index in range(len(group)):

            start_time = group.loc[start_index, "timestamp"]

            # Select events occurring within our detection window.
            window_end = start_time + pd.Timedelta(
                minutes=time_window_minutes
            )

            window = group[
                (group["timestamp"] >= start_time) &
                (group["timestamp"] <= window_end)
            ]

            # If the number of failures reaches our threshold,
            # generate a brute-force alert.
            if len(window) >= failure_threshold:

                alerts.append({
                    "alert_type": "BRUTE_FORCE",
                    "severity": "HIGH",
                    "source_ip": source_ip,
                    "event_count": len(window),
                    "first_seen": window["timestamp"].min(),
                    "last_seen": window["timestamp"].max(),
                    "description": (
                        f"Possible brute-force attack detected from "
                        f"{source_ip} with {len(window)} failed "
                        f"login attempts within "
                        f"{time_window_minutes} minutes."
                    )
                })

                # Once an alert is generated for this IP,
                # we don't need to generate duplicate alerts
                # for the same detection window.
                break

    # Convert the alert list into a DataFrame so that
    # the dashboard and database can easily use it later.
    return pd.DataFrame(alerts)

def detect_external_logins(logs, internal_prefix="192.168.1."):
    """
    Detect successful login events originating from outside
    the expected internal network range.

    An external login is treated as suspicious activity that
    should be investigated, not automatically as a confirmed attack.
    """

    # Select only successful LOGIN events.
    successful_logins = logs[
        (logs["event_type"] == "LOGIN") &
        (logs["status"] == "SUCCESS")
    ].copy()

    # Keep only logins whose source IP does not belong
    # to our expected internal network.
    external_logins = successful_logins[
        ~successful_logins["source_ip"].str.startswith(internal_prefix)
    ].copy()

    # Store the generated alerts.
    alerts = []

    # Convert each suspicious login into a structured alert.
    for _, event in external_logins.iterrows():

        alerts.append({
            "alert_type": "SUSPICIOUS_EXTERNAL_LOGIN",
            "severity": "MEDIUM",
            "source_ip": event["source_ip"],
            "event_count": 1,
            "first_seen": event["timestamp"],
            "last_seen": event["timestamp"],
            "description": (
                f"Successful login detected from external-looking "
                f"IP address {event['source_ip']}."
            )
        })

    # Return alerts as a DataFrame so the rest of our
    # security system can process them consistently.
    return pd.DataFrame(alerts)

def detect_privileged_activity(logs):
    """
    Detect privilege changes involving administrative accounts.

    Privileged account activity is treated as HIGH severity
    because administrative accounts have elevated permissions.
    """

    # Select privilege-change events performed by admin accounts.
    privileged_events = logs[
        (logs["event_type"] == "PRIVILEGE_CHANGE") &
        (logs["user"].str.lower() == "admin")
    ].copy()

    # Store generated security alerts.
    alerts = []

    # Convert each privileged event into a structured alert.
    for _, event in privileged_events.iterrows():

        alerts.append({
            "alert_type": "PRIVILEGED_ACCOUNT_ACTIVITY",
            "severity": "HIGH",
            "source_ip": event["source_ip"],
            "event_count": 1,
            "first_seen": event["timestamp"],
            "last_seen": event["timestamp"],
            "description": (
                f"Administrative privilege change detected "
                f"for user '{event['user']}' from "
                f"IP address {event['source_ip']}."
            )
        })

    # Return alerts as a DataFrame so they can be
    # processed together with our other detection alerts.
    return pd.DataFrame(alerts)

# This block allows us to test the detection rule directly.
if __name__ == "__main__":

    # Import our parser from Project 3's parser module.
    from parser.log_parser import load_logs

    # Load the sample security logs.
    logs = load_logs("data/sample_security_logs.csv")

    # Run the brute-force detection rule.
    alerts = detect_brute_force(logs)

    # Run the suspicious external login detection rule.
    external_login_alerts = detect_external_logins(logs)

    # Display the external login detection results.
    print("\nExternal login detection completed.")
    print(f"Alerts detected: {len(external_login_alerts)}")

    if not external_login_alerts.empty:
        print("\nDetected External Login Alerts:")
        print(external_login_alerts.to_string(index=False))

    # Run the privileged account activity detection rule.
    privileged_alerts = detect_privileged_activity(logs)

    # Display the privileged activity detection results.
    print("\nPrivileged activity detection completed.")
    print(f"Alerts detected: {len(privileged_alerts)}")

    if not privileged_alerts.empty:
        print("\nDetected Privileged Activity Alerts:")
        print(privileged_alerts.to_string(index=False))

    # Display the results.
    print("Brute-force detection completed.")
    print(f"Alerts detected: {len(alerts)}")

    if not alerts.empty:
        print("\nDetected Alerts:")
        print(alerts.to_string(index=False))