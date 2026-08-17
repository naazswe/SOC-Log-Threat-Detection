import sqlite3
import pandas as pd


# Location of our SQLite database file.
DATABASE_PATH = "database/security_alerts.db"


def create_database():
    """
    Create the security alerts table if it does not already exist.
    Also migrate older databases when new columns are required.
    """

    # Connect to the SQLite database.
    connection = sqlite3.connect(DATABASE_PATH)

    cursor = connection.cursor()

    # Create the security alerts table if it does not exist.
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS security_alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            alert_type TEXT NOT NULL,
            severity TEXT NOT NULL,
            source_ip TEXT NOT NULL,
            event_count INTEGER NOT NULL,
            first_seen TEXT NOT NULL,
            last_seen TEXT NOT NULL,
            description TEXT NOT NULL,
            alert_count INTEGER NOT NULL,
            risk_level TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'OPEN',
            investigation_notes TEXT NOT NULL DEFAULT '',
            acknowledged_at TEXT
        )
        """
    )

    # Check the existing database schema.
    cursor.execute("PRAGMA table_info(security_alerts)")
    columns = [column[1] for column in cursor.fetchall()]

    # Add status column to older databases if missing.
    if "status" not in columns:
        cursor.execute(
            """
            ALTER TABLE security_alerts
            ADD COLUMN status TEXT NOT NULL DEFAULT 'OPEN'
            """
        )

    # Add investigation notes column to older databases if missing.
    if "investigation_notes" not in columns:
        cursor.execute(
            """
            ALTER TABLE security_alerts
            ADD COLUMN investigation_notes TEXT NOT NULL DEFAULT ''
            """
        )

    # Add acknowledgement timestamp to older databases if missing.
    if "acknowledged_at" not in columns:
        cursor.execute(
            """
            ALTER TABLE security_alerts
            ADD COLUMN acknowledged_at TEXT
            """
        )

    # Save all database changes.
    connection.commit()

    # Close the database connection.
    connection.close()


def save_alerts(alerts):
    """
    Save correlated alerts into SQLite without creating
    duplicate records for the same security event.
    """

    # Do nothing if there are no alerts to save.
    if alerts.empty:
        return

    # Connect to the SQLite database.
    connection = sqlite3.connect(DATABASE_PATH)

    cursor = connection.cursor()

    # Process each alert individually.
    for _, alert in alerts.iterrows():

        # Check whether the same alert already exists.
        cursor.execute(
            """
            SELECT COUNT(*)
            FROM security_alerts
            WHERE alert_type = ?
              AND source_ip = ?
              AND first_seen = ?
              AND last_seen = ?
            """,
            (
                alert["alert_type"],
                alert["source_ip"],
                str(alert["first_seen"]),
                str(alert["last_seen"]),
            ),
        )

        existing_count = cursor.fetchone()[0]

        # Insert the alert only if it does not already exist.
        if existing_count == 0:
            cursor.execute(
                """
                INSERT INTO security_alerts (
                    alert_type,
                    severity,
                    source_ip,
                    event_count,
                    first_seen,
                    last_seen,
                    description,
                    alert_count,
                    risk_level
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    alert["alert_type"],
                    alert["severity"],
                    alert["source_ip"],
                    int(alert["event_count"]),
                    str(alert["first_seen"]),
                    str(alert["last_seen"]),
                    alert["description"],
                    int(alert["alert_count"]),
                    alert["risk_level"],
                ),
            )

    # Save database changes.
    connection.commit()

    # Close the database connection.
    connection.close()


def get_alerts():
    """
    Retrieve all stored security alerts from SQLite.
    """

    # Connect to the database.
    connection = sqlite3.connect(DATABASE_PATH)

    # Read all alerts into a Pandas DataFrame.
    alerts = pd.read_sql_query(
        "SELECT * FROM security_alerts",
        connection,
    )

    # Close the database connection.
    connection.close()

    return alerts


def update_alert_status(alert_id, status):
    """
    Update the analyst status for a specific security alert.
    """

    # Connect to the database.
    connection = sqlite3.connect(DATABASE_PATH)

    # Update the alert status.
    connection.execute(
        """
        UPDATE security_alerts
        SET status = ?
        WHERE id = ?
        """,
        (status, alert_id),
    )

    # Save the database change.
    connection.commit()

    # Close the database connection.
    connection.close()

    print(
        f"Alert {alert_id} status updated to: {status}"
    )


def update_investigation_notes(alert_id, notes):
    """
    Update investigation notes for a specific security alert.
    """

    # Connect to the database.
    connection = sqlite3.connect(DATABASE_PATH)

    # Update the investigation notes.
    connection.execute(
        """
        UPDATE security_alerts
        SET investigation_notes = ?
        WHERE id = ?
        """,
        (notes, alert_id),
    )

    # Save the database change.
    connection.commit()

    # Close the database connection.
    connection.close()

    print(
        f"Investigation notes updated for alert {alert_id}."
    )


def acknowledge_alert(alert_id):
    """
    Record the acknowledgement time for a security alert.
    """

    # Connect to the database.
    connection = sqlite3.connect(DATABASE_PATH)

    # Record the current database timestamp.
    connection.execute(
        """
        UPDATE security_alerts
        SET acknowledged_at = datetime('now')
        WHERE id = ?
          AND acknowledged_at IS NULL
        """,
        (alert_id,),
    )

    # Save the database change.
    connection.commit()

    # Close the database connection.
    connection.close()

    print(
        f"Alert {alert_id} acknowledged successfully."
    )


if __name__ == "__main__":

    # Create the database and apply any required migrations.
    create_database()

    print("SQLite database created successfully.")

    # Read the alerts currently stored in the database.
    stored_alerts = get_alerts()

    # Display how many records are stored.
    print(f"Stored alerts: {len(stored_alerts)}")

    # Display the stored records for verification.
    if not stored_alerts.empty:
        print("\nStored Security Alerts:")
        print(stored_alerts.to_string(index=False))