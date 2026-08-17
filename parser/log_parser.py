import pandas as pd


REQUIRED_COLUMNS = [
    "timestamp",
    "user",
    "source_ip",
    "event_type",
    "status",
    "description",
]


def load_logs(file_path):
    """Load and validate security logs from a CSV file."""

    df = pd.read_csv(file_path)

    missing_columns = [
        column for column in REQUIRED_COLUMNS
        if column not in df.columns
    ]

    if missing_columns:
        raise ValueError(
            f"Missing required columns: {missing_columns}"
        )

    df["timestamp"] = pd.to_datetime(
        df["timestamp"],
        errors="coerce"
    )

    if df["timestamp"].isna().any():
        raise ValueError("Invalid timestamp found in log data.")

    return df


if __name__ == "__main__":
    logs = load_logs("data/sample_security_logs.csv")

    print("Logs loaded successfully.")
    print(f"Total events: {len(logs)}")
    print("\nColumns:")
    print(logs.columns.tolist())