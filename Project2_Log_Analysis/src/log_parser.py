
import pandas as pd
from pathlib import Path


REQUIRED_COLUMNS = [
    "timestamp",
    "source_ip",
    "username",
    "event_type",
    "status",
    "resource"
]


def load_logs(file_path):
    """Load and validate a CSV log file."""

    try:
        df = pd.read_csv(file_path)

        # Check required columns
        missing_columns = [
            col for col in REQUIRED_COLUMNS
            if col not in df.columns
        ]

        if missing_columns:
            raise ValueError(
                f"Missing columns: {missing_columns}"
            )

        # Convert timestamps
        df["timestamp"] = pd.to_datetime(
            df["timestamp"], errors="coerce"
        )

        # Remove invalid timestamps
        df = df.dropna(subset=["timestamp"]).copy()

        # Normalize text fields
        text_columns = [
            "source_ip",
            "username",
            "event_type",
            "status",
            "resource"
        ]

        for col in text_columns:
            df[col] = df[col].astype(str).str.strip()

        # Standardize event values
        df["event_type"] = df["event_type"].str.lower()
        df["status"] = df["status"].str.lower()

        # Remove rows with missing important values
        df = df.dropna(
            subset=["source_ip", "username", "event_type", "status"]
        )

        return df

    except FileNotFoundError:
        print(f"Error: File not found - {file_path}")
        return pd.DataFrame()

    except Exception as e:
        print(f"Error loading logs: {e}")
        return pd.DataFrame()


if __name__ == "__main__":
    file_path = Path("data/raw/sample_logs.csv")

    logs = load_logs(file_path)

    print("\n========== LOG PARSER TEST ==========")
    print(f"Total valid log entries: {len(logs)}")

    print("\nFirst 5 entries:")
    print(logs.head())

    print("\nColumn information:")
    print(logs.info())