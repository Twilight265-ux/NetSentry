import json
from pathlib import Path
from datetime import datetime, timezone, timedelta

BASE_DIR = Path(__file__).resolve().parent.parent

ALERT_FILE = BASE_DIR / "alerts" / "security_events.jsonl"

# Suppress identical alerts within five minutes
DEDUPLICATION_WINDOW = 300


def create_fingerprint(alert):
    """Identify alerts describing the same event."""

    return (
        alert["event_type"],
        alert["source_ip"],
        alert["destination_ip"],
        alert["description"]
    )


def add_alert(
    event_type,
    severity,
    source_ip,
    destination_ip,
    description
):
    now = datetime.now(timezone.utc)

    alert = {
        "timestamp": now.isoformat(),
        "event_type": event_type,
        "severity": severity,
        "source_ip": source_ip,
        "destination_ip": destination_ip,
        "description": description
    }

    ALERT_FILE.parent.mkdir(parents=True, exist_ok=True)

    fingerprint = create_fingerprint(alert)

    # Check previously recorded alerts
    if ALERT_FILE.exists():

        with open(ALERT_FILE, "r") as file:

            for line in file:

                if not line.strip():
                    continue

                try:
                    previous_alert = json.loads(line)

                    previous_fingerprint = create_fingerprint(
                        previous_alert
                    )

                    if previous_fingerprint != fingerprint:
                        continue

                    previous_time = datetime.fromisoformat(
                        previous_alert["timestamp"]
                    )

                    time_difference = now - previous_time

                    if (
                        timedelta(0)
                        <= time_difference
                        <= timedelta(seconds=DEDUPLICATION_WINDOW)
                    ):
                        print(
                            f"[DUPLICATE SUPPRESSED] {event_type}: "
                            f"{source_ip} -> {destination_ip}"
                        )

                        return {
                            **alert,
                            "deduplicated": True
                        }

                except (json.JSONDecodeError, KeyError, ValueError):
                    continue

    # Save new security event
    with open(ALERT_FILE, "a") as file:
        file.write(json.dumps(alert) + "\n")

    print(
        f"[ALERT SAVED] {event_type}: "
        f"{source_ip} -> {destination_ip}"
    )

    return {
        **alert,
        "deduplicated": False
    }