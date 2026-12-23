import subprocess
import sys
import json
from pathlib import Path
from datetime import datetime, timezone

BASE_DIR = Path(__file__).resolve().parent.parent
REPORT_FILE = BASE_DIR / "alerts" / "execution_report.json"

DETECTION_MODULES = [
    ("Port Scan Detection", "detection/port_scan_detector.py"),
    ("DNS Anomaly Detection", "detection/dns_anomaly_detector.py"),
    ("Connection Failure Detection", "detection/connection_failure_detector.py"),
    ("Outbound Traffic Detection", "detection/outbound_traffic_detector.py"),
    ("Zeek Traffic Analysis", "analysis/zeek_analyzer.py"),
    ("Suricata Alert Analysis", "analysis/suricata_analyzer.py"),
]

results = []

print("=" * 65)
print("       NetSentry - Unified Security Analysis Engine")
print("=" * 65)

start_time = datetime.now(timezone.utc)

for name, script in DETECTION_MODULES:

    print(f"\nStarting: {name}")
    print("-" * 65)

    try:
        result = subprocess.run(
            [sys.executable, str(BASE_DIR / script)],
            capture_output=True,
            text=True,
            timeout=120,
            cwd=BASE_DIR
        )

        status = "SUCCESS" if result.returncode == 0 else "FAILED"

        print(result.stdout)

        if result.stderr:
            print("Warnings / Errors:")
            print(result.stderr)

        results.append({
            "module": name,
            "script": script,
            "status": status,
            "return_code": result.returncode,
            "output": result.stdout,
            "errors": result.stderr
        })

    except subprocess.TimeoutExpired:
        results.append({
            "module": name,
            "script": script,
            "status": "TIMEOUT",
            "output": "",
            "errors": "Module exceeded 120 seconds."
        })

    except Exception as error:
        results.append({
            "module": name,
            "script": script,
            "status": "ERROR",
            "output": "",
            "errors": str(error)
        })

end_time = datetime.now(timezone.utc)

report = {
    "project": "NetSentry",
    "report_type": "Module Execution Report",
    "started_at": start_time.isoformat(),
    "completed_at": end_time.isoformat(),
    "total_modules": len(results),
    "successful": sum(
        1 for item in results if item["status"] == "SUCCESS"
    ),
    "failed": sum(
        1 for item in results if item["status"] != "SUCCESS"
    ),
    "modules": results
}

REPORT_FILE.parent.mkdir(parents=True, exist_ok=True)

with open(REPORT_FILE, "w") as file:
    json.dump(report, file, indent=4)

print("\n" + "=" * 65)
print("       NetSentry - Execution Summary")
print("=" * 65)

for item in results:
    print(f"{item['module']}: {item['status']}")

print(f"\nTotal modules: {report['total_modules']}")
print(f"Successful: {report['successful']}")
print(f"Failed: {report['failed']}")

print(f"\nCentral report saved to: {REPORT_FILE}")
print("=" * 65)