# 🛡️ NetSentry
### Network Security Monitoring and Threat Detection

## About the Project

I started building NetSentry because I wanted to understand how network security monitoring works in real environments.

While learning cybersecurity, I realised that understanding concepts theoretically was not enough. I wanted to work with actual network traffic, understand how packets communicate, analyse suspicious behaviour and learn how security tools identify potential threats.

That's how I started building NetSentry.

NetSentry is a Python-based network security monitoring and threat detection prototype. It combines packet collection, network traffic analysis, custom detection modules, Zeek, Suricata and a Streamlit dashboard.

The main objective was to understand how different network security components work and how their results can be brought together for monitoring and investigation.

---

## Project Objectives

The main things I wanted to achieve were:

- Understand network communication and packet structures.
- Capture and analyse network traffic.
- Identify suspicious network behaviour.
- Learn practical usage of Zeek and Suricata.
- Develop custom security detection logic using Python.
- Create a central system for storing security events.
- Build a dashboard to visualise network activity and security alerts.

---

## System Architecture

NetSentry consists of several components that perform different tasks.

### 1. Network Packet Collection

I used Scapy to capture network packets from my network interface.

The collector extracts information such as:

- Timestamp
- Source IP address
- Destination IP address
- Protocol
- Source port
- Destination port
- TCP flags
- DNS query information, when visible in captured traffic

The collected packet metadata is saved in a CSV file called `actual_packets.csv`.

I also used Psutil to monitor network interfaces and observe network traffic statistics.

### 2. Network Traffic Analysis

I used Python and Pandas to analyse collected packet information.

The analysis includes:

- Protocol distribution.
- Frequently communicating IP addresses.
- Common destination ports.
- TCP flag distribution.
- Basic network traffic statistics.

I created separate analysis scripts for real captured traffic and test traffic.

### 3. Zeek Integration

I integrated Zeek to understand how network security monitoring works.

Zeek analyses network traffic and produces structured logs containing information about network connections and protocols.

In NetSentry, I use Zeek's `conn.log` to examine:

- Source and destination IP addresses.
- Destination ports.
- Connection states.
- Connection statistics.

I also developed a Python analyzer that reads these logs and identifies repeated unsuccessful connection patterns.

### 4. Suricata Integration

I integrated Suricata as the intrusion detection component.

Suricata uses detection rules to inspect network traffic and generate alerts when matching activity is identified.

I used its `eve.json` output to extract security events, including:

- Alert signatures.
- Severity levels.
- Source and destination IP addresses.
- Protocol information.
- Destination ports.

The extracted alerts are passed to the central alert manager.

### 5. Custom Python Detection Modules

I developed four main detection modules.

**Port Scan Detection**

This module checks TCP SYN connection attempts across multiple destination ports.

It identifies patterns where a source attempts to connect to several ports on the same destination within a configured time window.

**DNS Anomaly Detection**

This module analyses DNS query patterns.

It checks for:

- Unusually frequent DNS queries.
- Potentially long domain names.
- Repeated queries involving different subdomains.

**Connection Failure Detection**

This module checks TCP reset packets and identifies repeated reset patterns between network endpoints.

**Outbound Traffic Detection**

This module monitors outbound packet counts and generates an alert when traffic crosses a configured threshold.

These detection mechanisms use basic thresholds and heuristics. They are intended for learning and controlled testing, not for detecting every possible attack.

### 6. Central Alert Management

I created a central alert manager to collect security events from different detection modules.

Instead of every module maintaining its own separate alert system, the alert manager provides a common place to store events.

Each alert contains:

- Timestamp.
- Event type.
- Severity.
- Source IP address.
- Destination IP address.
- Description.

I also implemented basic duplicate suppression.

If an identical event is generated again within five minutes, the alert manager suppresses the duplicate instead of saving another copy.

The events are stored in a JSONL file:

`alerts/security_events.jsonl`

### 7. Unified Analysis Engine

I created a unified analysis engine to execute the detection and analysis modules sequentially.

It runs:

- Port scan detection.
- DNS anomaly detection.
- Connection failure detection.
- Outbound traffic detection.
- Zeek traffic analysis.
- Suricata alert analysis.

This makes it easier to execute the different analysis scripts through one command.

It is currently a sequential execution workflow, rather than a continuous real-time processing pipeline.

### 8. SOC Dashboard

I developed the dashboard using Streamlit.

The dashboard provides a central view of the collected network information and security events.

It displays:

- Total packet records.
- Zeek connection counts.
- Security event counts.
- High-severity events.
- Network protocol distribution.
- Top destination IP addresses.
- Destination port statistics.
- Security event severity distribution.
- Detection engine activity.
- Recent security events.

I also added filters for severity and event type to make reviewing security events easier.

---

## Technologies Used

| Technology | Purpose |
|---|---|
| Python | Main programming language |
| Scapy | Network packet collection and inspection |
| Psutil | Network interface monitoring |
| Pandas | Network traffic analysis |
| Zeek | Network security monitoring |
| Suricata | Intrusion detection |
| Streamlit | SOC dashboard |
| Ubuntu Linux | Development environment |
| WSL2 | Running Ubuntu on Windows |
| CSV | Packet metadata storage |
| JSONL | Central security event storage |

---

## Project Structure

```text
netsentry/
│
├── capture/
│   ├── capture_info.py
│   ├── capture_packets.py
│   └── network_stats.py
│
├── analysis/
│   ├── traffic_analyzer.py
│   ├── real_traffic_analyzer.py
│   ├── zeek_analyzer.py
│   ├── suricata_analyzer.py
│   └── unified_engine.py
│
├── detection/
│   ├── port_scan_detector.py
│   ├── real_port_scan_detector.py
│   ├── dns_anomaly_detector.py
│   ├── connection_failure_detector.py
│   └── outbound_traffic_detector.py
│
├── alerts/
│   ├── alert_manager.py
│   └── security_events.jsonl
│
├── dashboard/
│   └── app.py
│
├── tests/
│   ├── test_port_scan.py
│   ├── test_dns_anomaly.py
│   ├── test_connection_failures.py
│   └── test_outbound_traffic.py
│
├── docs/
├── zeek_logs/
├── suricata_logs/
│
├── actual_packets.csv
└── README.md
```

---

## Installation and Setup

I developed this project using Ubuntu through WSL2 on Windows.

### Requirements

- Python 3.10 or later.
- Ubuntu Linux.
- Git.
- Zeek.
- Suricata.

### 1. Clone the Repository

```bash
git clone <YOUR_GITHUB_REPOSITORY_URL>
cd netsentry
```

### 2. Create a Virtual Environment

```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 3. Install Python Dependencies

```bash
pip install scapy psutil pandas streamlit
```

### 4. Install Packet Capture Dependencies

```bash
sudo apt update
sudo apt install libpcap0.8 libpcap-dev
```

### 5. Verify Tool Installation

```bash
python --version
zeek --version
suricata --build-info
```

Zeek and Suricata need to be installed separately.

---

## Running NetSentry

### Start Network Packet Collection

```bash
sudo .venv/bin/python capture/capture_packets.py
```

This starts the packet collector and saves the captured packet metadata in `actual_packets.csv`.

### Analyse Real Network Traffic

```bash
python analysis/real_traffic_analyzer.py
```

### Run Individual Detection Modules

The custom detection modules use test traffic stored in `packets.csv`.

The corresponding test generator should be executed before running its detector.

For example:

**Port scan detection**

```bash
python tests/test_port_scan.py
python detection/port_scan_detector.py
```

**DNS anomaly detection**

```bash
python tests/test_dns_anomaly.py
python detection/dns_anomaly_detector.py
```

**Connection failure detection**

```bash
python tests/test_connection_failures.py
python detection/connection_failure_detector.py
```

**Outbound traffic detection**

```bash
python tests/test_outbound_traffic.py
python detection/outbound_traffic_detector.py
```

These test scripts generate simulated records. They do not perform attacks against an external network.

### Run Zeek Analysis

First, capture a PCAP file:

```bash
sudo tcpdump -i eth0 -w /tmp/netsentry.pcap -G 30 -W 1
```

Process the captured PCAP using Zeek:

```bash
cd /tmp
zeek -C -r netsentry.pcap
```

Copy the generated connection log into the project:

```bash
cp conn.log ~/projects/netsentry/zeek_logs/
```

Return to the project directory:

```bash
cd ~/projects/netsentry
```

Run the analyzer:

```bash
python analysis/zeek_analyzer.py
```

### Run Suricata Analysis

Process the captured PCAP using Suricata:

```bash
sudo suricata -r /tmp/netsentry.pcap -l ~/projects/netsentry/suricata_logs/
```

Then run the Python analyzer:

```bash
python analysis/suricata_analyzer.py
```

### Run the Unified Analysis Engine

```bash
python analysis/unified_engine.py
```

This executes the six analysis modules sequentially.

### Start the SOC Dashboard

```bash
streamlit run dashboard/app.py
```

The dashboard opens in your browser.

---

## Testing and Results

I tested the main detection modules using controlled simulated traffic records.

I also tested the Zeek and Suricata integrations using available network logs.

| Component | Test performed | Result |
|---|---|---|
| Packet Collector | Captured real network traffic | Passed |
| Traffic Analyzer | Analysed captured packet metadata | Passed |
| Port Scan Detector | Tested simulated TCP SYN patterns | Passed |
| DNS Anomaly Detector | Tested simulated DNS query patterns | Passed |
| Connection Failure Detector | Tested repeated TCP resets | Passed |
| Outbound Traffic Detector | Tested simulated outbound packet counts | Passed |
| Zeek Analyzer | Read and analysed connection logs | Passed |
| Suricata Analyzer | Processed IDS alerts | Passed |
| Alert Manager | Tested event storage and duplicate suppression | Passed |
| Unified Engine | Executed all six analysis modules | Passed |
| SOC Dashboard | Verified metrics, charts and event filters | Passed |

During real traffic analysis, I also observed that some network packets and DNS information may not always be visible through the WSL2 network interface.

The testing performed so far validates the individual components under the tested conditions. It does not establish detection accuracy against every real-world attack.

---

## Limitations

There are some limitations in the current version:

- Detection logic relies on basic thresholds and heuristics.
- Several custom detection tests use simulated traffic records.
- DNS packet visibility depends on the network environment.
- The dashboard reads stored information rather than providing continuous live monitoring.
- The unified engine executes scripts sequentially.
- The system has not undergone comprehensive penetration testing or production-scale performance testing.

This project is currently a learning and demonstration prototype.

---

## What I Learned

Building NetSentry helped me connect several cybersecurity concepts with practical implementation.

Some of the things I learned during development include:

- Understanding network interfaces and packet communication.
- Working with TCP, UDP, DNS and network ports.
- Capturing packets using Scapy.
- Analysing network traffic using Python and Pandas.
- Working with Linux and troubleshooting network capture issues.
- Understanding Zeek connection logs.
- Working with Suricata IDS alerts.
- Developing custom detection logic.
- Creating centralised security event storage.
- Building a monitoring dashboard using Streamlit.

One of the most useful parts of this project was learning how different security tools produce information and how Python can be used to process and organise that information.

---

## Future Improvements

Some improvements I would like to work on in future versions:

- Better detection accuracy.
- Improved false-positive handling.
- More advanced alert correlation.
- Controlled attack simulation and detection validation.
- Live dashboard updates.
- Additional network security analysis.
- Cloud-based security monitoring integration.

---

## Author

**Prabhodh Pattar**

This project was developed as part of my hands-on learning in cybersecurity, networking, Python automation and security monitoring.