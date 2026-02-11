# 🛡️ Network Threat Monitor

A Python-based real-time network traffic analyser with automated alert generation for suspicious activity patterns.

## Features
- 🔴 Suspicious port detection (known malware/backdoor ports)
- 🔴 Port scan detection (10+ unique ports from one IP)
- 🟡 Traffic spike detection (100+ packets/60s)
- 🟡 ICMP flood detection
- 📄 Auto-logging to `alerts.log`
- 🔁 Auto-reset counters every 60 seconds

## Tech Stack
`Python` `Scapy` `Threading` `Npcap`

## Setup
```bash
pip install scapy colorama
python monitor.py   # run as Administrator
```

## Sample Output
```
[2026-02-11 13:28:10] [MEDIUM] TRAFFIC SPIKE | SRC: 192.168.1.145 | 100 packets in 60s
[2026-02-11 13:28:22] [HIGH] PORT SCAN DETECTED | SRC: 192.168.1.1 | 10 unique ports scanned
```

## Author
Hope Kanyerere — Cybersecurity Analyst & Software Developer