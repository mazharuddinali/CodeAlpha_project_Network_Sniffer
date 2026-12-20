# Network Packet Sniffer

A lightweight command-line packet sniffer written in Python using Scapy. It captures packets and displays Ethernet metadata and IPv4 source/destination addresses.

## Features
- Live packet capture through Scapy.
- Ethernet source and destination MAC addresses.
- Ethernet frame type (EtherType).
- IPv4 source and destination addresses.
- Runs until interrupted with Ctrl+C.

## Requirements
- Python 3 and Scapy.
- Administrator/root privileges for packet capture.
- A network interface on a system you own or are authorized to monitor.

## Installation
~~~bash
git clone https://github.com/mazharuddinali/CodeAlpha_project_Network_Sniffer.git
cd CodeAlpha_project_Network_Sniffer
python -m venv .venv
source .venv/bin/activate
python -m pip install scapy
~~~

Windows PowerShell activation: .venv\Scripts\Activate.ps1. On Windows, install a supported packet-capture driver such as Npcap and use an elevated terminal.

## Run
Linux / Kali:
~~~bash
sudo .venv/bin/python project1.py
~~~

Stop capture with Ctrl+C.

## Current limitations
- Capture uses Scapy's default interface; interface selection is not exposed as a command-line option.
- It displays Ethernet and IPv4 metadata rather than decoding application payloads.
- No filtering, PCAP export, statistics dashboard or automated tests yet.

## Responsible use
Capture traffic only on networks and devices you own or have explicit permission to monitor. Packet metadata can contain sensitive information.

## Screenshots
Add genuine terminal captures from a test run in docs/screenshots/. Redact private traffic details before publishing.

## Author
Mazhar Uddin Ali