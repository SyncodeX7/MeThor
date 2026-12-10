# MeThor

Encrypted-traffic metadata forensics CLI — no keys needed.

Fingerprints encrypted sessions (TLS 1.3, DoH, DoT) by timing, size patterns,
SNI, JA3/JA4 hashes, and flow statistics, then correlates them against
threat-intel feeds — straight from the terminal. Pure Python, no tshark or Zeek
required.

## Install

```
pip install .
```

or run from source:

```
python3 -m methor scan capture.pcap
```

## Usage

```
methor scan capture.pcap
methor scan capture.pcap --format json
methor scan capture.pcap --format csv -o out.csv
methor scan capture.pcap --threat-intel feed.json --threat-intel https://example.com/feed.json
methor feed https://example.com/feed.json -o feed.json
methor version
```

## What it extracts

- Flow reconstruction (5-tuple) over pcap
- TLS ClientHello parsing: SNI, TLS version, cipher suites, extensions
- JA3 and JA4 fingerprints
- Flow statistics: packet/byte counts, duration, IAT, size stats, throughput
- Size and timing pattern ratios
- Threat-intel correlation on JA3, JA4, SNI, and destination IP
- Output: table, JSON, CSV

## Description

A CLI that fingerprints encrypted sessions by timing, size patterns, SNI,
JA3/JA4 hashes, and flow statistics — then correlates them against threat-intel
feeds. TLS 1.3 and DoH/DoT have eliminated most payload visibility; MeThor
fills the gap neither tshark nor Zeek solves well, end-to-end from the terminal.

## Topics

pcap, tls, ja3, ja4, sni, forensics, threat-intel, doh, dot, encrypted-traffic,
flow-analysis, network-security, cli, malware-detection

## Model

Pure Python (stdlib + click). Reads libpcap files natively — no external packet
dissectors required. JA3/JA4 implemented from the TLS ClientHello handshake.
