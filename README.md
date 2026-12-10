# MeThor

Encrypted-traffic metadata forensics CLI — no keys needed.

Fingerprint encrypted sessions (TLS 1.3, DoH, DoT) by timing, size patterns, SNI,
JA3/JA4/JA4S hashes, and flow statistics — then correlate them against threat-intel
feeds with statistical anomaly detection and YARA-like rules — straight from the
terminal. Pure Python, live capture, no tshark or Zeek required.

## What it does

- **Live capture** from any interface via raw sockets (`AF_PACKET`)
- **PCAP file analysis** — native libpcap parser, no external dissectors
- **TLS ClientHello parsing** — SNI, TLS version, cipher suites, extensions, ALPN
- **JA3, JA4, JA4S fingerprints** — client/server hello fingerprinting
- **HTTP/2 settings fingerprinting** and Encrypted Client Hello (ECH) detection
- **Flow statistics** — packets, bytes, duration, IAT, size stats, throughput, fwd/rev ratio
- **Size & timing pattern ratios** — per-flow behavioral signatures
- **Statistical anomaly detection** — z-score baselining, beaconing, exfiltration, DoH detection
- **YARA-like rule engine** — match on JA3/JA4/SNI/ports/anomaly/threat/beaconing/exfil
- **Threat-intel correlation** — JSON feeds, URLs, MISP, STIX 2.1 indicators
- **Output formats** — table, JSON, CSV, Splunk KV, STIX 2.1 bundle
- **Rich TUI dashboard** — live flow view, stats, alerts
- **Docker** — `cap_add: NET_RAW` for live capture

## Install

```bash
pip install .
```

or with Docker:

```bash
docker build -t methor .
docker run --rm --cap-add NET_RAW --network host methor scan /captures/traffic.pcap --format json
```

## Usage

```
methor scan capture.pcap
methor scan capture.pcap --format json
methor scan capture.pcap --format csv -o out.csv
methor scan capture.pcap --threat-intel intel.json --rules rules.json --format json -o out.json
methor scan capture.pcap --format splunk
methor scan capture.pcap --format stix -o stix-bundle.json
methor live eth0 --format tui
methor live eth0 --format json --threat-intel intel.json -o live.json
methor feed https://example.com/feed.json -o feed.json
methor rules rules.json
methor interfaces
methor version
methor tui
```

## Commands

| Command | Description |
|---------|-------------|
| `scan` | Analyze a pcap file |
| `live` | Live capture from an interface |
| `feed` | Download a threat-intel feed to JSON |
| `rules` | List rules from a rules file |
| `export` | Export flows to JSON/CSV/Splunk/STIX |
| `tui` | Launch the Rich TUI dashboard |
| `interfaces` | List network interfaces |
| `version` | Show version |

## Example output

```
FLOW_ID        SRC_IP:PORT        DST_IP:PORT        JA3                SNI                    ANOMALY   THREAT         RULES
a8550c48f79b   1.2.3.4:12345      5.6.7.8:443        70964a1cc28ea...   example.com            0.000     -              -
```

## Anomaly detection

MeThor builds a statistical baseline from flows and scores each flow on:
- bytes/packets per second
- mean packet size and inter-arrival time
- duration

It also detects:
- **Beaconing** — low coefficient of variation in inter-arrival times
- **Data exfiltration** — high forward-byte ratio, high size entropy, high throughput
- **DoH/DoT** — ALPN h2/http1.1 on 443/853 with DNS-related SNI

## Rule engine

YARA-like JSON rules match on any flow attribute:

```json
[
  {
    "name": "cobalt-strike-beacon",
    "severity": "critical",
    "conditions": {
      "ja3": "2000e769a50906132b189376367adcca",
      "beaconing": true,
      "min_packets": 5
    },
    "action": "alert"
  }
]
```

Supported conditions: `ja3`, `ja4`, `ja4s`, `sni`, `dst_ip`, `dst_port`, `tls_version`,
`min_packets`, `min_bytes`, `anomaly_score_min`, `beaconing`, `exfil`, `doh`,
`threat_family`, `threat_confidence_min`, `size_pattern_contains`, `alpn_contains`.

## Threat intel

Load from local JSON files, directories, URLs, or MISP exports. Matching is done on
JA3, JA4, JA4S, SNI, and destination IP, with confidence scoring.

## Export formats

- `json` — full flow records with threats and anomalies
- `csv` — flat flow table for spreadsheets/SIEM
- `splunk` — key=value lines for Splunk ingestion
- `stix` — STIX 2.1 bundle for TAXII platforms

## Testing

```bash
pip install pytest
pytest tests/
```

## Project structure

```
methor/
  pcap.py       — native pcap parser + TLS ClientHello extraction
  flow.py       — flow reconstruction + statistics + fingerprinting
  fingerprint.py — JA3, JA4, JA4S, HTTP/2, ECH fingerprints
  intel.py      — threat-intel loading + matching (JSON, MISP, STIX)
  anomaly.py    — statistical anomaly detection (beaconing, exfil, DoH)
  rules.py      — YARA-like rule engine
  export.py     — JSON, CSV, Splunk, STIX exporters
  capture.py    — live raw-socket packet capture
  tui.py        — Rich terminal dashboard
  cli.py        — Click CLI (scan, live, feed, rules, export, tui, version)
tests/
  test_methor.py — synthetic pcap + unit tests
examples/
  rules.json    — example detection rules
  intel.json    — example threat-intel feed
Dockerfile
docker-compose.yml
```

## Description

A CLI that fingerprints encrypted sessions by timing, size patterns, SNI,
JA3/JA4/JA4S hashes, and flow statistics — then correlates them against threat-intel
feeds with statistical anomaly detection and YARA-like rules. TLS 1.3 and DoH/DoT
have eliminated most payload visibility; MeThor fills the gap neither tshark nor
Zeek solves well, end-to-end from the terminal.

## Topics

pcap, tls, ja3, ja4, ja4s, sni, forensics, threat-intel, doh, dot, encrypted-traffic,
flow-analysis, network-security, cli, malware-detection, anomaly-detection, yararules,
stix, taxii, misp, live-capture, raw-socket, tui, dashboard

## Model

Pure Python (stdlib + click + rich). Reads libpcap files natively — no external packet
dissectors required. JA3/JA4/JA4S implemented from the TLS ClientHello handshake.
Anomaly detection is statistical (z-score, coefficient of variation, entropy) with no
ML dependencies. Live capture uses Linux `AF_PACKET` raw sockets.
