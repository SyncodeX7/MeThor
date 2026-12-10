import csv
import io
import json
import os
import sys
import time

import click

from .pcap import PcapReader, PROTO_TCP, parse_frame, parse_ip, parse_tcp, parse_tls_clienthello
from .flow import read_flows, flow_key, direction, Flow
from .fingerprint import ja3, ja4, ja4s, http2_fingerprint, ech_fingerprint
from .intel import ThreatIntel
from .anomaly import AnomalyDetector
from .rules import RuleEngine
from .export import to_json, to_csv, to_splunk, to_stix
from .capture import LiveCapture, list_interfaces
from .tui import TUIDashboard


def _build_intel(sources):
    ti = ThreatIntel()
    for source in sources:
        if source.startswith("http://") or source.startswith("https://"):
            ti.load_url(source)
        elif os.path.isdir(source):
            ti.load_dir(source)
        else:
            ti.load_file(source)
    return ti


def _analyze(flow, intel, detector, rules_engine, intel_hits_cache):
    anomaly = detector.full_report(flow)
    hits = intel.match(flow) if intel else []
    rule_hits = rules_engine.evaluate(flow, anomaly, hits) if rules_engine.rules else []
    return {
        "flow": flow.to_dict(),
        "fingerprint": flow.fingerprint_str(),
        "anomaly": anomaly,
        "threat": hits,
        "rules": rule_hits,
    }


@click.group()
def cli():
    pass


@cli.command()
@click.argument("pcap")
@click.option("--format", "fmt", type=click.Choice(["table", "json", "csv", "splunk", "stix"]), default="table")
@click.option("--threat-intel", "ti", multiple=True, help="Intel JSON file/dir or URL")
@click.option("--misp", multiple=True, help="MISP JSON file")
@click.option("--rules", "rules_file", help="YARA-like rules JSON file")
@click.option("--output", "-o", help="Write output to file")
@click.option("--max-flows", type=int, default=None)
@click.option("--baseline", help="PCAP to build anomaly baseline from")
def scan(pcap, fmt, ti, misp, rules_file, output, max_flows, baseline):
    flows = read_flows(pcap, max_flows=max_flows)
    intel = _build_intel(ti)
    for m in misp:
        intel.load_misp(m)
    rules_engine = RuleEngine()
    if rules_file:
        rules_engine.load_file(rules_file)
    detector = AnomalyDetector()
    if baseline:
        bflows = read_flows(baseline)
        detector.update_baseline(bflows)
    else:
        detector.update_baseline(flows)
    results = []
    intel_map = {}
    for f in flows:
        r = _analyze(f, intel, detector, rules_engine, intel_map)
        results.append(r)
        intel_map[f.flow_id()] = r["threat"]
    if fmt == "json":
        text = to_json(flows, intel_map)
    elif fmt == "csv":
        text = to_csv(flows, intel_map)
    elif fmt == "splunk":
        text = to_splunk(flows, intel_map)
    elif fmt == "stix":
        text = json.dumps(to_stix(flows, intel_map), indent=2)
    else:
        text = _format_table(flows, intel_map, results)
    if output:
        with open(output, "w") as fh:
            fh.write(text)
            fh.write("\n")
    else:
        click.echo(text)


def _format_table(flows, intel_map, results):
    lines = []
    lines.append("%-12s %-20s %-20s %-16s %-24s %-10s %-8s %s" % (
        "FLOW_ID", "SRC_IP:PORT", "DST_IP:PORT", "JA3", "SNI", "ANOMALY", "THREAT", "RULES"))
    for f, r in zip(flows, results):
        d = r["flow"]
        threat_text = " | ".join("%s(%.2f)" % (h["indicator"], h["confidence"]) for h in r["threat"][:2])
        rule_text = ",".join(h["rule"]["name"] for h in r["rules"][:2])
        anomaly_score = r["anomaly"]["anomaly"]["anomaly_score"]
        lines.append("%-12s %-20s %-20s %-16s %-24s %-10s %-8s %s" % (
            d["flow_id"],
            "%s:%d" % (d["src_ip"], d["src_port"]),
            "%s:%d" % (d["dst_ip"], d["dst_port"]),
            d["ja3"] or "-",
            (d["sni"] or "-")[:24],
            "%.3f" % anomaly_score,
            threat_text or "-",
            rule_text or "-",
        ))
    return "\n".join(lines)


@cli.command()
@click.argument("interface", required=False)
@click.option("--threat-intel", "ti", multiple=True)
@click.option("--misp", multiple=True)
@click.option("--rules", "rules_file")
@click.option("--format", "fmt", type=click.Choice(["table", "json", "tui"]), default="tui")
@click.option("--output", "-o")
@click.option("--timeout", type=int, default=0, help="Stop after N seconds")
def live(interface, ti, misp, rules_file, fmt, output, timeout):
    if not interface:
        ifaces = list_interfaces()
        if not ifaces:
            click.echo("No interfaces found")
            return
        click.echo("Interfaces: %s" % ", ".join(ifaces))
        return
    flows = {}
    intel = _build_intel(ti)
    for m in misp:
        intel.load_misp(m)
    rules_engine = RuleEngine()
    if rules_file:
        rules_engine.load_file(rules_file)
    detector = AnomalyDetector()
    dashboard = TUIDashboard()
    results = []

    def callback(data):
        ethertype, offset = parse_frame(data, 1)
        if not ethertype:
            return
        ip = parse_ip(data, offset, ethertype)
        if not ip or ip["proto"] != PROTO_TCP:
            return
        tcp = parse_tcp(data, ip["offset"])
        if not tcp:
            return
        key = flow_key(ip, tcp["sport"], tcp["dport"])
        if key not in flows:
            flows[key] = Flow(key, time.time())
        f = flows[key]
        f.add(time.time(), len(data), direction(ip, tcp["sport"], tcp["dport"], key))
        payload = tcp["payload"]
        if payload and not f.clienthello_seen:
            ch = parse_tls_clienthello(payload)
            if ch:
                f.clienthello_seen = True
                f.tls_version = ch["tls_version"]
                f.sni = ch["sni"]
                f.alpn = ch["alpn"]
                f.ja3 = ja3(ch)
                f.ja4 = ja4(ch)
                f.ja4s = ja4s(ch)
        r = _analyze(f, intel, detector, rules_engine, {})
        if r["threat"] or r["rules"] or r["anomaly"]["anomaly"]["is_anomaly"]:
            dashboard.add_alert("FLOW %s anomaly=%.2f threats=%d rules=%d" % (
                f.flow_id(), r["anomaly"]["anomaly"]["anomaly_score"],
                len(r["threat"]), len(r["rules"])))
        dashboard.add_flow(f, r["threat"], r["anomaly"])
        results.append(r)

    cap = LiveCapture(interface=interface)
    cap.start(callback)
    try:
        if fmt == "tui":
            dashboard.run()
        else:
            while cap.running:
                time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        cap.stop()
        dashboard.stop()
    if output:
        text = to_json([r["flow"] for r in results], {r["flow"]["flow_id"]: r["threat"] for r in results})
        with open(output, "w") as fh:
            fh.write(text)


@cli.command()
@click.argument("url")
@click.option("--output", "-o", default="feed.json")
def feed(url, output):
    from .intel import ThreatIntel
    ti = ThreatIntel()
    ti.load_url(url)
    with open(output, "w") as f:
        json.dump(ti.entries, f, indent=2)
    click.echo("saved %d entries to %s" % (len(ti.entries), output))


@cli.command()
@click.argument("path")
def rules(path):
    from .rules import RuleEngine
    re_ = RuleEngine()
    re_.load_file(path)
    for r in re_.rules:
        click.echo("%s [%s] %s" % (r.name, r.severity, r.description))


@cli.command()
@click.argument("pcap")
@click.option("--output", "-o", default="export.json")
@click.option("--format", "fmt", type=click.Choice(["json", "csv", "splunk", "stix"]), default="json")
@click.option("--threat-intel", "ti", multiple=True)
def export(pcap, output, fmt, ti):
    flows = read_flows(pcap)
    intel = _build_intel(ti)
    intel_map = {f.flow_id(): intel.match(f) for f in flows}
    if fmt == "json":
        text = to_json(flows, intel_map)
    elif fmt == "csv":
        text = to_csv(flows, intel_map)
    elif fmt == "splunk":
        text = to_splunk(flows, intel_map)
    elif fmt == "stix":
        text = json.dumps(to_stix(flows, intel_map), indent=2)
    with open(output, "w") as f:
        f.write(text)
    click.echo("wrote %d flows to %s" % (len(flows), output))


@cli.command()
def tui():
    dashboard = TUIDashboard()
    try:
        dashboard.run()
    except KeyboardInterrupt:
        dashboard.stop()


@cli.command()
def interfaces():
    for i in list_interfaces():
        click.echo(i)


@cli.command()
def version():
    from . import __version__
    click.echo("methor %s" % __version__)
