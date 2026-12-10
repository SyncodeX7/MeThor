import csv
import io
import json
import os
import sys

import click

from .flow import read_flows, fingerprint, classify
from .intel import ThreatIntel


def format_table(flows, intel=None):
    lines = []
    lines.append("%-14s %-16s %-16s %-7s %-9s %-9s %-8s %-38s %-40s %s" % (
            "FLOW_ID", "SRC_IP:PORT", "DST_IP:PORT", "PROTO", "PACKETS", "BYTES", "DUR(s)", "JA3", "JA4", "SNI"))
    for f in flows:
        intel_hits = intel.match(f) if intel else []
        threat = " | ".join("%s(%.2f)" % (h["indicator"], h["confidence"]) for h in intel_hits[:2]) if intel_hits else "-"
        lines.append("%-14s %-16s %-16s %-7s %-9d %-9d %-8.4f %-38s %-40s %s   [%s]" % (
            f.to_dict()["flow_id"],
            "%s:%d" % (f.key[0], f.key[1]),
            "%s:%d" % (f.key[2], f.key[3]),
            f.key[4],
            f.stats()["packets"],
            f.stats()["bytes"],
            f.duration(),
            f.ja3 or "-",
            f.ja4 or "-",
            f.sni or "-",
            threat,
        ))
    return "\n".join(lines)


@click.group()
def cli():
    pass


@cli.command()
@click.argument("pcap")
@click.option("--format", "fmt", type=click.Choice(["table", "json", "csv"]), default="table")
@click.option("--threat-intel", "ti", multiple=True, help="Path to intel JSON file/dir or URL")
@click.option("--output", "-o", help="Write output to file instead of stdout")
@click.option("--max-flows", type=int, default=None, help="Stop after N flows")
def scan(pcap, fmt, ti, output, max_flows):
    flows = read_flows(pcap, max_flows=max_flows)
    intel = ThreatIntel()
    for source in ti:
        if source.startswith("http://") or source.startswith("https://"):
            intel.load_url(source)
        elif os.path.isdir(source):
            intel.load_dir(source)
        else:
            intel.load_file(source)
    results = []
    for f in flows:
        d = f.to_dict()
        d["fingerprint"] = fingerprint(f)
        d["size_class"] = classify(d["bytes"])
        if intel:
            d["threat"] = intel.match(f)
        results.append(d)
    if fmt == "json":
        text = json.dumps({"flows": results, "count": len(results)}, indent=2)
    elif fmt == "csv":
        buf = io.StringIO()
        writer = csv.DictWriter(buf, fieldnames=["flow_id", "src_ip", "src_port", "dst_ip", "dst_port", "protocol", "tls_version", "sni", "ja3", "ja4", "packets", "bytes", "duration", "fwd_packets", "rev_packets", "fwd_bytes", "rev_bytes", "size_mean", "size_std", "iat_mean", "bytes_per_second", "fingerprint", "size_class"])
        writer.writeheader()
        for d in results:
            row = {k: d.get(k) for k in writer.fieldnames}
            writer.writerow(row)
        text = buf.getvalue()
    else:
        text = format_table(flows, intel)
    if output:
        with open(output, "w") as fh:
            fh.write(text)
            fh.write("\n")
    else:
        click.echo(text)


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
def version():
    from . import __version__
    click.echo("methor %s" % __version__)
