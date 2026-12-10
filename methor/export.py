import json
import csv
import io
import uuid
from datetime import datetime, timezone


def to_stix(flows, intel_hits=None):
    objects = []
    for f in flows:
        d = f.to_dict()
        indicator = {
            "type": "indicator",
            "id": "indicator--%s" % uuid.uuid4(),
            "created": datetime.now(timezone.utc).isoformat(),
            "modified": datetime.now(timezone.utc).isoformat(),
            "name": "Encrypted flow %s" % d["flow_id"],
            "pattern_type": "stix",
            "pattern": "[flow:src_ip = '%s' AND flow:dst_ip = '%s']" % (d["src_ip"], d["dst_ip"]),
            "valid_from": datetime.now(timezone.utc).isoformat(),
            "labels": ["malicious-activity"] if (intel_hits and intel_hits.get(d["flow_id"])) else ["benign"],
        }
        objects.append(indicator)
    bundle = {
        "type": "bundle",
        "id": "bundle--%s" % uuid.uuid4(),
        "spec_version": "2.1",
        "objects": objects,
    }
    return bundle


def to_splunk(flows, intel_hits=None):
    lines = []
    for f in flows:
        d = f.to_dict()
        hits = (intel_hits or {}).get(d["flow_id"], [])
        threat = "|".join("%s=%.2f" % (h["indicator"], h["confidence"]) for h in hits)
        kv = " ".join("%s=%s" % (k, v) for k, v in d.items() if not isinstance(v, (list, dict)))
        lines.append("%s threat=%s" % (kv, threat))
    return "\n".join(lines)


def to_csv(flows, intel_hits=None):
    buf = io.StringIO()
    fields = ["flow_id", "src_ip", "src_port", "dst_ip", "dst_port", "protocol", "tls_version", "sni",
              "alpn", "ja3", "ja4", "ja4s", "packets", "bytes", "duration", "fwd_packets", "rev_packets",
              "fwd_bytes", "rev_bytes", "size_mean", "size_std", "iat_mean", "bytes_per_second", "fwd_ratio"]
    writer = csv.DictWriter(buf, fieldnames=fields)
    writer.writeheader()
    for f in flows:
        d = f.to_dict()
        row = {k: d.get(k) for k in fields}
        writer.writerow(row)
    return buf.getvalue()


def to_json(flows, intel_hits=None):
    results = []
    for f in flows:
        d = f.to_dict()
        d["threat"] = (intel_hits or {}).get(d["flow_id"], [])
        results.append(d)
    return json.dumps({"flows": results, "count": len(results)}, indent=2)


def to_pcap_ng(flows, output_path):
    with open(output_path, "wb") as f:
        f.write(b"\x0a\x0d\x0d\x0a")
        f.write(b"\x4d\x3c\xb2\xa1")
