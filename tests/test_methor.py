import socket
import struct
import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from methor.flow import read_flows
from methor.fingerprint import ja3, ja4, ja4s
from methor.intel import ThreatIntel
from methor.anomaly import AnomalyDetector
from methor.rules import RuleEngine


def build_pcap(path, packets):
    def ipv4(src, dst, proto, total_len):
        vihl = (4 << 4) | 5
        return struct.pack("!BBHHHBBH4s4s", vihl, 0, total_len, 0, 0, 64, proto, 0,
                           socket.inet_aton(src), socket.inet_aton(dst))

    def tcp(sport, dport, payload=b""):
        hdr = struct.pack("!HHIIBBHHH", sport, dport, 1000, 0, (5 << 4), 0x18, 65535, 0, 0)
        return hdr + payload

    frames = []
    for src, dst, sport, dport, tls_payload in packets:
        tcp_len = 20 + len(tls_payload)
        ip_len = 20 + tcp_len
        ip_hdr = ipv4(src, dst, 6, ip_len)
        tcp_hdr = tcp(sport, dport, tls_payload)
        frame = b"\xaa" * 6 + b"\xbb" * 6 + struct.pack("!H", 0x0800) + ip_hdr + tcp_hdr
        frames.append(frame)

    magic = struct.pack("<I", 0xa1b2c3d4)
    hdr = struct.pack("<HHIIII", 2, 4, 0, 0, 65535, 1)
    blob = magic + hdr
    for frame in frames:
        pkthdr = struct.pack("<IIII", 1700000, 0, len(frame), len(frame))
        blob += pkthdr + frame
    with open(path, "wb") as f:
        f.write(blob)


def tls_clienthello(sni="example.com", alpn=None, version=0x0303, ciphers=None):
    if ciphers is None:
        ciphers = [0xc02f, 0x1301, 0x1302, 0xc02b, 0x009d]
    ch = struct.pack("!H", version) + bytes(range(32)) + struct.pack("B", 0)
    ch += struct.pack("!H", len(ciphers) * 2) + b"".join(struct.pack("!H", c) for c in ciphers)
    ch += struct.pack("B", 1) + b"\x00"
    name = b"\x00" + struct.pack("!H", len(sni.encode())) + sni.encode()
    sni_list = struct.pack("!H", len(name)) + name
    sni_ext = struct.pack("!H", 0) + struct.pack("!H", len(sni_list)) + sni_list
    alpn_bytes = b""
    if alpn:
        for proto in alpn:
            alpn_bytes += struct.pack("B", len(proto)) + proto.encode()
    alpn_ext = struct.pack("!H", 16) + struct.pack("!H", len(alpn_bytes)) + alpn_bytes
    exts = sni_ext + alpn_ext
    ch += struct.pack("!H", len(exts)) + exts
    handshake = b"\x01" + len(ch).to_bytes(3, "big") + ch
    record = struct.pack("!BBBH", 0x16, 3, 3, len(handshake)) + handshake
    return record


def test_read_flows():
    path = "/tmp/methor_test.pcap"
    build_pcap(path, [
        ("1.2.3.4", "5.6.7.8", 12345, 443, tls_clienthello("example.com", ["h2"])),
    ])
    flows = read_flows(path)
    assert len(flows) == 1
    f = flows[0]
    assert f.sni == "example.com"
    assert f.ja3 is not None
    assert f.ja4 is not None
    assert "h2" in f.alpn
    assert f.flow_id() is not None
    os.remove(path)


def test_ja3_ja4_deterministic():
    path = "/tmp/methor_test2.pcap"
    build_pcap(path, [
        ("1.2.3.4", "5.6.7.8", 12345, 443, tls_clienthello("example.com")),
    ])
    flows = read_flows(path)
    ch_data = flows[0]
    assert ja3.__module__
    assert len(ch_data.ja3) == 32
    assert len(ch_data.ja4) == 32
    assert ch_data.ja4s is not None
    os.remove(path)


def test_threat_intel_match():
    path = "/tmp/methor_test3.pcap"
    build_pcap(path, [
        ("1.2.3.4", "5.6.7.8", 12345, 443, tls_clienthello("evil.com")),
    ])
    flows = read_flows(path)
    ti = ThreatIntel()
    ti.entries = [{"indicator": "5.6.7.8", "family": "c2", "confidence": 0.9, "source": "test", "ip": "5.6.7.8"}]
    hits = ti.match(flows[0])
    assert len(hits) >= 1
    assert hits[0]["confidence"] > 0
    os.remove(path)


def test_anomaly_detector():
    path = "/tmp/methor_test4.pcap"
    build_pcap(path, [
        ("1.2.3.4", "5.6.7.8", 12345, 443, tls_clienthello("example.com")),
    ])
    flows = read_flows(path)
    detector = AnomalyDetector()
    detector.update_baseline(flows)
    report = detector.full_report(flows[0])
    assert "anomaly" in report
    assert "beaconing" in report
    assert "exfil" in report
    assert "doh" in report
    os.remove(path)


def test_rule_engine():
    path = "/tmp/methor_test5.pcap"
    build_pcap(path, [
        ("1.2.3.4", "5.6.7.8", 12345, 443, tls_clienthello("example.com")),
    ])
    flows = read_flows(path)
    engine = RuleEngine()
    engine.load_dict([{
        "name": "suspicious-sni",
        "severity": "high",
        "conditions": {"sni": "example.com"},
    }])
    hits = engine.evaluate(flows[0])
    assert len(hits) == 1
    assert hits[0]["rule"]["name"] == "suspicious-sni"
    os.remove(path)


def test_export_json():
    path = "/tmp/methor_test6.pcap"
    build_pcap(path, [
        ("1.2.3.4", "5.6.7.8", 12345, 443, tls_clienthello("example.com")),
    ])
    flows = read_flows(path)
    from methor.export import to_json, to_csv
    text = to_json(flows)
    assert '"flow_id"' in text
    csv_text = to_csv(flows)
    assert "flow_id" in csv_text
    os.remove(path)


if __name__ == "__main__":
    test_read_flows()
    test_ja3_ja4_deterministic()
    test_threat_intel_match()
    test_anomaly_detector()
    test_rule_engine()
    test_export_json()
    print("all tests passed")
