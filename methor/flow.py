import math
import hashlib
from collections import Counter
from .pcap import PROTO_TCP, parse_frame, parse_ip, parse_tcp, parse_tls_clienthello, TLS_VERSIONS
from .fingerprint import ja3, ja4, ja4s


def flow_key(ip, sport, dport):
    a = (ip["src"], sport)
    b = (ip["dst"], dport)
    if a <= b:
        return (a[0], a[1], b[0], b[1], ip["proto"])
    return (b[0], b[1], a[0], a[1], ip["proto"])


def direction(ip, sport, dport, key):
    fwd = (key[0], key[1], key[2], key[3])
    if (ip["src"], sport) == (fwd[0], fwd[1]):
        return "fwd"
    return "rev"


class Flow:
    def __init__(self, key, first_ts):
        self.key = key
        self.start = first_ts
        self.end = first_ts
        self.packets = []
        self.fwd_bytes = 0
        self.rev_bytes = 0
        self.fwd_packets = 0
        self.rev_packets = 0
        self.sni = None
        self.tls_version = None
        self.alpn = []
        self.ja3 = None
        self.ja4 = None
        self.ja4s = None
        self.clienthello_seen = False
        self.timestamps = []
        self.sizes = []
        self.directions = []

    @property
    def src_ip(self):
        return self.key[0]

    @property
    def src_port(self):
        return self.key[1]

    @property
    def dst_ip(self):
        return self.key[2]

    @property
    def dst_port(self):
        return self.key[3]

    @property
    def protocol(self):
        return self.key[4]

    def flow_id(self):
        return hashlib.md5(("%s:%d:%s:%d:%d" % self.key).encode()).hexdigest()[:12]

    def add(self, ts, length, direction):
        self.packets.append((ts, length, direction))
        self.timestamps.append(ts)
        self.sizes.append(length)
        self.directions.append(direction)
        self.end = ts
        if direction == "fwd":
            self.fwd_bytes += length
            self.fwd_packets += 1
        else:
            self.rev_bytes += length
            self.rev_packets += 1

    def duration(self):
        return max(0.0, self.end - self.start)

    def iat(self):
        if len(self.timestamps) < 2:
            return []
        return [self.timestamps[i + 1] - self.timestamps[i] for i in range(len(self.timestamps) - 1)]

    def stats(self):
        sizes = self.sizes
        iats = self.iat()
        dur = self.duration()
        total = sum(sizes)

        def mean(xs):
            return sum(xs) / len(xs) if xs else 0.0

        def std(xs, m):
            if not xs:
                return 0.0
            return math.sqrt(sum((x - m) ** 2 for x in xs) / len(xs))

        sm = mean(sizes)
        im = mean(iats)
        return {
            "packets": len(sizes),
            "bytes": total,
            "duration": dur,
            "fwd_packets": self.fwd_packets,
            "rev_packets": self.rev_packets,
            "fwd_bytes": self.fwd_bytes,
            "rev_bytes": self.rev_bytes,
            "size_mean": sm,
            "size_std": std(sizes, sm),
            "size_min": min(sizes) if sizes else 0,
            "size_max": max(sizes) if sizes else 0,
            "iat_mean": im,
            "iat_std": std(iats, im),
            "iat_min": min(iats) if iats else 0,
            "iat_max": max(iats) if iats else 0,
            "bytes_per_second": (total / dur) if dur > 0 else 0,
            "packets_per_second": (len(sizes) / dur) if dur > 0 else 0,
            "fwd_ratio": (self.fwd_bytes / total) if total else 0,
        }

    def size_pattern(self):
        sizes = self.sizes
        if len(sizes) < 2:
            return []
        ratios = []
        for i in range(1, len(sizes)):
            prev = sizes[i - 1]
            ratios.append(round(sizes[i] / prev, 3) if prev else 0.0)
        return ratios

    def timing_pattern(self):
        iats = self.iat()
        if not iats:
            return []
        m = sum(iats) / len(iats)
        return [round(x / m, 3) if m else 0.0 for x in iats]

    def to_dict(self):
        k = self.key
        return {
            "flow_id": self.flow_id(),
            "src_ip": k[0],
            "src_port": k[1],
            "dst_ip": k[2],
            "dst_port": k[3],
            "protocol": k[4],
            "tls_version": TLS_VERSIONS.get(self.tls_version, str(self.tls_version)) if self.tls_version else None,
            "sni": self.sni,
            "alpn": self.alpn,
            "ja3": self.ja3,
            "ja4": self.ja4,
            "ja4s": self.ja4s,
            **self.stats(),
            "size_pattern": self.size_pattern()[:20],
            "timing_pattern": self.timing_pattern()[:20],
        }

    def fingerprint_str(self):
        parts = []
        if self.ja3:
            parts.append("ja3=%s" % self.ja3)
        if self.ja4:
            parts.append("ja4=%s" % self.ja4)
        if self.ja4s:
            parts.append("ja4s=%s" % self.ja4s)
        if self.sni:
            parts.append("sni=%s" % self.sni)
        return "|".join(parts)


def read_flows(pcap_path, max_flows=None):
    from .pcap import PcapReader
    flows = {}
    order = []
    with PcapReader(pcap_path) as reader:
        for ts, data in reader.packets():
            parsed = parse_frame(data, reader.network)
            if not parsed:
                continue
            ethertype, offset = parsed
            ip = parse_ip(data, offset, ethertype)
            if not ip or ip["proto"] != PROTO_TCP:
                continue
            tcp = parse_tcp(data, ip["offset"])
            if not tcp:
                continue
            key = flow_key(ip, tcp["sport"], tcp["dport"])
            if key not in flows:
                flows[key] = Flow(key, ts)
                order.append(key)
                if max_flows and len(flows) >= max_flows:
                    break
            f = flows[key]
            dr = direction(ip, tcp["sport"], tcp["dport"], key)
            f.add(ts, len(data), dr)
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
    return [flows[k] for k in order]
