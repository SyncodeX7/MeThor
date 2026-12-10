import math
import hashlib
from .pcap import PROTO_TCP, parse_frame, parse_ip, parse_tcp, parse_tls_clienthello, ja3, ja4, TLS_VERSIONS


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
        self.ja3 = None
        self.ja4 = None
        self.clienthello_seen = False
        self.timestamps = []
        self.sizes = []
        self.directions = []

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
        return [self.timestamps[i+1] - self.timestamps[i] for i in range(len(self.timestamps)-1)]

    def stats(self):
        sizes = self.sizes
        iats = self.iat()
        dur = self.duration()
        def mean(xs):
            return sum(xs)/len(xs) if xs else 0.0
        def std(xs, m):
            if not xs:
                return 0.0
            return math.sqrt(sum((x-m)**2 for x in xs)/len(xs))
        sm = mean(sizes)
        im = mean(iats)
        return {
            "packets": len(sizes),
            "bytes": sum(sizes),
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
            "bytes_per_second": (sum(sizes)/dur) if dur > 0 else 0,
            "packets_per_second": (len(sizes)/dur) if dur > 0 else 0,
        }

    def size_pattern(self):
        sizes = self.sizes
        if len(sizes) < 2:
            return []
        ratios = []
        for i in range(1, len(sizes)):
            prev = sizes[i-1]
            ratios.append(round(sizes[i]/prev, 3) if prev else 0.0)
        return ratios

    def timing_pattern(self):
        iats = self.iat()
        if not iats:
            return []
        m = sum(iats)/len(iats)
        return [round(x/m, 3) if m else 0.0 for x in iats]

    def to_dict(self):
        k = self.key
        return {
            "flow_id": hashlib.md5(("%s:%d:%s:%d:%d" % (k[0], k[1], k[2], k[3], k[4])).encode()).hexdigest()[:12],
            "src_ip": k[0],
            "src_port": k[1],
            "dst_ip": k[2],
            "dst_port": k[3],
            "protocol": k[4],
            "tls_version": TLS_VERSIONS.get(self.tls_version, str(self.tls_version)) if self.tls_version else None,
            "sni": self.sni,
            "ja3": self.ja3,
            "ja4": self.ja4,
            **self.stats(),
            "size_pattern": self.size_pattern()[:20],
            "timing_pattern": self.timing_pattern()[:20],
        }


def read_flows(pcap_path, max_flows=None):
    from .pcap import PcapReader, PROTO_TCP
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
                    f.ja3 = ja3(ch)
                    f.ja4 = ja4(ch)
    return [flows[k] for k in order]


def fingerprint(flow):
    f = flow.stats()
    sig = []
    if f["packets"] >= 3:
        sp = flow.size_pattern()
        tp = flow.timing_pattern()
        sig.append("size_ratio=%s" % ",".join(str(x) for x in sp[:8]))
        sig.append("iat_ratio=%s" % ",".join(str(x) for x in tp[:8]))
    if flow.ja3:
        sig.append("ja3=%s" % flow.ja3)
    if flow.ja4:
        sig.append("ja4=%s" % flow.ja4)
    if flow.sni:
        sig.append("sni=%s" % flow.sni)
    return "|".join(sig)


def classify(size_bytes):
    if size_bytes < 200:
        return "tiny"
    if size_bytes < 1000:
        return "small"
    if size_bytes < 5000:
        return "medium"
    return "large"
