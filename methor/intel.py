import json
import os
import urllib.request


class ThreatIntel:
    def __init__(self):
        self.entries = []

    def load_file(self, path):
        with open(path, "r") as f:
            data = json.load(f)
        if isinstance(data, dict):
            data = [data]
        self.entries.extend(data)

    def load_dir(self, path):
        for fn in sorted(os.listdir(path)):
            if fn.endswith(".json"):
                self.load_file(os.path.join(path, fn))

    def load_url(self, url):
        with urllib.request.urlopen(url, timeout=15) as r:
            data = json.loads(r.read().decode("utf-8"))
        if isinstance(data, dict):
            data = [data]
        self.entries.extend(data)

    def match(self, flow):
        hits = []
        for e in self.entries:
            score = 0.0
            reasons = []
            if flow.ja3 and e.get("ja3") and e["ja3"] == flow.ja3:
                score += 0.4
                reasons.append("ja3")
            if flow.ja4 and e.get("ja4") and e["ja4"] == flow.ja4:
                score += 0.4
                reasons.append("ja4")
            if flow.sni and e.get("sni") and e["sni"] == flow.sni:
                score += 0.3
                reasons.append("sni")
            if flow.dst_ip and e.get("ip") and e["ip"] == flow.dst_ip:
                score += 0.2
                reasons.append("ip")
            if score > 0:
                hits.append({
                    "indicator": e.get("indicator", "unknown"),
                    "family": e.get("family", "unknown"),
                    "confidence": min(1.0, score + float(e.get("confidence", 0.0))),
                    "source": e.get("source", "feed"),
                    "reasons": reasons,
                    "entry": e,
                })
        hits.sort(key=lambda h: h["confidence"], reverse=True)
        return hits
