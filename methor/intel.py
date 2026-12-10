import json
import os
import urllib.request


class ThreatIntel:
    def __init__(self):
        self.entries = []

    def _normalize(self, raw):
        if isinstance(raw, list):
            return [self._normalize(e) for e in raw]
        if not isinstance(raw, dict):
            return []
        e = dict(raw)
        etype = e.get("type", "")
        if etype == "indicator":
            pat = e.get("pattern", "")
            entry = {
                "indicator": e.get("name", "unknown"),
                "family": e.get("labels", ["unknown"])[0] if e.get("labels") else "unknown",
                "confidence": float(e.get("confidence", 0.5)),
                "source": "stix",
                "raw": e,
            }
            if "[IPv4Addr:value = '" in pat:
                m = __import__("re").search(r"'([^']+)'", pat)
                if m:
                    entry["ip"] = m.group(1)
            return [entry]
        return [e]

    def load_file(self, path):
        with open(path) as f:
            data = json.load(f)
        self.entries.extend(self._normalize(data))

    def load_dir(self, path):
        for fn in sorted(os.listdir(path)):
            if fn.endswith(".json"):
                self.load_file(os.path.join(path, fn))

    def load_url(self, url):
        with urllib.request.urlopen(url, timeout=15) as r:
            data = json.loads(r.read().decode("utf-8"))
        self.entries.extend(self._normalize(data))

    def load_misp(self, path):
        with open(path) as f:
            data = json.load(f)
        attrs = data.get("Event", {}).get("Attribute", [])
        if isinstance(attrs, dict):
            attrs = [attrs]
        for a in attrs:
            self.entries.append({
                "indicator": a.get("value", "unknown"),
                "family": a.get("category", "unknown"),
                "confidence": 0.7,
                "source": "misp",
                "type": a.get("type"),
                "raw": a,
            })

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
            if flow.ja4s and e.get("ja4s") and e["ja4s"] == flow.ja4s:
                score += 0.3
                reasons.append("ja4s")
            if flow.sni and e.get("sni") and e["sni"] == flow.sni:
                score += 0.3
                reasons.append("sni")
            if flow.dst_ip and e.get("ip") and e["ip"] == flow.dst_ip:
                score += 0.2
                reasons.append("ip")
            if flow.dst_ip and e.get("indicator") and e["indicator"] == flow.dst_ip:
                score += 0.2
                reasons.append("indicator")
            score += float(e.get("confidence", 0.0)) * 0.1
            if score > 0:
                hits.append({
                    "indicator": e.get("indicator", e.get("name", "unknown")),
                    "family": e.get("family", "unknown"),
                    "confidence": min(1.0, score),
                    "source": e.get("source", "feed"),
                    "reasons": reasons,
                    "entry": e,
                })
        hits.sort(key=lambda h: h["confidence"], reverse=True)
        return hits
