import math
import statistics


class AnomalyDetector:
    def __init__(self, z_threshold=3.0):
        self.z_threshold = z_threshold
        self.baseline = {}

    def update_baseline(self, flows):
        metrics = {}
        for f in flows:
            s = f.stats()
            for k in ("bytes_per_second", "packets_per_second", "size_mean", "iat_mean", "duration"):
                metrics.setdefault(k, []).append(s.get(k, 0))
        for k, vals in metrics.items():
            if len(vals) < 2:
                continue
            self.baseline[k] = {
                "mean": statistics.mean(vals),
                "stdev": statistics.pstdev(vals) or 1.0,
                "median": statistics.median(vals),
                "p95": self._pct(vals, 95),
                "p5": self._pct(vals, 5),
                "count": len(vals),
            }

    @staticmethod
    def _pct(vals, p):
        if not vals:
            return 0
        s = sorted(vals)
        k = (len(s) - 1) * (p / 100.0)
        f = math.floor(k)
        c = math.ceil(k)
        if f == c:
            return s[int(k)]
        return s[f] * (c - k) + s[c] * (k - f)

    def score(self, flow):
        s = flow.stats()
        anomalies = []
        score = 0.0
        for k, b in self.baseline.items():
            val = s.get(k, 0)
            if b["stdev"] > 0:
                z = abs(val - b["mean"]) / b["stdev"]
            else:
                z = 0.0
            if z > self.z_threshold:
                score += min(1.0, z / 10.0)
                anomalies.append({
                    "metric": k,
                    "value": val,
                    "baseline_mean": b["mean"],
                    "z_score": round(z, 2),
                })
        return {
            "anomaly_score": round(min(1.0, score), 3),
            "is_anomaly": score > 0.5,
            "anomalies": anomalies,
        }

    def detect_beaconing(self, flow):
        iats = flow.iat()
        if len(iats) < 5:
            return {"beaconing": False, "score": 0.0}
        mean = statistics.mean(iats)
        stdev = statistics.pstdev(iats) or 1.0
        cv = stdev / mean if mean else 0
        score = max(0.0, 1.0 - cv)
        return {
            "beaconing": cv < 0.2 and len(iats) >= 5,
            "score": round(score, 3),
            "cv": round(cv, 3),
            "mean_interval": round(mean, 4),
        }

    def detect_data_exfil(self, flow):
        s = flow.stats()
        if s["packets"] < 3:
            return {"exfil": False, "score": 0.0}
        fwd_ratio = s["fwd_bytes"] / s["bytes"] if s["bytes"] else 0
        size_entropy = self._entropy(flow.sizes)
        score = 0.0
        if fwd_ratio > 0.9:
            score += 0.4
        if size_entropy > 3.5:
            score += 0.3
        if s["bytes_per_second"] > 10000:
            score += 0.3
        return {
            "exfil": score > 0.6,
            "score": round(min(1.0, score), 3),
            "fwd_ratio": round(fwd_ratio, 3),
            "size_entropy": round(size_entropy, 3),
        }

    @staticmethod
    def _entropy(vals):
        if not vals:
            return 0.0
        from collections import Counter
        c = Counter(vals)
        n = len(vals)
        return -sum((v / n) * math.log2(v / n) for v in c.values())

    def detect_doh(self, flow):
        if flow.dst_port != 443 and flow.dst_port != 853:
            return {"doh": False, "score": 0.0}
        s = flow.stats()
        alpn = flow.alpn or []
        score = 0.0
        if "h2" in alpn or "http/1.1" in alpn:
            score += 0.4
        if s["packets"] >= 4 and s["size_mean"] < 1500:
            score += 0.3
        sni = flow.sni or ""
        doh_hints = ["doh", "dns", "dot", "cloudflare", "google", "quad9"]
        if any(h in sni.lower() for h in doh_hints):
            score += 0.3
        return {
            "doh": score > 0.5,
            "score": round(min(1.0, score), 3),
            "alpn": alpn,
        }

    def full_report(self, flow):
        return {
            "anomaly": self.score(flow),
            "beaconing": self.detect_beaconing(flow),
            "exfil": self.detect_data_exfil(flow),
            "doh": self.detect_doh(flow),
        }
