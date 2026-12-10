import json
import re
import fnmatch


class Rule:
    def __init__(self, raw):
        self.raw = raw
        self.name = raw.get("name", "unnamed")
        self.severity = raw.get("severity", "info")
        self.tags = raw.get("tags", [])
        self.description = raw.get("description", "")
        self.conditions = raw.get("conditions", {})
        self.action = raw.get("action", "alert")

    def match(self, flow, anomaly_report=None, intel_hits=None):
        for field, spec in self.conditions.items():
            if not self._check_field(flow, field, spec, anomaly_report, intel_hits):
                return False
        return True

    def _check_field(self, flow, field, spec, anomaly_report, intel_hits):
        if field == "ja3":
            return self._match_str(flow.ja3, spec)
        if field == "ja4":
            return self._match_str(flow.ja4, spec)
        if field == "ja4s":
            return self._match_str(getattr(flow, "ja4s", None), spec)
        if field == "sni":
            return self._match_str(flow.sni, spec)
        if field == "dst_ip":
            return self._match_str(flow.dst_ip, spec)
        if field == "dst_port":
            return self._match_int(flow.dst_port, spec)
        if field == "tls_version":
            return self._match_str(flow.tls_version, spec)
        if field == "min_packets":
            return flow.stats()["packets"] >= int(spec)
        if field == "min_bytes":
            return flow.stats()["bytes"] >= int(spec)
        if field == "anomaly_score_min":
            if not anomaly_report:
                return False
            return anomaly_report["anomaly"]["anomaly_score"] >= float(spec)
        if field == "beaconing":
            if not anomaly_report:
                return False
            return anomaly_report["beaconing"]["beaconing"] == (spec is True)
        if field == "exfil":
            if not anomaly_report:
                return False
            return anomaly_report["exfil"]["exfil"] == (spec is True)
        if field == "doh":
            if not anomaly_report:
                return False
            return anomaly_report["doh"]["doh"] == (spec is True)
        if field == "threat_family":
            if not intel_hits:
                return False
            return any(h["family"] == spec for h in intel_hits)
        if field == "threat_confidence_min":
            if not intel_hits:
                return False
            return any(h["confidence"] >= float(spec) for h in intel_hits)
        if field == "size_pattern_contains":
            return any(fnmatch.fnmatch(str(p), str(spec)) for p in flow.size_pattern())
        if field == "alpn_contains":
            return any(spec in a for a in (flow.alpn or []))
        return True

    @staticmethod
    def _match_str(val, spec):
        if val is None:
            return False
        if isinstance(spec, str):
            if spec.startswith("/") and spec.endswith("/"):
                return bool(re.search(spec[1:-1], str(val)))
            if "*" in spec or "?" in spec:
                return fnmatch.fnmatch(str(val), spec)
            return str(val) == spec
        return False

    @staticmethod
    def _match_int(val, spec):
        if isinstance(spec, int):
            return val == spec
        if isinstance(spec, list):
            return val in spec
        if isinstance(spec, dict):
            if "min" in spec and val < spec["min"]:
                return False
            if "max" in spec and val > spec["max"]:
                return False
            return True
        return False

    def to_dict(self):
        return {
            "name": self.name,
            "severity": self.severity,
            "tags": self.tags,
            "description": self.description,
            "action": self.action,
        }


class RuleEngine:
    def __init__(self):
        self.rules = []

    def load_dict(self, data):
        if isinstance(data, dict):
            data = [data]
        for r in data:
            self.rules.append(Rule(r))

    def load_file(self, path):
        with open(path) as f:
            data = json.load(f)
        self.load_dict(data)

    def evaluate(self, flow, anomaly_report=None, intel_hits=None):
        hits = []
        for rule in self.rules:
            if rule.match(flow, anomaly_report, intel_hits):
                hits.append({
                    "rule": rule.to_dict(),
                    "flow_id": flow.flow_id(),
                })
        return hits
