import time
import threading
from collections import deque

try:
    from rich.console import Console
    from rich.table import Table
    from rich.panel import Panel
    from rich.layout import Layout
    from rich.live import Live
    from rich.text import Text
    from rich.columns import Columns
    from rich.progress import Progress, BarColumn
    HAS_RICH = True
except ImportError:
    HAS_RICH = False


class TUIDashboard:
    def __init__(self, refresh_rate=2):
        self.refresh_rate = refresh_rate
        self.flows = deque(maxlen=500)
        self.alerts = deque(maxlen=100)
        self.stats = {
            "flows_seen": 0,
            "threats": 0,
            "anomalies": 0,
            "doh_flows": 0,
        }
        self._lock = threading.Lock()
        self._running = False

    def add_flow(self, flow, intel_hits=None, anomaly=None):
        with self._lock:
            self.flows.append((flow, intel_hits or [], anomaly or {}))
            self.stats["flows_seen"] += 1
            if intel_hits:
                self.stats["threats"] += len(intel_hits)
            if anomaly and anomaly.get("anomaly", {}).get("is_anomaly"):
                self.stats["anomalies"] += 1
            if anomaly and anomaly.get("doh", {}).get("doh"):
                self.stats["doh_flows"] += 1

    def add_alert(self, message):
        with self._lock:
            self.alerts.append((time.time(), message))

    def _build(self):
        if not HAS_RICH:
            return self._build_plain()
        console = Console()
        layout = Layout()
        layout.split_column(
            Layout(name="header", size=3),
            Layout(name="body", ratio=1),
            Layout(name="footer", size=8),
        )
        header = Panel(
            Text("MeThor  Encrypted-Traffic Metadata Forensics", style="bold white on blue"),
            border_style="blue",
        )
        layout["header"].update(header)
        body = Layout()
        body.split_row(
            Layout(name="flows", ratio=2),
            Layout(name="stats", ratio=1),
        )
        flows_table = Table(title="Recent Flows", show_lines=True)
        flows_table.add_column("ID", style="cyan", width=12)
        flows_table.add_column("SRC:PORT", width=20)
        flows_table.add_column("DST:PORT", width=20)
        flows_table.add_column("JA3", width=16)
        flows_table.add_column("SNI", width=24)
        flows_table.add_column("Threat", style="red")
        with self._lock:
            recent = list(self.flows)[-30:]
            for flow, hits, anomaly in recent:
                d = flow.to_dict()
                threat_text = " | ".join("%s(%.2f)" % (h["indicator"], h["confidence"]) for h in hits[:2])
                flows_table.add_row(
                    d["flow_id"],
                    "%s:%d" % (d["src_ip"], d["src_port"]),
                    "%s:%d" % (d["dst_ip"], d["dst_port"]),
                    d["ja3"] or "-",
                    d["sni"] or "-",
                    threat_text or "-",
                )
        body["flows"].update(flows_table)
        stats_panel = Panel(
            "flows_seen: %d\nthreats: %d\nanomalies: %d\ndoh_flows: %d" % (
                self.stats["flows_seen"], self.stats["threats"],
                self.stats["anomalies"], self.stats["doh_flows"],
            ),
            title="Live Stats",
            border_style="green",
        )
        body["stats"].update(stats_panel)
        alert_table = Table(title="Alerts", show_lines=True)
        alert_table.add_column("Time", width=12)
        alert_table.add_column("Message")
        with self._lock:
            for ts, msg in list(self.alerts)[-20:]:
                alert_table.add_row(time.strftime("%H:%M:%S", time.localtime(ts)), msg)
        layout["footer"].update(alert_table)
        return layout

    def run(self):
        if not HAS_RICH:
            print("rich not installed. Install with: pip install rich")
            return
        self._running = True
        from rich.live import Live
        with Live(self._build(), refresh_per_second=self.refresh_rate) as live:
            while self._running:
                live.update(self._build())
                time.sleep(1 / self.refresh_rate)

    def stop(self):
        self._running = False

    def _build_plain(self):
        lines = ["MeThor TUI (plain mode)"]
        with self._lock:
            lines.append("flows_seen: %d threats: %d anomalies: %d" % (
                self.stats["flows_seen"], self.stats["threats"], self.stats["anomalies"]))
            for flow, hits, anomaly in list(self.flows)[-10:]:
                d = flow.to_dict()
                lines.append("  %s %s:%d -> %s:%d sni=%s ja3=%s" % (
                    d["flow_id"], d["src_ip"], d["src_port"], d["dst_ip"], d["dst_port"],
                    d["sni"] or "-", d["ja3"] or "-"))
        return "\n".join(lines)
