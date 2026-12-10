import socket
import struct
import select
import os
import signal
import threading


class LiveCapture:
    def __init__(self, interface=None, snaplen=65535, timeout_ms=1000):
        self.interface = interface
        self.snaplen = snaplen
        self.timeout_ms = timeout_ms
        self.sock = None
        self.running = False
        self.callback = None
        self._thread = None

    def _open(self):
        if os.name != "posix":
            raise OSError("live capture requires Linux")
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
        if self.interface:
            sock.bind((self.interface, 0))
        sock.settimeout(self.timeout_ms / 1000.0)
        try:
            sock.setsockopt(socket.SOL_SOCKET, 25, struct.pack("I", self.snaplen))
        except OSError:
            pass
        self.sock = sock

    def start(self, callback):
        self.callback = callback
        self.running = True
        self._open()
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def _loop(self):
        while self.running:
            ready, _, _ = select.select([self.sock], [], [], 0.5)
            if not ready:
                continue
            try:
                data, _ = self.sock.recvfrom(self.snaplen)
            except OSError:
                continue
            if self.callback:
                self.callback(data)

    def stop(self):
        self.running = False
        if self._thread:
            self._thread.join(timeout=2)
        if self.sock:
            try:
                self.sock.close()
            except OSError:
                pass

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.stop()


def list_interfaces():
    try:
        with open("/proc/net/dev") as f:
            lines = f.readlines()[2:]
        return [l.split(":")[0].strip() for l in lines if ":" in l]
    except FileNotFoundError:
        return []
