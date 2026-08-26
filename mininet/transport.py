"""Real UDP transport with object retries and duplicate suppression."""
from __future__ import annotations

from dataclasses import asdict, dataclass
import socket
import time

from messages import MAX_OBJECT_BYTES, decode, encode


@dataclass
class Metrics:
    datagrams_sent: int = 0
    datagrams_received: int = 0
    retransmissions: int = 0
    application_bytes_sent: int = 0
    application_bytes_received: int = 0
    duplicates: int = 0
    oversize_rejected: int = 0


class UDPTransport:
    def __init__(self, bind: tuple[str, int] | None = None, timeout: float = 0.25):
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.socket.settimeout(timeout)
        if bind is not None:
            self.socket.bind(bind)
        self.seen: set[bytes] = set()
        self.metrics = Metrics()

    def send_object(self, address: tuple[str, int], wire: bytes, retries: int) -> tuple[bool, float, bytes | None]:
        if len(wire) > MAX_OBJECT_BYTES:
            self.metrics.oversize_rejected += 1
            raise ValueError("oversize UDP object")
        t0 = time.monotonic_ns()
        for attempt in range(retries + 1):
            self.socket.sendto(wire, address)
            self.metrics.datagrams_sent += 1
            self.metrics.application_bytes_sent += len(wire)
            self.metrics.retransmissions += int(attempt > 0)
            try:
                reply, _ = self.socket.recvfrom(MAX_OBJECT_BYTES + 1)
                self.metrics.datagrams_received += 1
                self.metrics.application_bytes_received += len(reply)
                return True, (time.monotonic_ns() - t0) / 1e6, reply
            except socket.timeout:
                continue
        return False, (time.monotonic_ns() - t0) / 1e6, None

    def receive(self) -> tuple[str, bytes, object, tuple[str, int], bool]:
        wire, peer = self.socket.recvfrom(MAX_OBJECT_BYTES + 1)
        if len(wire) > MAX_OBJECT_BYTES:
            self.metrics.oversize_rejected += 1
            raise ValueError("oversize UDP object")
        self.metrics.datagrams_received += 1
        self.metrics.application_bytes_received += len(wire)
        kind, oid, body = decode(wire)
        duplicate = oid in self.seen
        if duplicate:
            self.metrics.duplicates += 1
        else:
            self.seen.add(oid)
        return kind, oid, body, peer, duplicate

    def ack(self, peer: tuple[str, int], oid: bytes, duplicate: bool) -> None:
        wire = encode("ACK", oid, {"duplicate": duplicate})
        self.socket.sendto(wire, peer)
        self.metrics.datagrams_sent += 1
        self.metrics.application_bytes_sent += len(wire)

    def close(self) -> None:
        self.socket.close()

    def metric_dict(self) -> dict:
        return asdict(self.metrics)
