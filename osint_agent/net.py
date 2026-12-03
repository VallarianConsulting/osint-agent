"""Raw-protocol transports behind interfaces so they can be mocked: DNS over UDP
and WHOIS over TCP port 43. Both take a timeout; both raise typed errors.

DNS answers use name compression, so the parser follows the pointer instead of
assuming a fixed layout, and it skips the question section before reading records.
"""
from __future__ import annotations


class Transport:
    """Send a query, get bytes back. Implementations: UDP for DNS, TCP for WHOIS."""

    def exchange(self, payload: bytes) -> bytes:
        raise NotImplementedError


class UdpTransport(Transport):
    def __init__(self, server: str, port: int = 53, timeout: int = 10):
        self.server, self.port, self.timeout = server, port, timeout

    def exchange(self, payload: bytes) -> bytes:
        import socket
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(self.timeout)
                s.sendto(payload, (self.server, self.port))
                data, _ = s.recvfrom(4096)
                return data
        except OSError as e:
            raise OSError(f"dns {self.server}: {e}") from e


class TcpTransport(Transport):
    def __init__(self, server: str, port: int = 43, timeout: int = 10):
        self.server, self.port, self.timeout = server, port, timeout

    def exchange(self, payload: bytes) -> bytes:
        import socket
        try:
            with socket.create_connection((self.server, self.port), timeout=self.timeout) as s:
                s.sendall(payload)
                out = bytearray()
                while True:
                    chunk = s.recv(8192)
                    if not chunk:
                        break
                    out.extend(chunk)
                return bytes(out)
        except OSError as e:
            raise OSError(f"whois {self.server}: {e}") from e


def build_query(name: str, qtype: int = 1, qid: int = 0x1234) -> bytes:
    import struct
    parts = [p.encode() for p in name.strip(".").split(".")]
    body = b"".join(bytes([len(p)]) + p for p in parts) + b"\x00"
    return struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0) + body + struct.pack(">HH", qtype, 1)


def _skip_name(payload: bytes, i: int) -> int:
    if i >= len(payload):
        return i
    if payload[i] & 0xC0 == 0xC0:  # compression pointer: two bytes, not a label list
        return i + 2
    while i < len(payload) and payload[i] != 0:
        i += 1 + payload[i]
    return i + 1


def parse_answers(payload: bytes) -> list[str]:
    import struct
    if len(payload) < 12:
        return []
    qdcount, ancount = struct.unpack(">HH", payload[4:8])
    i = 12
    for _ in range(qdcount):          # the question section is name + 4 bytes, not a record
        i = _skip_name(payload, i)
        i += 4
    out = []
    for _ in range(ancount):
        start = _skip_name(payload, i)
        if start + 10 > len(payload):
            break
        qtype, _class, _ttl, rdlength = struct.unpack(">HHIH", payload[start : start + 10])
        data = payload[start + 10 : start + 10 + rdlength]
        if qtype == 1 and rdlength == 4:
            out.append(".".join(str(b) for b in data))
        i = start + 10 + rdlength
    return out
