"""Passive network discovery: the cryptography in captured traffic.

Reads a packet capture (pcap or pcapng, as written by Wireshark, tcpdump or
Windows' built-in packet monitor pktmon), puts each TCP connection back
together and reads the parts of the TLS and SSH handshakes that travel
unencrypted:

* TLS: the client's ClientHello (server name, offered key-exchange groups and
  signature algorithms) and the server's ServerHello (the group or cipher it
  chose). For TLS 1.2 also the server certificate and ServerKeyExchange.
  A TLS 1.3 server certificate is encrypted and is not read here; the active
  checks (External endpoints, network range scan) read it.
* SSH: both sides' version banner and KEXINIT lists, and from them the key
  exchange and host-key algorithm the two sides agree on.
* QUIC (HTTP/3, which browsers use for many large sites): the TLS 1.3
  ClientHello and ServerHello inside the Initial packets. RFC 9001 protects
  Initial packets with keys derived from public values in the packet, so
  any observer can read them (as Wireshark does); everything after the
  Initial packets is encrypted with negotiated keys and is not read.

No traffic is decrypted and no payload is kept: only these handshake fields
are read, and the capture file is deleted after analysis by the caller.

capture() records live traffic for a set time: on Windows with pktmon (one
administrator approval per capture), on Linux with a raw socket (root).
Pure Python, no extra packages; `cryptography`, when installed, adds the
certificate key size and subject.
"""

from __future__ import annotations

import ipaddress
import os
import platform
import socket
import struct
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple

from . import publicsuffix
from .tlsprobe import GROUPS, PQ_GROUPS, certificate_key

MAX_CAPTURE_SECONDS = 600
CLIENT_LIMIT = 16 * 1024        # bytes kept per client direction (ClientHello, SSH KEXINIT)
SERVER_LIMIT = 48 * 1024        # per server direction (TLS 1.2 certificate chain)
MAX_FLOWS = 200_000
COLLECTOR = "network-traffic"
_HRR_RANDOM = bytes.fromhex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")
_TLS_VERSIONS = {0x0304: "TLS 1.3", 0x0303: "TLS 1.2", 0x0302: "TLS 1.1", 0x0301: "TLS 1.0", 0x0300: "SSL 3.0"}
_RSA_KEX_SUITES = {0x0004, 0x0005, 0x000A, 0x002F, 0x0035, 0x003C, 0x003D, 0x009C, 0x009D}
_SIGALGS = {
    0x0401: "RSA PKCS#1 SHA-256", 0x0501: "RSA PKCS#1 SHA-384", 0x0601: "RSA PKCS#1 SHA-512",
    0x0403: "ECDSA P-256", 0x0503: "ECDSA P-384", 0x0603: "ECDSA P-521",
    0x0804: "RSA-PSS SHA-256", 0x0805: "RSA-PSS SHA-384", 0x0806: "RSA-PSS SHA-512",
    0x0807: "Ed25519", 0x0808: "Ed448", 0x0201: "RSA PKCS#1 SHA-1", 0x0203: "ECDSA SHA-1",
    0x0904: "ML-DSA-44", 0x0905: "ML-DSA-65", 0x0906: "ML-DSA-87",
}
_PQ_SIGALGS = {0x0904, 0x0905, 0x0906}


# ------------------------------------------------------------------ reading

class CaptureError(ValueError):
    pass


def read_packets(path: Path) -> Iterator[Tuple[float, int, bytes]]:
    """(timestamp, link type, frame) for every packet in a pcap or pcapng file."""
    with open(path, "rb") as handle:
        head = handle.read(4)
        handle.seek(0)
        if head == b"\x0a\x0d\x0d\x0a":
            yield from _read_pcapng(handle)
        elif head in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"):
            yield from _read_pcap(handle)
        else:
            raise CaptureError("not a pcap or pcapng capture file")


def _read_pcap(handle) -> Iterator[Tuple[float, int, bytes]]:
    header = handle.read(24)
    if len(header) < 24:
        raise CaptureError("capture file is truncated")
    magic = header[:4]
    endian = "<" if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
    nano = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
    link = struct.unpack(endian + "I", header[20:24])[0] & 0x0FFFFFFF
    while True:
        record = handle.read(16)
        if len(record) < 16:
            return
        sec, frac, incl, _orig = struct.unpack(endian + "IIII", record)
        if incl > 0x4000000:
            raise CaptureError("capture file is damaged (record too large)")
        data = handle.read(incl)
        if len(data) < incl:
            return
        yield sec + frac / (1e9 if nano else 1e6), link, data


def _read_pcapng(handle) -> Iterator[Tuple[float, int, bytes]]:
    endian = "<"
    interfaces: List[Tuple[int, float]] = []          # (link type, seconds per tick)
    while True:
        head = handle.read(8)
        if len(head) < 8:
            return
        block_type = struct.unpack(endian + "I", head[:4])[0] if head[:4] != b"\x0a\x0d\x0d\x0a" else 0x0A0D0D0A
        if block_type == 0x0A0D0D0A:
            magic = handle.read(4)
            endian = "<" if magic == b"\x4d\x3c\x2b\x1a" else ">"
            length = struct.unpack(endian + "I", head[4:8])[0]
            if length < 28 or length > 0x4000000:
                raise CaptureError("capture file is damaged (section header)")
            handle.read(length - 12)
            interfaces = []
            continue
        length = struct.unpack(endian + "I", head[4:8])[0]
        if length < 12 or length > 0x4000000 or length % 4:
            raise CaptureError("capture file is damaged (block length)")
        body = handle.read(length - 8)
        if len(body) < length - 8:
            return
        body = body[:-4]
        if block_type == 1:                            # interface description
            link = struct.unpack(endian + "H", body[:2])[0]
            interfaces.append((link, _pcapng_resolution(body[8:], endian)))
        elif block_type == 6 and len(body) >= 20:      # enhanced packet
            iface, high, low, cap, _orig = struct.unpack(endian + "IIIII", body[:20])
            if iface < len(interfaces):
                link, tick = interfaces[iface]
                yield ((high << 32) | low) * tick, link, body[20:20 + cap]
        elif block_type == 3 and len(body) >= 4 and interfaces:   # simple packet
            orig = struct.unpack(endian + "I", body[:4])[0]
            yield 0.0, interfaces[0][0], body[4:4 + orig]
        elif block_type == 2 and len(body) >= 20:      # obsolete packet block
            iface, _drops, high, low, cap, _orig = struct.unpack(endian + "HHIIII", body[:20])
            if iface < len(interfaces):
                link, tick = interfaces[iface]
                yield ((high << 32) | low) * tick, link, body[20:20 + cap]


def _pcapng_resolution(options: bytes, endian: str) -> float:
    pos = 0
    while pos + 4 <= len(options):
        code, size = struct.unpack(endian + "HH", options[pos:pos + 4])
        if code == 0:
            break
        if code == 9 and size >= 1:                    # if_tsresol
            value = options[pos + 4]
            return 2.0 ** -(value & 0x7F) if value & 0x80 else 10.0 ** -value
        pos += 4 + ((size + 3) & ~3)
    return 1e-6


# ------------------------------------------------------------- IP and TCP

def _ip_payload(link: int, frame: bytes) -> Optional[bytes]:
    """The IP packet inside a link-layer frame, or None."""
    if link == 1:                                      # Ethernet
        if len(frame) < 14:
            return None
        kind, pos = struct.unpack("!H", frame[12:14])[0], 14
        while kind in (0x8100, 0x88A8, 0x9100) and len(frame) >= pos + 4:
            kind, pos = struct.unpack("!H", frame[pos + 2:pos + 4])[0], pos + 4
        if kind in (0x0800, 0x86DD):
            return frame[pos:]
        # Windows pktmon labels Wi-Fi (native 802.11) frames as Ethernet: a
        # data frame with an LLC/SNAP header is read as 802.11.
        return _ip_payload(105, frame) if len(frame) >= 32 and (frame[0] >> 2) & 3 == 2 else None
    if link in (0, 108):                               # BSD loopback
        return frame[4:] if len(frame) > 4 else None
    if link in (12, 14, 101, 228, 229):                # raw IP
        return frame
    if link == 127 and len(frame) >= 4:                # radiotap, then 802.11
        return _ip_payload(105, frame[struct.unpack("<H", frame[2:4])[0]:])
    if link == 105 and len(frame) >= 24:               # 802.11 data frame with LLC/SNAP
        fc0, fc1 = frame[0], frame[1]
        if (fc0 >> 2) & 3 != 2:
            return None
        pos = 24 + (6 if fc1 & 0x03 == 0x03 else 0) + (2 if fc0 & 0x80 else 0) + (4 if fc1 & 0x80 else 0)
        if frame[pos:pos + 3] != b"\xaa\xaa\x03" or len(frame) < pos + 8:
            return None
        kind = frame[pos + 6:pos + 8]
        return frame[pos + 8:] if kind in (b"\x08\x00", b"\x86\xdd") else None
    if link == 113:                                    # Linux cooked
        return frame[16:] if len(frame) > 16 and frame[14:16] in (b"\x08\x00", b"\x86\xdd") else None
    if link == 276:                                    # Linux cooked v2
        return frame[20:] if len(frame) > 20 and frame[0:2] in (b"\x08\x00", b"\x86\xdd") else None
    return None


def _l4(packet: bytes) -> Optional[Tuple[int, str, str, bytes]]:
    """(protocol number, src, dst, transport bytes) of an IPv4 or IPv6 packet."""
    if not packet:
        return None
    version = packet[0] >> 4
    if version == 4:
        if len(packet) < 20:
            return None
        ihl = (packet[0] & 0x0F) * 4
        total = struct.unpack("!H", packet[2:4])[0]
        frag = struct.unpack("!H", packet[6:8])[0]
        if frag & 0x3FFF or ihl < 20:
            return None                                # a fragment
        src, dst = socket.inet_ntop(socket.AF_INET, packet[12:16]), socket.inet_ntop(socket.AF_INET, packet[16:20])
        # A total length of 0 or less than the header: segmentation offload, use the frame.
        return packet[9], src, dst, (packet[ihl:total] if total >= ihl + 8 else packet[ihl:])
    if version == 6:
        if len(packet) < 40:
            return None
        nxt, pos = packet[6], 40
        payload_len = struct.unpack("!H", packet[4:6])[0]
        end = 40 + payload_len if payload_len else len(packet)
        while nxt in (0, 43, 60) and len(packet) >= pos + 8:
            nxt, pos = packet[pos], pos + (packet[pos + 1] + 1) * 8
        if nxt == 44:
            return None                                # a fragment
        src, dst = socket.inet_ntop(socket.AF_INET6, packet[8:24]), socket.inet_ntop(socket.AF_INET6, packet[24:40])
        return nxt, src, dst, packet[pos:end]
    return None


def _tcp_segment(packet: bytes) -> Optional[Tuple[str, str, int, int, int, int, bytes]]:
    """(src, dst, sport, dport, seq, flags, payload) of a TCP segment."""
    parts = _l4(packet)
    if parts is None or parts[0] != 6:
        return None
    _, src, dst, tcp = parts
    if len(tcp) < 20:
        return None
    sport, dport, seq = struct.unpack("!HHI", tcp[:8])
    offset = (tcp[12] >> 4) * 4
    if offset < 20:
        return None
    return src, dst, sport, dport, seq, tcp[13], tcp[offset:]


# ------------------------------------------------------------------ QUIC

_QUIC_V1 = 0x00000001
_QUIC_V2 = 0x6B3343CF
_QUIC_SALT = {_QUIC_V1: bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a"),
              _QUIC_V2: bytes.fromhex("0dede3def700a6db819381be6e269dcbf9bd2ed9")}
_QUIC_LABELS = {_QUIC_V1: ("quic key", "quic iv", "quic hp"), _QUIC_V2: ("quicv2 key", "quicv2 iv", "quicv2 hp")}


def _hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    import hmac, hashlib
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def _hkdf_expand_label(secret: bytes, label: str, length: int) -> bytes:
    import hmac, hashlib
    full = b"tls13 " + label.encode()
    info = struct.pack("!H", length) + bytes([len(full)]) + full + b"\x00"
    out, block, i = b"", b"", 1
    while len(out) < length:
        block = hmac.new(secret, block + info + bytes([i]), hashlib.sha256).digest()
        out += block
        i += 1
    return out[:length]


def quic_initial_keys(version: int, dcid: bytes, server: bool) -> Tuple[bytes, bytes, bytes]:
    """(key, iv, header-protection key) of an Initial packet (RFC 9001 5.2)."""
    initial = _hkdf_extract(_QUIC_SALT[version], dcid)
    secret = _hkdf_expand_label(initial, "server in" if server else "client in", 32)
    k, v, h = _QUIC_LABELS[version]
    return _hkdf_expand_label(secret, k, 16), _hkdf_expand_label(secret, v, 12), _hkdf_expand_label(secret, h, 16)


def _aes_ecb(key: bytes, block: bytes) -> bytes:
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
        return enc.update(block) + enc.finalize()
    except ImportError:
        return _AES128(key).encrypt(block)


def _aes_gcm_open(key: bytes, nonce: bytes, data: bytes, aad: bytes) -> Optional[bytes]:
    """AES-128-GCM decryption. With `cryptography` the tag is checked; the
    built-in fallback decrypts without the check (the frames are then
    parsed strictly, so a wrong key gives no result rather than a wrong one)."""
    if len(data) < 16:
        return None
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        from cryptography.exceptions import InvalidTag
        try:
            return AESGCM(key).decrypt(nonce, data, aad)
        except InvalidTag:
            return None
    except ImportError:
        aes = _AES128(key)
        out = bytearray()
        body = data[:-16]
        for i in range(0, len(body), 16):
            counter = nonce + struct.pack("!I", i // 16 + 2)
            stream = aes.encrypt(counter)
            out += bytes(a ^ b for a, b in zip(body[i:i + 16], stream))
        return bytes(out)


def _varint(data: bytes, pos: int) -> Tuple[int, int]:
    first = data[pos]
    size = 1 << (first >> 6)
    value = first & 0x3F
    for b in data[pos + 1:pos + size]:
        value = (value << 8) | b
    if pos + size > len(data):
        raise IndexError("truncated varint")
    return value, pos + size


def quic_initial_crypto(datagram: bytes, odcid: Optional[bytes], from_server: bool
                        ) -> Tuple[Optional[bytes], List[Tuple[int, bytes]]]:
    """The client's original DCID (from its first Initial) and the CRYPTO
    frame data (offset, bytes) of every Initial packet in a UDP datagram."""
    chunks: List[Tuple[int, bytes]] = []
    pos = 0
    while pos + 7 <= len(datagram):
        first = datagram[pos]
        if not first & 0x80:
            break                                      # a short-header packet: 1-RTT, encrypted
        version = struct.unpack("!I", datagram[pos + 1:pos + 5])[0]
        if version not in _QUIC_SALT:
            break
        p = pos + 5
        dcid = datagram[p + 1:p + 1 + datagram[p]]
        p += 1 + datagram[p]
        p += 1 + datagram[p]                           # source connection id
        kind = (first >> 4) & 3
        initial = kind == (0 if version == _QUIC_V1 else 1)
        retry = kind == (3 if version == _QUIC_V1 else 0)
        if retry:
            break
        if initial:
            token_len, p = _varint(datagram, p)
            p += token_len
        length, p = _varint(datagram, p)
        end = p + length
        if end > len(datagram):
            break
        if initial:
            if odcid is None and not from_server:
                odcid = dcid
            if odcid is not None:
                key, iv, hp = quic_initial_keys(version, odcid, from_server)
                sample = datagram[p + 4:p + 20]
                if len(sample) == 16:
                    mask = _aes_ecb(hp, sample)
                    head = bytearray(datagram[pos:p + 4])
                    head[0] ^= mask[0] & 0x0F
                    pn_len = (head[0] & 0x03) + 1
                    for i in range(pn_len):
                        head[p - pos + i] ^= mask[1 + i]
                    header = bytes(head[:p - pos + pn_len])
                    pn = int.from_bytes(header[-pn_len:], "big")
                    nonce = bytes(a ^ b for a, b in zip(iv, pn.to_bytes(12, "big")))
                    plain = _aes_gcm_open(key, nonce, datagram[p + pn_len:end], header)
                    if plain:
                        chunks += _crypto_frames(plain)
        pos = end
    return odcid, chunks


def _crypto_frames(plain: bytes) -> List[Tuple[int, bytes]]:
    out: List[Tuple[int, bytes]] = []
    pos = 0
    try:
        while pos < len(plain):
            kind = plain[pos]
            if kind == 0x00:                            # PADDING
                pos += 1
            elif kind == 0x01:                          # PING
                pos += 1
            elif kind in (0x02, 0x03):                  # ACK
                _, pos = _varint(plain, pos + 1)
                _, pos = _varint(plain, pos)
                count, pos = _varint(plain, pos)
                _, pos = _varint(plain, pos)
                for _ in range(count * 2):
                    _, pos = _varint(plain, pos)
                if kind == 0x03:
                    for _ in range(3):
                        _, pos = _varint(plain, pos)
            elif kind == 0x06:                          # CRYPTO
                offset, pos = _varint(plain, pos + 1)
                length, pos = _varint(plain, pos)
                if pos + length > len(plain):
                    break
                out.append((offset, plain[pos:pos + length]))
                pos += length
            else:
                break                                   # CONNECTION_CLOSE or unexpected: stop
    except IndexError:
        pass
    return out


def _crypto_stream(chunks: Dict[int, bytes]) -> bytes:
    out, pos = bytearray(), 0
    for offset in sorted(chunks):
        if offset > pos:
            break
        chunk = chunks[offset]
        if offset + len(chunk) > pos:
            out += chunk[pos - offset:]
            pos = offset + len(chunk)
    return bytes(out)


def _quic_messages(stream: bytes) -> List[Tuple[int, bytes]]:
    messages, pos = [], 0
    while pos + 4 <= len(stream):
        kind, length = stream[pos], int.from_bytes(stream[pos + 1:pos + 4], "big")
        if pos + 4 + length > len(stream):
            break
        messages.append((kind, stream[pos + 4:pos + 4 + length]))
        pos += 4 + length
    return messages


class _AES128:
    """AES-128 block encryption (FIPS 197), used only to read QUIC Initial
    packets when the `cryptography` package is not installed."""

    _S = bytes.fromhex(
        "637c777bf26b6fc53001672bfed7ab76ca82c97dfa5947f0add4a2af9ca472c0b7fd9326363ff7cc34a5e5f171d8311504c723c31896059a071280e2eb27b27509832c1a1b6e5aa0523bd6b329e32f8453d100ed20fcb15b6acbbe394a4c58cfd0efaafb434d338545f9027f503c9fa851a3408f929d38f5bcb6da2110fff3d2cd0c13ec5f974417c4a77e3d645d197360814fdc222a908846eeb814de5e0bdbe0323a0a4906245cc2d3ac629195e479e7c8376d8dd54ea96c56f4ea657aae08ba78252e1ca6b4c6e8dd741f4bbd8b8a703eb5664803f60e613557b986c11d9ee1f8981169d98e949b1e87e9ce5528df8ca1890dbfe6426841992d0fb054bb16")

    def __init__(self, key: bytes) -> None:
        rcon, w = 1, list(key)
        while len(w) < 176:
            t = w[-4:]
            if len(w) % 16 == 0:
                t = [self._S[t[1]] ^ rcon, self._S[t[2]], self._S[t[3]], self._S[t[0]]]
                rcon = ((rcon << 1) ^ (0x1B if rcon & 0x80 else 0)) & 0xFF
            w += [a ^ b for a, b in zip(w[-16:-12], t)]
        self.keys = [w[i:i + 16] for i in range(0, 176, 16)]

    @staticmethod
    def _xt(a: int) -> int:
        return ((a << 1) ^ 0x1B) & 0xFF if a & 0x80 else a << 1

    def encrypt(self, block: bytes) -> bytes:
        s = [a ^ b for a, b in zip(block, self.keys[0])]
        for rnd in range(1, 11):
            s = [self._S[b] for b in s]
            s = [s[(i + 4 * (i % 4)) % 16] for i in range(16)]          # ShiftRows
            if rnd < 10:
                out = []
                for c in range(4):
                    a = s[4 * c:4 * c + 4]
                    t = a[0] ^ a[1] ^ a[2] ^ a[3]
                    out += [a[i] ^ t ^ self._xt(a[i] ^ a[(i + 1) % 4]) for i in range(4)]
                s = out
            s = [a ^ b for a, b in zip(s, self.keys[rnd])]
        return bytes(s)


class _Direction:
    """One direction of a TCP connection: the first bytes, put in order."""

    __slots__ = ("base", "syn", "segments", "limit", "dropped", "first_ts")

    def __init__(self, limit: int) -> None:
        self.base: Optional[int] = None
        self.syn = False
        self.segments: Dict[int, bytes] = {}
        self.limit = limit
        self.dropped = False
        self.first_ts = 0.0

    def add(self, seq: int, flags: int, data: bytes, ts: float) -> None:
        if flags & 0x02:                               # SYN: the sequence starts after it
            new_base = (seq + 1) & 0xFFFFFFFF
            if self.base is not None and not self.syn and self.segments:
                shift = (self.base - new_base) & 0xFFFFFFFF   # data arrived before the SYN
                self.segments = {k + shift: v for k, v in self.segments.items() if k + shift < self.limit}
            self.base, self.syn = new_base, True
            return
        if self.dropped or not data:
            return
        if not self.first_ts:
            self.first_ts = ts
        if self.base is None:
            self.base = seq
        offset = (seq - self.base) & 0xFFFFFFFF
        if offset >= self.limit:
            back = (self.base - seq) & 0xFFFFFFFF
            if self.syn or back >= self.limit:
                return
            # No SYN seen and an earlier segment arrived late: start from it.
            self.segments = {k + back: v for k, v in self.segments.items() if k + back < self.limit}
            self.base, offset = seq, 0
        data = data[:self.limit - offset]
        if len(data) > len(self.segments.get(offset, b"")):
            self.segments[offset] = data
        if offset == 0 and not _interesting(data):
            self.dropped, self.segments = True, {}      # not TLS or SSH: keep nothing

    def stream(self) -> bytes:
        out, pos = bytearray(), 0
        for offset in sorted(self.segments):
            if offset > pos:
                break
            chunk = self.segments[offset]
            if offset + len(chunk) > pos:
                out += chunk[pos - offset:]
                pos = offset + len(chunk)
        return bytes(out)


def _interesting(data: bytes) -> bool:
    return (len(data) >= 3 and data[0] == 0x16 and data[1] == 0x03) or data.startswith(b"SSH-")


# ------------------------------------------------------------------- TLS

def _handshake_messages(stream: bytes) -> List[Tuple[int, bytes]]:
    """The plaintext handshake messages at the start of a TLS stream."""
    payload = bytearray()
    pos, after_ccs = 0, False
    while pos + 5 <= len(stream):
        kind = stream[pos]
        length = struct.unpack("!H", stream[pos + 3:pos + 5])[0]
        body = stream[pos + 5:pos + 5 + length]
        if len(body) < length or stream[pos + 1] != 0x03:
            break
        pos += 5 + length
        if kind == 20:                                 # ChangeCipherSpec
            after_ccs = True
            continue
        if kind != 22:
            break                                      # encrypted data or an alert
        if after_ccs:
            # After ChangeCipherSpec only a second hello (after a
            # HelloRetryRequest) is plaintext; anything else is encrypted.
            if not (len(body) >= 4 and body[0] in (1, 2)
                    and int.from_bytes(body[1:4], "big") + 4 == len(body)):
                break
            after_ccs = False
        payload += body
    messages, pos = [], 0
    while pos + 4 <= len(payload):
        kind, length = payload[pos], int.from_bytes(payload[pos + 1:pos + 4], "big")
        if pos + 4 + length > len(payload):
            break
        messages.append((kind, bytes(payload[pos + 4:pos + 4 + length])))
        pos += 4 + length
    return messages


def _extensions(data: bytes, pos: int) -> Dict[int, bytes]:
    out: Dict[int, bytes] = {}
    if pos + 2 > len(data):
        return out
    end = min(len(data), pos + 2 + struct.unpack("!H", data[pos:pos + 2])[0])
    pos += 2
    while pos + 4 <= end:
        kind, length = struct.unpack("!HH", data[pos:pos + 4])
        out[kind] = data[pos + 4:pos + 4 + length]
        pos += 4 + length
    return out


def _u16_list(data: bytes, prefix: int = 2) -> List[int]:
    if len(data) < prefix:
        return []
    length = int.from_bytes(data[:prefix], "big")
    body = data[prefix:prefix + length]
    return [struct.unpack("!H", body[i:i + 2])[0] for i in range(0, len(body) - 1, 2)]


def parse_client_hello(body: bytes) -> Dict[str, Any]:
    pos = 34
    pos += 1 + body[pos]                               # session id
    pos += 2 + struct.unpack("!H", body[pos:pos + 2])[0]   # cipher suites
    pos += 1 + body[pos]                               # compression
    ext = _extensions(body, pos)
    out: Dict[str, Any] = {"groups": _u16_list(ext.get(10, b"")),
                           "sigalgs": _u16_list(ext.get(13, b"")),
                           "versions": _u16_list(ext.get(43, b""), prefix=1)}
    sni = ext.get(0, b"")
    if len(sni) > 5 and sni[2] == 0:
        name_len = struct.unpack("!H", sni[3:5])[0]
        out["sni"] = sni[5:5 + name_len].decode("ascii", "replace").lower()
    shares, data = [], ext.get(51, b"")
    pos, end = 2, 2 + (struct.unpack("!H", data[:2])[0] if len(data) >= 2 else 0)
    while pos + 4 <= min(end, len(data)):
        group, key_len = struct.unpack("!HH", data[pos:pos + 4])
        shares.append(group)
        pos += 4 + key_len
    out["key_shares"] = shares
    return out


def parse_server_hello(body: bytes) -> Dict[str, Any]:
    version = struct.unpack("!H", body[:2])[0]
    random = body[2:34]
    pos = 34
    pos += 1 + body[pos]
    suite = struct.unpack("!H", body[pos:pos + 2])[0]
    ext = _extensions(body, pos + 3)
    if len(ext.get(43, b"")) >= 2:
        version = struct.unpack("!H", ext[43][:2])[0]
    group = struct.unpack("!H", ext[51][:2])[0] if len(ext.get(51, b"")) >= 2 else None
    return {"version": version, "suite": suite, "group": group, "retry": random == _HRR_RANDOM}


def certificate_info(der: bytes) -> Dict[str, Any]:
    """Key algorithm (with size), subject and issuer of a DER certificate."""
    info: Dict[str, Any] = {"key": certificate_key(der)}
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives.asymmetric import rsa, dsa, ec
        cert = x509.load_der_x509_certificate(der)
        key = cert.public_key()
        if isinstance(key, rsa.RSAPublicKey):
            info["key"] = f"RSA-{key.key_size}"
        elif isinstance(key, dsa.DSAPublicKey):
            info["key"] = f"DSA-{key.key_size}"
        elif isinstance(key, ec.EllipticCurvePublicKey):
            curve = {"secp256r1": "P-256", "secp384r1": "P-384", "secp521r1": "P-521"}.get(key.curve.name)
            info["key"] = f"ECDSA/ECDH {curve}" if curve else f"ECDSA/ECDH {key.curve.name}"
        info["subject"] = cert.subject.rfc4514_string()
        info["issuer"] = cert.issuer.rfc4514_string()
    except Exception:  # noqa: BLE001 - optional detail; the OID-based key name stays
        pass
    return info


def dissect_tls(client: bytes, server: bytes) -> Optional[Dict[str, Any]]:
    """What a TLS handshake shows in the clear, or None if it is not one."""
    hello: Optional[Dict[str, Any]] = None
    for kind, body in _handshake_messages(client):
        if kind == 1:
            try:
                hello = parse_client_hello(body)       # the last one counts (after a retry)
            except (IndexError, struct.error):
                pass
    result: Dict[str, Any] = {"protocol": "tls"}
    if hello:
        result["client"] = hello
    retry_group = None
    for kind, body in _handshake_messages(server):
        try:
            if kind == 2:
                sh = parse_server_hello(body)
                if sh["retry"]:
                    retry_group = sh["group"]
                    continue
                result["server"] = sh
            elif kind == 11 and "certificate" not in result and len(body) >= 6:
                # TLS 1.2 Certificate: the first entry is the server's own.
                length = int.from_bytes(body[3:6], "big")
                der = body[6:6 + length]
                if len(der) == length:
                    result["certificate"] = certificate_info(der)
            elif kind == 12 and body:
                if body[0] == 3 and len(body) >= 3:   # ECDHE named curve
                    result["ske_group"] = struct.unpack("!H", body[1:3])[0]
                elif len(body) >= 2:                   # DHE: prime length
                    result["dh_bits"] = struct.unpack("!H", body[:2])[0] * 8
        except (IndexError, struct.error):
            continue
    if retry_group is not None:
        result["retry_group"] = retry_group
    if "client" not in result and "server" not in result:
        return None
    return result


# ------------------------------------------------------------------- SSH

SSH_KEX_PQ = {
    "mlkem768x25519-sha256": "X25519MLKEM768 hybrid",
    "mlkem768nistp256-sha256": "SecP256r1MLKEM768 hybrid",
    "mlkem1024nistp384-sha384": "SecP384r1MLKEM1024 hybrid",
    "sntrup761x25519-sha512": "sntrup761x25519 hybrid",
    "sntrup761x25519-sha512@openssh.com": "sntrup761x25519 hybrid",
}
_SSH_DH = {"diffie-hellman-group1-sha1": "DH-1024", "diffie-hellman-group14-sha1": "DH-2048",
           "diffie-hellman-group14-sha256": "DH-2048", "diffie-hellman-group15-sha512": "DH-3072",
           "diffie-hellman-group16-sha512": "DH-4096", "diffie-hellman-group17-sha512": "DH-6144",
           "diffie-hellman-group18-sha512": "DH-8192"}
_SSH_IGNORE = ("ext-info-", "kex-strict-")


def ssh_kex_label(name: str) -> str:
    if name in SSH_KEX_PQ:
        return SSH_KEX_PQ[name]
    if name.startswith("curve25519"):
        return "X25519"
    if name.startswith("curve448"):
        return "X448"
    if name.startswith("ecdh-sha2-nistp"):
        return {"256": "ECDSA/ECDH P-256", "384": "ECDSA/ECDH P-384",
                "521": "ECDSA/ECDH P-521"}.get(name[15:18], "ECDH")
    if name in _SSH_DH:
        return _SSH_DH[name]
    if name.startswith("diffie-hellman"):
        return "DH"
    if name.startswith("gss-"):
        # Kerberos-authenticated key exchange over a classical group.
        if "curve25519" in name:
            return "X25519"
        if "nistp256" in name:
            return "ECDSA/ECDH P-256"
        for group, size in (("group1-", "1024"), ("group14-", "2048"), ("group16-", "4096"), ("group18-", "8192")):
            if group in name:
                return f"DH-{size}"
        return "DH"
    return name


def ssh_host_key_label(name: str) -> str:
    base = name.replace("-cert-v01@openssh.com", "")
    if "ed25519" in base:
        return "Ed25519"
    if "ed448" in base:
        return "Ed448"
    if "nistp256" in base:
        return "ECDSA/ECDH P-256"
    if "nistp384" in base:
        return "ECDSA/ECDH P-384"
    if "nistp521" in base:
        return "ECDSA/ECDH P-521"
    if base in ("ssh-rsa", "rsa-sha2-256", "rsa-sha2-512"):
        return "RSA"
    if base == "ssh-dss":
        return "DSA"
    return name


def parse_ssh(stream: bytes) -> Optional[Dict[str, Any]]:
    """The version banner and KEXINIT lists at the start of an SSH stream."""
    pos, banner = 0, None
    while pos < len(stream) and pos < 8192:
        end = stream.find(b"\n", pos)
        if end < 0:
            return None
        line = stream[pos:end].rstrip(b"\r")
        pos = end + 1
        if line.startswith(b"SSH-"):
            banner = line.decode("ascii", "replace")
            break
    if banner is None:
        return None
    out: Dict[str, Any] = {"banner": banner}
    if pos + 6 <= len(stream):
        length, padding = struct.unpack("!IB", stream[pos:pos + 5])
        payload = stream[pos + 5:pos + 4 + length - padding]
        if length < 35000 and payload[:1] == b"\x14" and len(payload) >= 17:
            lists, p = [], 17
            for _ in range(10):
                if p + 4 > len(payload):
                    break
                size = struct.unpack("!I", payload[p:p + 4])[0]
                lists.append([n for n in payload[p + 4:p + 4 + size].decode("ascii", "replace").split(",") if n])
                p += 4 + size
            if len(lists) >= 2:
                out["kex"] = [n for n in lists[0] if not n.startswith(_SSH_IGNORE)]
                out["host_keys"] = lists[1]
            if len(lists) >= 4:
                out["ciphers"] = lists[2]
    return out


def ssh_agree(client: List[str], server: List[str]) -> Optional[str]:
    """RFC 4253 7.1: the first client algorithm the server also supports."""
    server_set = set(server)
    return next((name for name in client if name in server_set), None)


# ------------------------------------------------------------- analysis

QUIC_LIMIT = 64 * 1024         # CRYPTO bytes kept per QUIC direction


def _truncated(packet: bytes) -> bool:
    """The capture kept less of the packet than the IP header says it has."""
    if packet[:1] and packet[0] >> 4 == 4 and len(packet) >= 4:
        total = struct.unpack("!H", packet[2:4])[0]
        return total > len(packet) and total >= 40
    if packet[:1] and packet[0] >> 4 == 6 and len(packet) >= 6:
        return 40 + struct.unpack("!H", packet[4:6])[0] > len(packet)
    return False


def _quic_long_header(payload: bytes) -> bool:
    return len(payload) >= 7 and payload[0] & 0xC0 == 0xC0 and \
        struct.unpack("!I", payload[1:5])[0] in _QUIC_SALT


def analyze(path: Path, progress: Optional[Callable[[int], None]] = None,
            should_stop: Optional[Callable[[], bool]] = None) -> Dict[str, Any]:
    """Every TLS, QUIC and SSH handshake in a capture file, as connections,
    and counts of what the capture held (to explain an empty result)."""
    flows: Dict[Tuple[str, int, str, int], Dict[str, Any]] = {}
    quic: Dict[Tuple[str, int, str, int], Dict[str, Any]] = {}
    packets = tcp_packets = 0
    counts = {"ip": 0, "tcp": 0, "udp": 0, "quic_long_header": 0, "truncated": 0}
    links: Dict[int, int] = {}
    first_ts = last_ts = 0.0
    for ts, link, frame in read_packets(Path(path)):
        packets += 1
        links[link] = links.get(link, 0) + 1
        if progress and packets % 20000 == 0:
            progress(packets)
            if should_stop and should_stop():
                break
        ip = _ip_payload(link, frame)
        parts = _l4(ip) if ip else None
        if parts is None:
            continue
        counts["ip"] += 1
        if _truncated(ip):
            counts["truncated"] += 1
        if ts:
            first_ts = ts if not first_ts else min(first_ts, ts)
            last_ts = max(last_ts, ts)
        if parts[0] == 17:                              # UDP: QUIC Initial packets
            counts["udp"] += 1
            _, src, dst, udp = parts
            if len(udp) < 8:
                continue
            sport, dport = struct.unpack("!HH", udp[:4])
            payload = udp[8:]
            if not _quic_long_header(payload):
                continue
            counts["quic_long_header"] += 1
            key, rkey = (src, sport, dst, dport), (dst, dport, src, sport)
            qf = quic.get(key) or quic.get(rkey)
            try:
                if qf is None:
                    if len(quic) >= MAX_FLOWS:
                        continue
                    # A new connection starts with the client's Initial: it
                    # opens only with the keys of its own destination id.
                    odcid, chunks = quic_initial_crypto(payload, None, from_server=False)
                    if not chunks:
                        continue
                    qf = quic[key] = {"key": key, "odcid": odcid, "client": {}, "server": {}, "first": ts,
                                      "size": {"client": 0, "server": 0}}
                    side = "client"
                else:
                    side = "client" if (src, sport) == qf["key"][:2] else "server"
                    _, chunks = quic_initial_crypto(payload, qf["odcid"], from_server=side == "server")
            except (IndexError, struct.error, ValueError):
                continue
            for offset, data in chunks:
                if offset < QUIC_LIMIT and qf["size"][side] < QUIC_LIMIT:
                    if len(data) > len(qf[side].get(offset, b"")):
                        qf[side][offset] = data
                        qf["size"][side] += len(data)
            continue
        seg = _tcp_segment(ip)
        if seg is None:
            continue
        counts["tcp"] += 1
        tcp_packets += 1
        src, dst, sport, dport, seq, flags, payload = seg
        key = (src, sport, dst, dport)
        rkey = (dst, dport, src, sport)
        flow = flows.get(key) or flows.get(rkey)
        if flow is None:
            if len(flows) >= MAX_FLOWS or not (flags & 0x02 or payload):
                continue
            # The side that sends the SYN (without ACK) is the client; with no
            # SYN seen, the lower port is taken to be the server.
            client_is_src = bool(flags & 0x02 and not flags & 0x10) or (not flags & 0x02 and sport > dport)
            if flags & 0x12 == 0x12:
                client_is_src = False                  # SYN-ACK comes from the server
            ckey = key if client_is_src else rkey
            flow = flows[ckey] = {"key": ckey, "client": _Direction(CLIENT_LIMIT),
                                  "server": _Direction(SERVER_LIMIT), "first": ts}
        side = flow["client"] if (src, sport) == flow["key"][:2] else flow["server"]
        side.add(seq, flags, payload, ts)
    connections: List[Dict[str, Any]] = []
    for flow in flows.values():
        client, server = flow["client"].stream(), flow["server"].stream()
        if not client and not server:
            continue
        c_ip, c_port, s_ip, s_port = flow["key"]
        entry: Optional[Dict[str, Any]] = None
        if client.startswith(b"SSH-") or server.startswith(b"SSH-"):
            cs, ss = parse_ssh(client), parse_ssh(server)
            if cs or ss:
                entry = {"protocol": "ssh", "client_ssh": cs, "server_ssh": ss}
        elif client[:1] == b"\x16" or server[:1] == b"\x16":
            entry = dissect_tls(client, server)
        if entry:
            entry.update(client_ip=c_ip, client_port=c_port, server_ip=s_ip, server_port=s_port,
                         seen_unix=flow["first"])
            connections.append(entry)
    for qf in quic.values():
        entry = _dissect_quic(qf)
        if entry:
            c_ip, c_port, s_ip, s_port = qf["key"]
            entry.update(client_ip=c_ip, client_port=c_port, server_ip=s_ip, server_port=s_port,
                         seen_unix=qf["first"])
            connections.append(entry)
    counts["links"] = {str(k): v for k, v in sorted(links.items())}
    counts["quic_connections"] = sum(1 for c in connections if c.get("transport") == "quic")
    return {"packets": packets, "tcp_packets": tcp_packets, "first_unix": first_ts, "last_unix": last_ts,
            "connections": connections, "diagnostics": counts}


def _dissect_quic(qf: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """The ClientHello and ServerHello carried in a QUIC connection's Initial packets."""
    result: Dict[str, Any] = {"protocol": "tls", "transport": "quic"}
    for kind, body in _quic_messages(_crypto_stream(qf["client"])):
        if kind == 1:
            try:
                result["client"] = parse_client_hello(body)
            except (IndexError, struct.error):
                pass
    for kind, body in _quic_messages(_crypto_stream(qf["server"])):
        if kind == 2:
            try:
                sh = parse_server_hello(body)
            except (IndexError, struct.error):
                continue
            if sh["retry"]:
                result["retry_group"] = sh["group"]
                continue
            result["server"] = sh
    return result if ("client" in result or "server" in result) else None


def describe_capture(diagnostics: Dict[str, Any], connections: int) -> str:
    """One plain sentence on what a capture held, for an empty or thin result."""
    d = diagnostics or {}
    parts = [f"{d.get('ip', 0):,} IP packets: {d.get('tcp', 0):,} TCP, {d.get('udp', 0):,} UDP "
             f"({d.get('quic_long_header', 0):,} QUIC handshake packets)"]
    if d.get("truncated"):
        parts.append(f"{d['truncated']:,} packets were cut short by the capture, so their handshakes "
                     "could not be read")
    links = d.get("links") or {}
    unknown = [k for k in links if int(k) not in (0, 1, 12, 14, 101, 105, 108, 113, 127, 228, 229, 276)]
    if unknown:
        parts.append("link types not read: " + ", ".join(unknown))
    if not connections:
        parts.append("no new TLS, QUIC or SSH connection started during the capture; open a site in a new "
                     "tab or another app while listening (connections that were already open are not seen)")
    return "; ".join(parts) + "."


def _server_asset(s: Dict[str, Any]) -> str:
    where = f"{_ip_text(s['server_ip'])}:{s['port']}"
    if s["protocol"] == "tls":
        return f"tls://{s['name']} ({where})" if s["name"] else f"tls://{where}"
    return f"ssh://{where}"


def _ip_text(value: str) -> str:
    return f"[{value}]" if ":" in value else value


def summarize(analysis: Dict[str, Any]) -> Dict[str, Any]:
    """Connections grouped by server (and server name), with what was agreed."""
    servers: Dict[Tuple[str, str, int, str], Dict[str, Any]] = {}
    clients: Dict[str, Dict[str, Any]] = {}
    for c in analysis["connections"]:
        if c["protocol"] == "tls":
            hello = c.get("client") or {}
            sh = c.get("server") or {}
            name = hello.get("sni") or ""
            key = ("tls", c["server_ip"], c["server_port"], name)
            s = servers.setdefault(key, {"protocol": "tls", "server_ip": c["server_ip"], "port": c["server_port"],
                                         "name": name, "connections": 0, "clients": set(), "agreed": {},
                                         "versions": set(), "certificate": None, "offered_pq": 0,
                                         "first_unix": c["seen_unix"], "last_unix": c["seen_unix"]})
            s["connections"] += 1
            s["clients"].add(c["client_ip"])
            s["first_unix"] = min(s["first_unix"], c["seen_unix"]) if c["seen_unix"] else s["first_unix"]
            s["last_unix"] = max(s["last_unix"], c["seen_unix"])
            offered_pq = any(g in PQ_GROUPS for g in hello.get("groups", []))
            s["offered_pq"] += 1 if offered_pq else 0
            kex = _tls_kex(c)
            if kex:
                s["agreed"][kex] = s["agreed"].get(kex, 0) + 1
            if sh.get("version"):
                label = _TLS_VERSIONS.get(sh["version"], hex(sh["version"]))
                s["versions"].add(label + " (QUIC)" if c.get("transport") == "quic" else label)
            if c.get("certificate") and not s["certificate"]:
                s["certificate"] = c["certificate"]
            if hello:
                cl = clients.setdefault(c["client_ip"], {"client_ip": c["client_ip"], "connections": 0,
                                                         "classical_only": 0, "names": set(), "groups": set()})
                cl["connections"] += 1
                if not offered_pq:
                    cl["classical_only"] += 1
                    if name:
                        cl["names"].add(name)
                    cl["groups"].update(GROUPS.get(g, f"0x{g:04x}") for g in hello.get("groups", [])
                                        if not (g & 0x0F0F) == 0x0A0A)   # GREASE values left out
        else:
            cs, ss = c.get("client_ssh") or {}, c.get("server_ssh") or {}
            key = ("ssh", c["server_ip"], c["server_port"], "")
            s = servers.setdefault(key, {"protocol": "ssh", "server_ip": c["server_ip"], "port": c["server_port"],
                                         "name": "", "connections": 0, "clients": set(), "agreed": {},
                                         "host_key": {}, "banner": ss.get("banner"), "server_kex": ss.get("kex"),
                                         "first_unix": c["seen_unix"], "last_unix": c["seen_unix"]})
            s["connections"] += 1
            s["clients"].add(c["client_ip"])
            s["last_unix"] = max(s["last_unix"], c["seen_unix"])
            if cs.get("kex") and ss.get("kex"):
                kex = ssh_agree(cs["kex"], ss["kex"])
                if kex:
                    s["agreed"][kex] = s["agreed"].get(kex, 0) + 1
                hk = ssh_agree(cs.get("host_keys", []), ss.get("host_keys", []))
                if hk:
                    s["host_key"][hk] = s["host_key"].get(hk, 0) + 1
            elif ss.get("kex") and not s.get("server_kex"):
                s["server_kex"] = ss["kex"]
    out_servers = []
    for s in servers.values():
        s["clients"] = len(s["clients"])
        s["site"] = publicsuffix.site(s["name"] or s["server_ip"])
        if "versions" in s:
            s["versions"] = sorted(s["versions"])
        out_servers.append(s)
    out_servers.sort(key=lambda s: (-s["connections"], s["name"] or s["server_ip"]))
    out_clients = []
    for cl in clients.values():
        if cl["classical_only"]:
            cl["names"] = sorted(cl["names"])[:10]
            cl["groups"] = sorted(cl["groups"])
            out_clients.append(cl)
    out_clients.sort(key=lambda c: -c["classical_only"])
    return {"packets": analysis["packets"], "tcp_packets": analysis["tcp_packets"],
            "diagnostics": analysis.get("diagnostics", {}),
            "note": describe_capture(analysis.get("diagnostics", {}), len(analysis["connections"])),
            "first_unix": analysis["first_unix"], "last_unix": analysis["last_unix"],
            "connections": len(analysis["connections"]), "servers": out_servers,
            "classical_clients": out_clients}


def _tls_kex(c: Dict[str, Any]) -> Optional[str]:
    sh = c.get("server") or {}
    if not sh:
        return None
    if sh.get("version") == 0x0304 and sh.get("group") is not None:
        return GROUPS.get(sh["group"], f"0x{sh['group']:04x}")
    if c.get("ske_group") is not None:
        return GROUPS.get(c["ske_group"], f"0x{c['ske_group']:04x}")
    if c.get("dh_bits"):
        return f"ffdhe/DH-{c['dh_bits']}"
    if sh.get("suite") in _RSA_KEX_SUITES:
        return "RSA key transport"
    return None


def tls_group_label(group: str) -> str:
    """CBOM algorithm name for a TLS key-exchange group name."""
    if group in ("X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"):
        return f"{group} hybrid"
    if group.startswith("MLKEM"):
        return "ML-KEM-" + group[5:]
    if group in ("X25519", "X448"):
        return group
    if group.startswith("secp"):
        return {"secp256r1": "ECDSA/ECDH P-256", "secp384r1": "ECDSA/ECDH P-384",
                "secp521r1": "ECDSA/ECDH P-521"}.get(group, "ECDH")
    if group.startswith(("ffdhe", "ffdhe/DH-")):
        return "DH-" + group.split("-")[-1] if "-" in group else "DH"
    if group == "RSA key transport":
        return "RSA"
    if group.startswith("X25519Kyber"):
        return "X25519MLKEM768 hybrid"
    return group


def _is_pq_tls_group(group: str) -> bool:
    return any(GROUPS.get(g) == group for g in PQ_GROUPS)


EXTERNAL_NOTE = ("external server, not in your organization's domains or networks: listed for the "
                 "inventory, not counted as risk or readiness")


def is_own(server: Dict[str, Any], domains: List[str], networks: List[Any]) -> bool:
    """A server of the organization: on a private, loopback or link-local
    address, on one of its networks, or named under one of its domains."""
    try:
        ip = ipaddress.ip_address(server.get("server_ip", ""))
        if ip.is_private or ip.is_loopback or ip.is_link_local or any(ip in n for n in networks):
            return True
    except ValueError:
        pass
    name = (server.get("name") or "").lower()
    return bool(name) and any(name == d or name.endswith("." + d) for d in domains)


def parse_own(text: str) -> Tuple[List[str], List[Any]]:
    """'disa.mil, *.army.mil 10.0.0.0/8' -> (domains, networks). Raises ValueError."""
    domains: List[str] = []
    networks: List[Any] = []
    for part in str(text or "").replace(";", ",").replace(",", " ").split():
        part = part.strip().lower()
        if part.startswith("*."):
            part = part[2:]
        try:
            networks.append(ipaddress.ip_network(part, strict=False))
            continue
        except ValueError:
            pass
        if not all(label and len(label) < 64 and all(c.isalnum() or c == "-" for c in label)
                   for label in part.rstrip(".").split(".")):
            raise ValueError(f"'{part}' is not a domain or network (for example disa.mil or 10.0.0.0/8)")
        domains.append(part.rstrip("."))
    return domains, networks


def to_findings(summary: Dict[str, Any], source: str = "traffic capture",
                own: Optional[Callable[[Dict[str, Any]], bool]] = None) -> List[Dict[str, Any]]:
    """qSearch-format findings for what the capture showed. With `own`, servers
    outside the organization are listed as context (CISA's inventory covers
    systems operated by or on behalf of the agency); the organization's
    servers and its own clients are counted."""
    out: List[Dict[str, Any]] = []
    when = int(summary.get("last_unix") or time.time())
    base = {"provenance": "directly observed", "confidence": "high", "collector": COLLECTOR,
            "last_observed_unix": when}
    for s in summary.get("servers", []):
        where = f"{_ip_text(s['server_ip'])}:{s['port']}"
        n = s["connections"]
        seen = f"{n} connection{'s' if n != 1 else ''} from " \
               f"{s['clients']} client{'s' if s['clients'] != 1 else ''}, seen in a {source}"
        if s["protocol"] == "tls":
            asset = f"tls://{s['name']} ({where})" if s["name"] else f"tls://{where}"
            evidence = f"{where} TLS handshake in captured traffic"
            for group, count in sorted(s["agreed"].items(), key=lambda kv: -kv[1]):
                pq = _is_pq_tls_group(group)
                tag = "post-quantum" if pq else "classical"
                detail = f"{', '.join(s['versions']) or 'TLS'}: the server chose {group} ({tag}) in {count} of {seen}"
                if pq:
                    out.append(dict(base, asset=asset, algorithm=tls_group_label(group),
                                    cryptographic_service="key establishment (TLS, network traffic)",
                                    classification="pqc-ready", risk="info", priority="none", target="",
                                    source_of_evidence=evidence, detail=detail))
                else:
                    if s.get("offered_pq"):
                        offered = (f". The client offered a post-quantum group in {s['offered_pq']} of "
                                   f"{n}, so this server is the one to upgrade")
                    else:
                        offered = (". No client offered a post-quantum group, so upgrade the clients "
                                   "first (the server may already support one)")
                    out.append(dict(base, asset=asset, algorithm=tls_group_label(group),
                                    cryptographic_service="key establishment (TLS, network traffic)",
                                    classification="quantum-vulnerable", risk="high", priority="P1",
                                    target="X25519MLKEM768 (hybrid ML-KEM-768 key exchange)",
                                    source_of_evidence=evidence, detail=detail + offered))
            cert = s.get("certificate")
            if cert and cert.get("key"):
                pq = str(cert["key"]).startswith("ML-DSA")
                subject = f" {cert['subject']}" if cert.get("subject") else ""
                out.append(dict(base, asset=asset, algorithm=cert["key"],
                                cryptographic_service="authentication (X.509 certificate, network traffic)",
                                classification="pqc-ready" if pq else "quantum-vulnerable",
                                risk="info" if pq else "medium", priority="none" if pq else "P2",
                                target="" if pq else "ML-DSA-65", source_of_evidence=evidence,
                                detail=f"server certificate{subject} (TLS 1.2, sent unencrypted)"))
        else:
            asset = f"ssh://{where}"
            banner = f" ({s['banner']})" if s.get("banner") else ""
            evidence = f"{where} SSH key exchange in captured traffic"
            agreed = s["agreed"]
            if not agreed and s.get("server_kex"):
                # Only the server side was captured: report what it offers.
                pq = [n for n in s["server_kex"] if n in SSH_KEX_PQ]
                first = pq[0] if pq else s["server_kex"][0]
                agreed = {first: 0}
            for kex, count in agreed.items():
                pq = kex in SSH_KEX_PQ
                how = f"agreed {kex} in {count} of {seen}" if count else f"offers {kex}, seen in a {source}"
                out.append(dict(base, asset=asset, algorithm=ssh_kex_label(kex),
                                cryptographic_service="key establishment (SSH, network traffic)",
                                classification="pqc-ready" if pq else "quantum-vulnerable",
                                risk="info" if pq else "high", priority="none" if pq else "P1",
                                target="" if pq else "mlkem768x25519-sha256 (OpenSSH 9.9 or later)",
                                source_of_evidence=evidence, detail=f"SSH server{banner} {how}"))
            for hk, count in s.get("host_key", {}).items():
                out.append(dict(base, asset=asset, algorithm=ssh_host_key_label(hk),
                                cryptographic_service="authentication (SSH host key, network traffic)",
                                classification="quantum-vulnerable", risk="medium", priority="P2",
                                target="post-quantum SSH host keys (ML-DSA; IETF draft, not yet in OpenSSH)",
                                source_of_evidence=evidence,
                                detail=f"SSH server{banner} authenticated with {hk} in {count} of {seen}"))
    if own is not None:
        external = {_server_asset(s) for s in summary.get("servers", []) if not own(s)}
        for f in out:
            if f["asset"] in external:
                f.update(classification="context", risk="info", priority="none", target="",
                         detail=f"{EXTERNAL_NOTE}. {f['detail']}")
    for cl in summary.get("classical_clients", []):
        names = f"; for example {', '.join(cl['names'][:3])}" if cl["names"] else ""
        out.append(dict(base, asset=f"tls-client://{cl['client_ip']}", algorithm="X25519" if "X25519" in cl["groups"]
                        else "ECDH", cryptographic_service="key establishment (TLS client, network traffic)",
                        classification="quantum-vulnerable", risk="high", priority="P1",
                        target="a TLS client that offers X25519MLKEM768",
                        source_of_evidence=f"{cl['client_ip']} ClientHello in captured traffic",
                        detail=f"the client at {cl['client_ip']} offered only classical groups "
                               f"({', '.join(cl['groups']) or 'none listed'}) "
                               f"in {cl['classical_only']} of {cl['connections']} TLS connections{names}"))
    return out


# ------------------------------------------------------------- capturing

class CaptureCancelled(RuntimeError):
    pass


def _windows_admin() -> bool:
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
    except Exception:  # noqa: BLE001
        return False


def _ps_quote(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


PKTMON_SCRIPT = r"""
$ErrorActionPreference = 'Continue'
$etl = {etl}; $out = {out}; $log = {log}; $stop = {stop}; $seconds = {seconds}
function Note($text) {{ Add-Content -LiteralPath $log -Value $text -Encoding UTF8 }}
Note "started $(Get-Date -Format o)"
$started = $false
try {{
  Note ((& pktmon start --capture --comp nics --pkt-size 0 --file-name $etl 2>&1) | Out-String)
  if ($LASTEXITCODE -ne 0) {{ Note "pktmon start failed with exit code $LASTEXITCODE"; exit 3 }}
  $started = $true
  $end = (Get-Date).AddSeconds($seconds)
  while ((Get-Date) -lt $end -and -not (Test-Path -LiteralPath $stop)) {{ Start-Sleep -Milliseconds 500 }}
}} finally {{
  if ($started) {{ Note ((& pktmon stop 2>&1) | Out-String) }}
}}
Note ((& pktmon etl2pcap $etl --out $out 2>&1) | Out-String)
if ($LASTEXITCODE -ne 0) {{ Note "pktmon etl2pcap failed with exit code $LASTEXITCODE"; exit 4 }}
Remove-Item -LiteralPath $etl -ErrorAction SilentlyContinue
exit 0
"""


def _capture_windows(seconds: int, workdir: Path, stop_file: Path) -> Path:
    if not shutil_which("pktmon"):
        raise RuntimeError("Windows packet monitor (pktmon) is not available: it needs Windows 10 "
                           "version 2004 or later. Capture with Wireshark and open the file instead.")
    etl, out, log = workdir / "capture.etl", workdir / "capture.pcapng", workdir / "capture.log"
    script = workdir / "capture.ps1"
    script.write_text(PKTMON_SCRIPT.format(etl=_ps_quote(str(etl)), out=_ps_quote(str(out)),
                                           log=_ps_quote(str(log)), stop=_ps_quote(str(stop_file)),
                                           seconds=int(seconds)), encoding="utf-8-sig")
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    if _windows_admin():
        command = ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script)]
    else:
        # One administrator approval (UAC) for the whole capture.
        inner = ("$p = Start-Process -FilePath powershell.exe -Verb RunAs -WindowStyle Hidden -Wait -PassThru "
                 f"-ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-File',{_ps_quote(chr(34) + str(script) + chr(34))}; "
                 "exit $p.ExitCode")
        command = ["powershell.exe", "-NoProfile", "-Command", inner]
    completed = subprocess.run(command, capture_output=True, text=True, timeout=seconds + 300,
                               check=False, creationflags=flags)
    detail = log.read_text(encoding="utf-8-sig", errors="replace").strip() if log.is_file() else ""
    detail = "\n".join(line for line in detail.splitlines() if line.strip())
    if completed.returncode != 0 or not out.is_file():
        error = (completed.stderr or "").strip()
        if "canceled by the user" in error or "cancelled by the user" in error:
            raise CaptureCancelled("Administrator approval was declined, so nothing was captured.")
        last = (detail.splitlines() or [error or f"exit code {completed.returncode}"])[-1]
        raise RuntimeError(f"Packet capture failed: {last}")
    return out


def _capture_linux(seconds: int, workdir: Path, stop_file: Path) -> Path:
    """Raw-socket capture of all interfaces into a pcap file (needs root)."""
    try:
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))  # type: ignore[attr-defined]
    except PermissionError:
        raise RuntimeError("Listening to network traffic needs administrator rights on Linux: run Veloce "
                           "with sudo, or capture with tcpdump or Wireshark and open the file.") from None
    out = workdir / "capture.pcap"
    end = time.monotonic() + seconds
    sock.settimeout(0.5)
    written = 0
    with open(out, "wb") as handle:
        handle.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        try:
            while time.monotonic() < end and not stop_file.exists():
                try:
                    frame, address = sock.recvfrom(65535)
                except socket.timeout:
                    continue
                if address[2] == 4:                    # PACKET_OUTGOING copies on loopback are duplicates
                    if address[0] == "lo":
                        continue
                now = time.time()
                handle.write(struct.pack("<IIII", int(now), int((now % 1) * 1e6), len(frame), len(frame)))
                handle.write(frame)
                written += len(frame)
                if written > 1_000_000_000:
                    break
        finally:
            sock.close()
    return out


def shutil_which(name: str) -> Optional[str]:
    import shutil
    return shutil.which(name)


def capture(seconds: int, workdir: Path, stop_file: Path) -> Path:
    """Record live traffic for `seconds` (or until stop_file exists); the
    capture file's path. Raises RuntimeError with a plain reason."""
    seconds = max(5, min(int(seconds), MAX_CAPTURE_SECONDS))
    workdir.mkdir(parents=True, exist_ok=True)
    system = platform.system()
    if system == "Windows":
        return _capture_windows(seconds, workdir, stop_file)
    if system == "Linux":
        return _capture_linux(seconds, workdir, stop_file)
    raise RuntimeError("Live capture is available on Windows and Linux. On this computer, capture with "
                       "tcpdump or Wireshark and open the file.")
