"""Lettura/scrittura dei file Packet Tracer (.pkt / .pka / .pkz-less).

Formato (Packet Tracer >= 5.0, verificato su PT 9.0):

    file = obf1( TwofishEAX( obf2( qCompress(xml) ) ) || tag16 )

* obf1   : byte invertiti, ciascuno XOR (len - i*len) & 0xFF
* EAX    : Twofish-128, chiave 0x89*16, nonce 0x10*16, tag 16 byte in coda
* obf2   : byte[i] XOR (len - i) & 0xFF
* qCompress : 4 byte big-endian con la lunghezza originale + flusso zlib

Il tag EAX autentica il contenuto: se la decifratura riesce, il file e'
integro e la chiave e' corretta (nessun "tentativo a caso").
"""
from __future__ import annotations

import zlib
from dataclasses import dataclass
from pathlib import Path

from .twofish import EAX, Twofish

# (nome, chiave, nonce) - i file .pkt/.pka usano la prima coppia.
KEYS = [
    ("pkt", bytes([0x89]) * 16, bytes([0x10]) * 16),
]


class PktFormatError(Exception):
    pass


@dataclass
class PktFile:
    path: str
    xml: bytes
    version: str
    key_name: str
    encrypted_size: int


def _obf_reverse(data: bytes) -> bytes:
    n = len(data)
    return bytes(data[n - 1 - i] ^ ((n - i * n) & 0xFF) for i in range(n))


def _obf_reverse_inv(data: bytes) -> bytes:
    n = len(data)
    out = bytearray(n)
    for i in range(n):
        out[n - 1 - i] = data[i] ^ ((n - i * n) & 0xFF)
    return bytes(out)


def _obf_xor(data: bytes) -> bytes:
    n = len(data)
    return bytes(data[i] ^ ((n - i) & 0xFF) for i in range(n))


def decrypt_bytes(data: bytes) -> tuple[bytes, str]:
    if data.lstrip()[:1] == b"<":
        return data, "plain-xml"
    if len(data) < 32:
        raise PktFormatError("File troppo corto per essere un .pkt")
    stage1 = _obf_reverse(data)
    last_err = None
    for name, key, nonce in KEYS:
        try:
            pt = EAX(Twofish(key)).decrypt(nonce, stage1[:-16], stage1[-16:])
        except ValueError as e:
            last_err = e
            continue
        stage3 = _obf_xor(pt)
        size = int.from_bytes(stage3[:4], "big")
        try:
            xml = zlib.decompress(stage3[4:])
        except zlib.error as e:
            raise PktFormatError(f"Decompressione fallita: {e}") from e
        if len(xml) != size:
            raise PktFormatError(f"Lunghezza XML {len(xml)} diversa da quella dichiarata {size}")
        return xml, name
    raise PktFormatError(
        "Impossibile decifrare il file: tag EAX non valido. Il file potrebbe essere "
        "corrotto, salvato con una versione di Packet Tracer precedente alla 5.0, "
        f"oppure non essere un file Packet Tracer ({last_err})")


def encrypt_xml(xml: bytes, key_name: str = "pkt") -> bytes:
    name, key, nonce = next(k for k in KEYS if k[0] == key_name)
    comp = len(xml).to_bytes(4, "big") + zlib.compress(xml, 9)
    ct, tag = EAX(Twofish(key)).encrypt(nonce, _obf_xor(comp))
    return _obf_reverse_inv(ct + tag)


def read_pkt(path: str | Path) -> PktFile:
    p = Path(path)
    data = p.read_bytes()
    xml, key_name = decrypt_bytes(data)
    version = ""
    i = xml.find(b"<VERSION>")
    if i >= 0:
        j = xml.find(b"</VERSION>", i)
        version = xml[i + 9:j].decode("ascii", "replace")
    return PktFile(str(p), xml, version, key_name, len(data))


def write_pkt(path: str | Path, xml: bytes) -> None:
    Path(path).write_bytes(encrypt_xml(xml))
