"""Pure-Python Twofish block cipher (Schneier et al., 1998) + EAX mode.

No external dependencies. Key-dependent S-boxes are precomputed and merged
with the MDS matrix, so a block costs a handful of table lookups.
"""
from __future__ import annotations

M32 = 0xFFFFFFFF

_Q0T = ([8, 1, 7, 13, 6, 15, 3, 2, 0, 11, 5, 9, 14, 12, 10, 4],
        [14, 12, 11, 8, 1, 2, 3, 5, 15, 4, 10, 6, 7, 0, 9, 13],
        [11, 10, 5, 14, 6, 13, 9, 0, 12, 8, 15, 3, 2, 4, 7, 1],
        [13, 7, 15, 4, 1, 2, 6, 14, 9, 11, 3, 0, 8, 5, 12, 10])
_Q1T = ([2, 8, 11, 13, 15, 7, 6, 14, 3, 1, 9, 4, 0, 10, 12, 5],
        [1, 14, 2, 11, 4, 12, 3, 7, 6, 13, 10, 5, 15, 9, 0, 8],
        [4, 12, 7, 5, 1, 6, 9, 10, 0, 14, 13, 8, 2, 11, 3, 15],
        [11, 9, 5, 1, 12, 3, 13, 14, 6, 4, 7, 15, 2, 0, 8, 10])


def _ror4(x, n):
    return ((x >> n) | (x << (4 - n))) & 15


def _make_q(t):
    q = []
    for x in range(256):
        a0, b0 = x >> 4, x & 15
        a1, b1 = a0 ^ b0, a0 ^ _ror4(b0, 1) ^ ((8 * a0) & 15)
        a2, b2 = t[0][a1], t[1][b1]
        a3, b3 = a2 ^ b2, a2 ^ _ror4(b2, 1) ^ ((8 * a2) & 15)
        a4, b4 = t[2][a3], t[3][b3]
        q.append((b4 << 4) | a4)
    return q


Q0, Q1 = _make_q(_Q0T), _make_q(_Q1T)

MDS = ((0x01, 0xEF, 0x5B, 0x5B), (0x5B, 0xEF, 0xEF, 0x01),
       (0xEF, 0x5B, 0x01, 0xEF), (0xEF, 0x01, 0xEF, 0x5B))
RS = ((0x01, 0xA4, 0x55, 0x87, 0x5A, 0x58, 0xDB, 0x9E),
      (0xA4, 0x56, 0x82, 0xF3, 0x1E, 0xC6, 0x68, 0xE5),
      (0x02, 0xA1, 0xFC, 0xC1, 0x47, 0xAE, 0x3D, 0x19),
      (0xA4, 0x55, 0x87, 0x5A, 0x58, 0xDB, 0x9E, 0x03))


def _gfmul(a, b, poly):
    r = 0
    while b:
        if b & 1:
            r ^= a
        a <<= 1
        if a & 0x100:
            a ^= poly
        b >>= 1
    return r


# MDS column tables: _MT[j][x] = contribution of input byte j with value x
_MT = [[sum(_gfmul(MDS[i][j], x, 0x169) << (8 * i) for i in range(4))
        for x in range(256)] for j in range(4)]


def _rol(x, n):
    return ((x << n) | (x >> (32 - n))) & M32


def _ror(x, n):
    return ((x >> n) | (x << (32 - n))) & M32


def _bytes_le(w):
    return [w & 255, (w >> 8) & 255, (w >> 16) & 255, w >> 24]


def _sbox_bytes(y, L):
    """Apply the q/key layers of h() to the 4 bytes y with key words L."""
    y0, y1, y2, y3 = y
    k = len(L)
    if k == 4:
        l = _bytes_le(L[3])
        y0, y1, y2, y3 = Q1[y0] ^ l[0], Q0[y1] ^ l[1], Q0[y2] ^ l[2], Q1[y3] ^ l[3]
    if k >= 3:
        l = _bytes_le(L[2])
        y0, y1, y2, y3 = Q1[y0] ^ l[0], Q1[y1] ^ l[1], Q0[y2] ^ l[2], Q0[y3] ^ l[3]
    l1, l0 = _bytes_le(L[1]), _bytes_le(L[0])
    return (Q1[Q0[Q0[y0] ^ l1[0]] ^ l0[0]],
            Q0[Q0[Q1[y1] ^ l1[1]] ^ l0[1]],
            Q1[Q1[Q0[y2] ^ l1[2]] ^ l0[2]],
            Q0[Q1[Q1[y3] ^ l1[3]] ^ l0[3]])


def _h(x, L):
    z = _sbox_bytes(_bytes_le(x), L)
    return _MT[0][z[0]] ^ _MT[1][z[1]] ^ _MT[2][z[2]] ^ _MT[3][z[3]]


class Twofish:
    block_size = 16

    def __init__(self, key: bytes):
        if len(key) not in (16, 24, 32):
            raise ValueError("Twofish key must be 16, 24 or 32 bytes")
        k = len(key) // 8
        m = [int.from_bytes(key[4 * i:4 * i + 4], "little") for i in range(2 * k)]
        me, mo = m[0::2], m[1::2]
        s = []
        for i in range(k):
            chunk = key[8 * i:8 * i + 8]
            v = 0
            for r in range(4):
                b = 0
                for c in range(8):
                    b ^= _gfmul(RS[r][c], chunk[c], 0x14D)
                v |= b << (8 * r)
            s.append(v)
        s.reverse()  # g uses (S_{k-1}, ..., S_0)
        rho = 0x01010101
        K = []
        for i in range(20):
            a = _h((2 * i * rho) & M32, me)
            b = _rol(_h(((2 * i + 1) * rho) & M32, mo), 8)
            K.append((a + b) & M32)
            K.append(_rol((a + 2 * b) & M32, 9))
        self.K = K
        # full key-dependent S-boxes merged with MDS
        self.S = [[0] * 256 for _ in range(4)]
        for x in range(256):
            z = _sbox_bytes([x, x, x, x], s)
            for j in range(4):
                self.S[j][x] = _MT[j][z[j]]

    def _g(self, x):
        S0, S1, S2, S3 = self.S
        return S0[x & 255] ^ S1[(x >> 8) & 255] ^ S2[(x >> 16) & 255] ^ S3[x >> 24]

    def encrypt_block(self, block: bytes) -> bytes:
        K, g = self.K, self._g
        r0, r1, r2, r3 = (int.from_bytes(block[i:i + 4], "little") ^ K[i // 4]
                          for i in range(0, 16, 4))
        for r in range(16):
            t0 = g(r0)
            t1 = g(_rol(r1, 8))
            f0 = (t0 + t1 + K[2 * r + 8]) & M32
            f1 = (t0 + 2 * t1 + K[2 * r + 9]) & M32
            r2 = _ror(r2 ^ f0, 1)
            r3 = _rol(r3, 1) ^ f1
            r0, r1, r2, r3 = r2, r3, r0, r1
        out = (r2 ^ K[4], r3 ^ K[5], r0 ^ K[6], r1 ^ K[7])
        return b"".join(w.to_bytes(4, "little") for w in out)

    def decrypt_block(self, block: bytes) -> bytes:
        K, g = self.K, self._g
        c = [int.from_bytes(block[i:i + 4], "little") for i in range(0, 16, 4)]
        r2, r3, r0, r1 = c[0] ^ K[4], c[1] ^ K[5], c[2] ^ K[6], c[3] ^ K[7]
        for r in range(15, -1, -1):
            r0, r1, r2, r3 = r2, r3, r0, r1
            t0 = g(r0)
            t1 = g(_rol(r1, 8))
            f0 = (t0 + t1 + K[2 * r + 8]) & M32
            f1 = (t0 + 2 * t1 + K[2 * r + 9]) & M32
            r2 = _rol(r2, 1) ^ f0
            r3 = _ror(r3 ^ f1, 1)
        out = (r0 ^ K[0], r1 ^ K[1], r2 ^ K[2], r3 ^ K[3])
        return b"".join(w.to_bytes(4, "little") for w in out)


# ---------------------------------------------------------------- EAX mode
def _xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def _dbl(b: bytes) -> bytes:
    n = int.from_bytes(b, "big") << 1
    if n >> 128:
        n = (n ^ 0x87) & ((1 << 128) - 1)
    return n.to_bytes(16, "big")


class EAX:
    """EAX authenticated mode (Bellare, Rogaway, Wagner) over a 16-byte block cipher."""

    def __init__(self, cipher):
        self.c = cipher
        l = cipher.encrypt_block(bytes(16))
        self.k1 = _dbl(l)
        self.k2 = _dbl(self.k1)

    def _omac(self, t: int, data: bytes) -> bytes:
        msg = t.to_bytes(16, "big") + data
        enc = self.c.encrypt_block
        nblocks = (len(msg) + 15) // 16
        x = 0
        for i in range(nblocks - 1):
            x = int.from_bytes(enc((x ^ int.from_bytes(msg[16 * i:16 * i + 16], "big")).to_bytes(16, "big")), "big")
        last = msg[16 * (nblocks - 1):]
        if len(last) == 16:
            last = _xor(last, self.k1)
        else:
            last = _xor(last + b"\x80" + bytes(15 - len(last)), self.k2)
        return enc((x ^ int.from_bytes(last, "big")).to_bytes(16, "big"))

    def _ctr(self, nonce_mac: bytes, data: bytes) -> bytes:
        enc = self.c.encrypt_block
        ctr = int.from_bytes(nonce_mac, "big")
        out = bytearray()
        for i in range(0, len(data), 16):
            ks = enc(ctr.to_bytes(16, "big"))
            chunk = data[i:i + 16]
            out += (int.from_bytes(chunk, "big") ^ int.from_bytes(ks[:len(chunk)], "big")).to_bytes(len(chunk), "big")
            ctr = (ctr + 1) & ((1 << 128) - 1)
        return bytes(out)

    def encrypt(self, nonce: bytes, plaintext: bytes, header: bytes = b"") -> tuple[bytes, bytes]:
        n, h = self._omac(0, nonce), self._omac(1, header)
        ct = self._ctr(n, plaintext)
        tag = _xor(_xor(n, h), self._omac(2, ct))
        return ct, tag

    def decrypt(self, nonce: bytes, ciphertext: bytes, tag: bytes | None = None,
                header: bytes = b"") -> bytes:
        n, h = self._omac(0, nonce), self._omac(1, header)
        if tag is not None:
            expect = _xor(_xor(n, h), self._omac(2, ciphertext))[:len(tag)]
            if expect != tag:
                raise ValueError("EAX authentication tag mismatch")
        return self._ctr(n, ciphertext)
