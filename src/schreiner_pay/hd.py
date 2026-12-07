"""Pure-Python watch-only cryptography and Anti-Private-Key Firewall.

Implements:
- Ethereum Keccak-256 (original Keccak padding 0x01, distinct from NIST SHA3-256)
- secp256k1 elliptic curve arithmetic and point decompression
- Base58 and Base58Check encoding/decoding
- BIP-32 unhardened public-key derivation (CKDpub) from extended public keys (xpub/tpub)
- EIP-55 checksummed EVM addresses and Tron Base58Check (0x41) addresses
- Solana Pay 32-byte non-signing Ed25519 reference public key generation
- Strict Anti-Private-Key Firewall refusing xprv/zprv/WIF/raw hex keys/JSON keypairs/mnemonics
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import struct
from dataclasses import dataclass
from typing import Final

# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class PrivateKeyForbiddenError(ValueError):
    """Raised whenever secret key material is supplied to this watch-only server."""


class InvalidWatchOnlyKeyError(ValueError):
    """Raised when a watch-only public key or address fails cryptographic validation."""


# ---------------------------------------------------------------------------
# Pure-Python Keccak-256 (Ethereum / Tron standard: 0x01 domain separator)
# ---------------------------------------------------------------------------

_MASK64: Final[int] = (1 << 64) - 1
_KECCAK_RC: Final[tuple[int, ...]] = (
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808A,
    0x8000000080008000,
    0x000000000000808B,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008A,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000A,
    0x000000008000808B,
    0x800000000000008B,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800A,
    0x800000008000000A,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
)


def _rotl64(val: int, shift: int) -> int:
    return ((val << shift) | (val >> (64 - shift))) & _MASK64


def _keccak_f1600(state: list[list[int]]) -> None:
    for rc in _KECCAK_RC:
        # Theta
        c = [
            state[x][0] ^ state[x][1] ^ state[x][2] ^ state[x][3] ^ state[x][4]
            for x in range(5)
        ]
        d = [c[(x - 1) % 5] ^ _rotl64(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            dx = d[x]
            col = state[x]
            for y in range(5):
                col[y] ^= dx

        # Rho and Pi
        b = [[0] * 5 for _ in range(5)]
        b[0][0] = state[0][0]
        x, y = 1, 0
        for t in range(24):
            shift = ((t + 1) * (t + 2) // 2) % 64
            nx, ny = y, (2 * x + 3 * y) % 5
            b[nx][ny] = _rotl64(state[x][y], shift)
            x, y = nx, ny

        # Chi
        for x in range(5):
            col_cur = b[x]
            col_next = b[(x + 1) % 5]
            col_next2 = b[(x + 2) % 5]
            dst = state[x]
            for y in range(5):
                dst[y] = col_cur[y] ^ ((~col_next[y] & _MASK64) & col_next2[y])

        # Iota
        state[0][0] ^= rc


def keccak256(data: bytes) -> bytes:
    """Compute Ethereum/Tron Keccak-256 (32-byte digest)."""
    rate = 136  # 1088 bits
    state = [[0] * 5 for _ in range(5)]

    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % rate != 0:
        padded.append(0x00)
    padded[-1] |= 0x80

    for offset in range(0, len(padded), rate):
        block = padded[offset : offset + rate]
        for lane_idx in range(17):
            lane = int.from_bytes(block[lane_idx * 8 : (lane_idx + 1) * 8], "little")
            state[lane_idx % 5][lane_idx // 5] ^= lane
        _keccak_f1600(state)

    out = bytearray()
    for lane_idx in range(4):
        out.extend(state[lane_idx % 5][lane_idx // 5].to_bytes(8, "little"))
    return bytes(out)


def _ripemd160(data: bytes) -> bytes:
    """Pure-Python RIPEMD-160 (safe on OpenSSL 3 where hashlib drops legacy algos)."""
    try:
        return hashlib.new("ripemd160", data).digest()
    except ValueError:
        pass

    mask = 0xFFFFFFFF

    def rol(val: int, n: int) -> int:
        return ((val << n) | (val >> (32 - n))) & mask

    def f(j: int, x: int, y: int, z: int) -> int:
        if j < 16:
            return x ^ y ^ z
        if j < 32:
            return (x & y) | ((~x & mask) & z)
        if j < 48:
            return (x | (~y & mask)) ^ z
        if j < 64:
            return (x & z) | (y & (~z & mask))
        return x ^ (y | (~z & mask))

    rl = (
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
        7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
        3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12,
        1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
        4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13,
    )
    rr = (
        5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12,
        6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
        15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13,
        8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
        12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11,
    )
    sl = (
        11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8,
        7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
        11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5,
        11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
        9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6,
    )
    sr = (
        8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6,
        9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
        9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5,
        15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
        8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11,
    )
    kl = (0x00000000, 0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xA953FD4E)
    kr = (0x50A28BE6, 0x5C4DD124, 0x6D703EF3, 0x7A6D76E9, 0x00000000)

    msg = bytearray(data)
    bit_len = len(msg) * 8
    msg.append(0x80)
    while len(msg) % 64 != 56:
        msg.append(0x00)
    msg.extend(struct.pack("<Q", bit_len))

    h0, h1, h2, h3, h4 = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0
    for offset in range(0, len(msg), 64):
        x = struct.unpack("<16I", msg[offset : offset + 64])
        al, bl, cl, dl, el = h0, h1, h2, h3, h4
        ar, br, cr, dr, er = h0, h1, h2, h3, h4
        for j in range(80):
            r_idx = j // 16
            t = (al + f(j, bl, cl, dl) + x[rl[j]] + kl[r_idx]) & mask
            t = (rol(t, sl[j]) + el) & mask
            al, el, dl, cl, bl = el, dl, rol(cl, 10), bl, t

            t = (ar + f(79 - j, br, cr, dr) + x[rr[j]] + kr[r_idx]) & mask
            t = (rol(t, sr[j]) + er) & mask
            ar, er, dr, cr, br = er, dr, rol(cr, 10), br, t

        t = (h1 + cl + dr) & mask
        h1 = (h2 + dl + er) & mask
        h2 = (h3 + el + ar) & mask
        h3 = (h4 + al + br) & mask
        h4 = (h0 + bl + cr) & mask
        h0 = t
    return struct.pack("<5I", h0, h1, h2, h3, h4)


def _hash160(data: bytes) -> bytes:
    return _ripemd160(hashlib.sha256(data).digest())


# ---------------------------------------------------------------------------
# Pure-Python Base58 & Base58Check
# ---------------------------------------------------------------------------

_B58_ALPHABET: Final[str] = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B58_MAP: Final[dict[str, int]] = {ch: idx for idx, ch in enumerate(_B58_ALPHABET)}


def b58encode(raw: bytes) -> str:
    """Encode bytes using Bitcoin/Solana/Tron Base58 alphabet."""
    leading_zeros = 0
    for byte in raw:
        if byte == 0:
            leading_zeros += 1
        else:
            break
    num = int.from_bytes(raw, "big")
    chars: list[str] = []
    while num > 0:
        num, rem = divmod(num, 58)
        chars.append(_B58_ALPHABET[rem])
    return ("1" * leading_zeros) + "".join(reversed(chars))


def b58decode(text: str) -> bytes:
    """Decode a Base58 string into raw bytes."""
    if not text:
        raise InvalidWatchOnlyKeyError("Empty Base58 string")
    num = 0
    for ch in text:
        val = _B58_MAP.get(ch)
        if val is None:
            raise InvalidWatchOnlyKeyError(f"Invalid Base58 character: {ch!r}")
        num = num * 58 + val
    leading_zeros = 0
    for ch in text:
        if ch == "1":
            leading_zeros += 1
        else:
            break
    raw = num.to_bytes((num.bit_length() + 7) // 8, "big") if num > 0 else b""
    return (b"\x00" * leading_zeros) + raw


def b58check_encode(payload: bytes) -> str:
    """Encode payload with 4-byte double-SHA256 checksum."""
    checksum = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    return b58encode(payload + checksum)


def b58check_decode(text: str) -> bytes:
    """Decode Base58Check string and verify 4-byte double-SHA256 checksum."""
    raw = b58decode(text)
    if len(raw) < 5:
        raise InvalidWatchOnlyKeyError("Base58Check payload too short")
    payload, checksum = raw[:-4], raw[-4:]
    expected = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    if not hmac.compare_digest(checksum, expected):
        raise InvalidWatchOnlyKeyError("Invalid Base58Check checksum")
    return payload


# ---------------------------------------------------------------------------
# Pure-Python secp256k1 Elliptic Curve Math
# ---------------------------------------------------------------------------

SECP256K1_P: Final[int] = (
    0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
)
SECP256K1_N: Final[int] = (
    0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
)
SECP256K1_G: Final[tuple[int, int]] = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)

Point = tuple[int, int] | None


def _point_add(p1: Point, p2: Point) -> Point:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % SECP256K1_P == 0:
            return None
        lam = (3 * x1 * x1 * pow(2 * y1, -1, SECP256K1_P)) % SECP256K1_P
    else:
        lam = ((y2 - y1) * pow((x2 - x1) % SECP256K1_P, -1, SECP256K1_P)) % SECP256K1_P
    x3 = (lam * lam - x1 - x2) % SECP256K1_P
    y3 = (lam * (x1 - x3) - y1) % SECP256K1_P
    return (x3, y3)


def _scalar_mult(k: int, point: Point) -> Point:
    if k % SECP256K1_N == 0 or point is None:
        return None
    result: Point = None
    addend: Point = point
    scalar = k % SECP256K1_N
    while scalar > 0:
        if scalar & 1:
            result = _point_add(result, addend)
        addend = _point_add(addend, addend)
        scalar >>= 1
    return result


def decompress_secp256k1(compressed: bytes) -> tuple[int, int]:
    """Decompress a 33-byte SEC1 compressed secp256k1 public key."""
    if len(compressed) != 33 or compressed[0] not in (0x02, 0x03):
        raise InvalidWatchOnlyKeyError("Invalid compressed secp256k1 public key")
    x = int.from_bytes(compressed[1:], "big")
    if x >= SECP256K1_P:
        raise InvalidWatchOnlyKeyError("Public key x coordinate out of field range")
    y_sq = (pow(x, 3, SECP256K1_P) + 7) % SECP256K1_P
    y = pow(y_sq, (SECP256K1_P + 1) // 4, SECP256K1_P)
    if (y * y) % SECP256K1_P != y_sq:
        raise InvalidWatchOnlyKeyError("Point is not on secp256k1 curve")
    want_odd = compressed[0] == 0x03
    if (y & 1 == 1) != want_odd:
        y = SECP256K1_P - y
    return (x, y)


def compress_secp256k1(point: tuple[int, int]) -> bytes:
    """Compress a secp256k1 curve point to 33-byte SEC1 format."""
    x, y = point
    prefix = b"\x03" if (y & 1) else b"\x02"
    return prefix + x.to_bytes(32, "big")


# ---------------------------------------------------------------------------
# Anti-Private-Key Firewall
# ---------------------------------------------------------------------------

_PRIVATE_EXTENDED_PREFIXES: Final[tuple[str, ...]] = (
    "xprv",
    "yprv",
    "zprv",
    "Yprv",
    "Zprv",
    "tprv",
    "uprv",
    "vprv",
    "Uprv",
    "Vprv",
    "Ltpv",
)

_PRIVATE_EXTENDED_VERSIONS: Final[frozenset[bytes]] = frozenset(
    {
        bytes.fromhex("0488ade4"),  # xprv
        bytes.fromhex("049d7878"),  # yprv
        bytes.fromhex("04b2430c"),  # zprv
        bytes.fromhex("0295b005"),  # Yprv
        bytes.fromhex("02aa7a99"),  # Zprv
        bytes.fromhex("04358394"),  # tprv
        bytes.fromhex("044a4e28"),  # uprv
        bytes.fromhex("045f18bc"),  # vprv
        bytes.fromhex("024285b5"),  # Uprv
        bytes.fromhex("02575048"),  # Vprv
    }
)

_PUBLIC_EXTENDED_VERSIONS: Final[frozenset[bytes]] = frozenset(
    {
        bytes.fromhex("0488b21e"),  # xpub
        bytes.fromhex("049d7cb2"),  # ypub
        bytes.fromhex("04b24746"),  # zpub
        bytes.fromhex("043587cf"),  # tpub
        bytes.fromhex("044a5262"),  # upub
        bytes.fromhex("045f1cf6"),  # vpub
    }
)

_RAW_64HEX_RE: Final[re.Pattern[str]] = re.compile(r"^(?:0x)?[0-9a-fA-F]{64}$")
_MNEMONIC_WORD_RE: Final[re.Pattern[str]] = re.compile(r"^[a-z]{3,10}$")
_PEM_PRIVATE_RE: Final[re.Pattern[str]] = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----", re.IGNORECASE
)
_BIP39_VALID_COUNTS: Final[frozenset[int]] = frozenset({12, 15, 18, 21, 24})


def _looks_like_json_secret_array(text: str) -> bool:
    if not (text.startswith("[") and text.endswith("]")):
        return False
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        return False
    if not isinstance(parsed, list):
        return False
    if len(parsed) in (32, 64) and all(
        isinstance(item, int) and not isinstance(item, bool) and 0 <= item <= 255
        for item in parsed
    ):
        return True
    return False


def _looks_like_wif_private_key(text: str) -> bool:
    if len(text) not in (51, 52) or text[0] not in ("5", "K", "L", "9", "c"):
        return False
    try:
        payload = b58check_decode(text)
    except InvalidWatchOnlyKeyError:
        return False
    return payload[0] in (0x80, 0xEF) and len(payload) in (33, 34)


def _looks_like_solana_keypair_b58(text: str) -> bool:
    if len(text) < 80 or len(text) > 96:
        return False
    try:
        raw = b58decode(text)
    except InvalidWatchOnlyKeyError:
        return False
    return len(raw) == 64


def assert_watch_only_material(value: str, field_name: str = "wallet_material") -> None:
    """Block any private key, seed phrase, xprv/zprv, WIF, or secret byte array.

    Raises PrivateKeyForbiddenError immediately if secret material is detected.
    """
    cleaned = value.strip()
    if not cleaned:
        return

    if _PEM_PRIVATE_RE.search(cleaned):
        raise PrivateKeyForbiddenError(
            f"Refused secret PEM private key in {field_name}. "
            "Schreiner Payment System is strictly watch-only and never accepts private keys."
        )

    for prefix in _PRIVATE_EXTENDED_PREFIXES:
        if cleaned.startswith(prefix):
            raise PrivateKeyForbiddenError(
                f"Refused extended private key ({prefix}...) in {field_name}. "
                "Export and provide the watch-only xpub instead."
            )

    if _RAW_64HEX_RE.match(cleaned):
        raise PrivateKeyForbiddenError(
            f"Refused raw 64-hex private key in {field_name}. "
            "Schreiner Payment System is strictly watch-only and never accepts private keys."
        )

    if _looks_like_json_secret_array(cleaned):
        raise PrivateKeyForbiddenError(
            f"Refused JSON secret keypair array in {field_name}. "
            "Provide only your public Base58 recipient address."
        )

    words = cleaned.lower().split()
    if len(words) in _BIP39_VALID_COUNTS and all(
        _MNEMONIC_WORD_RE.match(w) for w in words
    ):
        raise PrivateKeyForbiddenError(
            f"Refused BIP-39 mnemonic seed phrase ({len(words)} words) in {field_name}. "
            "Never place seed phrases on a server; export a watch-only xpub."
        )

    if _looks_like_wif_private_key(cleaned):
        raise PrivateKeyForbiddenError(
            f"Refused WIF private key in {field_name}. "
            "Schreiner Payment System is strictly watch-only."
        )

    if _looks_like_solana_keypair_b58(cleaned):
        raise PrivateKeyForbiddenError(
            f"Refused 64-byte Base58 Solana secret keypair in {field_name}. "
            "Provide only your 32-byte public Solana recipient address."
        )

    # Check Base58Check extended key version bytes directly in case of custom prefix
    if 100 <= len(cleaned) <= 120:
        try:
            payload = b58check_decode(cleaned)
        except InvalidWatchOnlyKeyError:
            payload = b""
        if len(payload) == 78 and payload[:4] in _PRIVATE_EXTENDED_VERSIONS:
            raise PrivateKeyForbiddenError(
                f"Refused BIP-32 extended private key version bytes in {field_name}. "
                "Provide a watch-only extended public key (xpub)."
            )


# ---------------------------------------------------------------------------
# BIP-32 Unhardened Extended Public Key (CKDpub)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ExtendedPublicKey:
    """Immutable watch-only BIP-32 extended public key."""

    version: bytes
    depth: int
    parent_fingerprint: bytes
    child_number: int
    chain_code: bytes
    public_key: bytes  # 33-byte SEC1 compressed secp256k1 point

    @classmethod
    def from_xpub(cls, xpub: str, field_name: str = "xpub") -> ExtendedPublicKey:
        """Parse and validate a Base58Check BIP-32 extended public key."""
        assert_watch_only_material(xpub, field_name=field_name)
        cleaned = xpub.strip()
        payload = b58check_decode(cleaned)
        if len(payload) != 78:
            raise InvalidWatchOnlyKeyError(
                f"Expected 78-byte BIP-32 payload, got {len(payload)} bytes"
            )
        version = payload[0:4]
        if version in _PRIVATE_EXTENDED_VERSIONS:
            raise PrivateKeyForbiddenError(
                f"Refused extended private key in {field_name}."
            )
        if version not in _PUBLIC_EXTENDED_VERSIONS:
            raise InvalidWatchOnlyKeyError(
                f"Unsupported extended public key version: 0x{version.hex()}"
            )
        depth = payload[4]
        parent_fingerprint = payload[5:9]
        child_number = struct.unpack(">I", payload[9:13])[0]
        chain_code = payload[13:45]
        public_key = payload[45:78]
        # Validate curve membership eagerly
        decompress_secp256k1(public_key)
        return cls(
            version=version,
            depth=depth,
            parent_fingerprint=parent_fingerprint,
            child_number=child_number,
            chain_code=chain_code,
            public_key=public_key,
        )

    def to_xpub(self) -> str:
        """Serialize back to Base58Check xpub/tpub string."""
        payload = (
            self.version
            + bytes([self.depth])
            + self.parent_fingerprint
            + struct.pack(">I", self.child_number)
            + self.chain_code
            + self.public_key
        )
        return b58check_encode(payload)

    def derive_child(self, index: int) -> ExtendedPublicKey:
        """Derive a non-hardened child public key (BIP-32 CKDpub)."""
        if index < 0 or index >= (1 << 31):
            raise InvalidWatchOnlyKeyError(
                f"Unhardened derivation index must be in [0, 2^31 - 1], got {index}"
            )
        data = self.public_key + struct.pack(">I", index)
        digest = hmac.new(self.chain_code, data, hashlib.sha512).digest()
        il = int.from_bytes(digest[:32], "big")
        ir = digest[32:]
        if il == 0 or il >= SECP256K1_N:
            raise InvalidWatchOnlyKeyError(
                f"Derived invalid BIP-32 tweak at index {index}; advance cursor"
            )
        parent_point = decompress_secp256k1(self.public_key)
        tweak_point = _scalar_mult(il, SECP256K1_G)
        child_point = _point_add(tweak_point, parent_point)
        if child_point is None:
            raise InvalidWatchOnlyKeyError(
                f"Derived point at infinity at index {index}; advance cursor"
            )
        parent_fp = _hash160(self.public_key)[:4]
        return ExtendedPublicKey(
            version=self.version,
            depth=(self.depth + 1) & 0xFF,
            parent_fingerprint=parent_fp,
            child_number=index,
            chain_code=ir,
            public_key=compress_secp256k1(child_point),
        )

    def derive_path(self, relative_path: str) -> ExtendedPublicKey:
        """Derive an unhardened relative path such as '0/0' or 'm/0/5'."""
        cleaned = relative_path.strip()
        if cleaned.startswith("m/"):
            cleaned = cleaned[2:]
        if not cleaned or cleaned == "m":
            return self
        node = self
        for segment in cleaned.split("/"):
            if not segment:
                continue
            if segment.endswith(("'", "h", "H")):
                raise InvalidWatchOnlyKeyError(
                    f"Hardened derivation segment {segment!r} is impossible from xpub"
                )
            try:
                idx = int(segment, 10)
            except ValueError as exc:
                raise InvalidWatchOnlyKeyError(
                    f"Invalid path segment: {segment!r}"
                ) from exc
            node = node.derive_child(idx)
        return node

    def uncompressed_xy(self) -> bytes:
        """Return 64-byte uncompressed public key coordinates (x || y)."""
        x, y = decompress_secp256k1(self.public_key)
        return x.to_bytes(32, "big") + y.to_bytes(32, "big")

    def evm_address(self) -> str:
        """Compute EIP-55 checksummed Ethereum/EVM address."""
        raw20 = keccak256(self.uncompressed_xy())[12:]
        return to_eip55_address("0x" + raw20.hex())

    def tron_address(self) -> str:
        """Compute Base58Check Tron mainnet address (0x41 prefix -> 'T...')."""
        raw20 = keccak256(self.uncompressed_xy())[12:]
        return b58check_encode(b"\x41" + raw20)


# ---------------------------------------------------------------------------
# Address Encoding & Validation Helpers
# ---------------------------------------------------------------------------


def to_eip55_address(address: str) -> str:
    """Return EIP-55 mixed-case checksummed 0x-prefixed EVM address."""
    cleaned = address.strip()
    if cleaned.startswith(("0x", "0X")):
        hex_body = cleaned[2:].lower()
    else:
        hex_body = cleaned.lower()
    if len(hex_body) != 40 or not all(c in "0123456789abcdef" for c in hex_body):
        raise InvalidWatchOnlyKeyError(f"Invalid EVM address: {address!r}")
    digest_hex = keccak256(hex_body.encode("ascii")).hex()
    checksummed = "".join(
        ch.upper() if ch.isalpha() and int(digest_hex[i], 16) >= 8 else ch
        for i, ch in enumerate(hex_body)
    )
    return "0x" + checksummed


def is_valid_eip55_address(address: str) -> bool:
    """Return True if address is a strictly valid EIP-55 checksummed EVM address."""
    try:
        return address == to_eip55_address(address)
    except InvalidWatchOnlyKeyError:
        return False


def validate_tron_address(address: str) -> str:
    """Validate a Tron Base58Check address (21-byte payload starting with 0x41)."""
    assert_watch_only_material(address, field_name="tron_address")
    cleaned = address.strip()
    payload = b58check_decode(cleaned)
    if len(payload) != 21 or payload[0] != 0x41:
        raise InvalidWatchOnlyKeyError(f"Invalid Tron mainnet address: {address!r}")
    return cleaned


def validate_solana_address(address: str) -> str:
    """Validate a 32-byte Base58 Solana public key (rejecting 64-byte keypairs)."""
    assert_watch_only_material(address, field_name="solana_address")
    cleaned = address.strip()
    raw = b58decode(cleaned)
    if len(raw) != 32:
        raise InvalidWatchOnlyKeyError(
            f"Solana public key must decode to 32 bytes, got {len(raw)} bytes"
        )
    return cleaned


def derive_evm_address(xpub: str, index: int, change: int | None = 0) -> tuple[str, str]:
    """Derive an EIP-55 EVM deposit address and relative path from an account xpub.

    When change=0 (default), derives `m/0/{index}` (standard BIP-44 external chain
    from an account-level xpub at `m/44'/60'/0'`). Pass change=None to derive
    directly at `m/{index}` if exporting from `m/44'/60'/0'/0`.
    """
    root = ExtendedPublicKey.from_xpub(xpub, field_name="evm_xpub")
    rel_path = f"{change}/{index}" if change is not None else f"{index}"
    child = root.derive_path(rel_path)
    return child.evm_address(), f"m/{rel_path}"


def derive_tron_address(xpub: str, index: int, change: int | None = 0) -> tuple[str, str]:
    """Derive a Tron Base58Check deposit address and relative path from an account xpub."""
    root = ExtendedPublicKey.from_xpub(xpub, field_name="tron_xpub")
    rel_path = f"{change}/{index}" if change is not None else f"{index}"
    child = root.derive_path(rel_path)
    return child.tron_address(), f"m/{rel_path}"


def generate_solana_reference() -> str:
    """Generate a unique non-signing 32-byte Base58 Solana Pay reference public key."""
    # Ensure non-zero leading byte so Base58 length stays clean (43-44 chars)
    # while preserving full 255+ bits of CSPRNG collision resistance.
    raw = bytearray(secrets.token_bytes(32))
    while raw[0] == 0:
        raw[0] = secrets.randbelow(255) + 1
    return b58encode(bytes(raw))
