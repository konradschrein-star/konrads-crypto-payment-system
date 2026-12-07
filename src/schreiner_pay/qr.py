"""Pure-Python ISO/IEC 18004 QR Code encoder and crisp inline SVG renderer.

Supports Byte mode with Error Correction Level M across Versions 1-14
(up to 362 UTF-8 bytes), covering all EIP-681, Solana Pay, and Tron URIs
with zero third-party dependencies.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final


@dataclass(frozen=True, slots=True)
class _VersionSpec:
    version: int
    total_codewords: int
    ec_per_block: int
    g1_blocks: int
    g1_data_cw: int
    g2_blocks: int
    g2_data_cw: int
    alignment_centers: tuple[int, ...]

    @property
    def total_data_codewords(self) -> int:
        return self.g1_blocks * self.g1_data_cw + self.g2_blocks * self.g2_data_cw

    @property
    def size(self) -> int:
        return 17 + 4 * self.version

    @property
    def char_count_bits(self) -> int:
        return 8 if self.version <= 9 else 16

    @property
    def byte_capacity(self) -> int:
        return (self.total_data_codewords * 8 - 4 - self.char_count_bits) // 8


# ISO/IEC 18004 Table 9 (Error Correction Level M) & Table E.1 (Alignment Patterns)
_VERSION_SPECS: Final[tuple[_VersionSpec, ...]] = (
    _VersionSpec(1, 26, 10, 1, 16, 0, 0, ()),
    _VersionSpec(2, 44, 16, 1, 28, 0, 0, (6, 18)),
    _VersionSpec(3, 70, 26, 1, 44, 0, 0, (6, 22)),
    _VersionSpec(4, 100, 18, 2, 32, 0, 0, (6, 26)),
    _VersionSpec(5, 134, 24, 2, 43, 0, 0, (6, 30)),
    _VersionSpec(6, 172, 16, 4, 27, 0, 0, (6, 34)),
    _VersionSpec(7, 196, 18, 4, 31, 0, 0, (6, 22, 38)),
    _VersionSpec(8, 242, 22, 2, 38, 2, 39, (6, 24, 42)),
    _VersionSpec(9, 292, 22, 3, 36, 2, 37, (6, 26, 46)),
    _VersionSpec(10, 346, 26, 4, 43, 1, 44, (6, 28, 50)),
    _VersionSpec(11, 404, 30, 1, 50, 4, 51, (6, 30, 54)),
    _VersionSpec(12, 466, 22, 6, 36, 2, 37, (6, 32, 58)),
    _VersionSpec(13, 532, 22, 8, 37, 1, 38, (6, 34, 62)),
    _VersionSpec(14, 581, 24, 4, 40, 5, 41, (6, 26, 46, 66)),
)

# ---------------------------------------------------------------------------
# Reed-Solomon over GF(256) with primitive polynomial x^8 + x^4 + x^3 + x^2 + 1
# ---------------------------------------------------------------------------


def _gf_mul(a: int, b: int) -> int:
    res = 0
    for _ in range(8):
        if b & 1:
            res ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1D
        b >>= 1
    return res


def _rs_generator_poly(degree: int) -> list[int]:
    poly = [1]
    root = 1
    for _ in range(degree):
        next_poly = [0] * (len(poly) + 1)
        for i, coeff in enumerate(poly):
            next_poly[i] ^= coeff
            next_poly[i + 1] ^= _gf_mul(coeff, root)
        poly = next_poly
        root = _gf_mul(root, 2)
    return poly


def _rs_remainder(data: bytes, ec_len: int) -> bytes:
    gen = _rs_generator_poly(ec_len)
    rem = [0] * ec_len
    for byte in data:
        factor = byte ^ rem[0]
        rem = rem[1:] + [0]
        for i in range(ec_len):
            rem[i] ^= _gf_mul(gen[i + 1], factor)
    return bytes(rem)


# ---------------------------------------------------------------------------
# Bitstream Construction & Block Interleaving
# ---------------------------------------------------------------------------


def _select_version(data_len: int) -> _VersionSpec:
    for spec in _VERSION_SPECS:
        if data_len <= spec.byte_capacity:
            return spec
    raise ValueError(
        f"QR payload too large ({data_len} bytes; max {_VERSION_SPECS[-1].byte_capacity})"
    )


def _encode_data_codewords(payload: bytes, spec: _VersionSpec) -> bytes:
    bits: list[int] = []

    def append_bits(value: int, width: int) -> None:
        for shift in range(width - 1, -1, -1):
            bits.append((value >> shift) & 1)

    # Byte mode indicator (0100) + character count + raw UTF-8 bytes
    append_bits(0b0100, 4)
    append_bits(len(payload), spec.char_count_bits)
    for b in payload:
        append_bits(b, 8)

    capacity_bits = spec.total_data_codewords * 8
    terminator = min(4, capacity_bits - len(bits))
    append_bits(0, terminator)

    while len(bits) % 8 != 0:
        bits.append(0)

    codewords = bytearray()
    for i in range(0, len(bits), 8):
        byte = 0
        for bit in bits[i : i + 8]:
            byte = (byte << 1) | bit
        codewords.append(byte)

    pad_cycle = (0xEC, 0x11)
    pad_idx = 0
    while len(codewords) < spec.total_data_codewords:
        codewords.append(pad_cycle[pad_idx & 1])
        pad_idx += 1

    return bytes(codewords)


def _interleave_blocks(data_cw: bytes, spec: _VersionSpec) -> bytes:
    data_blocks: list[bytes] = []
    ec_blocks: list[bytes] = []
    offset = 0

    for _ in range(spec.g1_blocks):
        blk = data_cw[offset : offset + spec.g1_data_cw]
        offset += spec.g1_data_cw
        data_blocks.append(blk)
        ec_blocks.append(_rs_remainder(blk, spec.ec_per_block))

    for _ in range(spec.g2_blocks):
        blk = data_cw[offset : offset + spec.g2_data_cw]
        offset += spec.g2_data_cw
        data_blocks.append(blk)
        ec_blocks.append(_rs_remainder(blk, spec.ec_per_block))

    max_data_len = max(len(b) for b in data_blocks)
    result = bytearray()
    for i in range(max_data_len):
        for blk in data_blocks:
            if i < len(blk):
                result.append(blk[i])
    for i in range(spec.ec_per_block):
        for blk in ec_blocks:
            result.append(blk[i])

    return bytes(result)


# ---------------------------------------------------------------------------
# Matrix Construction, Format/Version BCH, Mask Selection
# ---------------------------------------------------------------------------


def _compute_format_bits(mask_id: int) -> int:
    # ECC Level M = 0b00
    data = (0b00 << 3) | (mask_id & 0b111)
    rem = data << 10
    for bit in range(14, 9, -1):
        if (rem >> bit) & 1:
            rem ^= 0x537 << (bit - 10)
    return ((data << 10) | rem) ^ 0x5412


def _compute_version_bits(version: int) -> int:
    rem = version << 12
    for bit in range(17, 11, -1):
        if (rem >> bit) & 1:
            rem ^= 0x1F25 << (bit - 12)
    return (version << 12) | rem


def _mask_predicate(mask_id: int, r: int, c: int) -> bool:
    if mask_id == 0:
        return (r + c) % 2 == 0
    if mask_id == 1:
        return r % 2 == 0
    if mask_id == 2:
        return c % 3 == 0
    if mask_id == 3:
        return (r + c) % 3 == 0
    if mask_id == 4:
        return ((r // 2) + (c // 3)) % 2 == 0
    if mask_id == 5:
        return ((r * c) % 2 + (r * c) % 3) == 0
    if mask_id == 6:
        return (((r * c) % 2) + ((r * c) % 3)) % 2 == 0
    return (((r + c) % 2) + ((r * c) % 3)) % 2 == 0


def _build_base_matrix(spec: _VersionSpec) -> tuple[list[list[bool]], list[list[bool]]]:
    n = spec.size
    modules = [[False] * n for _ in range(n)]
    is_func = [[False] * n for _ in range(n)]

    def set_fn(r: int, c: int, val: bool) -> None:
        if 0 <= r < n and 0 <= c < n:
            modules[r][c] = val
            is_func[r][c] = True

    def place_finder(top: int, left: int) -> None:
        for dr in range(-1, 8):
            for dc in range(-1, 8):
                r, c = top + dr, left + dc
                if 0 <= r < n and 0 <= c < n:
                    in_outer = 0 <= dr <= 6 and 0 <= dc <= 6
                    on_ring = dr in (0, 6) or dc in (0, 6)
                    in_core = 2 <= dr <= 4 and 2 <= dc <= 4
                    set_fn(r, c, in_outer and (on_ring or in_core))

    place_finder(0, 0)
    place_finder(0, n - 7)
    place_finder(n - 7, 0)

    # Timing patterns
    for i in range(8, n - 8):
        dark = (i % 2) == 0
        set_fn(6, i, dark)
        set_fn(i, 6, dark)

    # Alignment patterns
    centers = spec.alignment_centers
    if centers:
        last = centers[-1]
        for cr in centers:
            for cc in centers:
                if (cr == 6 and cc == 6) or (cr == 6 and cc == last) or (cr == last and cc == 6):
                    continue
                for dr in range(-2, 3):
                    for dc in range(-2, 3):
                        dark = max(abs(dr), abs(dc)) != 1
                        set_fn(cr + dr, cc + dc, dark)

    # Reserve format info regions + dark module
    for i in range(9):
        if i != 6:
            set_fn(8, i, False)
            set_fn(i, 8, False)
    for i in range(8):
        set_fn(8, n - 1 - i, False)
    for i in range(7):
        set_fn(n - 1 - i, 8, False)
    set_fn(n - 8, 8, True)  # Mandatory dark module

    # Version information blocks for version >= 7
    if spec.version >= 7:
        vbits = _compute_version_bits(spec.version)
        for i in range(18):
            dark = bool((vbits >> i) & 1)
            r = i // 3
            c = n - 11 + (i % 3)
            set_fn(r, c, dark)
            set_fn(c, r, dark)

    return modules, is_func


def _write_format_bits(modules: list[list[bool]], mask_id: int) -> None:
    n = len(modules)
    fbits = _compute_format_bits(mask_id)

    def bit(idx: int) -> bool:
        return bool((fbits >> idx) & 1)

    # Copy 1 around top-left finder
    for i in range(6):
        modules[8][i] = bit(14 - i)
    modules[8][7] = bit(8)
    modules[8][8] = bit(7)
    modules[7][8] = bit(6)
    for i in range(6):
        modules[5 - i][8] = bit(5 - i)

    # Copy 2 around bottom-left and top-right finders
    for i in range(7):
        modules[n - 1 - i][8] = bit(14 - i)
    for i in range(8):
        modules[8][n - 8 + i] = bit(7 - i)


def _place_codewords(
    modules: list[list[bool]],
    is_func: list[list[bool]],
    codewords: bytes,
) -> None:
    n = len(modules)
    total_bits = len(codewords) * 8
    bit_idx = 0
    col = n - 1
    upward = True

    while col > 0:
        if col == 6:  # Skip vertical timing column
            col -= 1
        row_range = range(n - 1, -1, -1) if upward else range(n)
        for r in row_range:
            for dc in (0, 1):
                c = col - dc
                if not is_func[r][c]:
                    if bit_idx < total_bits:
                        byte = codewords[bit_idx >> 3]
                        val = bool((byte >> (7 - (bit_idx & 7))) & 1)
                        bit_idx += 1
                    else:
                        val = False
                    modules[r][c] = val
        upward = not upward
        col -= 2


def _penalty_score(modules: list[list[bool]]) -> int:
    n = len(modules)
    score = 0

    # Rule 1: Runs of >= 5 same-colored modules in rows & columns
    for r in range(n):
        run_color = modules[r][0]
        run_len = 1
        for c in range(1, n):
            if modules[r][c] == run_color:
                run_len += 1
            else:
                if run_len >= 5:
                    score += 3 + (run_len - 5)
                run_color = modules[r][c]
                run_len = 1
        if run_len >= 5:
            score += 3 + (run_len - 5)

    for c in range(n):
        run_color = modules[0][c]
        run_len = 1
        for r in range(1, n):
            if modules[r][c] == run_color:
                run_len += 1
            else:
                if run_len >= 5:
                    score += 3 + (run_len - 5)
                run_color = modules[r][c]
                run_len = 1
        if run_len >= 5:
            score += 3 + (run_len - 5)

    # Rule 2: 2x2 solid blocks
    for r in range(n - 1):
        row0 = modules[r]
        row1 = modules[r + 1]
        for c in range(n - 1):
            val = row0[c]
            if val == row0[c + 1] == row1[c] == row1[c + 1]:
                score += 3

    # Rule 3: Finder-like 1:1:3:1:1 patterns
    p1 = (True, False, True, True, True, False, True, False, False, False, False)
    p2 = (False, False, False, False, True, False, True, True, True, False, True)
    for r in range(n):
        row = modules[r]
        for c in range(n - 10):
            window = tuple(row[c : c + 11])
            if window == p1 or window == p2:
                score += 40
    for c in range(n):
        for r in range(n - 10):
            window = tuple(modules[r + k][c] for k in range(11))
            if window == p1 or window == p2:
                score += 40

    # Rule 4: Dark/light balance deviation from 50%
    dark_count = sum(1 for row in modules for cell in row if cell)
    total = n * n
    k = abs(dark_count * 20 - total * 10) // total
    score += k * 10
    return score


def encode_qr_matrix(text: str) -> list[list[bool]]:
    """Encode a UTF-8 string into an ISO/IEC 18004 QR boolean matrix (ECC Level M)."""
    payload = text.encode("utf-8")
    spec = _select_version(len(payload))
    data_cw = _encode_data_codewords(payload, spec)
    final_cw = _interleave_blocks(data_cw, spec)

    base, is_func = _build_base_matrix(spec)
    _place_codewords(base, is_func, final_cw)

    n = spec.size
    best_matrix: list[list[bool]] | None = None
    best_penalty = 1 << 30

    for mask_id in range(8):
        cand = [row[:] for row in base]
        for r in range(n):
            for c in range(n):
                if not is_func[r][c] and _mask_predicate(mask_id, r, c):
                    cand[r][c] = not cand[r][c]
        _write_format_bits(cand, mask_id)
        penalty = _penalty_score(cand)
        if penalty < best_penalty:
            best_penalty = penalty
            best_matrix = cand

    assert best_matrix is not None
    return best_matrix


def render_qr_svg(
    text: str,
    *,
    border: int = 4,
    dark_color: str = "#111315",
    light_color: str = "#FFFFFF",
    aria_label: str = "Payment QR code",
) -> str:
    """Render a compact, crisp, scannable inline SVG QR code."""
    matrix = encode_qr_matrix(text)
    n = len(matrix)
    total = n + border * 2

    path_parts: list[str] = []
    for r, row in enumerate(matrix):
        y = r + border
        c = 0
        while c < n:
            if row[c]:
                start = c
                while c < n and row[c]:
                    c += 1
                width = c - start
                path_parts.append(f"M{start + border} {y}h{width}v1h-{width}z")
            else:
                c += 1

    path_d = "".join(path_parts)
    safe_label = aria_label.replace('"', "&quot;")
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {total} {total}" '
        f'width="100%" height="100%" role="img" aria-label="{safe_label}" '
        f'shape-rendering="crispEdges">'
        f'<rect width="{total}" height="{total}" fill="{light_color}"/>'
        f'<path d="{path_d}" fill="{dark_color}"/>'
        f"</svg>"
    )
