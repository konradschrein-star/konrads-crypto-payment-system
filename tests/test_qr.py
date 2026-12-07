"""Tests verifying ISO/IEC 18004 QR code geometry, Reed-Solomon integrity, and SVG output."""

from __future__ import annotations

import pytest

from schreiner_pay.qr import (
    _VERSION_SPECS,
    _build_base_matrix,
    _compute_format_bits,
    _gf_mul,
    _mask_predicate,
    _select_version,
    encode_qr_matrix,
    render_qr_svg,
)


def _poly_eval_gf(coeffs: list[int], x: int) -> int:
    acc = 0
    for c in coeffs:
        acc = _gf_mul(acc, x) ^ c
    return acc


def _decode_qr_matrix_byte_mode(matrix: list[list[bool]]) -> tuple[int, bytes]:
    """Read back format bits, unmask data modules, verify RS syndromes == 0, and decode UTF-8 bytes."""
    n = len(matrix)
    version = (n - 17) // 4
    spec = _VERSION_SPECS[version - 1]
    assert spec.size == n

    # Read format info copy 1
    fmt = 0
    coords_copy1 = [
        (8, 0), (8, 1), (8, 2), (8, 3), (8, 4), (8, 5), (8, 7), (8, 8),
        (7, 8), (5, 8), (4, 8), (3, 8), (2, 8), (1, 8), (0, 8),
    ]
    for r, c in coords_copy1:
        fmt = (fmt << 1) | (1 if matrix[r][c] else 0)

    # Identify mask pattern from valid Level-M format bits
    mask_id = -1
    for candidate in range(8):
        if fmt == _compute_format_bits(candidate):
            mask_id = candidate
            break
    assert mask_id in range(8), f"Invalid format info bits: {fmt:015b}"

    # Extract raw codeword bits in standard zigzag order
    _, is_func = _build_base_matrix(spec)
    bits: list[int] = []
    col = n - 1
    upward = True
    while col > 0:
        if col == 6:
            col -= 1
        row_range = range(n - 1, -1, -1) if upward else range(n)
        for r in row_range:
            for dc in (0, 1):
                c = col - dc
                if not is_func[r][c]:
                    val = matrix[r][c]
                    if _mask_predicate(mask_id, r, c):
                        val = not val
                    bits.append(1 if val else 0)
        upward = not upward
        col -= 2

    codewords = [
        int("".join(str(b) for b in bits[i : i + 8]), 2)
        for i in range(0, spec.total_codewords * 8, 8)
    ]

    # De-interleave data and EC blocks
    block_sizes = [spec.g1_data_cw] * spec.g1_blocks + [spec.g2_data_cw] * spec.g2_blocks
    data_blocks: list[list[int]] = [[] for _ in block_sizes]
    ec_blocks: list[list[int]] = [[] for _ in block_sizes]

    idx = 0
    max_data = max(block_sizes)
    for pos in range(max_data):
        for b_idx, b_len in enumerate(block_sizes):
            if pos < b_len:
                data_blocks[b_idx].append(codewords[idx])
                idx += 1
    for _ in range(spec.ec_per_block):
        for b_idx in range(len(block_sizes)):
            ec_blocks[b_idx].append(codewords[idx])
            idx += 1
    assert idx == spec.total_codewords

    # Verify Reed-Solomon syndrome == 0 at all generator roots (alpha^0 .. alpha^(ec-1))
    for b_idx in range(len(block_sizes)):
        full_block = data_blocks[b_idx] + ec_blocks[b_idx]
        root = 1
        for _ in range(spec.ec_per_block):
            assert _poly_eval_gf(full_block, root) == 0, "Non-zero Reed-Solomon syndrome"
            root = _gf_mul(root, 2)

    # Concatenate data blocks and parse byte-mode payload
    data_bits = "".join(f"{byte:08b}" for blk in data_blocks for byte in blk)
    mode = int(data_bits[0:4], 2)
    assert mode == 0b0100
    cc_bits = spec.char_count_bits
    byte_len = int(data_bits[4 : 4 + cc_bits], 2)
    start = 4 + cc_bits
    raw = bytes(
        int(data_bits[start + i * 8 : start + (i + 1) * 8], 2) for i in range(byte_len)
    )
    return mask_id, raw


def test_all_qr_versions_exact_module_counts() -> None:
    for spec in _VERSION_SPECS:
        _, is_func = _build_base_matrix(spec)
        available_bits = sum(1 for row in is_func for cell in row if not cell)
        remainder = available_bits - (spec.total_codewords * 8)
        assert 0 <= remainder <= 7


@pytest.mark.parametrize(
    "uri",
    [
        "https://merchant.example/pay",
        "ethereum:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913@8453/transfer?address=0x9858EfFD232B4033E47d90003D41EC34EcaEda94&uint256=49000000",
        "solana:CBnQHUNVvgAj6eZGYPfnjQhhWZCifKD2W2vj9AscxbCX?amount=125.50&spl-token=EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v&reference=9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin&label=Acme%20Commerce&message=Checkout%20chk_0123456789abcdef",
        "tron:TUEZSdKsoDHQMeZwihtdoBiN46zxhGWYdH?token=TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t&amount=19.99",
    ],
)
def test_qr_roundtrip_decode_and_reed_solomon_zero_syndrome(uri: str) -> None:
    matrix = encode_qr_matrix(uri)
    n = len(matrix)
    assert n == _select_version(len(uri.encode("utf-8"))).size
    # Mandatory dark module
    assert matrix[n - 8][8] is True
    # Top-left finder center 3x3 solid dark
    for r in range(2, 5):
        for c in range(2, 5):
            assert matrix[r][c] is True

    _, decoded = _decode_qr_matrix_byte_mode(matrix)
    assert decoded.decode("utf-8") == uri


def test_render_qr_svg_output() -> None:
    svg = render_qr_svg("ethereum:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913@8453/transfer?address=0x9858EfFD232B4033E47d90003D41EC34EcaEda94&uint256=1000000")
    assert svg.startswith('<svg xmlns="http://www.w3.org/2000/svg"')
    assert 'shape-rendering="crispEdges"' in svg
    assert "<path d=" in svg
    assert svg.endswith("</svg>")
