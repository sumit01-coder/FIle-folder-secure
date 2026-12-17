"""Zero-dependency pure-Python QR Code generator (Byte mode, ECC-M, Versions 1-10)."""

from __future__ import annotations

# Version specs for ECC-M: (version, total_data_codewords, ec_per_block, blocks_g1, data_g1, blocks_g2, data_g2)
_ECC_M_SPECS = [
    (1, 16, 10, 1, 16, 0, 0),
    (2, 28, 16, 1, 28, 0, 0),
    (3, 44, 26, 1, 44, 0, 0),
    (4, 64, 18, 2, 32, 0, 0),
    (5, 86, 24, 2, 43, 0, 0),
    (6, 108, 16, 4, 27, 0, 0),
    (7, 124, 18, 4, 31, 0, 0),
    (8, 154, 22, 2, 38, 2, 39),
    (9, 182, 22, 3, 36, 2, 37),
    (10, 216, 26, 4, 43, 1, 44),
]

_ALIGNMENT_CENTERS = {
    1: [],
    2: [6, 18],
    3: [6, 22],
    4: [6, 26],
    5: [6, 30],
    6: [6, 34],
    7: [6, 22, 38],
    8: [6, 24, 42],
    9: [6, 26, 46],
    10: [6, 28, 50],
}


def _gf_init() -> tuple[list[int], list[int]]:
    exp = [0] * 512
    log = [0] * 256
    x = 1
    for i in range(255):
        exp[i] = x
        log[x] = i
        x <<= 1
        if x & 0x100:
            x ^= 0x11D
    for i in range(255, 512):
        exp[i] = exp[i - 255]
    return exp, log


_GF_EXP, _GF_LOG = _gf_init()


def _gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _GF_EXP[_GF_LOG[a] + _GF_LOG[b]]


def _rs_generator(degree: int) -> list[int]:
    poly = [1]
    for i in range(degree):
        root = _GF_EXP[i]
        nxt = [0] * (len(poly) + 1)
        for j, c in enumerate(poly):
            nxt[j] ^= c
            nxt[j + 1] ^= _gf_mul(c, root)
        poly = nxt
    return poly


def _rs_remainder(data: list[int], ec_len: int) -> list[int]:
    gen = _rs_generator(ec_len)
    res = list(data) + [0] * ec_len
    for i in range(len(data)):
        coef = res[i]
        if coef != 0:
            for j in range(1, len(gen)):
                res[i + j] ^= _gf_mul(gen[j], coef)
    return res[len(data) :]


def _encode_byte_data(payload: bytes, version: int, total_data_cw: int) -> list[int]:
    bits: list[int] = []

    def _append_bits(val: int, length: int) -> None:
        for shift in range(length - 1, -1, -1):
            bits.append((val >> shift) & 1)

    _append_bits(0b0100, 4)  # Byte mode
    count_bits = 8 if version < 10 else 16
    _append_bits(len(payload), count_bits)
    for byte in payload:
        _append_bits(byte, 8)

    cap_bits = total_data_cw * 8
    term = min(4, cap_bits - len(bits))
    _append_bits(0, term)
    while len(bits) % 8 != 0:
        bits.append(0)

    out = []
    for i in range(0, len(bits), 8):
        b = 0
        for j in range(8):
            b = (b << 1) | bits[i + j]
        out.append(b)

    pad_bytes = (0xEC, 0x11)
    idx = 0
    while len(out) < total_data_cw:
        out.append(pad_bytes[idx & 1])
        idx += 1
    return out


def _interleave_codewords(data_cw: list[int], spec: tuple[int, ...]) -> list[int]:
    _, _, ec_len, b1, d1, b2, d2 = spec
    data_blocks: list[list[int]] = []
    ec_blocks: list[list[int]] = []
    pos = 0
    for count, length in ((b1, d1), (b2, d2)):
        for _ in range(count):
            blk = data_cw[pos : pos + length]
            pos += length
            data_blocks.append(blk)
            ec_blocks.append(_rs_remainder(blk, ec_len))

    result: list[int] = []
    max_d = max(len(b) for b in data_blocks)
    for i in range(max_d):
        for blk in data_blocks:
            if i < len(blk):
                result.append(blk[i])
    for i in range(ec_len):
        for blk in ec_blocks:
            result.append(blk[i])
    return result


def _bch_format(mask_idx: int) -> int:
    # ECC-M format indicator = 00
    data = (0b00 << 3) | mask_idx
    rem = data
    for _ in range(10):
        rem = (rem << 1) ^ (((rem >> 9) & 1) * 0x537)
    bits = ((data << 10) | rem) ^ 0x5412
    return bits


def _bch_version(version: int) -> int:
    rem = version
    for _ in range(12):
        rem = (rem << 1) ^ (((rem >> 11) & 1) * 0x1F25)
    return (version << 12) | rem


def _build_base_matrix(version: int) -> tuple[list[list[int | None]], list[list[bool]]]:
    size = version * 4 + 17
    mat: list[list[int | None]] = [[None] * size for _ in range(size)]
    func: list[list[bool]] = [[False] * size for _ in range(size)]

    def _set_func(r: int, c: int, val: int) -> None:
        if 0 <= r < size and 0 <= c < size:
            mat[r][c] = val
            func[r][c] = True

    def _finder(r0: int, c0: int) -> None:
        for dr in range(-1, 8):
            for dc in range(-1, 8):
                r, c = r0 + dr, c0 + dc
                if 0 <= r < size and 0 <= c < size:
                    if dr in (-1, 7) or dc in (-1, 7):
                        _set_func(r, c, 0)
                    elif dr in (0, 6) or dc in (0, 6) or (2 <= dr <= 4 and 2 <= dc <= 4):
                        _set_func(r, c, 1)
                    else:
                        _set_func(r, c, 0)

    _finder(0, 0)
    _finder(0, size - 7)
    _finder(size - 7, 0)

    for i in range(8, size - 8):
        val = 1 if i % 2 == 0 else 0
        _set_func(6, i, val)
        _set_func(i, 6, val)

    centers = _ALIGNMENT_CENTERS[version]
    for r in centers:
        for c in centers:
            if (r == 6 and c == 6) or (r == 6 and c == size - 7) or (r == size - 7 and c == 6):
                continue
            for dr in range(-2, 3):
                for dc in range(-2, 3):
                    val = 1 if (abs(dr) == 2 or abs(dc) == 2 or (dr == 0 and dc == 0)) else 0
                    _set_func(r + dr, c + dc, val)

    _set_func(size - 8, 8, 1)

    # Reserve format info cells
    for i in range(9):
        if i != 6:
            _set_func(8, i, 0)
            _set_func(i, 8, 0)
    for i in range(8):
        _set_func(8, size - 1 - i, 0)
        if i < 7:
            _set_func(size - 1 - i, 8, 0)

    if version >= 7:
        vbits = _bch_version(version)
        for i in range(18):
            bit = (vbits >> i) & 1
            a = size - 11 + (i % 3)
            b = i // 3
            _set_func(a, b, bit)
            _set_func(b, a, bit)

    return mat, func


def _place_codewords(
    mat: list[list[int | None]], func: list[list[bool]], codewords: list[int]
) -> None:
    size = len(mat)
    bits: list[int] = []
    for cw in codewords:
        for shift in range(7, -1, -1):
            bits.append((cw >> shift) & 1)

    bit_idx = 0
    col = size - 1
    upward = True
    while col > 0:
        if col == 6:
            col -= 1
        rows = range(size - 1, -1, -1) if upward else range(size)
        for r in rows:
            for dc in (0, -1):
                c = col + dc
                if not func[r][c]:
                    val = bits[bit_idx] if bit_idx < len(bits) else 0
                    mat[r][c] = val
                    bit_idx += 1
        upward = not upward
        col -= 2


def _apply_mask_and_format(
    base: list[list[int | None]], func: list[list[bool]], mask_idx: int
) -> list[list[int]]:
    size = len(base)
    grid = [[int(base[r][c] or 0) for c in range(size)] for r in range(size)]

    def _mask_cond(r: int, c: int) -> bool:
        if mask_idx == 0:
            return (r + c) % 2 == 0
        if mask_idx == 1:
            return r % 2 == 0
        if mask_idx == 2:
            return c % 3 == 0
        if mask_idx == 3:
            return (r + c) % 3 == 0
        if mask_idx == 4:
            return (r // 2 + c // 3) % 2 == 0
        if mask_idx == 5:
            return (r * c) % 2 + (r * c) % 3 == 0
        if mask_idx == 6:
            return ((r * c) % 2 + (r * c) % 3) % 2 == 0
        return ((r + c) % 2 + (r * c) % 3) % 2 == 0

    for r in range(size):
        for c in range(size):
            if not func[r][c] and _mask_cond(r, c):
                grid[r][c] ^= 1

    fbits = _bch_format(mask_idx)
    for i in range(15):
        # ISO/IEC 18004 places bit 14 (MSB) at index 0 through bit 0 (LSB) at index 14.
        bit = (fbits >> (14 - i)) & 1
        if i < 6:
            grid[8][i] = bit
        elif i < 8:
            grid[8][i + 1] = bit
        elif i == 8:
            grid[7][8] = bit
        else:
            grid[14 - i][8] = bit

        if i < 7:
            grid[size - 1 - i][8] = bit
        else:
            grid[8][size - 15 + i] = bit

    return grid


def _penalty_score(grid: list[list[int]]) -> int:
    size = len(grid)
    score = 0
    # Rule 1: 5+ consecutive same-color modules in rows or columns
    for r in range(size):
        run = 1
        for c in range(1, size):
            if grid[r][c] == grid[r][c - 1]:
                run += 1
            else:
                if run >= 5:
                    score += 3 + (run - 5)
                run = 1
        if run >= 5:
            score += 3 + (run - 5)
    for c in range(size):
        run = 1
        for r in range(1, size):
            if grid[r][c] == grid[r - 1][c]:
                run += 1
            else:
                if run >= 5:
                    score += 3 + (run - 5)
                run = 1
        if run >= 5:
            score += 3 + (run - 5)
    # Rule 2: 2x2 blocks of same color
    for r in range(size - 1):
        for c in range(size - 1):
            v = grid[r][c]
            if v == grid[r][c + 1] == grid[r + 1][c] == grid[r + 1][c + 1]:
                score += 3
    # Rule 3: Finder-like 1:1:3:1:1 patterns (with 4-module light margin on either side)
    pat_a = [1, 0, 1, 1, 1, 0, 1, 0, 0, 0, 0]
    pat_b = [0, 0, 0, 0, 1, 0, 1, 1, 1, 0, 1]
    for r in range(size):
        row = grid[r]
        for c in range(size - 10):
            seg = row[c : c + 11]
            if seg == pat_a or seg == pat_b:
                score += 40
    for c in range(size):
        col = [grid[r][c] for r in range(size)]
        for r in range(size - 10):
            seg = col[r : r + 11]
            if seg == pat_a or seg == pat_b:
                score += 40
    # Rule 4: Dark/light ratio deviation from 50%
    dark = sum(sum(row) for row in grid)
    pct = (dark * 100) // (size * size)
    prev5 = (pct // 5) * 5
    next5 = prev5 + 5
    score += min(abs(prev5 - 50) // 5, abs(next5 - 50) // 5) * 10
    return score


def generate_qr_matrix(text: str) -> list[list[bool]]:
    """Generate a boolean QR matrix (True = dark module) for the given UTF-8 text."""
    payload = text.encode("utf-8")
    selected = None
    for spec in _ECC_M_SPECS:
        ver, total_cw = spec[0], spec[1]
        overhead_bits = 4 + (8 if ver < 10 else 16)
        if len(payload) * 8 + overhead_bits <= total_cw * 8:
            selected = spec
            break
    if selected is None:
        raise ValueError("Payload too long for pure-Python QR Versions 1-10.")

    ver, total_cw = selected[0], selected[1]
    data_cw = _encode_byte_data(payload, ver, total_cw)
    all_cw = _interleave_codewords(data_cw, selected)
    base, func = _build_base_matrix(ver)
    _place_codewords(base, func, all_cw)

    best_grid = None
    best_score = 1 << 30
    for mask_idx in range(8):
        cand = _apply_mask_and_format(base, func, mask_idx)
        sc = _penalty_score(cand)
        if sc < best_score:
            best_score = sc
            best_grid = cand

    assert best_grid is not None
    return [[bool(cell) for cell in row] for row in best_grid]


def render_qr_ascii(text: str) -> str:
    """Render compact Unicode half-block QR code for terminal display."""
    mat = generate_qr_matrix(text)
    quiet = 2
    n = len(mat)
    padded = [[False] * (n + quiet * 2) for _ in range(quiet)]
    for row in mat:
        padded.append([False] * quiet + row + [False] * quiet)
    for _ in range(quiet):
        padded.append([False] * (n + quiet * 2))

    lines: list[str] = []
    for r in range(0, len(padded), 2):
        top = padded[r]
        bot = padded[r + 1] if r + 1 < len(padded) else [False] * len(top)
        chars = []
        for t, b in zip(top, bot, strict=True):
            if t and b:
                chars.append("█")
            elif t and not b:
                chars.append("▀")
            elif not t and b:
                chars.append("▄")
            else:
                chars.append(" ")
        lines.append("".join(chars))
    return "\n".join(lines)
