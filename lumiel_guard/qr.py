# SPDX-License-Identifier: AGPL-3.0-only
"""Draws a small QR code as text, so nobody has to type an authenticator key by hand.

Byte mode, error correction level L, versions 1 to 9 (up to 230 bytes). Checked in the tests against codes made by an
independent encoder. The text goes to the terminal only: it holds the key.
"""
from __future__ import annotations

# version: (error correction bytes per block, data bytes of each block)
_BLOCKS = {1: (7, [19]), 2: (10, [34]), 3: (15, [55]), 4: (20, [80]), 5: (26, [108]), 6: (18, [68] * 2), 7: (20, [78] * 2),
           8: (24, [97] * 2), 9: (30, [116] * 2)}
_ALIGN = {1: [], 2: [6, 18], 3: [6, 22], 4: [6, 26], 5: [6, 30], 6: [6, 34], 7: [6, 22, 38], 8: [6, 24, 42], 9: [6, 26, 46]}
_MASKS = (
    lambda y, x: (y + x) % 2 == 0, lambda y, x: y % 2 == 0, lambda y, x: x % 3 == 0, lambda y, x: (y + x) % 3 == 0,
    lambda y, x: (y // 2 + x // 3) % 2 == 0, lambda y, x: y * x % 2 + y * x % 3 == 0,
    lambda y, x: (y * x % 2 + y * x % 3) % 2 == 0, lambda y, x: ((y + x) % 2 + y * x % 3) % 2 == 0,
)


def _times(a: int, b: int) -> int:
    """Product in the field of 256 elements that QR codes use."""
    out = 0
    while b:
        if b & 1:
            out ^= a
        a = (a << 1) ^ (0x11D if a & 0x80 else 0)
        b >>= 1
    return out


def _correction(data: bytes, count: int) -> bytes:
    divisor, root = [1], 1
    for _ in range(count):
        divisor = [a ^ _times(b, root) for a, b in zip(divisor + [0], [0] + divisor)]
        root = _times(root, 2)
    rest = [0] * count
    for byte in data:
        lead = byte ^ rest[0]
        rest = [a ^ _times(d, lead) for a, d in zip(rest[1:] + [0], divisor[1:])]
    return bytes(rest)


def _codewords(data: bytes, version: int) -> bytes:
    count, sizes = _BLOCKS[version]
    room = sum(sizes)
    bits = f"0100{len(data):08b}" + "".join(f"{b:08b}" for b in data)
    bits += "0" * min(4, room * 8 - len(bits))
    bits += "0" * (-len(bits) % 8)
    raw = bytes(int(bits[i:i + 8], 2) for i in range(0, len(bits), 8))
    raw += (b"\xec\x11" * room)[:room - len(raw)]
    blocks, at = [], 0
    for size in sizes:
        blocks.append(raw[at:at + size])
        at += size
    checks = [_correction(b, count) for b in blocks]
    return bytes(b for column in zip(*blocks) for b in column) + bytes(b for column in zip(*checks) for b in column)


def _check_bits(value: int, polynomial: int, count: int) -> int:
    rest = value << count
    for i in range(rest.bit_length() - 1, count - 1, -1):
        if rest >> i & 1:
            rest ^= polynomial << (i - count)
    return value << count | rest


def _penalty(rows: list[list[bool]]) -> int:
    size, score = len(rows), 0
    for lines in (rows, [list(c) for c in zip(*rows)]):
        for line in lines:
            text = "".join("1" if m else "0" for m in line)
            score += sum(len(run) - 2 for run in text.replace("01", "0 1").replace("10", "1 0").split() if len(run) >= 5)
            score += 40 * sum(text.startswith(p, i) for i in range(size - 10) for p in ("10111010000", "00001011101"))
    score += 3 * sum(rows[y][x] == rows[y][x + 1] == rows[y + 1][x] == rows[y + 1][x + 1] for y in range(size - 1) for x in range(size - 1))
    return score + 10 * int(abs(sum(map(sum, rows)) * 20 / size ** 2 - 10))


def matrix(data: bytes, mask: int | None = None) -> list[list[bool]]:
    """Rows of modules, True for dark, without the quiet border."""
    version = next((v for v, (_, sizes) in _BLOCKS.items() if len(data) + 2 <= sum(sizes)), None)
    if version is None:
        raise ValueError("too long for a small QR code")
    size = 17 + 4 * version
    grid: list[list[bool | None]] = [[None] * size for _ in range(size)]
    for top, left in ((0, 0), (0, size - 7), (size - 7, 0)):
        for y in range(-1, 8):
            for x in range(-1, 8):
                if 0 <= top + y < size and 0 <= left + x < size:
                    grid[top + y][left + x] = max(abs(y - 3), abs(x - 3)) in (0, 1, 3)
    for y in _ALIGN[version]:
        for x in _ALIGN[version]:
            if grid[y][x] is None:
                for dy in range(-2, 3):
                    for dx in range(-2, 3):
                        grid[y + dy][x + dx] = max(abs(dy), abs(dx)) != 1
    for i in range(8, size - 8):
        grid[6][i] = grid[i][6] = i % 2 == 0
    if version >= 7:
        info = _check_bits(version, 0x1F25, 12)
        for i in range(18):
            grid[i // 3][size - 11 + i % 3] = grid[size - 11 + i % 3][i // 3] = bool(info >> i & 1)
    # Where the format goes: around the first corner, and a second copy along the other two.
    first = [(i, 8) for i in (0, 1, 2, 3, 4, 5, 7, 8)] + [(8, i) for i in (7, 5, 4, 3, 2, 1, 0)]
    second = [(8, size - 1 - i) for i in range(8)] + [(size - 7 + i, 8) for i in range(7)]
    for y, x in first + second:
        grid[y][x] = False
    grid[size - 8][8] = True
    bits = iter("".join(f"{b:08b}" for b in _codewords(data, version)))
    free = []
    columns = [x for x in range(size - 1, 0, -2) if x > 6] + [5, 3, 1]
    for turn, right in enumerate(columns):
        for y in range(size) if turn % 2 else range(size - 1, -1, -1):
            for x in (right, right - 1):
                if grid[y][x] is None:
                    grid[y][x] = next(bits, "0") == "1"
                    free.append((y, x))

    def masked(number: int) -> list[list[bool]]:
        rows = [[bool(m) for m in row] for row in grid]
        for y, x in free:
            rows[y][x] ^= _MASKS[number](y, x)
        info = _check_bits(0b01 << 3 | number, 0x537, 10) ^ 0x5412
        for spots in (first, second):
            for i, (y, x) in enumerate(spots):
                rows[y][x] = bool(info >> i & 1)
        return rows

    return masked(mask) if mask is not None else min((masked(n) for n in range(8)), key=_penalty)


def as_text(data: str, border: int = 2) -> str:
    """The code in half blocks, two rows per line. Light modules are drawn, because terminals are usually dark."""
    rows = matrix(data.encode("utf-8"))
    width = len(rows) + 2 * border
    light = [[True] * width for _ in range(border)]
    light += [[True] * border + [not m for m in row] + [True] * border for row in rows]
    light += [[True] * width for _ in range(border + (width % 2))]
    return "\n".join("".join(" ▄▀█"[2 * a + b] for a, b in zip(up, down)) for up, down in zip(light[::2], light[1::2]))
