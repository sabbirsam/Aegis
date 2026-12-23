"""Draw the Aegis Shield icons (no image libraries needed): the app icon and the tray states.

    python build/make_icons.py      ->  src/aegis/ui/img/{aegis,tray-ok,tray-warn,tray-bad,tray-off}.ico + aegis.png

A teal shield with a white check (protected). Tray variants add a badge in the lower right like Windows Security:
amber "!" (needs attention), red "x" (threat or protection off), grey (paused).
"""
from __future__ import annotations

import math
import struct
import zlib
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "src" / "aegis" / "ui" / "img"
SIZES = (16, 20, 24, 32, 40, 48, 64, 256)
SS = 4  # supersampling per axis

TEAL_TOP, TEAL_BOTTOM = (18, 170, 180), (8, 112, 124)
GREY_TOP, GREY_BOTTOM = (150, 156, 160), (104, 110, 114)
WHITE = (255, 255, 255)
RED, AMBER = (214, 48, 49), (240, 160, 0)


def in_shield(x: float, y: float) -> bool:
    """Unit square, y down. Flat-ish top with rounded shoulders, straight sides, curved point at the bottom."""
    if y < 0.06 or y > 0.96:
        return False
    # top edge dips slightly in the middle
    top = 0.06 + 0.05 * (1 - abs(x - 0.5) * 2) ** 2
    if y < top:
        return False
    half = 0.40
    if y < 0.52:
        w = half
    else:
        t = (y - 0.52) / (0.96 - 0.52)
        w = half * math.cos(t * math.pi / 2) ** 0.9
    return abs(x - 0.5) <= w


def dist_seg(px, py, ax, ay, bx, by) -> float:
    dx, dy = bx - ax, by - ay
    t = max(0.0, min(1.0, ((px - ax) * dx + (py - ay) * dy) / (dx * dx + dy * dy)))
    return math.hypot(px - (ax + t * dx), py - (ay + t * dy))


def render(size: int, badge: str | None, grey: bool = False) -> list[tuple[int, int, int, int]]:
    n = size * SS
    small = size <= 24
    check_w = (0.085 if small else 0.065)
    # badge geometry
    bcx, bcy, br = 0.73, 0.73, (0.27 if small else 0.24)
    shield_scale = 1.0 if badge is None else 0.92
    top, bottom = (GREY_TOP, GREY_BOTTOM) if grey else (TEAL_TOP, TEAL_BOTTOM)
    acc = [[0.0] * 4 for _ in range(size * size)]
    for j in range(n):
        y = (j + 0.5) / n
        for i in range(n):
            x = (i + 0.5) / n
            col = None
            if badge:
                d = math.hypot(x - bcx, y - bcy)
                if d <= br:
                    col = RED if badge == "bad" else AMBER
                    if d >= br - (0.05 if small else 0.035):
                        col = WHITE  # white ring separates the badge from the shield
                    elif badge == "bad":
                        k = br * 0.42
                        if (dist_seg(x, y, bcx - k, bcy - k, bcx + k, bcy + k) < br * 0.17 or
                                dist_seg(x, y, bcx - k, bcy + k, bcx + k, bcy - k) < br * 0.17):
                            col = WHITE
                    else:
                        if dist_seg(x, y, bcx, bcy - br * 0.5, bcx, bcy + br * 0.08) < br * 0.15 or \
                                math.hypot(x - bcx, y - (bcy + br * 0.45)) < br * 0.15:
                            col = (40, 30, 0)
            if col is None:
                sx = 0.5 + (x - 0.5) / shield_scale - (0.04 if badge else 0)
                sy = 0.5 + (y - 0.5) / shield_scale - (0.04 if badge else 0)
                if in_shield(sx, sy):
                    t = sy
                    col = tuple(int(top[c] + (bottom[c] - top[c]) * t) for c in range(3))
                    # check mark
                    if dist_seg(sx, sy, 0.30, 0.50, 0.44, 0.64) < check_w or \
                            dist_seg(sx, sy, 0.44, 0.64, 0.71, 0.34) < check_w:
                        col = WHITE
            if col is not None:
                a = acc[(j // SS) * size + i // SS]
                a[0] += col[0]; a[1] += col[1]; a[2] += col[2]; a[3] += 1
    out = []
    per = SS * SS
    for a in acc:
        if a[3] == 0:
            out.append((0, 0, 0, 0))
        else:
            out.append((round(a[0] / a[3]), round(a[1] / a[3]), round(a[2] / a[3]), round(255 * a[3] / per)))
    return out


def png(size: int, px: list[tuple[int, int, int, int]]) -> bytes:
    raw = b"".join(b"\x00" + bytes(c for p in px[r * size:(r + 1) * size] for c in p) for r in range(size))

    def chunk(tag: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b""))


def bmp_entry(size: int, px: list[tuple[int, int, int, int]]) -> bytes:
    """Small sizes as 32-bit BMP (the most compatible form for tray icons); bottom-up rows, BGRA, empty AND mask."""
    hdr = struct.pack("<IiiHHIIiiII", 40, size, size * 2, 1, 32, 0, 0, 0, 0, 0, 0)
    rows = []
    for r in range(size - 1, -1, -1):
        rows.append(b"".join(bytes((p[2], p[1], p[0], p[3])) for p in px[r * size:(r + 1) * size]))
    mask_row = ((size + 31) // 32) * 4
    return hdr + b"".join(rows) + b"\x00" * (mask_row * size)


def ico(images: list[tuple[int, bytes]]) -> bytes:
    head = struct.pack("<HHH", 0, 1, len(images))
    offset = 6 + 16 * len(images)
    dirs, blobs = b"", b""
    for size, data in images:
        dirs += struct.pack("<BBBBHHII", size % 256, size % 256, 0, 0, 1, 32, len(data), offset + len(blobs))
        blobs += data
    return head + dirs + blobs


def build(name: str, badge: str | None, grey: bool = False, sizes=SIZES) -> None:
    images = []
    for s in sizes:
        px = render(s, badge, grey)
        images.append((s, png(s, px) if s >= 64 else bmp_entry(s, px)))
        if name == "aegis" and s == 256:
            (OUT / "aegis.png").write_bytes(png(s, px))
    (OUT / f"{name}.ico").write_bytes(ico(images))


if __name__ == "__main__":
    OUT.mkdir(parents=True, exist_ok=True)
    build("aegis", None)
    tray = (16, 20, 24, 32, 40, 48)
    build("tray-ok", None, sizes=tray)
    build("tray-warn", "warn", sizes=tray)
    build("tray-bad", "bad", sizes=tray)
    build("tray-off", "bad", grey=True, sizes=tray)
    print("icons written to", OUT)
