#!/usr/bin/env python3
"""Generate icon16.png, icon48.png, icon128.png for the TechVuln Scanner extension.

Stdlib-only (struct + zlib). Draws a stylized shield with an inner check mark on a
dark navy background, then downscales to the smaller icon sizes via nearest-neighbour.
"""

import os
import struct
import zlib

BG     = (15, 17, 23)        # #0f1117
SHIELD = (110, 168, 255)     # #6ea8ff
INNER  = (22, 26, 35)        # #161a23
CHECK  = (91, 215, 163)      # #5bd7a3 (success green)

SIZE = 128
CX = CY = SIZE // 2


def in_shield(x, y):
    # Top half: rounded rectangle from y=22..72, x=24..104
    # Bottom half: triangle tapering to a point at (64, 110)
    if 22 <= y <= 72 and 24 <= x <= 104:
        return True
    if 72 < y <= 110:
        t = (y - 72) / (110 - 72)
        left = 24 + (CX - 24) * t
        right = 104 - (104 - CX) * t
        if left <= x <= right:
            return True
    return False


def in_inner(x, y):
    # Inset by 6 px on each side to give a 2-color shield look.
    if 28 <= y <= 66 and 30 <= x <= 98:
        return True
    if 66 < y <= 102:
        t = (y - 66) / (102 - 66)
        left = 30 + (CX - 30) * t
        right = 98 - (98 - CX) * t
        if left <= x <= right:
            return True
    return False


def on_check(x, y):
    # Two thick line segments approximating a check mark inside the shield.
    # Segment 1: (44, 64) -> (58, 78)
    # Segment 2: (58, 78) -> (90, 46)
    def on_segment(ax, ay, bx, by, px, py, thickness=3):
        # Distance from point (px,py) to line ax,ay -> bx,by.
        vx, vy = bx - ax, by - ay
        wx, wy = px - ax, py - ay
        seg_len_sq = vx * vx + vy * vy
        if seg_len_sq == 0:
            return False
        t = max(0.0, min(1.0, (wx * vx + wy * vy) / seg_len_sq))
        cx, cy = ax + t * vx, ay + t * vy
        dx, dy = px - cx, py - cy
        return (dx * dx + dy * dy) <= thickness * thickness

    return on_segment(44, 64, 58, 78, x, y) or on_segment(58, 78, 90, 46, x, y)


def render_base():
    pixels = []
    for y in range(SIZE):
        row = []
        for x in range(SIZE):
            if on_check(x, y) and in_inner(x, y):
                row.append(CHECK)
            elif in_inner(x, y):
                row.append(INNER)
            elif in_shield(x, y):
                row.append(SHIELD)
            else:
                row.append(BG)
        pixels.append(row)
    return pixels


def resize_nn(pixels, target):
    src = len(pixels)
    out = []
    for y in range(target):
        sy = int(y * src / target)
        row = []
        for x in range(target):
            sx = int(x * src / target)
            row.append(pixels[sy][sx])
        out.append(row)
    return out


def write_png(path, pixels):
    h = len(pixels)
    w = len(pixels[0])
    raw = bytearray()
    for row in pixels:
        raw.append(0)  # filter: None
        for r, g, b in row:
            raw.extend((r, g, b))
    compressed = zlib.compress(bytes(raw), 9)

    def chunk(tag, data):
        out = struct.pack(">I", len(data)) + tag + data
        crc = zlib.crc32(tag + data)
        out += struct.pack(">I", crc)
        return out

    sig = b"\x89PNG\r\n\x1a\n"
    ihdr = struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)  # RGB, 8 bpc
    idat = compressed
    iend = b""
    with open(path, "wb") as f:
        f.write(sig)
        f.write(chunk(b"IHDR", ihdr))
        f.write(chunk(b"IDAT", idat))
        f.write(chunk(b"IEND", iend))


def main():
    out_dir = os.path.join(os.path.dirname(__file__), "..", "icons")
    os.makedirs(out_dir, exist_ok=True)
    base = render_base()
    for size, name in [(128, "icon128.png"), (48, "icon48.png"), (16, "icon16.png")]:
        scaled = base if size == 128 else resize_nn(base, size)
        write_png(os.path.join(out_dir, name), scaled)
        print("wrote", name)


if __name__ == "__main__":
    main()
