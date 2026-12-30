#!/usr/bin/env python3
"""Generate deterministic PNG, ICO and ICNS icons for Tauri builds."""
from pathlib import Path
import struct
import zlib

OUT = Path(__file__).resolve().parents[1] / "src-tauri" / "icons"
OUT.mkdir(parents=True, exist_ok=True)
SIZE = 64

def inside_polygon(x, y, points):
    hit = False
    j = len(points) - 1
    for i, (xi, yi) in enumerate(points):
        xj, yj = points[j]
        if ((yi > y) != (yj > y)) and (x < (xj - xi) * (y - yi) / ((yj - yi) or 1) + xi):
            hit = not hit
        j = i
    return hit

# Flat cobalt tile with a crisp white V mark.
poly = [(12, 15), (21, 15), (32, 43), (43, 15), (52, 15), (36, 52), (28, 52)]
rows = []
for y in range(SIZE):
    row = bytearray([0])
    for x in range(SIZE):
        edge = 5 <= x < 59 and 5 <= y < 59
        if edge:
            rgba = (36, 91, 214, 255)
            if inside_polygon(x + 0.5, y + 0.5, poly):
                rgba = (255, 255, 255, 255)
        else:
            rgba = (0, 0, 0, 0)
        row.extend(rgba)
    rows.append(bytes(row))

def chunk(kind, data):
    return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data) & 0xffffffff)

png = (b"\x89PNG\r\n\x1a\n" +
       chunk(b"IHDR", struct.pack(">2I5B", SIZE, SIZE, 8, 6, 0, 0, 0)) +
       chunk(b"IDAT", zlib.compress(b"".join(rows), 9)) +
       chunk(b"IEND", b""))
(OUT / "icon.png").write_bytes(png)

# Windows ICO containing the PNG payload.
ico_entry = struct.pack("<BBBBHHII", SIZE, SIZE, 0, 0, 1, 32, len(png), 22)
(OUT / "icon.ico").write_bytes(struct.pack("<HHH", 0, 1, 1) + ico_entry + png)

# ICNS with a 64x64 PNG icon element.
icns_chunk = b"icp6" + struct.pack(">I", len(png) + 8) + png
(OUT / "icon.icns").write_bytes(b"icns" + struct.pack(">I", len(icns_chunk) + 8) + icns_chunk)
print("Generated icon.png, icon.ico and icon.icns")
