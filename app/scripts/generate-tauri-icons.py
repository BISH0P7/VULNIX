#!/usr/bin/env python3
"""Create VULNIX native icon assets using the supplied monochrome mark."""
import struct
import zlib
from pathlib import Path

OUT = Path(__file__).resolve().parents[1] / "src-tauri" / "icons"
OUT.mkdir(parents=True, exist_ok=True)
N = 64
pixels = [[(0, 0, 0, 255) for _ in range(N)] for _ in range(N)]

def polygon(points, color):
    ymin = max(0, min(y for _, y in points))
    ymax = min(N - 1, max(y for _, y in points))
    for y in range(ymin, ymax + 1):
        xs = []
        for i, (x1, y1) in enumerate(points):
            x2, y2 = points[(i + 1) % len(points)]
            if y1 == y2:
                continue
            if min(y1, y2) <= y < max(y1, y2):
                xs.append(x1 + (y - y1) * (x2 - x1) / (y2 - y1))
        xs.sort()
        for left, right in zip(xs[0::2], xs[1::2], strict=False):
            for x in range(max(0, int(left)), min(N, int(right) + 1)):
                pixels[y][x] = color

WHITE = (255, 255, 255, 255)
# Folded document silhouette and black inset.
polygon([(10, 8), (39, 8), (39, 13), (44, 13), (44, 18),
         (49, 18), (49, 23), (54, 23), (54, 55), (10, 55)], WHITE)
polygon([(15, 13), (38, 13), (38, 18), (43, 18), (43, 23),
         (48, 23), (48, 28), (50, 28), (50, 50), (15, 50)],
        (0, 0, 0, 255))
# Eye and pixelated frown from the reference mark.
for y in range(25, 34):
    for x in range(23, 28):
        pixels[y][x] = WHITE
for y in range(39, 42):
    for x in range(23, 41):
        pixels[y][x] = WHITE
for y in range(42, 46):
    for x in range(19, 24):
        pixels[y][x] = WHITE
    for x in range(40, 45):
        pixels[y][x] = WHITE

def chunk(kind, data):
    checksum = zlib.crc32(kind + data) & 0xffffffff
    return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", checksum)

rows = b"".join(b"\x00" + bytes(channel for px in row for channel in px) for row in pixels)
png = (b"\x89PNG\r\n\x1a\n" +
       chunk(b"IHDR", struct.pack(">2I5B", N, N, 8, 6, 0, 0, 0)) +
       chunk(b"IDAT", zlib.compress(rows, 9)) +
       chunk(b"IEND", b""))
(OUT / "icon.png").write_bytes(png)
ico_entry = struct.pack("<BBBBHHII", N, N, 0, 0, 1, 32, len(png), 22)
(OUT / "icon.ico").write_bytes(struct.pack("<HHH", 0, 1, 1) + ico_entry + png)
icns_chunk = b"icp6" + struct.pack(">I", len(png) + 8) + png
(OUT / "icon.icns").write_bytes(b"icns" + struct.pack(">I", len(icns_chunk) + 8) + icns_chunk)
print("Generated VULNIX icon.png, icon.ico and icon.icns")
