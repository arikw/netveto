# Draws NetVeto's icon (a blue shield with a white V) into res/netveto.ico (for light taskbars and
# the programs' files) and res/netveto-dark.ico (a lighter blue for dark taskbars). Standard library
# only. Run again after changing the shape: python3 scripts/make-icon.py
import math, struct, zlib

# The shape, in a 32x32 box (the same as the screens' mark in ui/app.js).
def shield_outline():
    # Nearly the whole box: icons by the clock fill theirs, and a smaller shield looked smaller.
    pts = [(16, 1), (29, 5.8), (29, 15)]
    def bez(p0, p1, p2, p3, n=24):
        for i in range(1, n + 1):
            t = i / n; u = 1 - t
            yield (u**3*p0[0] + 3*u*u*t*p1[0] + 3*u*t*t*p2[0] + t**3*p3[0], u**3*p0[1] + 3*u*u*t*p1[1] + 3*u*t*t*p2[1] + t**3*p3[1])
    pts += list(bez((29, 15), (29, 23.2), (23.4, 29.4), (16, 31.2)))
    pts += list(bez((16, 31.2), (8.6, 29.4), (3, 23.2), (3, 15)))
    pts += [(3, 5.8)]
    return pts
SHIELD = shield_outline()
V = [((9.6, 10), (16, 23)), ((16, 23), (22.4, 10))]

def inside(poly, x, y):
    c = False
    for i in range(len(poly)):
        (x1, y1), (x2, y2) = poly[i], poly[i - 1]
        if (y1 > y) != (y2 > y) and x < (x2 - x1) * (y - y1) / (y2 - y1) + x1:
            c = not c
    return c

def seg_dist(px, py, a, b):
    (ax, ay), (bx, by) = a, b
    dx, dy = bx - ax, by - ay
    t = max(0, min(1, ((px - ax) * dx + (py - ay) * dy) / (dx * dx + dy * dy)))
    return math.hypot(px - ax - t * dx, py - ay - t * dy)

def render(size, blue):
    k = 32 / size
    width = 4.4 if size < 20 else 3.8          # a thicker V where pixels are few
    ss = 4                                     # 4x4 samples per pixel
    rows = []
    for y in range(size):
        row = bytearray()
        for x in range(size):
            cov = white = 0
            for sy in range(ss):
                for sx in range(ss):
                    px, py = (x + (sx + .5) / ss) * k, (y + (sy + .5) / ss) * k
                    if inside(SHIELD, px, py):
                        cov += 1
                        if min(seg_dist(px, py, a, b) for a, b in V) <= width / 2:
                            white += 1
            n = ss * ss
            if cov == 0:
                row += bytes(4); continue
            w = white / cov
            r, g, b = (round(blue[i] * (1 - w) + 255 * w) for i in range(3))
            row += bytes((r, g, b, round(255 * cov / n)))
        rows.append(bytes(row))
    return rows

def png(size, rows):
    raw = b''.join(b'\x00' + r for r in rows)
    def chunk(t, d): return struct.pack('>I', len(d)) + t + d + struct.pack('>I', zlib.crc32(t + d) & 0xffffffff)
    return b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', struct.pack('>IIBBBBB', size, size, 8, 6, 0, 0, 0)) + chunk(b'IDAT', zlib.compress(raw, 9)) + chunk(b'IEND', b'')

def ico(path, blue, sizes=(16, 20, 24, 32, 40, 48, 64, 256)):
    images = [png(s, render(s, blue)) for s in sizes]
    head = struct.pack('<HHH', 0, 1, len(sizes))
    offset = 6 + 16 * len(sizes)
    entries = b''
    for s, im in zip(sizes, images):
        entries += struct.pack('<BBBBHHII', s % 256, s % 256, 0, 0, 1, 32, len(im), offset)
        offset += len(im)
    open(path, 'wb').write(head + entries + b''.join(images))

ico('res/netveto.ico', (0x1D, 0x4E, 0xD8))
ico('res/netveto-dark.ico', (0x3B, 0x82, 0xF6))
print('res/netveto.ico, res/netveto-dark.ico')
