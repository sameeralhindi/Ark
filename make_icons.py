"""Draw favicon.ico and logo-64.png (exe + tray icon) to match logo.svg: python make_icons.py  (needs Pillow, which build.bat installs)."""
from PIL import Image, ImageDraw

S = 8
W = 64 * S
img = Image.new("RGBA", (W, W))
grad = Image.new("RGBA", (W, W))
a, b = (0x1f, 0x3a, 0x4d), (0x0b, 0x16, 0x20)
px = grad.load()
for y in range(W):
    for x in range(W):
        t = (x + y) / (2 * W - 2)
        px[x, y] = tuple(round(a[i] + (b[i] - a[i]) * t) for i in range(3)) + (255,)
mask = Image.new("L", (W, W))
ImageDraw.Draw(mask).rounded_rectangle((0, 0, W - 1, W - 1), 10 * S, fill=255)
img.paste(grad, (0, 0), mask)
d = ImageDraw.Draw(img)
s = lambda *v: [round(n * S) for n in v]
grey, teal = (0x9f, 0xb3, 0xc4), (0x2d, 0xd4, 0xbf)
d.rounded_rectangle(s(8, 12, 24, 25), 2 * S, outline=grey, width=round(2.6 * S))
d.rectangle(s(12.5, 25, 19.5, 28.5), fill=grey)
d.rounded_rectangle(s(40, 39, 56, 52), 2 * S, outline=teal, width=round(2.6 * S))
d.rectangle(s(44.5, 35.5, 51.5, 39), fill=teal)
pts = []
for i in range(41):                                  # cubic bezier M16 30 C16 46, 48 18, 48 34
    t = i / 40
    p = [(16, 30), (16, 46), (48, 18), (48, 34)]
    x = sum(c * pp[0] for c, pp in zip(((1 - t) ** 3, 3 * (1 - t) ** 2 * t, 3 * (1 - t) * t * t, t ** 3), p))
    y = sum(c * pp[1] for c, pp in zip(((1 - t) ** 3, 3 * (1 - t) ** 2 * t, 3 * (1 - t) * t * t, t ** 3), p))
    pts.append((x * S, y * S))
d.line(pts, fill=teal, width=round(3.6 * S), joint="curve")
for x, y in (pts[0], pts[-1]):
    r = 1.8 * S
    d.ellipse((x - r, y - r, x + r, y + r), fill=teal)
big = img.resize((256, 256), Image.LANCZOS)
big.save("favicon.ico", sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)])
img.resize((64, 64), Image.LANCZOS).save("logo-64.png")
big.save("logo-readme.png")
print("made favicon.ico, logo-64.png, logo-readme.png")
