"""Render logo.svg into favicon.ico (exe icon), logo-64.png (tray) and logo-readme.png: python make_icons.py
Uses Microsoft Edge in headless mode for an exact SVG render (Edge is on every Windows 10/11 PC) and Pillow to resize."""
import os, subprocess, tempfile
from PIL import Image

HERE = os.path.dirname(os.path.abspath(__file__))
EDGES = [r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe", r"C:\Program Files\Microsoft\Edge\Application\msedge.exe"]


def render(size=512):
    edge = next((p for p in EDGES if os.path.exists(p)), None)
    if edge is None:
        raise SystemExit("Microsoft Edge not found: keep the existing icon files.")
    tmp = tempfile.mkdtemp()
    page, shot = os.path.join(tmp, "icon.html"), os.path.join(tmp, "icon.png")
    with open(os.path.join(HERE, "logo.svg"), encoding="utf-8") as f:
        svg = f.read()
    with open(page, "w", encoding="utf-8") as f:
        f.write(f'<html><body style="margin:0;background:transparent"><div style="width:{size}px;height:{size}px">'
                f'{svg.replace("<svg ", f"<svg width={chr(34)}{size}{chr(34)} height={chr(34)}{size}{chr(34)} ", 1)}</div></body></html>')
    subprocess.run([edge, "--headless=new", "--disable-gpu", "--default-background-color=00000000", "--hide-scrollbars",
                    f"--screenshot={shot}", f"--window-size={size},{size}", "file:///" + page.replace(os.sep, "/")],
                   check=True, capture_output=True, timeout=90)
    return Image.open(shot).convert("RGBA")


if __name__ == "__main__":
    img = render()
    big = img.resize((256, 256), Image.LANCZOS)
    big.save(os.path.join(HERE, "favicon.ico"), sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)])
    img.resize((64, 64), Image.LANCZOS).save(os.path.join(HERE, "logo-64.png"))
    big.save(os.path.join(HERE, "logo-readme.png"))
    print("made favicon.ico, logo-64.png, logo-readme.png")
