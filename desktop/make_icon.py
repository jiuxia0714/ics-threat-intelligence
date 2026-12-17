from PIL import Image, ImageDraw
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "assets"
OUT.mkdir(exist_ok=True)

S = 1024
img = Image.new("RGBA", (S, S), (0, 0, 0, 0))
d = ImageDraw.Draw(img)

# Rounded square background with a subtle two-tone fill.
d.rounded_rectangle((40, 40, S - 40, S - 40), radius=190, fill=(28, 48, 44, 255))
d.rounded_rectangle((75, 75, S - 75, S - 75), radius=160, outline=(55, 96, 87, 255), width=10)

# Subtle diagonal highlight band.
band = Image.new("RGBA", (S, S), (0, 0, 0, 0))
bd = ImageDraw.Draw(band)
bd.polygon([(0, 760), (1024, 120), (1024, 330), (0, 970)], fill=(255, 255, 255, 10))
img = Image.alpha_composite(img, band)
d = ImageDraw.Draw(img)

# Shield.
shield = [(512, 160), (790, 250), (770, 555), (512, 875), (254, 555), (234, 250)]
d.polygon(shield, fill=(46, 100, 94, 255))
d.line(shield + [shield[0]], fill=(247, 249, 248, 255), width=26, joint="curve")

# Inner shield highlight.
inner = [(512, 235), (710, 300), (696, 525), (512, 760), (328, 525), (314, 300)]
d.polygon(inner, fill=(39, 86, 80, 255))
d.line(inner + [inner[0]], fill=(111, 160, 149, 255), width=8, joint="curve")

# Node-link graph: association between vulnerabilities, tools and assets.
gold = (196, 147, 63, 255)
white = (247, 249, 248, 255)
node_top = (512, 335)
node_left = (392, 470)
node_right = (632, 470)
node_bottom = (512, 610)
for a, b in [(node_top, node_left), (node_top, node_right),
             (node_left, node_bottom), (node_right, node_bottom),
             (node_left, node_right)]:
    d.line([a, b], fill=(214, 230, 224, 255), width=16)

for pt, r, color in [(node_top, 38, gold), (node_left, 32, white),
                     (node_right, 32, white), (node_bottom, 34, gold)]:
    x, y = pt
    d.ellipse((x - r, y - r, x + r, y + r), fill=color)
    d.ellipse((x - r + 10, y - r + 10, x + r - 10, y + r - 10), fill=(30, 57, 52, 255))

# Downsample for crisp icons.
img.resize((512, 512), Image.LANCZOS).save(OUT / "app_icon_512.png")
img.resize((256, 256), Image.LANCZOS).save(OUT / "app_icon_256.png")
sizes = [(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)]
img.resize((256, 256), Image.LANCZOS).save(
    OUT / "app_icon.ico", format="ICO", sizes=sizes
)
print(OUT / "app_icon.ico")
