"""Script to generate high-resolution PNG brand assets for CloudSentry in Premium Dark theme."""

from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ASSETS_DIR = Path("assets/brand")
ASSETS_DIR.mkdir(parents=True, exist_ok=True)


def draw_sentry_shield_icon(draw: ImageDraw.ImageDraw, offset_x: float, offset_y: float, scale: float):
    """Draws the geometric CloudSentry shield, cloud circuit, and reticle."""
    def pt(x, y):
        return (offset_x + x * scale, offset_y + y * scale)

    # 1. Shield Hexagon Foundation (Graphite Surface #1A1A1A, Border #3D3A39)
    shield_pts = [
        pt(32, 4),
        pt(58, 17),
        pt(58, 45),
        pt(32, 60),
        pt(6, 45),
        pt(6, 17),
    ]
    draw.polygon(shield_pts, fill=(26, 26, 26, 255), outline=(61, 58, 57, 255), width=max(1, int(2.2 * scale)))

    # 2. Tech accents / Grid Lines
    lines = [
        (pt(32, 7), pt(32, 15)),
        (pt(32, 49), pt(32, 57)),
        (pt(9, 19), pt(17, 23)),
        (pt(55, 19), pt(47, 23)),
        (pt(9, 43), pt(17, 39)),
        (pt(55, 43), pt(47, 39)),
    ]
    for p1, p2 in lines:
        draw.line([p1, p2], fill=(45, 45, 45, 255), width=max(1, int(1.5 * scale)))

    # 3. Geometric Cloud Nodes (Electric Mint #00D992 and #2FD6A1)
    # Cloud base
    draw.line([pt(20, 43), pt(44, 43)], fill=(0, 217, 146, 255), width=max(1, int(2.5 * scale)))
    # Left puff
    draw.arc([pt(14, 27), pt(26, 39)], start=90, end=270, fill=(47, 214, 161, 255), width=max(1, int(2.5 * scale)))
    # Top dome
    draw.arc([pt(20, 19), pt(38, 37)], start=180, end=360, fill=(0, 217, 146, 255), width=max(1, int(2.5 * scale)))
    # Right puff
    draw.arc([pt(38, 23), pt(50, 35)], start=270, end=90, fill=(47, 214, 161, 255), width=max(1, int(2.5 * scale)))

    # 4. Central Sentry Eye & Crosshair
    cx, cy = pt(32, 33)
    r_eye = 4.0 * scale
    draw.ellipse([cx - r_eye, cy - r_eye, cx + r_eye, cy + r_eye], fill=(0, 217, 146, 255))

    r_outer = 8.0 * scale
    draw.ellipse([cx - r_outer, cy - r_outer, cx + r_outer, cy + r_outer], outline=(47, 214, 161, 255), width=max(1, int(1.5 * scale)))

    # Alignment ticks
    draw.line([(cx, cy - 12 * scale), (cx, cy - 9 * scale)], fill=(0, 217, 146, 255), width=max(1, int(1.5 * scale)))
    draw.line([(cx, cy + 9 * scale), (cx, cy + 12 * scale)], fill=(0, 217, 146, 255), width=max(1, int(1.5 * scale)))
    draw.line([(cx - 12 * scale, cy), (cx - 9 * scale, cy)], fill=(0, 217, 146, 255), width=max(1, int(1.5 * scale)))
    draw.line([(cx + 9 * scale, cy), (cx + 12 * scale, cy)], fill=(0, 217, 146, 255), width=max(1, int(1.5 * scale)))


def create_favicon_png():
    """Generates 64x64 crisp PNG favicon in dark graphite and electric mint."""
    size = 128
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)

    # Rounded base square in deep graphite (#101010) with subtle border (#3D3A39)
    draw.rounded_rectangle([4, 4, size - 4, size - 4], radius=24, fill=(16, 16, 16, 255), outline=(61, 58, 57, 255), width=3)
    # Sentry shield inside (scaled to fit nicely)
    draw_sentry_shield_icon(draw, offset_x=16, offset_y=16, scale=1.5)

    # Downscale smoothly to 64x64 for crystal clarity
    favicon_64 = img.resize((64, 64), Image.Resampling.LANCZOS)
    favicon_64.save(ASSETS_DIR / "favicon.png", "PNG")
    print(f"[+] Saved {ASSETS_DIR / 'favicon.png'}")


def create_logo_png():
    """Generates high-resolution horizontal logo PNG (640x128)."""
    width, height = 640, 128
    img = Image.new("RGBA", (width, height), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)

    # Draw icon at 1.7x scale on the left
    draw_sentry_shield_icon(draw, offset_x=16, offset_y=10, scale=1.7)

    # Load system fonts if possible, or fall back cleanly
    try:
        title_font = ImageFont.truetype("arialbd.ttf", 46)
        sub_font = ImageFont.truetype("arial.ttf", 15)
    except Exception:
        try:
            title_font = ImageFont.truetype("segoeui.ttf", 46)
            sub_font = ImageFont.truetype("segoeui.ttf", 15)
        except Exception:
            title_font = ImageFont.load_default()
            sub_font = ImageFont.load_default()

    # Draw Text
    text_x = 138
    # Cloud (White #FFFFFF)
    draw.text((text_x, 26), "Cloud", font=title_font, fill=(255, 255, 255, 255))
    # Sentry (Electric Mint #00D992)
    cloud_width = draw.textlength("Cloud", font=title_font)
    draw.text((text_x + cloud_width, 26), "Sentry", font=title_font, fill=(0, 217, 146, 255))

    # Subtitle (#8B949E)
    sub_text = "C L O U D   S E C U R I T Y   W O R K B E N C H"
    draw.text((text_x + 2, 82), sub_text, font=sub_font, fill=(139, 148, 158, 255))

    img.save(ASSETS_DIR / "cloudsentry_logo.png", "PNG")
    print(f"[+] Saved {ASSETS_DIR / 'cloudsentry_logo.png'}")


if __name__ == "__main__":
    create_favicon_png()
    create_logo_png()
