"""Mathematical calculation and verification of WCAG 2.2 contrast ratios for CloudSentry Premium Dark Design System."""

def hex_to_rgb(hex_str: str) -> tuple[int, int, int]:
    hex_str = hex_str.lstrip("#")
    return int(hex_str[0:2], 16), int(hex_str[2:4], 16), int(hex_str[4:6], 16)


def srgb_to_linear(c_srgb: float) -> float:
    c = c_srgb / 255.0
    if c <= 0.04045:
        return c / 12.92
    return ((c + 0.055) / 1.055) ** 2.4


def relative_luminance(hex_str: str) -> float:
    r, g, b = hex_to_rgb(hex_str)
    r_lin = srgb_to_linear(r)
    g_lin = srgb_to_linear(g)
    b_lin = srgb_to_linear(b)
    return 0.2126 * r_lin + 0.7152 * g_lin + 0.0722 * b_lin


def contrast_ratio(hex1: str, hex2: str) -> float:
    l1 = relative_luminance(hex1)
    l2 = relative_luminance(hex2)
    lighter = max(l1, l2)
    darker = min(l1, l2)
    return (lighter + 0.05) / (darker + 0.05)


COLOR_COMBINATIONS = [
    # Core Typography on Graphite Canvas (#101010) & Surface (#1A1A1A)
    ("Strong Text on Canvas", "#FFFFFF", "#101010", 4.5, "Normal Text"),
    ("Strong Text on Surface", "#FFFFFF", "#1A1A1A", 4.5, "Normal Text"),
    ("Primary Text on Canvas", "#F2F2F2", "#101010", 4.5, "Normal Text"),
    ("Primary Text on Surface", "#F2F2F2", "#1A1A1A", 4.5, "Normal Text"),
    ("Primary Text on Raised Surface", "#F2F2F2", "#222222", 4.5, "Normal Text"),
    ("Secondary Text on Canvas", "#BDBDBD", "#101010", 4.5, "Normal Text"),
    ("Secondary Text on Surface", "#BDBDBD", "#1A1A1A", 4.5, "Normal Text"),
    ("Secondary Text on Raised Surface", "#BDBDBD", "#222222", 4.5, "Normal Text"),
    ("Muted Text on Canvas", "#8B949E", "#101010", 4.5, "Normal Text"),
    ("Muted Text on Surface", "#8B949E", "#1A1A1A", 4.5, "Normal Text"),
    ("Link Text on Canvas", "#64C7E8", "#101010", 4.5, "Normal Text"),
    ("Link Text on Surface", "#64C7E8", "#1A1A1A", 4.5, "Normal Text"),

    # Primary Interactive Accent & Buttons
    ("Dark Text on Electric Mint Button", "#052217", "#00D992", 4.5, "Normal Text"),
    ("Focus Ring on Canvas", "#2FD6A1", "#101010", 3.0, "UI Component"),
    ("Focus Ring on Surface", "#2FD6A1", "#1A1A1A", 3.0, "UI Component"),

    # Semantic Severity & Lifecycle Badges (Dark Mode Dual-Encoded)
    ("Critical Severity Text on BG", "#FF8888", "#35191D", 4.5, "Normal Text"),
    ("High Severity Text on BG", "#FFB86B", "#332316", 4.5, "Normal Text"),
    ("Medium Severity Text on BG", "#F4D06F", "#302A17", 4.5, "Normal Text"),
    ("Low Severity Text on BG", "#7DB8FF", "#17283D", 4.5, "Normal Text"),
    ("Informational Text on BG", "#AAB8C8", "#202A36", 4.5, "Normal Text"),
    ("Verified Fixed Text on BG", "#59D8A8", "#132D26", 4.5, "Normal Text"),
    ("Accepted Risk Text on BG", "#C2ADFF", "#29213A", 4.5, "Normal Text"),
    ("Reopened Text on BG", "#FF9B74", "#36231D", 4.5, "Normal Text"),
]


def main():
    print(f"{'Description':<42} | {'Foreground':<10} | {'Background':<10} | {'Ratio':<8} | {'Required':<8} | {'Status'}")
    print("-" * 95)
    all_pass = True
    for desc, fg, bg, target, req_type in COLOR_COMBINATIONS:
        ratio = contrast_ratio(fg, bg)
        passed = ratio >= target
        status = "PASS" if passed else "FAIL"
        if not passed:
            all_pass = False
        print(f"{desc:<42} | {fg:<10} | {bg:<10} | {ratio:>6.2f}:1 | {target:>6.1f}:1 | {status}")
    print("-" * 95)
    print("All required combinations passed!" if all_pass else "Some combinations failed!")


if __name__ == "__main__":
    main()
