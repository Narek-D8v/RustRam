"""Generate RustRam app icons from RAM.webp (no procedural drawing)."""
from pathlib import Path

from PIL import Image

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "RAM.webp"
OUT = ROOT / "app" / "src-tauri" / "icons"
OUT.mkdir(parents=True, exist_ok=True)


def main() -> None:
    if not SRC.exists():
        raise SystemExit(f"source icon not found: {SRC}")

    img = Image.open(SRC).convert("RGBA")

    def resized(size: int) -> Image.Image:
        return img.resize((size, size), Image.LANCZOS)

    png32 = resized(32)
    png128 = resized(128)
    png256 = resized(256)

    png32.save(OUT / "32x32.png", format="PNG")
    png128.save(OUT / "128x128.png", format="PNG")
    png256.save(OUT / "128x128@2x.png", format="PNG")
    png256.save(OUT / "icon.png", format="PNG")

    # UI header logo must come from the same source image.
    ui_logo = ROOT / "app" / "ui" / "logo.png"
    ui_logo.parent.mkdir(parents=True, exist_ok=True)
    png128.save(ui_logo, format="PNG")

    # Multi-size ICO for Windows (used by rustram-app.exe).
    img.save(
        OUT / "icon.ico",
        format="ICO",
        sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)],
    )

    print(f"icons written to {OUT} (source: {SRC.name})")


if __name__ == "__main__":
    main()
