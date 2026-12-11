"""Make the src/ layout importable even without an editable install.

Also provides a tiny stdlib PNG writer so tests can build screenshot
folders with real PNG bytes (no Pillow or network needed).
"""

import struct
import sys
import zlib
from pathlib import Path

SRC = Path(__file__).resolve().parent.parent / "src"
if SRC.is_dir() and str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def png_bytes(
    width: int = 64, height: int = 48, rgb: tuple[int, int, int] = (200, 30, 30)
) -> bytes:
    """A valid PNG with real IHDR dimensions, built with zlib+struct only."""

    def chunk(kind: bytes, payload: bytes) -> bytes:
        return (
            struct.pack(">I", len(payload))
            + kind
            + payload
            + struct.pack(">I", zlib.crc32(kind + payload) & 0xFFFFFFFF)
        )

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    row = b"\x00" + bytes(rgb) * width
    idat = zlib.compress(row * height)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", idat) + chunk(b"IEND", b"")


def make_png(path: Path, width: int = 64, height: int = 48, rgb=(200, 30, 30)) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(png_bytes(width, height, rgb))
    return path


def _webp_chunk(fourcc: bytes, payload: bytes) -> bytes:
    chunk = fourcc + struct.pack("<I", len(payload)) + payload
    if len(payload) % 2:
        chunk += b"\x00"
    return chunk


def webp_bytes(width: int = 64, height: int = 48, kind: str = "VP8X") -> bytes:
    """Structurally complete WebP bytes (framing-complete, not decoded)."""
    if kind == "VP8X":
        payload = (
            b"\x00\x00\x00\x00"
            + (width - 1).to_bytes(3, "little")
            + (height - 1).to_bytes(3, "little")
        )
        bits = (width - 1) | ((height - 1) << 14)
        image = _webp_chunk(b"VP8L", b"\x2f" + bits.to_bytes(4, "little") + b"\x00")
        body = _webp_chunk(b"VP8X", payload) + image
    elif kind == "VP8L":
        bits = (width - 1) | ((height - 1) << 14)
        payload = b"\x2f" + bits.to_bytes(4, "little") + b"\x00"
        body = _webp_chunk(b"VP8L", payload)
    elif kind == "VP8":
        payload = b"\x00\x00\x00\x9d\x01\x2a" + struct.pack("<HH", width, height) + b"\x00" * 4
        body = _webp_chunk(b"VP8 ", payload)
    else:
        raise ValueError(kind)
    return b"RIFF" + struct.pack("<I", 4 + len(body)) + b"WEBP" + body


def bmp_bytes(
    width: int = 64, height: int = 48, core: bool = False, top_down: bool = False
) -> bytes:
    """Complete 24-bpp BMP bytes with a BITMAPINFOHEADER (or COREHEADER)."""
    if core:
        dib = struct.pack("<IHHHH", 12, width, height, 1, 24)
    else:
        signed_height = -height if top_down else height
        dib = struct.pack("<IiiHH", 40, width, signed_height, 1, 24) + b"\x00" * 24
    stride = ((24 * width + 31) // 32) * 4
    pixels = b"\x00" * (stride * height)
    data_offset = 14 + len(dib)
    file_size = data_offset + len(pixels)
    file_header = (
        b"BM" + struct.pack("<I", file_size) + b"\x00\x00\x00\x00"
        + struct.pack("<I", data_offset)
    )
    return file_header + dib + pixels
