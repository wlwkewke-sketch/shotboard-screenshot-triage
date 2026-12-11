"""Screenshot file inspection with the standard library only.

Dimensions come from container headers (PNG IHDR, JPEG SOF, GIF logical
screen size, WebP chunks, BMP DIB header). A file whose extension promises
one of those formats but whose magic bytes disagree is reported as corrupt
instead of being silently trusted. After the header parses, the container
framing is also walked (PNG chunk lengths/CRCs up to IEND, JPEG segments
up to SOS plus the EOI marker, GIF sub-blocks up to the trailer, WebP
chunk sizes against the RIFF size, BMP declared sizes against the file
size), so a screenshot truncated mid-write is corrupt instead of passing
on its header alone. Entropy-coded image data itself is not decoded.
"""

from __future__ import annotations

import hashlib
import zlib
from io import BytesIO
from pathlib import Path

from shotboard.model import ShotFile

__all__ = [
    "IMAGE_EXTENSIONS",
    "image_dimensions",
    "inspect_image",
    "scan_shots",
    "sha256_file",
    "sniff_mime",
    "thumbnail_bytes",
    "verify_image_body",
]

IMAGE_EXTENSIONS = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp"}

_PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
_HEAD_READ = 262144


def _clean_text(text: str) -> str:
    # Display names come from the filesystem; undecodable bytes arrive as
    # lone surrogates and cannot be written as UTF-8 later.
    return text.encode("utf-8", "replace").decode("utf-8").replace("\x00", "")


def sniff_mime(head: bytes) -> str:
    """Identify an image type from leading bytes, or return ""."""
    if head.startswith(_PNG_SIGNATURE):
        return "image/png"
    if head.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if head.startswith((b"GIF87a", b"GIF89a")):
        return "image/gif"
    if len(head) >= 12 and head[0:4] == b"RIFF" and head[8:12] == b"WEBP":
        return "image/webp"
    if head.startswith(b"BM"):
        return "image/bmp"
    return ""


def _png_dimensions(data: bytes) -> tuple[int, int] | None:
    if len(data) < 24 or not data.startswith(_PNG_SIGNATURE):
        return None
    if data[12:16] != b"IHDR":
        return None
    width = int.from_bytes(data[16:20], "big")
    height = int.from_bytes(data[20:24], "big")
    if width <= 0 or height <= 0:
        return None
    return width, height


_SOF_MARKERS = {
    0xC0,
    0xC1,
    0xC2,
    0xC3,
    0xC5,
    0xC6,
    0xC7,
    0xC9,
    0xCA,
    0xCB,
    0xCD,
    0xCE,
    0xCF,
}


def _jpeg_dimensions(data: bytes) -> tuple[int, int] | None:
    if len(data) < 4 or data[0:2] != b"\xff\xd8":
        return None
    sof_markers = _SOF_MARKERS
    index = 2
    while index + 1 < len(data):
        if data[index] != 0xFF:
            index += 1
            continue
        if data[index + 1] == 0xFF:
            index += 1  # fill byte before a marker
            continue
        marker = data[index + 1]
        index += 2
        if marker in (0xD8, 0xD9, 0x01) or 0xD0 <= marker <= 0xD7:
            continue  # standalone marker, no length field
        if index + 2 > len(data):
            return None
        seg_len = int.from_bytes(data[index : index + 2], "big")
        if seg_len < 2:
            return None
        if marker in sof_markers:
            if index + 7 > len(data):
                return None
            height = int.from_bytes(data[index + 3 : index + 5], "big")
            width = int.from_bytes(data[index + 5 : index + 7], "big")
            if width <= 0 or height <= 0:
                return None
            return width, height
        index += seg_len
    return None


def _gif_dimensions(data: bytes) -> tuple[int, int] | None:
    if len(data) < 10 or not data.startswith((b"GIF87a", b"GIF89a")):
        return None
    width = int.from_bytes(data[6:8], "little")
    height = int.from_bytes(data[8:10], "little")
    if width <= 0 or height <= 0:
        return None
    return width, height


def _webp_dimensions(data: bytes) -> tuple[int, int] | None:
    if len(data) < 12 or data[0:4] != b"RIFF" or data[8:12] != b"WEBP":
        return None
    offset = 12
    while offset + 8 <= len(data):
        fourcc = data[offset : offset + 4]
        size = int.from_bytes(data[offset + 4 : offset + 8], "little")
        start = offset + 8
        end = start + size
        if end > len(data):
            return None
        payload = data[start:end]
        if fourcc == b"VP8X":
            if len(payload) < 10:
                return None
            width = int.from_bytes(payload[4:7], "little") + 1
            height = int.from_bytes(payload[7:10], "little") + 1
            return width, height
        if fourcc == b"VP8L":
            if len(payload) < 5 or payload[0] != 0x2F:
                return None
            bits = int.from_bytes(payload[1:5], "little")
            return (bits & 0x3FFF) + 1, ((bits >> 14) & 0x3FFF) + 1
        if fourcc == b"VP8 ":
            if len(payload) < 10 or payload[3:6] != b"\x9d\x01\x2a":
                return None
            width = int.from_bytes(payload[6:8], "little") & 0x3FFF
            height = int.from_bytes(payload[8:10], "little") & 0x3FFF
            if width <= 0 or height <= 0:
                return None
            return width, height
        offset = end + (size % 2)
    return None


def _bmp_dimensions(data: bytes) -> tuple[int, int] | None:
    if len(data) < 18 or not data.startswith(b"BM"):
        return None
    dib_size = int.from_bytes(data[14:18], "little")
    if dib_size == 12:  # BITMAPCOREHEADER: 16-bit dimensions
        if len(data) < 22:
            return None
        width = int.from_bytes(data[18:20], "little")
        height = int.from_bytes(data[20:22], "little")
        if width <= 0 or height <= 0:
            return None
        return width, height
    if dib_size >= 40:  # BITMAPINFOHEADER and later: signed 32-bit, height may be negative
        if len(data) < 26:
            return None
        width = int.from_bytes(data[18:22], "little", signed=True)
        height = int.from_bytes(data[22:26], "little", signed=True)
        if width <= 0 or height == 0:
            return None
        return width, abs(height)
    return None


def image_dimensions(mime: str, data: bytes) -> tuple[int, int] | None:
    """Parse width/height from a PNG, JPEG, GIF, WebP, or BMP header."""
    if mime == "image/png":
        return _png_dimensions(data)
    if mime == "image/jpeg":
        return _jpeg_dimensions(data)
    if mime == "image/gif":
        return _gif_dimensions(data)
    if mime == "image/webp":
        return _webp_dimensions(data)
    if mime == "image/bmp":
        return _bmp_dimensions(data)
    return None


def _verify_png(path: Path, size: int) -> str:
    with path.open("rb") as handle:
        handle.seek(len(_PNG_SIGNATURE))
        first = True
        seen_idat = False
        while True:
            header = handle.read(8)
            if len(header) < 8:
                return "truncated PNG (missing IEND chunk)"
            length = int.from_bytes(header[0:4], "big")
            ctype = header[4:8]
            if not ctype.isalpha():
                return "malformed PNG chunk type"
            if first and (ctype != b"IHDR" or length != 13):
                return "malformed PNG (first chunk is not a 13-byte IHDR)"
            if length + 4 > size - handle.tell():
                return "truncated PNG chunk data"
            crc = zlib.crc32(ctype)
            remaining = length
            while remaining:
                chunk = handle.read(min(65536, remaining))
                if not chunk:
                    return "truncated PNG chunk data"
                crc = zlib.crc32(chunk, crc)
                remaining -= len(chunk)
            crc_bytes = handle.read(4)
            if len(crc_bytes) < 4:
                return "truncated PNG chunk data"
            if int.from_bytes(crc_bytes, "big") != crc & 0xFFFFFFFF:
                return f"PNG {ctype.decode('ascii', 'replace')} chunk CRC mismatch"
            if ctype == b"IDAT":
                seen_idat = True
            first = False
            if ctype == b"IEND":
                if length != 0:
                    return "malformed PNG IEND chunk"
                if not seen_idat:
                    return "malformed PNG (no IDAT chunk)"
                return ""


def _verify_jpeg(path: Path, size: int) -> str:
    with path.open("rb") as handle:
        handle.seek(2)  # past SOI; sniffing already matched the magic
        while True:
            byte = handle.read(1)
            while byte and byte != b"\xff":
                byte = handle.read(1)
            if not byte:
                return "truncated JPEG (missing scan data)"
            marker_byte = handle.read(1)
            while marker_byte == b"\xff":  # fill bytes before a marker
                marker_byte = handle.read(1)
            if not marker_byte:
                return "truncated JPEG marker"
            marker = marker_byte[0]
            if marker == 0x00:
                return "malformed JPEG (stuffed byte outside scan data)"
            if marker == 0xD9:
                return "truncated JPEG (missing scan data)"
            if marker in (0x01, 0xD8) or 0xD0 <= marker <= 0xD7:
                continue  # standalone markers carry no length field
            length_bytes = handle.read(2)
            if len(length_bytes) < 2:
                return "truncated JPEG segment"
            seg_len = int.from_bytes(length_bytes, "big")
            if seg_len < 2:
                return "malformed JPEG segment length"
            if marker in _SOF_MARKERS and seg_len < 6:
                return "malformed JPEG SOF segment"
            if marker == 0xDA and seg_len < 8:
                return "malformed JPEG SOS segment"
            if handle.tell() + (seg_len - 2) > size:
                return "truncated JPEG segment"
            if marker == 0xDA:
                break  # SOS header done; entropy-coded data follows
            handle.seek(seg_len - 2, 1)
        # A complete file ends with EOI (FF D9), possibly followed by
        # padding decoders ignore. A file cut mid-scan has neither.
        tail_len = min(size, 8192)
        handle.seek(size - tail_len)
        tail = handle.read().rstrip(b"\x00\xff\r\n\t ")
        if tail.endswith(b"\xff\xd9") or b"\xff\xd9" in tail:
            return ""
        return "truncated JPEG (missing EOI marker)"


def _verify_gif(path: Path) -> str:
    with path.open("rb") as handle:
        handle.seek(6)
        screen = handle.read(7)
        if len(screen) < 7:
            return "truncated GIF header"
        # LSD layout after width/height: packed, background, aspect.
        if screen[4] & 0x80:  # global colour table flag
            handle.seek(3 * 2 ** ((screen[4] & 0x07) + 1), 1)

        def consume_sub_blocks() -> bool:
            while True:
                size_byte = handle.read(1)
                if not size_byte:
                    return False
                count = size_byte[0]
                if count == 0:
                    return True
                handle.seek(count, 1)

        seen_image = False
        while True:
            block_byte = handle.read(1)
            if not block_byte:
                return "truncated GIF (missing trailer)"
            block = block_byte[0]
            if block == 0x3B:  # trailer
                if not seen_image:
                    return "malformed GIF (no image descriptor)"
                return ""
            if block == 0x21:  # extension: label byte, then sub-blocks
                if not handle.read(1):
                    return "truncated GIF extension"
                if not consume_sub_blocks():
                    return "truncated GIF extension data"
            elif block == 0x2C:  # image descriptor
                seen_image = True
                descriptor = handle.read(9)
                if len(descriptor) < 9:
                    return "truncated GIF image descriptor"
                if descriptor[8] & 0x80:  # local colour table
                    handle.seek(3 * 2 ** ((descriptor[8] & 0x07) + 1), 1)
                if not handle.read(1):  # LZW minimum code size
                    return "truncated GIF image data"
                if not consume_sub_blocks():
                    return "truncated GIF image data"
            else:
                return f"malformed GIF block 0x{block:02X}"


def _verify_webp(path: Path, size: int) -> str:
    with path.open("rb") as handle:
        header = handle.read(12)
        if len(header) < 12:
            return "truncated WebP header"
        riff_end = 8 + int.from_bytes(header[4:8], "little")
        if riff_end < 12:
            return "malformed WebP RIFF size"
        if riff_end > size:
            return "truncated WebP (RIFF size beyond end of file)"
        seen_image = False
        offset = 12
        while offset < riff_end:
            if offset + 8 > riff_end:
                return "truncated WebP chunk header"
            handle.seek(offset)
            chunk_header = handle.read(8)
            if len(chunk_header) < 8:
                return "truncated WebP chunk header"
            fourcc = chunk_header[0:4]
            chunk_size = int.from_bytes(chunk_header[4:8], "little")
            end = offset + 8 + chunk_size
            if end > riff_end:
                return "truncated WebP chunk"
            if fourcc == b"VP8X" and chunk_size < 10:
                return "malformed WebP VP8X chunk"
            if fourcc in (b"VP8 ", b"VP8L", b"ANIM"):
                seen_image = True
            offset = end + (chunk_size % 2)
        # offset == riff_end + 1 is the pad byte of a final odd chunk
        # that the RIFF size does not count; anything else is complete.
        if not seen_image:
            return "truncated WebP (missing image chunk)"
        return ""


def _verify_bmp(head: bytes, size: int) -> str:
    if len(head) < 26:
        return "truncated BMP header"
    declared_size = int.from_bytes(head[2:6], "little")
    if declared_size > size:
        return "truncated BMP (declared file size beyond end of file)"
    data_offset = int.from_bytes(head[10:14], "little")
    dib_size = int.from_bytes(head[14:18], "little")
    if dib_size == 12:  # BITMAPCOREHEADER
        width = int.from_bytes(head[18:20], "little")
        height = int.from_bytes(head[20:22], "little")
        planes = int.from_bytes(head[22:24], "little")
        bit_count = int.from_bytes(head[24:26], "little")
        compression = 0
    elif dib_size >= 40:  # BITMAPINFOHEADER and later
        if len(head) < 54:
            return "truncated BMP header"
        width = int.from_bytes(head[18:22], "little", signed=True)
        height = int.from_bytes(head[22:26], "little", signed=True)
        planes = int.from_bytes(head[26:28], "little")
        bit_count = int.from_bytes(head[28:30], "little")
        compression = int.from_bytes(head[30:34], "little")
    else:
        return "malformed BMP DIB header size"
    if planes != 1:
        return "malformed BMP header (plane count is not 1)"
    if data_offset > size:
        return "truncated BMP (pixel data offset beyond end of file)"
    if compression == 0 and bit_count > 0:
        # BI_RGB: rows are padded to 32 bits. Only enforce the pixel
        # size when the header names a sane data offset and bit count.
        if bit_count not in (1, 4, 8, 16, 24, 32):
            return "malformed BMP header (unsupported bit count)"
        if data_offset >= 14 + dib_size:
            stride = ((bit_count * width + 31) // 32) * 4
            if data_offset + stride * abs(height) > size:
                return "truncated BMP pixel data"
    return ""


def verify_image_body(path: Path, mime: str, size: int, head: bytes) -> str:
    """Walk the container framing of an image file.

    Returns a corruption reason, or "" when the framing is complete.
    ``head`` is the leading bytes already read by the caller (BMP
    checks need only the header); the other formats stream the file.
    """
    if mime == "image/png":
        return _verify_png(path, size)
    if mime == "image/jpeg":
        return _verify_jpeg(path, size)
    if mime == "image/gif":
        return _verify_gif(path)
    if mime == "image/webp":
        return _verify_webp(path, size)
    if mime == "image/bmp":
        return _verify_bmp(head, size)
    return ""


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def inspect_image(path: Path, rel_path: str) -> ShotFile:
    size = path.stat().st_size
    with path.open("rb") as handle:
        head = handle.read(_HEAD_READ)
    mime = sniff_mime(head)
    suffix = path.suffix.lower()
    expected = {
        ".png": "image/png",
        ".jpg": "image/jpeg",
        ".jpeg": "image/jpeg",
        ".gif": "image/gif",
        ".webp": "image/webp",
        ".bmp": "image/bmp",
    }.get(suffix)
    width = height = None
    corrupt_reason = ""
    if expected is not None and mime != expected:
        if mime:
            corrupt_reason = f"extension says {suffix} but content is {mime}"
        else:
            corrupt_reason = f"extension says {suffix} but content is not an image"
    elif mime:
        dims = image_dimensions(mime, head)
        if dims is not None:
            width, height = dims
        elif expected is not None:
            corrupt_reason = f"truncated {mime.split('/')[-1].upper()} header"
        if not corrupt_reason:
            corrupt_reason = verify_image_body(path, mime, size, head)
    elif expected is not None:
        corrupt_reason = "unrecognized image content"
    return ShotFile(
        path=path,
        rel_path=_clean_text(rel_path),
        name=_clean_text(path.name),
        size_bytes=size,
        sha256=sha256_file(path),
        mime=mime,
        width=width,
        height=height,
        corrupt_reason=corrupt_reason,
    )


def scan_shots(root: Path, recursive: bool = False) -> tuple[list, list[str]]:
    """Collect image files under ``root``. Returns (shots, warnings)."""
    warnings: list[str] = []
    candidates = sorted(root.rglob("*")) if recursive else sorted(root.iterdir())
    shots = []
    for path in candidates:
        if path.suffix.lower() not in IMAGE_EXTENSIONS:
            continue
        if path.is_symlink() and not path.exists():
            warnings.append(f"cannot read screenshot {path}: broken symlink")
            continue
        if not path.is_file():
            continue
        try:
            rel = path.relative_to(root).as_posix()
            shots.append(inspect_image(path, rel))
        except OSError as exc:
            warnings.append(f"cannot read screenshot {path}: {exc}")
    shots.sort(key=lambda shot: shot.rel_path.lower())
    return shots, warnings


def thumbnail_bytes(data: bytes, max_width: int) -> bytes | None:
    """Downscale an image to PNG bytes when Pillow is available, else None."""
    if max_width <= 0:
        return None
    try:
        from PIL import Image
    except ImportError:
        return None
    try:
        with Image.open(BytesIO(data)) as image:
            if image.width <= max_width:
                return data
            resized = image.convert("RGB") if image.mode not in ("RGB", "L") else image
            height = max(1, round(image.height * max_width / image.width))
            resized = resized.resize((max_width, height), Image.LANCZOS)
            out = BytesIO()
            resized.save(out, format="PNG")
            return out.getvalue()
    except Exception:  # noqa: BLE001 - a bad image must not sink the board
        return None
