"""Image header inspection: dimensions, mime sniffing, corruption."""

import struct

import pytest
from conftest import bmp_bytes, make_png, png_bytes, webp_bytes

from shotboard.images import inspect_image, scan_shots, sniff_mime


def _sos_bytes() -> bytes:
    # SOS segment for one component, a few scan bytes, and EOI. The scan
    # bytes are filler: framing checks look for SOS/EOI, not entropy.
    payload = b"\x01\x01\x11\x00" + b"\x00\x3f\x00"
    return b"\xff\xda" + struct.pack(">H", len(payload) + 2) + payload + b"\x11\x22\x33\xff\xd9"


def _jpeg_bytes(width: int = 320, height: int = 200) -> bytes:
    # SOI + APP0 segment + SOF0 segment + SOS/scan/EOI; framing-complete.
    app0 = b"\xff\xe0" + struct.pack(">H", 7) + b"JFIF\x00"
    sof_payload = struct.pack(">BHH", 8, height, width) + b"\x01\x01\x11\x00"
    sof0 = b"\xff\xc0" + struct.pack(">H", len(sof_payload) + 2) + sof_payload
    return b"\xff\xd8" + app0 + sof0 + _sos_bytes()


def _gif_bytes(width: int = 17, height: int = 9) -> bytes:
    # Header + logical screen descriptor with a two-entry global
    # colour table, one image descriptor with a single data
    # sub-block, and the trailer.
    return (
        b"GIF89a"
        + struct.pack("<HH", width, height)
        + b"\x80\x00\x00"
        + b"\x0a\x14\x1e\x28\x32\x3c"
        + b"\x2c"
        + struct.pack("<HHHHB", 0, 0, width, height, 0)
        + b"\x02"
        + b"\x01\x00"
        + b"\x00"
        + b"\x3b"
    )


def test_png_dimensions_and_mime(tmp_path):
    path = make_png(tmp_path / "a.png", 64, 48)
    shot = inspect_image(path, "a.png")
    assert (shot.width, shot.height) == (64, 48)
    assert shot.mime == "image/png"
    assert not shot.corrupt
    assert len(shot.sha256) == 64


def test_png_text_file_is_corrupt_not_a_screenshot_size(tmp_path):
    path = tmp_path / "fake.png"
    path.write_bytes(b"hello, not a png")
    shot = inspect_image(path, "fake.png")
    assert shot.corrupt
    assert "not an image" in shot.corrupt_reason
    assert shot.width is None


def test_jpeg_and_gif_dimensions(tmp_path):
    jpg = tmp_path / "a.jpg"
    jpg.write_bytes(_jpeg_bytes())
    shot = inspect_image(jpg, "a.jpg")
    assert (shot.width, shot.height) == (320, 200)
    assert shot.mime == "image/jpeg"
    assert not shot.corrupt

    gif = tmp_path / "b.gif"
    gif.write_bytes(_gif_bytes())
    shot = inspect_image(gif, "b.gif")
    assert (shot.width, shot.height) == (17, 9)


def test_truncated_png_header_is_corrupt(tmp_path):
    path = tmp_path / "trunc.png"
    path.write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00\x00\x00\rIHDR\x00")
    shot = inspect_image(path, "trunc.png")
    assert shot.corrupt
    assert "truncated" in shot.corrupt_reason


def test_wrong_extension_content_is_corrupt(tmp_path):
    path = tmp_path / "actually.png.jpg"
    path.write_bytes(png_bytes(10, 10))
    shot = inspect_image(path, "actually.png.jpg")
    assert shot.corrupt
    assert "image/png" in shot.corrupt_reason


def test_sniff_requires_full_magic():
    assert sniff_mime(b"\x89PNG\r\n\x1a\nrest") == "image/png"
    assert sniff_mime(b"\x89PN") == ""
    assert sniff_mime(b"") == ""
    assert sniff_mime(b"RIFF\x00\x00\x00\x00WEBP") == "image/webp"


def test_scan_skips_non_images_and_reads_recursively(tmp_path):
    make_png(tmp_path / "top.png")
    (tmp_path / "notes.txt").write_text("not a screenshot", encoding="utf-8")
    nested = tmp_path / "sub"
    make_png(nested / "deep.png")

    flat, warnings = scan_shots(tmp_path, recursive=False)
    assert [shot.name for shot in flat] == ["top.png"]
    assert warnings == []

    deep, _warnings = scan_shots(tmp_path, recursive=True)
    assert [shot.rel_path for shot in deep] == ["sub/deep.png", "top.png"]


def test_webp_vp8x_dimensions(tmp_path):
    path = tmp_path / "a.webp"
    path.write_bytes(webp_bytes(300, 200, "VP8X"))
    shot = inspect_image(path, "a.webp")
    assert (shot.width, shot.height) == (300, 200)
    assert shot.mime == "image/webp"
    assert not shot.corrupt


def test_webp_vp8l_and_lossy_dimensions(tmp_path):
    for kind in ("VP8L", "VP8"):
        path = tmp_path / f"{kind}.webp"
        path.write_bytes(webp_bytes(17, 9, kind))
        shot = inspect_image(path, path.name)
        assert (shot.width, shot.height) == (17, 9), kind
        assert not shot.corrupt, kind


def test_bmp_dimensions_info_and_core_headers(tmp_path):
    info = tmp_path / "info.bmp"
    info.write_bytes(bmp_bytes(320, 200))
    shot = inspect_image(info, "info.bmp")
    assert (shot.width, shot.height) == (320, 200)
    assert shot.mime == "image/bmp"
    assert not shot.corrupt

    core = tmp_path / "core.bmp"
    core.write_bytes(bmp_bytes(41, 13, core=True))
    shot = inspect_image(core, "core.bmp")
    assert (shot.width, shot.height) == (41, 13)


def test_bmp_negative_height_is_top_down(tmp_path):
    path = tmp_path / "td.bmp"
    path.write_bytes(bmp_bytes(64, 48, top_down=True))
    shot = inspect_image(path, "td.bmp")
    assert (shot.width, shot.height) == (64, 48)


def test_truncated_and_fake_webp_bmp_are_corrupt(tmp_path):
    truncated = tmp_path / "trunc.webp"
    truncated.write_bytes(webp_bytes(64, 48)[:16])
    shot = inspect_image(truncated, "trunc.webp")
    assert shot.corrupt
    assert "truncated" in shot.corrupt_reason

    fake = tmp_path / "fake.bmp"
    fake.write_bytes(b"BM" + b"\x00" * 4)
    shot = inspect_image(fake, "fake.bmp")
    assert shot.corrupt
    assert shot.width is None

    text_bmp = tmp_path / "notes.bmp"
    text_bmp.write_text("plain text", encoding="utf-8")
    shot = inspect_image(text_bmp, "notes.bmp")
    assert shot.corrupt
    assert "not an image" in shot.corrupt_reason

    text_webp = tmp_path / "notes.webp"
    text_webp.write_text("plain text", encoding="utf-8")
    shot = inspect_image(text_webp, "notes.webp")
    assert shot.corrupt
    assert "not an image" in shot.corrupt_reason


def test_scan_warns_on_a_broken_symlink_screenshot(tmp_path):
    link = tmp_path / "gone.example.com.png"
    try:
        link.symlink_to(tmp_path / "missing-target.png")
    except OSError:
        pytest.skip("cannot create symlinks on this platform")
    shots, warnings = scan_shots(tmp_path)
    assert shots == []
    assert len(warnings) == 1 and "broken symlink" in warnings[0]


def test_jpeg_dimensions_skip_fill_bytes_before_a_marker(tmp_path):
    app0 = b"\xff\xe0" + struct.pack(">H", 7) + b"JFIF\x00"
    sof_payload = struct.pack(">BHH", 8, 200, 320) + b"\x01\x01\x11\x00"
    # Extra 0xFF fill byte before the SOF0 marker, as real encoders emit.
    sof0 = b"\xff\xff\xc0" + struct.pack(">H", len(sof_payload) + 2) + sof_payload
    path = tmp_path / "fill.jpg"
    path.write_bytes(b"\xff\xd8" + app0 + sof0 + _sos_bytes())
    shot = inspect_image(path, "fill.jpg")
    assert (shot.width, shot.height) == (320, 200)
    assert not shot.corrupt


def test_truncated_png_body_without_iend_is_corrupt(tmp_path):
    path = tmp_path / "cut.png"
    path.write_bytes(png_bytes(64, 48)[:-12])  # drop the IEND chunk
    shot = inspect_image(path, "cut.png")
    assert shot.corrupt
    assert "IEND" in shot.corrupt_reason


def test_png_without_idat_and_with_a_bad_crc_are_corrupt(tmp_path):
    payload = png_bytes(64, 48)
    no_idat = tmp_path / "noidat.png"
    no_idat.write_bytes(payload[:33] + payload[-12:])  # IHDR + IEND only
    shot = inspect_image(no_idat, "noidat.png")
    assert shot.corrupt
    assert "IDAT" in shot.corrupt_reason

    bad_crc = bytearray(payload)
    bad_crc[-13] ^= 0xFF  # flip a byte of the IEND CRC
    path = tmp_path / "badcrc.png"
    path.write_bytes(bytes(bad_crc))
    shot = inspect_image(path, "badcrc.png")
    assert shot.corrupt
    assert "CRC" in shot.corrupt_reason


def test_jpeg_without_scan_data_or_eoi_is_corrupt(tmp_path):
    app0 = b"\xff\xe0" + struct.pack(">H", 7) + b"JFIF\x00"
    sof_payload = struct.pack(">BHH", 8, 48, 64) + b"\x01\x01\x11\x00"
    sof0 = b"\xff\xc0" + struct.pack(">H", len(sof_payload) + 2) + sof_payload

    no_scan = tmp_path / "noscan.jpg"
    no_scan.write_bytes(b"\xff\xd8" + app0 + sof0 + b"\xff\xd9")
    shot = inspect_image(no_scan, "noscan.jpg")
    assert shot.corrupt
    assert "scan" in shot.corrupt_reason

    no_eoi = tmp_path / "noeoi.jpg"
    no_eoi.write_bytes(b"\xff\xd8" + app0 + sof0 + _sos_bytes()[:-2])
    shot = inspect_image(no_eoi, "noeoi.jpg")
    assert shot.corrupt
    assert "EOI" in shot.corrupt_reason


def test_gif_without_trailer_is_corrupt(tmp_path):
    path = tmp_path / "cut.gif"
    path.write_bytes(_gif_bytes(17, 9)[:-1])
    shot = inspect_image(path, "cut.gif")
    assert shot.corrupt
    assert "trailer" in shot.corrupt_reason


def test_gif_without_an_image_descriptor_is_corrupt(tmp_path):
    path = tmp_path / "empty.gif"
    payload = _gif_bytes(17, 9)
    # Keep header + screen descriptor + colour table + trailer only.
    path.write_bytes(payload[:19] + b"\x3b")
    shot = inspect_image(path, "empty.gif")
    assert shot.corrupt
    assert "no image descriptor" in shot.corrupt_reason


def test_webp_vp8x_without_image_chunk_is_corrupt(tmp_path):
    payload = (
        b"\x00\x00\x00\x00" + (63).to_bytes(3, "little") + (47).to_bytes(3, "little")
    )
    chunk = b"VP8X" + struct.pack("<I", len(payload)) + payload
    path = tmp_path / "onlyx.webp"
    path.write_bytes(b"RIFF" + struct.pack("<I", 4 + len(chunk)) + b"WEBP" + chunk)
    shot = inspect_image(path, "onlyx.webp")
    assert shot.corrupt
    assert "image chunk" in shot.corrupt_reason

    cut = tmp_path / "cut.webp"
    cut.write_bytes(webp_bytes(64, 48)[:-4])  # RIFF size now beyond EOF
    shot = inspect_image(cut, "cut.webp")
    assert shot.corrupt
    assert "RIFF" in shot.corrupt_reason


def test_bmp_with_truncated_pixel_data_is_corrupt(tmp_path):
    path = tmp_path / "cut.bmp"
    path.write_bytes(bmp_bytes(64, 48)[:-20])
    shot = inspect_image(path, "cut.bmp")
    assert shot.corrupt
    assert "declared file size" in shot.corrupt_reason

    # Declared size matches the truncated file, but the pixel rows the
    # header promises are not all there.
    payload = bytearray(bmp_bytes(64, 48)[:-20])
    payload[2:6] = struct.pack("<I", len(payload))
    path.write_bytes(bytes(payload))
    shot = inspect_image(path, "cut.bmp")
    assert shot.corrupt
    assert "pixel data" in shot.corrupt_reason


def test_identical_bytes_have_identical_hash(tmp_path):
    payload = png_bytes(8, 8, (1, 2, 3))
    first = tmp_path / "one.png"
    second = tmp_path / "two.png"
    first.write_bytes(payload)
    second.write_bytes(payload)
    assert inspect_image(first, "one.png").sha256 == inspect_image(second, "two.png").sha256
