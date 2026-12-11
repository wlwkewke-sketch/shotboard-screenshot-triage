"""HTML board: escaping, self-containment, embedding, link mode."""

import io
import os
import re
from pathlib import Path

import pytest
from conftest import make_png, png_bytes

from shotboard.board import BoardOptions, _relative_src, build_board, render_html
from shotboard.images import scan_shots
from shotboard.model import Entry, ShotFile


def _render(tmp_path, records, options=None, out_name="board.html"):
    shots, warnings = scan_shots(tmp_path)
    opts = options or BoardOptions()
    entries, groups, counts, warnings = build_board(records, shots, None, opts, warnings)
    out_path = tmp_path / "out" / out_name
    page = render_html(entries, groups, counts, warnings, opts, out_path, shots_note="shots")
    return page, entries


def test_hostile_title_is_escaped(tmp_path):
    make_png(tmp_path / "evil.example.com.png")
    records = [
        Entry(
            host="evil.example.com",
            url='https://evil.example.com/"><script>alert(1)</script>',
            title='<script>alert("x")</script> & <b>bold</b>',
            sources=["httpx"],
        )
    ]
    page, _entries = _render(tmp_path, records)
    assert "<script>alert" not in page
    assert "&lt;script&gt;" in page
    assert "&amp;" in page
    # The only script tag is our own filter script at the end.
    assert page.count("<script>") == 1


def test_img_onerror_title_cannot_break_out(tmp_path):
    make_png(tmp_path / "evil.example.com.png")
    records = [
        Entry(
            host="evil.example.com",
            url="https://evil.example.com/",
            title="<img src=x onerror=alert(1)>",
            sources=["httpx"],
        )
    ]
    page, _entries = _render(tmp_path, records)
    assert "<img src=x" not in page
    assert page.count("<img") == 1  # only the real screenshot tag
    assert "&lt;img src=x onerror=alert(1)&gt;" in page


def test_quote_script_title_in_every_field(tmp_path):
    make_png(tmp_path / "evil.example.com.png")
    records = [
        Entry(
            host='evil.example.com"><svg onload=alert(2)>',
            url='javascript:alert(3)',
            final_url='https://evil.example.com/"><script>alert(4)</script>',
            title='"><script>alert(1)</script>',
            webserver='srv"><script>alert(5)</script>',
            tech=['x</div><script>alert(6)</script>'],
            sources=["httpx"],
        )
    ]
    page, _entries = _render(tmp_path, records)
    assert page.count("<script>") == 1  # only our own filter script
    assert "<svg" not in page
    assert '"><script>' not in page
    assert "<script>alert" not in page
    assert 'src="javascript:' not in page
    assert 'href="javascript:' not in page
    assert "&quot;&gt;&lt;script&gt;" in page


def test_hostile_mime_cannot_inject_through_img_src(tmp_path):
    shot_path = tmp_path / "a.example.com.png"
    shot_path.write_bytes(png_bytes(64, 48))
    shot = ShotFile(
        path=shot_path,
        rel_path="a.example.com.png",
        name="a.example.com.png",
        size_bytes=shot_path.stat().st_size,
        sha256="0" * 64,
        mime='image/png"><script>alert(1)</script>',
        width=64,
        height=48,
    )
    entry = Entry(host="a.example.com", url="https://a.example.com/", shot=shot, sources=["httpx"])
    counts = {
        "entries": 1,
        "with_screenshot": 1,
        "orphans": 0,
        "missing_screenshot": 0,
        "corrupt": 0,
        "groups": 1,
        "by_flag": {},
        "by_status": {"200": 1},
    }
    page = render_html(
        [entry], [("g", [entry])], counts, [], BoardOptions(), tmp_path / "board.html"
    )
    assert "<script>alert" not in page
    assert page.count("<script>") == 1
    assert "data:application/octet-stream;base64," in page


def test_hostile_error_favicon_and_count_values_are_escaped(tmp_path):
    # No screenshots: the capture-error and shared-favicon flag details
    # carry the hostile values into the page.
    hostile = '</td></tr><script>alert(7)</script>'
    records = [
        Entry(
            host="a.example.com",
            url="https://a.example.com/",
            error=hostile,
            favicon=hostile,
            issuer=hostile,
            sources=["meta"],
        ),
        Entry(
            host="b.example.com",
            url="https://b.example.com/",
            error=hostile,
            favicon=hostile,
            issuer=hostile,
            sources=["meta"],
        ),
    ]
    page, entries = _render(tmp_path, records)
    assert page.count("<script>") == 1
    assert "<script>alert" not in page
    assert "CAPTURE_ERROR" in page and "SHARED_FAVICON" in page
    # The issuer is JSON-index data only; it is never rendered as HTML.
    assert hostile not in page or "&lt;/td&gt;" in page

    counts = {
        "entries": 1,
        "with_screenshot": 0,
        "orphans": 0,
        "missing_screenshot": 1,
        "corrupt": 0,
        "groups": 1,
        "by_flag": {hostile: hostile},
        "by_status": {hostile: hostile},
    }
    entry = entries[0]
    page = render_html(
        [entry], [("g", [entry])], counts, [], BoardOptions(), tmp_path / "board.html"
    )
    assert page.count("<script>") == 1
    assert "<script>alert" not in page


def test_img_tags_are_lazy_and_src_is_quoted(tmp_path):
    make_png(tmp_path / "a b.example.com.png")
    records = [
        Entry(host="a b.example.com", url="https://a.example.com/", sources=["httpx"])
    ]
    page, _entries = _render(
        tmp_path, records, options=BoardOptions(embed=False), out_name="linked.html"
    )
    assert page.count("<img") == page.count('loading="lazy"')
    assert 'decoding="async"' in page
    assert "<img src=\"a b" not in page  # spaces in filenames are %-quoted
    assert "%20b.example.com.png" in page


def test_no_external_references(tmp_path):
    make_png(tmp_path / "a.example.com.png")
    records = [
        Entry(host="a.example.com", url="https://a.example.com/", title="A", sources=["httpx"])
    ]
    page, _entries = _render(tmp_path, records)
    assert not re.search(r'(src|href)\s*=\s*"https?://', page)
    assert "<link" not in page
    assert "cdn" not in page.lower()
    assert "content-visibility" in page  # off-screen cards cost ~nothing
    assert "Authorized use only" in page


def test_embed_mode_uses_data_uri_link_mode_uses_relative_path(tmp_path):
    make_png(tmp_path / "a.example.com.png")
    records = [Entry(host="a.example.com", url="https://a.example.com/", sources=["httpx"])]
    page, _entries = _render(tmp_path, records)
    assert "data:image/png;base64," in page

    linked, _entries = _render(
        tmp_path, records, options=BoardOptions(embed=False), out_name="linked.html"
    )
    assert "data:image/png;base64," not in linked
    assert "../a.example.com.png" in linked


def test_oversized_image_falls_back_to_link(tmp_path):
    make_png(tmp_path / "big.example.com.png")
    records = [Entry(host="big.example.com", url="https://big.example.com/", sources=["httpx"])]
    page, _entries = _render(
        tmp_path, records, options=BoardOptions(embed=True, max_embed_bytes=10)
    )
    assert "data:image/png;base64," not in page
    assert "big.example.com.png" in page


def test_missing_screenshot_placeholder_and_counts(tmp_path):
    records = [Entry(host="gone.example.com", url="https://gone.example.com/", sources=["httpx"])]
    page, entries = _render(tmp_path, records)
    assert "no screenshot" in page
    assert "MISSING_SCREENSHOT" in page
    assert "gone.example.com" in page
    assert entries[0].shot is None


def test_group_headings_and_flag_summary_render(tmp_path):
    make_png(tmp_path / "a.example.com.png")
    make_png(tmp_path / "b.example.com.png")
    records = [
        Entry(
            host="a.example.com",
            url="https://a.example.com/login",
            title="Login",
            sources=["httpx"],
        ),
        Entry(host="b.example.com", url="https://b.example.com/", title="Login", sources=["httpx"]),
    ]
    page, _entries = _render(tmp_path, records)
    assert "Login (2)" in page
    assert "DUPLICATE_TITLE" in page
    assert "LOGIN_LIKE" in page


def test_board_scales_to_two_thousand_screenshots(tmp_path):
    # Scale smoke test: 2,000 hinted entries sharing one title and one
    # image body (the old per-entry re-sorts and per-shot rescans made
    # this the quadratic case). Link mode keeps the render itself cheap.
    shots_dir = tmp_path / "shots"
    shots_dir.mkdir()
    payload = png_bytes(64, 48)
    records = []
    for index in range(2000):
        host = f"h{index}.example.com"
        (shots_dir / f"{host}.png").write_bytes(payload)
        records.append(
            Entry(
                host=host,
                url=f"https://{host}/",
                title="Welcome",
                screenshot_hint=f"{host}.png",
                sources=["httpx"],
            )
        )
    shots, warnings = scan_shots(shots_dir)
    opts = BoardOptions(embed=False)
    entries, groups, counts, warnings = build_board(records, shots, None, opts, warnings)
    assert warnings == []
    assert counts["entries"] == 2000
    assert counts["with_screenshot"] == 2000
    assert counts["orphans"] == 0
    page = render_html(
        entries, groups, counts, warnings, opts, tmp_path / "board.html", shots_note="shots"
    )
    assert page.count("<article") == 2000
    assert page.count('loading="lazy"') == 2000
    assert "DUPLICATE_TITLE" in page
    assert "DUPLICATE_IMAGE" in page


def _jpeg_file(path, width, height):
    Image = pytest.importorskip("PIL.Image")
    buffer = io.BytesIO()
    Image.new("RGB", (width, height), (10, 20, 30)).save(buffer, format="JPEG")
    path.write_bytes(buffer.getvalue())
    return path


def test_thumb_width_keeps_jpeg_mime_when_already_narrow_enough(tmp_path):
    _jpeg_file(tmp_path / "a.example.com.jpg", 10, 10)
    records = [Entry(host="a.example.com", url="https://a.example.com/", sources=["httpx"])]
    page, _entries = _render(
        tmp_path, records, options=BoardOptions(embed=True, thumb_width=100)
    )
    # Bytes are the original JPEG; labelling them image/png would be wrong.
    assert "data:image/jpeg;base64," in page
    assert "data:image/png;base64," not in page


def test_thumb_width_downscale_is_labelled_png(tmp_path):
    _jpeg_file(tmp_path / "a.example.com.jpg", 300, 100)
    records = [Entry(host="a.example.com", url="https://a.example.com/", sources=["httpx"])]
    page, _entries = _render(
        tmp_path, records, options=BoardOptions(embed=True, thumb_width=100)
    )
    assert "data:image/png;base64," in page
    assert "data:image/jpeg;base64," not in page


@pytest.mark.skipif(os.name != "nt", reason="cross-drive paths are a Windows case")
def test_relative_src_on_another_drive_does_not_raise(tmp_path):
    out_path = tmp_path / "board.html"
    other_drive = "D:" if Path(out_path.drive).drive != "D:" else "E:"
    shot = ShotFile(
        path=Path(other_drive + r"\shots\a.example.com.png"),
        rel_path="a.example.com.png",
        name="a.example.com.png",
        size_bytes=1,
        sha256="0" * 64,
        mime="image/png",
        width=1,
        height=1,
    )
    src = _relative_src(shot, out_path)
    assert src.startswith("file:///" + other_drive + "/")
