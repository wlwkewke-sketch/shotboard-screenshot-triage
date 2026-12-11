"""Flag rules: cohorts, duplicates, corruption, scope. One flag per code."""

from conftest import bmp_bytes, make_png, png_bytes, webp_bytes

from shotboard.board import BoardOptions, build_board, group_entries
from shotboard.images import scan_shots
from shotboard.model import Entry
from shotboard.scope import Scope


def _run(tmp_path, records, options=None):
    shots, warnings = scan_shots(tmp_path)
    entries, _groups, _counts, _w = build_board(
        records, shots, None, options or BoardOptions(), warnings
    )
    return {entry.host: entry for entry in entries if entry.url or entry.host}


def _flags(entry):
    return {flag.code: flag for flag in entry.flags}


def test_login_like_is_word_anchored(tmp_path):
    records = [
        Entry(
            host="a.example.com",
            url="https://a.example.com/login",
            title="Welcome",
            sources=["httpx"],
        ),
        Entry(
            host="b.example.com",
            url="https://b.example.com/",
            title="Sign in to Example",
            sources=["httpx"],
        ),
        Entry(
            host="c.example.com",
            url="https://c.example.com/",
            title="Catalogin shoes sale",
            sources=["httpx"],
        ),
        Entry(
            host="auth.example.com",
            url="https://auth.example.com/",
            title="Home",
            sources=["httpx"],
        ),
    ]
    by_host = _run(tmp_path, records)
    assert "LOGIN_LIKE" in _flags(by_host["a.example.com"])
    assert "LOGIN_LIKE" in _flags(by_host["b.example.com"])
    assert "LOGIN_LIKE" not in _flags(by_host["c.example.com"])  # substring trap
    assert "LOGIN_LIKE" in _flags(by_host["auth.example.com"])  # host label counts


def test_login_evidence_merges_title_and_url_into_one_flag(tmp_path):
    records = [
        Entry(
            host="a.example.com",
            url="https://a.example.com/login",
            title="Login",
            sources=["httpx"],
        )
    ]
    by_host = _run(tmp_path, records)
    login_flags = [flag for flag in by_host["a.example.com"].flags if flag.code == "LOGIN_LIKE"]
    assert len(login_flags) == 1
    assert "title term" in login_flags[0].detail
    assert "URL term" in login_flags[0].detail


def test_error_page_by_status_and_by_title(tmp_path):
    records = [
        Entry(host="a.example.com", url="https://a.example.com/", status=500, sources=["httpx"]),
        Entry(
            host="b.example.com",
            url="https://b.example.com/",
            title="403 Forbidden",
            sources=["httpx"],
        ),
        Entry(
            host="c.example.com",
            url="https://c.example.com/",
            title="Everything fine",
            status=200,
            sources=["httpx"],
        ),
    ]
    by_host = _run(tmp_path, records)
    assert _flags(by_host["a.example.com"])["ERROR_PAGE"].detail == "status 500"
    assert "403" in _flags(by_host["b.example.com"])["ERROR_PAGE"].detail
    assert "ERROR_PAGE" not in _flags(by_host["c.example.com"])


def test_directory_listing_and_redirect(tmp_path):
    records = [
        Entry(
            host="files.example.com",
            url="https://files.example.com/",
            title="Index of /files",
            sources=["httpx"],
        ),
        Entry(
            host="old.example.com",
            url="http://old.example.com/start",
            final_url="https://sso.example.com/login",
            status=200,
            sources=["httpx"],
        ),
        Entry(
            host="same.example.com",
            url="https://same.example.com/",
            final_url="https://same.example.com/",
            status=200,
            sources=["httpx"],
        ),
    ]
    by_host = _run(tmp_path, records)
    assert "DIRECTORY_LISTING" in _flags(by_host["files.example.com"])
    redirect = _flags(by_host["old.example.com"])["REDIRECT"]
    assert "sso.example.com/login" in redirect.detail
    assert "REDIRECT" not in _flags(by_host["same.example.com"])


def test_duplicate_title_and_favicon_are_cross_host_only(tmp_path):
    records = [
        Entry(
            host="a.example.com",
            url="https://a.example.com/",
            title="Welcome",
            favicon="samefav",
            sources=["httpx"],
        ),
        Entry(
            host="b.example.com",
            url="https://b.example.com/",
            title="Welcome",
            favicon="samefav",
            sources=["httpx"],
        ),
        Entry(
            host="c.example.com",
            url="https://c.example.com/one",
            title="Solo",
            favicon="unique",
            sources=["httpx"],
        ),
        Entry(
            host="c.example.com",
            url="https://c.example.com/two",
            title="Solo",
            favicon="unique",
            sources=["httpx"],
        ),
    ]
    by_host = _run(tmp_path, records)
    dup = _flags(by_host["a.example.com"])["DUPLICATE_TITLE"]
    assert "b.example.com" in dup.detail
    assert "SHARED_FAVICON" in _flags(by_host["a.example.com"])
    # Same host twice: not a cross-host duplicate.
    for entry in by_host.values():
        if entry.host == "c.example.com":
            assert "DUPLICATE_TITLE" not in _flags(entry)


def test_duplicate_image_tiny_and_corrupt(tmp_path):
    payload = png_bytes(64, 48, (9, 9, 9))
    (tmp_path / "a.example.com.png").write_bytes(payload)
    (tmp_path / "b.example.com.png").write_bytes(payload)
    make_png(tmp_path / "c.example.com.png", 1, 1)
    (tmp_path / "d.example.com.png").write_bytes(b"not an image")
    records = [
        Entry(host="a.example.com", url="https://a.example.com/", sources=["httpx"]),
        Entry(host="b.example.com", url="https://b.example.com/", sources=["httpx"]),
        Entry(host="c.example.com", url="https://c.example.com/", sources=["httpx"]),
        Entry(host="d.example.com", url="https://d.example.com/", sources=["httpx"]),
    ]
    by_host = _run(tmp_path, records)
    assert "DUPLICATE_IMAGE" in _flags(by_host["a.example.com"])
    assert "DUPLICATE_IMAGE" in _flags(by_host["b.example.com"])
    assert "TINY_IMAGE" in _flags(by_host["c.example.com"])
    corrupt = _flags(by_host["d.example.com"])["CORRUPT_IMAGE"]
    assert "not an image" in corrupt.detail
    # Corrupt must not cascade into a second image-quality flag.
    assert "TINY_IMAGE" not in _flags(by_host["d.example.com"])


def test_tiny_webp_and_bmp_are_flagged(tmp_path):
    (tmp_path / "tiny.example.com.webp").write_bytes(webp_bytes(1, 1))
    (tmp_path / "small.example.com.bmp").write_bytes(bmp_bytes(20, 20))
    records = [
        Entry(host="tiny.example.com", url="https://tiny.example.com/", sources=["httpx"]),
        Entry(host="small.example.com", url="https://small.example.com/", sources=["httpx"]),
    ]
    by_host = _run(tmp_path, records)
    assert "TINY_IMAGE" in _flags(by_host["tiny.example.com"])
    assert "1x1" in _flags(by_host["tiny.example.com"])["TINY_IMAGE"].detail
    assert "TINY_IMAGE" in _flags(by_host["small.example.com"])
    assert "CORRUPT_IMAGE" not in _flags(by_host["tiny.example.com"])


def test_identical_corrupt_files_are_not_duplicate_screenshots(tmp_path):
    (tmp_path / "a.example.com.png").write_bytes(b"definitely not a png")
    (tmp_path / "b.example.com.png").write_bytes(b"definitely not a png")
    records = [
        Entry(host="a.example.com", url="https://a.example.com/", sources=["httpx"]),
        Entry(host="b.example.com", url="https://b.example.com/", sources=["httpx"]),
    ]
    by_host = _run(tmp_path, records)
    for host in ("a.example.com", "b.example.com"):
        flags = _flags(by_host[host])
        assert "CORRUPT_IMAGE" in flags
        assert "DUPLICATE_IMAGE" not in flags
        assert "TINY_IMAGE" not in flags


def test_capture_error_replaces_missing_screenshot(tmp_path):
    records = [
        Entry(
            host="err.example.com",
            url="https://err.example.com/",
            error="capture timeout",
            sources=["meta"],
        )
    ]
    by_host = _run(tmp_path, records)
    flags = _flags(by_host["err.example.com"])
    assert flags["CAPTURE_ERROR"].detail == "capture timeout"
    assert "MISSING_SCREENSHOT" not in flags


def test_out_of_scope_flag_only_when_scope_supplied(tmp_path):
    records = [
        Entry(host="in.example.com", url="https://in.example.com/", sources=["httpx"]),
        Entry(host="out.other.com", url="https://out.other.com/", sources=["httpx"]),
    ]
    plain = _run(tmp_path, records)
    assert "OUT_OF_SCOPE" not in _flags(plain["out.other.com"])

    scoped = _run(tmp_path, records, BoardOptions(scope=Scope(["*.example.com"])))
    assert "OUT_OF_SCOPE" in _flags(scoped["out.other.com"])
    assert "OUT_OF_SCOPE" not in _flags(scoped["in.example.com"])


def test_grouping_modes(tmp_path):
    records = [
        Entry(
            host="a.example.com",
            url="https://a.example.com/",
            title="Same",
            status=200,
            tech=["nginx"],
            sources=["httpx"],
        ),
        Entry(
            host="b.example.com",
            url="https://b.other.com/",
            title="Same",
            status=404,
            tech=["nginx"],
            final_url="https://b.other.com/landing",
            sources=["httpx"],
        ),
        Entry(
            host="c.example.com",
            url="https://c.example.com/",
            title="Other",
            status=200,
            sources=["httpx"],
        ),
    ]
    shots, warnings = scan_shots(tmp_path)
    _e, _g, _c, _w = build_board(records, shots, None, BoardOptions(group_by="title"), warnings)
    _s2, _w2 = scan_shots(tmp_path)
    entries, groups, _counts, _warnings = build_board(
        records, _s2, None, BoardOptions(group_by="cohort"), _w2
    )
    grouped = dict(groups)
    assert "ERROR_PAGE" in grouped
    assert "LOGIN_LIKE" not in grouped
    assert any(entry.host == "b.example.com" for entry in grouped["REDIRECT"])

    title_groups = group_entries(entries, "title")
    same = [members for name, members in title_groups if name == "Same"]
    assert len(same) == 1 and len(same[0]) == 2
    status_groups = dict(group_entries(entries, "status"))
    assert len(status_groups["404"]) == 1
    host_groups = dict(group_entries(entries, "host"))
    assert len(host_groups["example.com"]) == 3
    redirect_groups = dict(group_entries(entries, "redirect"))
    assert "b.other.com" in redirect_groups
    tech_groups = dict(group_entries(entries, "tech"))
    assert len(tech_groups["nginx"]) == 2


def _row(letter, **kwargs):
    fields = {
        "host": f"{letter}.example.com",
        "url": f"https://{letter}.example.com/",
        "sources": ["httpx"],
    }
    fields.update(kwargs)
    return Entry(**fields)


def test_login_like_matches_log_in_signin_and_sign_on_forms(tmp_path):
    records = [
        _row("a", title="Log in to Example"),
        _row("b", title="Signin"),
        _row("c", url="https://c.example.com/signin", title="Home"),
        _row("d", title="Sign-on portal"),
    ]
    by_host = _run(tmp_path, records)
    for host in ("a.example.com", "b.example.com", "c.example.com", "d.example.com"):
        assert "LOGIN_LIKE" in _flags(by_host[host]), host


def test_bare_error_code_title_needs_an_error_anchor(tmp_path):
    records = [
        _row("a", title="500 items for sale", status=200),
        _row("b", title="Save 500 dollars today", status=200),
        _row("c", title="404"),
        _row("d", title="Error 404"),
    ]
    by_host = _run(tmp_path, records)
    assert "ERROR_PAGE" not in _flags(by_host["a.example.com"])
    assert "ERROR_PAGE" not in _flags(by_host["b.example.com"])
    assert "ERROR_PAGE" in _flags(by_host["c.example.com"])
    assert "ERROR_PAGE" in _flags(by_host["d.example.com"])


def test_redirect_ignores_304_default_port_and_fragment(tmp_path):
    records = [
        _row("a", status=304),
        _row("b", status=301),
        _row("c", final_url="https://c.example.com:443/"),
        _row("d", final_url="https://d.example.com/#section"),
        _row(
            "e",
            url="https://e.example.com/Page",
            final_url="https://e.example.com/page",
        ),
    ]
    by_host = _run(tmp_path, records)
    assert "REDIRECT" not in _flags(by_host["a.example.com"])  # 304 is not a redirect
    assert "REDIRECT" in _flags(by_host["b.example.com"])  # 301 with no final URL
    assert "REDIRECT" not in _flags(by_host["c.example.com"])  # default port only
    assert "REDIRECT" not in _flags(by_host["d.example.com"])  # fragment only
    assert "REDIRECT" in _flags(by_host["e.example.com"])  # path case differs


def test_index_of_without_a_path_is_still_a_listing(tmp_path):
    records = [
        _row("a", title="Index of"),
        _row("b", title="Index of the articles"),
    ]
    by_host = _run(tmp_path, records)
    assert "DIRECTORY_LISTING" in _flags(by_host["a.example.com"])
    assert "DIRECTORY_LISTING" not in _flags(by_host["b.example.com"])


def test_placeholder_favicon_values_are_not_shared_evidence(tmp_path):
    records = [
        _row("a", favicon="-"),
        _row("b", favicon="N/A"),
        _row("c", favicon="realhash"),
        _row("d", favicon="realhash"),
    ]
    by_host = _run(tmp_path, records)
    assert "SHARED_FAVICON" not in _flags(by_host["a.example.com"])
    assert "SHARED_FAVICON" not in _flags(by_host["b.example.com"])
    assert "SHARED_FAVICON" in _flags(by_host["c.example.com"])


def test_error_reason_phrase_titles_are_flagged_without_a_status(tmp_path):
    records = [
        _row("a", title="401 Unauthorized"),
        _row("b", title="504 Gateway Timeout"),
        _row("c", title="400 Bad Request"),
        _row("d", title="408 Request Timeout"),
        _row("e", title="This page could not be found"),
    ]
    by_host = _run(tmp_path, records)
    for letter in "abcde":
        host = f"{letter}.example.com"
        assert "ERROR_PAGE" in _flags(by_host[host]), host


def test_login_like_covers_logon_signon_and_host_only_entries(tmp_path):
    records = [
        _row("a", title="Please logon to continue"),
        _row("b", title="Signon portal"),
        Entry(host="auth.example.com", title="Home", sources=["httpx"]),
    ]
    by_host = _run(tmp_path, records)
    assert "LOGIN_LIKE" in _flags(by_host["a.example.com"])
    assert "LOGIN_LIKE" in _flags(by_host["b.example.com"])
    assert "LOGIN_LIKE" in _flags(by_host["auth.example.com"])
    assert "host term" in _flags(by_host["auth.example.com"])["LOGIN_LIKE"].detail


def test_directory_listing_phrase_inside_a_title_is_not_a_listing(tmp_path):
    records = [
        _row("a", title="Directory listing plugins compared"),
        _row("b", title="Directory listing for /files"),
        _row("c", title="Index of /docs"),
    ]
    by_host = _run(tmp_path, records)
    assert "DIRECTORY_LISTING" not in _flags(by_host["a.example.com"])
    assert "DIRECTORY_LISTING" in _flags(by_host["b.example.com"])
    assert "DIRECTORY_LISTING" in _flags(by_host["c.example.com"])


def test_redirect_equivalences_do_not_flag(tmp_path):
    records = [
        _row("a", url="https://a.example.com/%7Euser", final_url="https://a.example.com/~user"),
        _row("b", url="https://b.example.com/page", final_url="/page"),
    ]
    by_host = _run(tmp_path, records)
    assert "REDIRECT" not in _flags(by_host["a.example.com"])
    assert "REDIRECT" not in _flags(by_host["b.example.com"])


def test_out_of_scope_flags_entries_with_no_derivable_host(tmp_path):
    records = [Entry(host="", url="weird", sources=["meta"])]
    scoped = _run(tmp_path, records, BoardOptions(scope=Scope(["*.example.com"])))
    assert "OUT_OF_SCOPE" in _flags(scoped[""])
