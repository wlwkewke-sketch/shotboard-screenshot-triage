"""Join logic: map claims, filename variants, pattern, orphans, conflicts."""

from conftest import make_png, png_bytes, webp_bytes

from shotboard.board import (
    BoardOptions,
    build_board,
    compile_pattern,
    derive_host_from_filename,
)
from shotboard.images import scan_shots
from shotboard.model import Entry


def _board(tmp_path, records, pattern=None):
    shots, warnings = scan_shots(tmp_path)
    entries, _groups, counts, warnings = build_board(
        records, shots, pattern, BoardOptions(), warnings
    )
    return entries, counts, warnings


def _by_host(entries):
    grouped: dict[str, list[Entry]] = {}
    for entry in entries:
        grouped.setdefault(entry.host, []).append(entry)
    return grouped


def test_plain_and_underscored_filename_variants_match(tmp_path):
    make_png(tmp_path / "api.example.com.png")
    make_png(tmp_path / "app_example_com.png")
    records = [
        Entry(host="api.example.com", url="https://api.example.com/", sources=["httpx"]),
        Entry(host="app.example.com", url="https://app.example.com/", sources=["httpx"]),
    ]
    entries, counts, _warnings = _board(tmp_path, records)
    assert counts["with_screenshot"] == 2
    assert counts["orphans"] == 0
    assert all(entry.derived == "filename match" for entry in entries)


def test_port_suffix_and_url_underscored_variants_match(tmp_path):
    make_png(tmp_path / "svc.example.com_8443.png")
    make_png(tmp_path / "old_example_com_start.png")
    records = [
        Entry(host="svc.example.com", url="https://svc.example.com:8443/", sources=["httpx"]),
        Entry(
            host="old.example.com",
            url="http://old.example.com/start",
            final_url="https://sso.example.com/login",
            sources=["httpx"],
        ),
    ]
    entries, counts, _warnings = _board(tmp_path, records)
    assert counts["with_screenshot"] == 2
    assert counts["orphans"] == 0


def test_map_claim_beats_heuristic_match(tmp_path):
    make_png(tmp_path / "api.example.com.png")  # heuristic would pick this
    pinned = make_png(tmp_path / "pinned.png")
    records = [
        Entry(host="api.example.com", url="https://api.example.com/", sources=["httpx"]),
        Entry(
            host="api.example.com",
            url="https://api.example.com/",
            screenshot_hint="pinned.png",
            sources=["map"],
        ),
    ]
    entries, counts, _warnings = _board(tmp_path, records)
    assert len(entries) == 2  # the heuristic file is now an orphan
    joined = [entry for entry in entries if entry.shot is not None and entry.shot.path == pinned]
    assert len(joined) == 1
    assert joined[0].derived == "map"
    assert counts["orphans"] == 1


def test_metadata_filename_claim(tmp_path):
    make_png(tmp_path / "eye_example_com.png")
    records = [
        Entry(
            host="eye.example.com",
            screenshot_hint="eye_example_com.png",
            sources=["meta"],
        )
    ]
    entries, _counts, _warnings = _board(tmp_path, records)
    assert entries[0].derived == "metadata file"
    assert entries[0].shot is not None


def test_second_claim_on_same_file_is_a_conflict_not_a_duplicate(tmp_path):
    make_png(tmp_path / "shared.png")
    records = [
        Entry(host="one.example.com", screenshot_hint="shared.png", sources=["meta"]),
        Entry(host="two.example.com", screenshot_hint="shared.png", sources=["meta"]),
    ]
    entries, counts, _warnings = _board(tmp_path, records)
    by_host = _by_host(entries)
    assert by_host["one.example.com"][0].shot is not None
    loser = by_host["two.example.com"][0]
    assert loser.shot is None
    assert "SHOT_CONFLICT" in loser.flag_codes()
    assert "MISSING_SCREENSHOT" not in loser.flag_codes()
    assert counts["with_screenshot"] == 1


def test_pattern_joins_and_derives_orphan_hosts(tmp_path):
    make_png(tmp_path / "api.example.com_20240101.png")
    make_png(tmp_path / "other.example.com_20240101.png")
    pattern = compile_pattern(r"^(?P<host>.+)_\d{8}$")
    records = [Entry(host="api.example.com", url="https://api.example.com/", sources=["httpx"])]
    entries, counts, _warnings = _board(tmp_path, records, pattern=pattern)
    by_host = _by_host(entries)
    assert by_host["api.example.com"][0].derived == "pattern"
    assert by_host["other.example.com"][0].derived == "pattern"
    assert counts["orphans"] == 1


def test_orphan_and_missing_are_both_kept(tmp_path):
    make_png(tmp_path / "stray.example.com.png")
    records = [Entry(host="gone.example.com", url="https://gone.example.com/", sources=["httpx"])]
    entries, counts, _warnings = _board(tmp_path, records)
    by_host = _by_host(entries)
    assert "MISSING_SCREENSHOT" in by_host["gone.example.com"][0].flag_codes()
    assert "ORPHAN_SCREENSHOT" in by_host["stray.example.com"][0].flag_codes()
    assert counts["entries"] == 2


def test_duplicate_metadata_rows_merge(tmp_path):
    make_png(tmp_path / "api.example.com.png")
    records = [
        Entry(
            host="api.example.com",
            url="https://api.example.com/",
            tech=["nginx"],
            sources=["httpx"],
        ),
        Entry(
            host="api.example.com",
            url="https://api.example.com/",
            title="API",
            tech=["PHP"],
            sources=["meta"],
        ),
    ]
    entries, counts, _warnings = _board(tmp_path, records)
    assert counts["entries"] == 1
    assert entries[0].tech == ["nginx", "PHP"]
    assert entries[0].title == "API"
    assert entries[0].sources == ["httpx", "meta"]


def test_derive_host_from_filename_variants():
    host, _how = derive_host_from_filename("api.example.com.png")
    assert host == "api.example.com"
    host, _how = derive_host_from_filename("api.example.com_8443.png")
    assert host == "api.example.com"
    host, how = derive_host_from_filename("api_example_com_8443.png")
    assert host == "api.example.com"
    assert how == "filename (unconfirmed)"
    host, how = derive_host_from_filename("api_example_com.png")
    assert host == "api.example.com"
    assert how == "filename (unconfirmed)"
    host, _how = derive_host_from_filename("https___api.example.com.png")
    assert host == "api.example.com"
    # Not host-shaped at all: no host is invented from the raw stem.
    host, how = derive_host_from_filename("screenshot_2024.png")
    assert host == ""
    assert how == "filename (unconfirmed)"
    host, _how = derive_host_from_filename("stray.png")
    assert host == ""


def test_underscore_orphan_gets_dotted_unconfirmed_host(tmp_path):
    make_png(tmp_path / "api_example_com.png")
    make_png(tmp_path / "screenshot_2024.png")
    entries, counts, _warnings = _board(tmp_path, [])
    assert counts["orphans"] == 2
    by_file = {entry.shot.name: entry for entry in entries}
    dotted = by_file["api_example_com.png"]
    assert dotted.host == "api.example.com"
    assert dotted.derived == "filename (unconfirmed)"
    plain = by_file["screenshot_2024.png"]
    assert plain.host == ""
    assert plain.derived == "filename (unconfirmed)"


def test_duplicate_rows_merge_across_http_and_https_spellings(tmp_path):
    make_png(tmp_path / "api.example.com.png")
    records = [
        Entry(
            host="api.example.com",
            url="http://api.example.com/",
            screenshot_hint="api.example.com.png",
            sources=["meta"],
        ),
        Entry(
            host="api.example.com",
            url="https://api.example.com/",
            title="API",
            screenshot_hint="api.example.com.png",
            sources=["httpx"],
        ),
    ]
    entries, counts, _warnings = _board(tmp_path, records)
    assert counts["entries"] == 1
    assert entries[0].title == "API"
    assert entries[0].shot is not None


def test_metadata_hint_without_extension_matches_the_file_stem(tmp_path):
    make_png(tmp_path / "api.example.com.png")
    records = [
        Entry(
            host="api.example.com",
            url="https://api.example.com/",
            screenshot_hint="api.example.com",
            sources=["meta"],
        )
    ]
    entries, _counts, _warnings = _board(tmp_path, records)
    assert entries[0].shot is not None
    assert entries[0].shot.name == "api.example.com.png"
    assert entries[0].derived == "metadata file"


def test_exact_match_beats_any_final_url_match(tmp_path):
    make_png(tmp_path / "sso.example.com.png")
    records = [
        Entry(
            host="old.example.com",
            url="http://old.example.com/start",
            final_url="https://sso.example.com/login",
            sources=["httpx"],
        ),
        Entry(
            host="sso.example.com",
            url="https://sso.example.com/login",
            sources=["httpx"],
        ),
    ]
    entries, counts, _warnings = _board(tmp_path, records)
    by_host = _by_host(entries)
    winner = by_host["sso.example.com"][0]
    assert winner.shot is not None and winner.shot.name == "sso.example.com.png"
    assert winner.derived == "filename match"
    loser = by_host["old.example.com"][0]
    assert loser.shot is None
    assert "MISSING_SCREENSHOT" in loser.flag_codes()
    assert counts["with_screenshot"] == 1


def test_same_host_different_urls_same_file_is_a_conflict_not_a_merge(tmp_path):
    make_png(tmp_path / "x.png")
    records = [
        Entry(
            host="a.example.com",
            url="https://a.example.com/one",
            screenshot_hint="x.png",
            sources=["meta"],
        ),
        Entry(
            host="a.example.com",
            url="https://a.example.com/two",
            screenshot_hint="x.png",
            sources=["meta"],
        ),
    ]
    entries, counts, _warnings = _board(tmp_path, records)
    assert counts["entries"] == 2
    assert counts["with_screenshot"] == 1
    loser = next(entry for entry in entries if entry.shot is None)
    assert "SHOT_CONFLICT" in loser.flag_codes()
    assert "MISSING_SCREENSHOT" not in loser.flag_codes()


def test_hyphenated_filename_does_not_join_the_dotted_host(tmp_path):
    # api-example-com.png is not api.example.com: the hyphen variant
    # used to make both hosts generate this key, and whichever sorted
    # first stole the file from the other.
    make_png(tmp_path / "api-example-com.png")
    records = [
        Entry(host="api.example.com", url="https://api.example.com/", sources=["httpx"]),
        Entry(host="api-example.com", url="https://api-example.com/", sources=["httpx"]),
    ]
    entries, counts, _warnings = _board(tmp_path, records)
    by_host = _by_host(entries)
    assert by_host["api.example.com"][0].shot is None
    assert by_host["api-example.com"][0].shot is None
    assert counts["entries"] == 3  # two metadata rows plus the orphan
    assert counts["orphans"] == 1


def test_default_port_and_scheme_filenames_join(tmp_path):
    make_png(tmp_path / "api.example.com_443.png")
    make_png(tmp_path / "https___app.example.com_login.png")
    records = [
        Entry(host="api.example.com", url="https://api.example.com/", sources=["httpx"]),
        Entry(
            host="app.example.com",
            url="https://app.example.com/login",
            sources=["httpx"],
        ),
    ]
    entries, counts, _warnings = _board(tmp_path, records)
    assert counts["with_screenshot"] == 2
    assert counts["orphans"] == 0


def test_unicode_filename_joins_punycode_host_and_vice_versa(tmp_path):
    make_png(tmp_path / "münchen.example.de.png")
    make_png(tmp_path / "xn--bcher-kva.example.de.png")
    records = [
        Entry(
            host="xn--mnchen-3ya.example.de",
            url="https://xn--mnchen-3ya.example.de/",
            sources=["httpx"],
        ),
        Entry(
            host="bücher.example.de",
            url="https://bücher.example.de/",
            sources=["httpx"],
        ),
    ]
    entries, counts, _warnings = _board(tmp_path, records)
    assert counts["with_screenshot"] == 2
    assert counts["orphans"] == 0
    by_host = _by_host(entries)
    assert "REDIRECT" not in by_host["xn--mnchen-3ya.example.de"][0].flag_codes()


def test_derive_host_from_idn_filenames():
    host, _how = derive_host_from_filename("münchen.example.de.png")
    assert host == "xn--mnchen-3ya.example.de"
    host, _how = derive_host_from_filename("api_example.xn--p1ai.png")
    assert host == "api.example.xn--p1ai"
    # A pattern with the extension spelled out matches the full name.
    pattern = compile_pattern(r"^(?P<host>[^.]+)_\d+\.png$")
    host, how = derive_host_from_filename("api_2024.png", pattern)
    assert (host, how) == ("api", "pattern")
    # An underscore capture converts to dotted form.
    pattern = compile_pattern(r"^(?P<host>.+)_\d+$")
    host, how = derive_host_from_filename("api_example_com_2024.png", pattern)
    assert (host, how) == ("api.example.com", "pattern")


def test_exact_hint_beats_stem_match_in_another_folder(tmp_path):
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    (tmp_path / "a" / "a.webp").write_bytes(webp_bytes(64, 48))
    (tmp_path / "b" / "a.png").write_bytes(png_bytes(64, 48))
    records = [
        Entry(
            host="api.example.com",
            url="https://api.example.com/",
            screenshot_hint="a.png",
            sources=["meta"],
        )
    ]
    shots, warnings = scan_shots(tmp_path, recursive=True)
    entries, _groups, _counts, _w = build_board(
        records, shots, None, BoardOptions(), warnings
    )
    joined = next(entry for entry in entries if entry.host == "api.example.com")
    assert joined.shot is not None
    assert joined.shot.rel_path == "b/a.png"


def test_third_row_merges_into_an_http_https_pair(tmp_path):
    make_png(tmp_path / "a.example.com.png")
    records = [
        Entry(
            host="a.example.com",
            url="http://a.example.com/",
            screenshot_hint="a.example.com.png",
            sources=["meta"],
        ),
        Entry(
            host="a.example.com",
            url="https://a.example.com/",
            screenshot_hint="a.example.com.png",
            sources=["httpx"],
        ),
        Entry(
            host="a.example.com",
            url="https://a.example.com/",
            title="Third row",
            sources=["httpx"],
        ),
    ]
    entries, counts, _warnings = _board(tmp_path, records)
    assert counts["entries"] == 1
    assert entries[0].title == "Third row"
    assert entries[0].shot is not None


def test_non_image_files_do_not_become_entries(tmp_path):
    (tmp_path / "scan-notes.txt").write_text("hello", encoding="utf-8")
    make_png(tmp_path / "real.png", 8, 8)
    entries, counts, _warnings = _board(tmp_path, [])
    assert counts["entries"] == 1
    assert entries[0].shot.name == "real.png"


def test_aquatone_real_filenames_join(tmp_path):
    # Aquatone BaseFilename: scheme__host_with_dots_as_underscores
    # (__port only when the URL spells one) __sha1(path + fragment)[:16].
    # da39a3ee5e6b4b0d is sha1("") (a bare origin, no path); the port
    # form carries the port between the host and the hash.
    make_png(tmp_path / "https__api_example_com__da39a3ee5e6b4b0d.png")
    make_png(tmp_path / "http__svc_example_com__8080__da39a3ee5e6b4b0d.png")
    login_hash = "c42c80aa06113268"  # sha1("/login")[:16]
    make_png(tmp_path / f"https__app_example_com__{login_hash}.png")
    records = [
        Entry(host="api.example.com", url="https://api.example.com", sources=["httpx"]),
        Entry(
            host="svc.example.com",
            url="http://svc.example.com:8080",
            sources=["httpx"],
        ),
        Entry(
            host="app.example.com",
            url="https://app.example.com/login",
            sources=["httpx"],
        ),
    ]
    entries, counts, _warnings = _board(tmp_path, records)
    assert counts["with_screenshot"] == 3
    assert counts["orphans"] == 0
    assert all(entry.derived == "filename match" for entry in entries)


def test_aquatone_wrong_path_hash_does_not_join(tmp_path):
    # A capture of a different path on the same host must not be
    # claimed by this row: the hash is what distinguishes the pages.
    other_hash = "da39a3ee5e6b4b0d"  # sha1("") -- the root page, not /login
    make_png(tmp_path / f"https__api_example_com__{other_hash}.png")
    records = [
        Entry(
            host="api.example.com",
            url="https://api.example.com/login",
            sources=["httpx"],
        )
    ]
    entries, counts, _warnings = _board(tmp_path, records)
    assert counts["entries"] == 2
    assert counts["orphans"] == 1
    metadata = next(entry for entry in entries if "httpx" in entry.sources)
    assert metadata.shot is None
    assert "MISSING_SCREENSHOT" in metadata.flag_codes()


def test_derive_host_from_aquatone_filenames():
    host, how = derive_host_from_filename("https__api_example_com__da39a3ee5e6b4b0d.png")
    assert host == "api.example.com"
    assert how == "filename (unconfirmed)"
    host, how = derive_host_from_filename(
        "http__api_example_com__8080__da39a3ee5e6b4b0d.png"
    )
    assert host == "api.example.com"
    assert how == "filename (unconfirmed)"
