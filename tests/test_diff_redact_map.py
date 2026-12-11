"""Previous-board diff, redaction, and learned map export."""

import csv
import json

import pytest
from conftest import make_png

from shotboard.cli import main
from shotboard.diff import load_previous_index


def _meta(path, rows):
    lines = []
    for row in rows:
        lines.append(json.dumps(row))
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def _v1_rows():
    return [
        {"url": "https://api.example.com/login", "title": "Sign in", "status_code": 200},
        {"url": "https://app.example.com/home", "title": "Welcome", "status_code": 200},
        {"url": "https://gone.example.com/secret-page", "title": "Old portal", "status_code": 200},
    ]


def _setup(tmp_path):
    shots = tmp_path / "shots"
    shots.mkdir()
    make_png(shots / "api.example.com.png", rgb=(200, 30, 30))
    make_png(shots / "app.example.com.png", rgb=(30, 200, 30))
    return shots


def _run(tmp_path, shots, meta_rows, extra=()):
    meta = _meta(tmp_path / "meta.jsonl", meta_rows)
    out = tmp_path / "board.html"
    index_out = tmp_path / "index.json"
    code = main(
        [
            str(shots),
            "--meta",
            str(meta),
            "--out",
            str(out),
            "--index-out",
            str(index_out),
            *extra,
        ]
    )
    return code, out, index_out


def _by_host(index_path):
    payload = json.loads(index_path.read_text(encoding="utf-8"))
    return payload, {entry["host"]: entry for entry in payload["entries"]}


def _codes(entry):
    return [flag["code"] for flag in entry["flags"]]


def test_against_flags_new_gone_and_changes(tmp_path, capsys):
    shots = _setup(tmp_path)
    code, _out, prev_index = _run(tmp_path, shots, _v1_rows())
    assert code == 0
    capsys.readouterr()

    # Change the api title/status, replace the app capture bytes, drop
    # the gone host, and add a new host with its own capture.
    make_png(shots / "api.example.com.png", rgb=(200, 30, 30))
    make_png(shots / "app.example.com.png", rgb=(30, 30, 200))
    make_png(shots / "new.example.com.png", rgb=(10, 10, 10))
    rows_v2 = [
        {"url": "https://api.example.com/login", "title": "Account sign in", "status_code": 403},
        {"url": "https://app.example.com/home", "title": "Welcome", "status_code": 200},
        {"url": "https://new.example.com/start", "title": "Fresh", "status_code": 200},
    ]
    code, out, index_out = _run(
        tmp_path, shots, rows_v2, extra=("--against", str(prev_index))
    )
    captured = capsys.readouterr()
    assert code == 0
    assert captured.out.startswith("Verdict:")
    assert "Diff vs previous board: 1 new, 1 gone, 2 changed." in captured.out

    payload, by_host = _by_host(index_out)
    assert payload["counts"]["diff_new"] == 1
    assert payload["counts"]["diff_gone"] == 1
    assert payload["counts"]["diff_changed"] == 2

    api_codes = _codes(by_host["api.example.com"])
    assert "TITLE_CHANGED" in api_codes
    assert "STATUS_CHANGED" in api_codes
    api_details = " ".join(
        flag["detail"] for flag in by_host["api.example.com"]["flags"]
    )
    assert "Sign in" in api_details
    assert "Account sign in" in api_details
    assert "200 -> 403" in api_details

    assert "SHOT_CHANGED" in _codes(by_host["app.example.com"])
    assert "NEW_HOST" in _codes(by_host["new.example.com"])

    gone = by_host["gone.example.com"]
    assert _codes(gone) == ["GONE_HOST"]
    assert gone["screenshot"] is None
    assert "GONE_HOST" in out.read_text(encoding="utf-8")


def test_against_unchanged_board_has_no_diff_flags(tmp_path, capsys):
    shots = _setup(tmp_path)
    code, _out, prev_index = _run(tmp_path, shots, _v1_rows())
    assert code == 0
    capsys.readouterr()

    code, _out, index_out = _run(
        tmp_path, shots, _v1_rows(), extra=("--against", str(prev_index))
    )
    captured = capsys.readouterr()
    assert code == 0
    assert "Diff vs previous board: 0 new, 0 gone, 0 changed." in captured.out
    payload, by_host = _by_host(index_out)
    assert payload["counts"]["diff_new"] == 0
    assert payload["counts"]["diff_gone"] == 0
    assert payload["counts"]["diff_changed"] == 0
    for entry in by_host.values():
        assert not (
            {"NEW_HOST", "GONE_HOST", "TITLE_CHANGED", "STATUS_CHANGED", "SHOT_CHANGED"}
            & set(_codes(entry))
        )


def test_against_bad_index_exits_2_without_traceback(tmp_path, capsys):
    shots = _setup(tmp_path)
    assert main([str(shots), "--against", str(tmp_path / "missing.json")]) == 2
    assert "cannot read previous index" in capsys.readouterr().err

    wrong = tmp_path / "wrong.json"
    wrong.write_text('{"not_entries": []}\n', encoding="utf-8")
    assert main([str(shots), "--against", str(wrong)]) == 2
    err = capsys.readouterr().err
    assert "no 'entries' list" in err
    assert "Traceback" not in err

    broken = tmp_path / "broken.json"
    broken.write_text("{not json\n", encoding="utf-8")
    assert main([str(shots), "--against", str(broken)]) == 2
    assert "not valid JSON" in capsys.readouterr().err

    with pytest.raises(ValueError, match="no 'entries' list"):
        load_previous_index(wrong)


def test_redact_replaces_hosts_paths_and_titles(tmp_path, capsys):
    shots = _setup(tmp_path)
    rows = _v1_rows() + [
        {"url": "https://other.example.com/home", "title": "Welcome", "status_code": 200},
    ]
    meta = _meta(tmp_path / "meta.jsonl", rows)
    out = tmp_path / "board.html"
    index_out = tmp_path / "index.json"
    code = main(
        [
            str(shots),
            "--meta",
            str(meta),
            "--link",
            "--redact",
            "--out",
            str(out),
            "--index-out",
            str(index_out),
        ]
    )
    assert code == 0
    captured = capsys.readouterr()
    assert "Redacted:" in captured.out

    page = out.read_text(encoding="utf-8")
    index_text = index_out.read_text(encoding="utf-8")
    for real in (
        "api.example.com",
        "app.example.com",
        "gone.example.com",
        "other.example.com",
        "secret-page",
        "Old portal",
        "Sign in",
        "api.example.com.png",
    ):
        assert real not in page
        assert real not in index_text
    assert "host-001.invalid" in page
    assert "title-" in page
    assert "/[redacted]" in page

    payload = json.loads(index_text)
    hosts = {entry["host"] for entry in payload["entries"] if entry["host"]}
    assert hosts <= {
        "host-001.invalid",
        "host-002.invalid",
        "host-003.invalid",
        "host-004.invalid",
    }
    # The two "Welcome" entries keep one shared title pseudonym.
    welcome_titles = [
        entry["title"]
        for entry in payload["entries"]
        if entry["title"].startswith("title-")
    ]
    dup = [title for title in welcome_titles if welcome_titles.count(title) > 1]
    assert dup


def test_redact_default_embed_still_works(tmp_path, capsys):
    shots = _setup(tmp_path)
    code, out, index_out = _run(
        tmp_path, shots, _v1_rows(), extra=("--redact",)
    )
    assert code == 0
    capsys.readouterr()
    _payload, by_host = _by_host(index_out)
    embedded = [
        entry for entry in by_host.values() if entry["screenshot"] is not None
    ]
    assert embedded
    assert all(entry["screenshot"]["embedded"] for entry in embedded)
    assert "api.example.com" not in out.read_text(encoding="utf-8")


def test_emit_map_round_trips_through_map_input(tmp_path, capsys):
    shots = _setup(tmp_path)
    map_out = tmp_path / "learned.csv"
    meta = _meta(tmp_path / "meta.jsonl", _v1_rows())
    code = main(
        [
            str(shots),
            "--meta",
            str(meta),
            "--out",
            str(tmp_path / "board.html"),
            "--emit-map",
            str(map_out),
        ]
    )
    assert code == 0
    assert f"Map written: {map_out}" in capsys.readouterr().out

    with map_out.open(newline="", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    assert rows
    assert {row["host"] for row in rows} == {"api.example.com", "app.example.com"}
    assert {row["file"] for row in rows} == {
        "api.example.com.png",
        "app.example.com.png",
    }
    assert all(row["derived"] for row in rows)

    # The emitted map pins files to hosts on a meta-free second run.
    index_out = tmp_path / "second.json"
    code = main(
        [
            str(shots),
            "--map",
            str(map_out),
            "--out",
            str(tmp_path / "second.html"),
            "--index-out",
            str(index_out),
        ]
    )
    assert code == 0
    capsys.readouterr()
    _payload, by_host = _by_host(index_out)
    assert by_host["api.example.com"]["screenshot"] is not None
    assert by_host["api.example.com"]["derived"] == "map"


def test_emit_map_unwritable_path_exits_2(tmp_path, capsys):
    shots = _setup(tmp_path)
    blocker = tmp_path / "blocker"
    blocker.write_text("file, not a folder\n", encoding="utf-8")
    code = main(
        [
            str(shots),
            "--out",
            str(tmp_path / "board.html"),
            "--emit-map",
            str(blocker / "map.csv"),
        ]
    )
    assert code == 2
    assert "cannot write map" in capsys.readouterr().err


def test_help_lists_new_flags(capsys):
    with pytest.raises(SystemExit) as exited:
        main(["--help"])
    assert exited.value.code == 0
    help_text = capsys.readouterr().out
    for flag in ("--against", "--redact", "--emit-map"):
        assert flag in help_text
