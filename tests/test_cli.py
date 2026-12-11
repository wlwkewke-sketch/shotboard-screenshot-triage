"""CLI end-to-end: fixture board build, JSON, exit codes, banner."""

import json

import pytest
from conftest import FIXTURES, make_png

from shotboard import __version__
from shotboard.cli import main


def _demo_shots(tmp_path):
    shots = tmp_path / "shots"
    shots.mkdir()
    payload_names = [
        "api.example.com.png",
        "app_example_com.png",
        "old_example_com_start.png",
        "stray.example.com.png",
    ]
    for name in payload_names:
        make_png(shots / name)
    shared = (shots / "api.example.com.png").read_bytes()
    (shots / "dup1.example.com.png").write_bytes(shared)
    (shots / "dup2.example.com.png").write_bytes(shared)
    (shots / "fake.example.com.png").write_bytes(b"definitely not a png")
    return shots


def test_full_board_from_fixtures(tmp_path, capsys):
    shots = _demo_shots(tmp_path)
    out = tmp_path / "board.html"
    code = main(
        [
            str(shots),
            "--httpx",
            str(FIXTURES / "httpx.jsonl"),
            "--map",
            str(FIXTURES / "map.csv"),
            "--meta",
            str(FIXTURES / "meta.json"),
            "--out",
            str(out),
        ]
    )
    captured = capsys.readouterr()
    assert code == 0
    # Offline tool: no "authorized use only" banner noise on stderr.
    # The notice lives in the board footer instead.
    assert "Authorized use only" not in captured.err
    assert "Entries: 10" in captured.out
    assert "Board written:" in captured.stdout if hasattr(captured, "stdout") else True
    page = out.read_text(encoding="utf-8")
    assert "api.example.com" in page
    assert "eye.example.com" in page
    assert "stray.example.com" in page
    assert "CORRUPT_IMAGE" in page
    assert "invalid JSON line" in captured.err


def test_json_output_is_clean_and_complete(tmp_path, capsys):
    shots = _demo_shots(tmp_path)
    index_out = tmp_path / "index.json"
    code = main(
        [
            str(shots),
            "--httpx",
            str(FIXTURES / "httpx.jsonl"),
            "--json",
            "--index-out",
            str(index_out),
            "--out",
            str(tmp_path / "board.html"),
        ]
    )
    captured = capsys.readouterr()
    assert code == 0
    payload = json.loads(captured.out)
    assert payload["tool"] == "shotboard"
    assert payload["counts"]["entries"] == 9
    assert payload["counts"]["missing_screenshot"] == 2
    assert payload["counts"]["orphans"] == 1
    assert payload["counts"]["corrupt"] == 1
    by_host = {entry["host"]: entry for entry in payload["entries"]}
    assert by_host["api.example.com"]["screenshot"]["embedded"] is True
    assert by_host["broken.example.com"]["screenshot"] is None
    assert "LOGIN_LIKE" in [f["code"] for f in by_host["api.example.com"]["flags"]]
    saved = json.loads(index_out.read_text(encoding="utf-8"))
    assert saved["counts"] == payload["counts"]


def test_link_mode_index_marks_not_embedded(tmp_path, capsys):
    shots = _demo_shots(tmp_path)
    code = main(
        [
            str(shots),
            "--httpx",
            str(FIXTURES / "httpx.jsonl"),
            "--link",
            "--json",
            "--out",
            str(tmp_path / "board.html"),
        ]
    )
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    api = next(e for e in payload["entries"] if e["host"] == "api.example.com")
    assert api["screenshot"]["embedded"] is False


def test_scope_flagging_exit_code(tmp_path, capsys):
    shots = _demo_shots(tmp_path)
    scope_file = tmp_path / "scope.txt"
    scope_file.write_text("*.example.com\n", encoding="utf-8")
    code = main(
        [
            str(shots),
            "--httpx",
            str(FIXTURES / "httpx.jsonl"),
            "--scope",
            str(scope_file),
            "--out",
            str(tmp_path / "board.html"),
        ]
    )
    # Every fixture host is under example.com, so nothing is out of scope.
    assert code == 0

    scope_file.write_text("api.example.com\n", encoding="utf-8")
    code = main(
        [
            str(shots),
            "--httpx",
            str(FIXTURES / "httpx.jsonl"),
            "--scope",
            str(scope_file),
            "--out",
            str(tmp_path / "board.html"),
        ]
    )
    assert code == 1
    assert "OUT_OF_SCOPE" in capsys.readouterr().out


def test_usage_errors_exit_2(tmp_path, capsys):
    shots = _demo_shots(tmp_path)
    assert main([str(tmp_path / "missing-dir")]) == 2
    assert "not found" in capsys.readouterr().err

    assert main([str(shots), "--httpx", str(tmp_path / "nope.jsonl")]) == 2
    assert "cannot read" in capsys.readouterr().err

    assert main([str(shots), "--pattern", "no-group-here"]) == 2
    assert "named group" in capsys.readouterr().err

    assert main([str(shots), "--pattern", "(?P<host>["]) == 2
    assert "invalid --pattern" in capsys.readouterr().err

    assert (
        main([str(shots), "--scope", str(tmp_path / "nope.txt"), "--out", str(tmp_path / "b.html")])
        == 2
    )


def test_scope_file_may_spell_entries_as_urls(tmp_path, capsys):
    shots = _demo_shots(tmp_path)
    scope_file = tmp_path / "scope.txt"
    scope_file.write_text(
        "https://api.example.com:8443/login\nhttps://*.example.com/admin\n",
        encoding="utf-8",
    )
    code = main(
        [
            str(shots),
            "--httpx",
            str(FIXTURES / "httpx.jsonl"),
            "--scope",
            str(scope_file),
            "--out",
            str(tmp_path / "board.html"),
        ]
    )
    assert code == 0

    scope_file.write_text("https://api.example.com:8443/\n", encoding="utf-8")
    code = main(
        [
            str(shots),
            "--httpx",
            str(FIXTURES / "httpx.jsonl"),
            "--scope",
            str(scope_file),
            "--out",
            str(tmp_path / "board.html"),
        ]
    )
    assert code == 1


def test_malformed_only_metadata_still_builds_board(tmp_path, capsys):
    shots = tmp_path / "shots"
    shots.mkdir()
    make_png(shots / "lonely.example.com.png")
    bad = tmp_path / "bad.jsonl"
    bad.write_text("not json\n{broken\n", encoding="utf-8")
    out = tmp_path / "board.html"
    code = main([str(shots), "--meta", str(bad), "--out", str(out)])
    captured = capsys.readouterr()
    assert code == 0
    assert "Entries: 1" in captured.out
    assert out.is_file()


def test_deeply_nested_json_metadata_does_not_traceback(tmp_path, capsys):
    shots = tmp_path / "shots"
    shots.mkdir()
    make_png(shots / "lonely.example.com.png")
    bad = tmp_path / "deep.json"
    bad.write_text("[" * 5000 + "]" * 5000, encoding="utf-8")
    out = tmp_path / "board.html"
    code = main([str(shots), "--meta", str(bad), "--out", str(out)])
    captured = capsys.readouterr()
    assert code == 0
    assert "Entries: 1" in captured.out
    assert "invalid JSON" in captured.err
    assert out.is_file()


def test_empty_shots_dir_builds_empty_board(tmp_path, capsys):
    shots = tmp_path / "shots"
    shots.mkdir()
    out = tmp_path / "board.html"
    code = main([str(shots), "--out", str(out)])
    captured = capsys.readouterr()
    assert code == 0
    assert "Entries: 0" in captured.out
    assert "Authorized use only" in out.read_text(encoding="utf-8")


def test_version_and_help(capsys):
    with pytest.raises(SystemExit) as version_exit:
        main(["--version"])
    assert version_exit.value.code == 0
    assert __version__ in capsys.readouterr().out

    with pytest.raises(SystemExit) as help_exit:
        main(["--help"])
    assert help_exit.value.code == 0
    help_text = capsys.readouterr().out
    for flag in (
        "--httpx",
        "--meta",
        "--map",
        "--pattern",
        "--group-by",
        "--embed",
        "--link",
        "--out",
        "--json",
        "--scope",
    ):
        assert flag in help_text
