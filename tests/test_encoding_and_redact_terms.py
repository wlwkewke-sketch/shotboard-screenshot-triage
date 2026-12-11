"""Console-encoding safety and redacted flag-detail terms."""

import json
import os
import subprocess
import sys

from conftest import make_png

from shotboard.cli import main


def _setup(tmp_path, rows):
    shots = tmp_path / "shots"
    shots.mkdir()
    make_png(shots / "api.example.com.png")
    meta = tmp_path / "meta.jsonl"
    meta.write_text(
        "\n".join(json.dumps(row) for row in rows) + "\n", encoding="utf-8"
    )
    return shots, meta


def _run_child(args, cwd):
    env = dict(os.environ, PYTHONIOENCODING="cp1252")
    code = (
        "import sys; from shotboard.cli import main; "
        "sys.exit(main(sys.argv[1:]))"
    )
    return subprocess.run(
        [sys.executable, "-c", code, *args],
        cwd=str(cwd),
        capture_output=True,
        timeout=30,
        env=env,
    )


def test_json_stdout_survives_cp1252_with_unicode_title(tmp_path):
    shots, meta = _setup(
        tmp_path,
        [
            {
                "url": "https://api.example.com/über",
                "title": "Titel 😀 Sign in",
                "status_code": 200,
            }
        ],
    )
    out = tmp_path / "board.html"
    proc = _run_child(
        [str(shots), "--meta", str(meta), "--json", "--out", str(out)], tmp_path
    )
    assert proc.returncode == 0, proc.stderr.decode("cp1252", "replace")
    assert b"Traceback" not in proc.stderr
    payload = json.loads(proc.stdout.decode("cp1252"))
    entry = payload["entries"][0]
    assert entry["title"] == "Titel 😀 Sign in"


def test_summary_survives_cp1252_with_unicode_output_name(tmp_path):
    shots, meta = _setup(
        tmp_path,
        [{"url": "https://api.example.com/", "title": "Welcome", "status_code": 200}],
    )
    out = tmp_path / "böard-😀.html"
    proc = _run_child([str(shots), "--meta", str(meta), "--out", str(out)], tmp_path)
    assert proc.returncode == 0, proc.stderr.decode("cp1252", "replace")
    assert b"Traceback" not in proc.stderr
    assert out.exists()


def test_redact_drops_matched_terms_from_flag_details(tmp_path, capsys):
    shots, meta = _setup(
        tmp_path,
        [
            {
                "url": "https://api.example.com/login",
                "title": "Sign in | Example",
                "status_code": 200,
            }
        ],
    )
    out = tmp_path / "board.html"
    index_out = tmp_path / "index.json"
    code = main(
        [
            str(shots),
            "--meta",
            str(meta),
            "--redact",
            "--out",
            str(out),
            "--index-out",
            str(index_out),
        ]
    )
    assert code == 0
    capsys.readouterr()
    page = out.read_text(encoding="utf-8")
    index_text = index_out.read_text(encoding="utf-8")
    for leaked in ("Sign in", "'login'", "api.example.com"):
        assert leaked not in page
        assert leaked not in index_text
    assert "[redacted]" in page
