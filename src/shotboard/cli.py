"""Command-line interface for shotboard.

Reads a screenshots folder plus metadata files you already have, joins
them into entries, flags triage cohorts and data problems, and writes
one self-contained HTML board. Nothing here touches the network.
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from shotboard import __version__
from shotboard.board import (
    GROUP_BY_CHOICES,
    BoardOptions,
    build_board,
    build_index,
    compile_pattern,
    group_entries,
    redact_entries,
    render_html,
)
from shotboard.diff import load_previous_index
from shotboard.images import scan_shots
from shotboard.model import Entry
from shotboard.output import format_table
from shotboard.parse import load_records
from shotboard.scope import Scope

# No "authorized use only" banner: shotboard is offline and takes no
# network targets, so printing one on every run is only noise. The
# board footer carries the notice for the shareable artifact instead.

_EPILOG = """\
Inputs you already have (all optional except the screenshots folder):
  --httpx FILE   httpx -jsonl output (url, title, status_code, tech, final_url...)
  --meta FILE    generic CSV / JSON / JSONL metadata (EyeWitness-style columns work)
  --map FILE     explicit CSV map: host/file columns pin a file to a host
  --against FILE previous board index (--index-out/--json from an earlier
                 run); flags NEW_HOST, GONE_HOST, TITLE_CHANGED,
                 STATUS_CHANGED, and SHOT_CHANGED against it
  --redact       replace hosts, URL paths, and titles with stable
                 pseudonyms in the board and JSON index (pixels unchanged)
  --emit-map CSV write the learned host-to-file joins as a CSV map the
                 next run can read back with --map (written from the
                 unredacted entries, before --redact applies)

Screenshot-to-host joining, in order: --map claim, filename named in
metadata, filename variants of the known host/URL (api.example.com.png,
api_example_com.png, example.com_8443.png, URL-underscored names),
then --pattern with a (?P<host>...) group. Unmatched files become
orphan entries; unmatched metadata rows are kept with no screenshot.

Exit codes: 0 board written, 1 board written but a host falls outside
--scope, 2 usage or file error.
"""


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="shotboard",
        description=(
            "Turn a folder of web screenshots plus httpx/metadata output into "
            "one offline, self-contained HTML triage board. Groups hosts by "
            "title, status, redirect, tech, host suffix, or flag cohort and "
            "flags login-like, error, and directory-listing pages."
        ),
        epilog=_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "shots_dir",
        metavar="SHOTS_DIR",
        help="Folder holding the screenshot files (.png/.jpg/.jpeg/.gif/.webp/.bmp)",
    )
    parser.add_argument(
        "--httpx",
        action="append",
        metavar="FILE",
        default=[],
        help="httpx JSONL (or JSON array) file. May be repeated.",
    )
    parser.add_argument(
        "--meta",
        action="append",
        metavar="FILE",
        default=[],
        help=(
            "Metadata file: CSV, JSON, or JSONL with url/host, title, status, "
            "and screenshot-filename columns. May be repeated."
        ),
    )
    parser.add_argument(
        "--map",
        action="append",
        metavar="FILE",
        default=[],
        help=(
            "Explicit screenshot map (CSV/JSON): host + file columns. "
            "Overrides every heuristic join. May be repeated."
        ),
    )
    parser.add_argument(
        "--against",
        metavar="FILE",
        default=None,
        help=(
            "Previous board JSON index (--index-out or --json from an earlier "
            "run) to diff against: flags NEW_HOST, GONE_HOST, TITLE_CHANGED, "
            "STATUS_CHANGED, and SHOT_CHANGED"
        ),
    )
    parser.add_argument(
        "--redact",
        action="store_true",
        help=(
            "Replace hosts, URL paths, and titles with stable pseudonyms in "
            "the board and JSON index. Screenshot pixels are not changed."
        ),
    )
    parser.add_argument(
        "--emit-map",
        metavar="FILE",
        default=None,
        help=(
            "Write the learned host-to-file joins to this CSV map "
            "(host,file,derived), readable back with --map on the next run"
        ),
    )
    parser.add_argument(
        "--pattern",
        metavar="REGEX",
        default=None,
        help=(
            "Filename regex with a named (?P<host>...) group, matched against "
            "the filename stem (then the full filename), "
            "e.g. '^(?P<host>.+)_\\d+$'"
        ),
    )
    parser.add_argument(
        "--group-by",
        choices=GROUP_BY_CHOICES,
        default="title",
        help="Board grouping (default: title)",
    )
    parser.add_argument(
        "--out",
        metavar="FILE",
        default="board.html",
        help="HTML board to write (default: board.html)",
    )
    parser.add_argument(
        "--index-out",
        metavar="FILE",
        default=None,
        help="Also write the machine-readable JSON index to this file",
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--embed",
        dest="embed",
        action="store_true",
        default=True,
        help="Embed images as data URIs so the board is one file (default)",
    )
    mode.add_argument(
        "--link",
        dest="embed",
        action="store_false",
        help="Link to the loose screenshot files instead of embedding them",
    )
    parser.add_argument(
        "--max-embed-bytes",
        type=int,
        default=8 * 1024 * 1024,
        metavar="N",
        help="Largest file embedded per image; bigger files are linked (default: 8388608)",
    )
    parser.add_argument(
        "--thumb-width",
        type=int,
        default=0,
        metavar="PX",
        help="Downscale embedded images to this width when Pillow is installed (default: 0 = off)",
    )
    parser.add_argument(
        "--min-dim",
        type=int,
        default=32,
        metavar="PX",
        help="Flag screenshots narrower or shorter than this as tiny/blank (default: 32)",
    )
    parser.add_argument(
        "--recursive",
        action="store_true",
        help="Scan subfolders of SHOTS_DIR as well",
    )
    parser.add_argument(
        "--scope",
        action="append",
        metavar="FILE",
        default=[],
        help=(
            "Optional scope allow-list file; hosts outside it are flagged "
            "OUT_OF_SCOPE and the exit code becomes 1. May be repeated."
        ),
    )
    parser.add_argument(
        "--json",
        dest="json_output",
        action="store_true",
        help="Print the JSON index on stdout instead of the human summary",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
        help="Show the tool version and exit",
    )
    return parser


def _load_scope(files: list[str]) -> Scope:
    # Scope.from_file keeps the file:line source on invalid entries.
    # Entries come back canonical, so merging files is just a re-add.
    entries: list[str] = []
    for scope_file in files:
        entries.extend(Scope.from_file(scope_file).entries)
    return Scope(entries)


def _embedded_map(entries: list[Entry], options: BoardOptions) -> dict[int, bool]:
    result: dict[int, bool] = {}
    for entry in entries:
        shot = entry.shot
        result[id(entry)] = bool(
            options.embed
            and shot is not None
            and not shot.corrupt
            and shot.size_bytes <= options.max_embed_bytes
        )
    return result


def main(argv: Sequence[str] | None = None) -> int:
    # A cp1252 console (PYTHONIOENCODING=cp1252) cannot encode emoji or
    # other non-cp1252 characters in titles, paths, or filenames; without
    # this, printing the summary or a warning raises UnicodeEncodeError
    # with a traceback after the board was already written.
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="backslashreplace")
        except (AttributeError, OSError, ValueError):
            pass
    parser = build_parser()
    args = parser.parse_args(argv)

    shots_root = Path(args.shots_dir)
    if not shots_root.is_dir():
        print(f"error: screenshots folder not found: {args.shots_dir}", file=sys.stderr)
        return 2
    if args.max_embed_bytes < 0 or args.thumb_width < 0 or args.min_dim <= 0:
        print(
            "error: --max-embed-bytes/--thumb-width must be >= 0 and --min-dim > 0", file=sys.stderr
        )
        return 2

    pattern = None
    if args.pattern is not None:
        try:
            pattern = compile_pattern(args.pattern)
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2

    scope = None
    if args.scope:
        try:
            scope = _load_scope(args.scope)
        except (OSError, ValueError) as exc:
            print(f"error: cannot load scope: {exc}", file=sys.stderr)
            return 2

    previous: list[dict] | None = None
    if args.against:
        try:
            previous = load_previous_index(args.against)
        except (OSError, ValueError) as exc:
            print(f"error: cannot read previous index {args.against}: {exc}", file=sys.stderr)
            return 2

    records: list[Entry] = []
    warnings: list[str] = []
    plan = (
        [("map", path) for path in args.map]
        + [("meta", path) for path in args.meta]
        + [("httpx", path) for path in args.httpx]
    )
    for kind, path in plan:
        try:
            loaded, load_warnings = load_records(path, kind)
        except (OSError, ValueError, csv.Error, RecursionError) as exc:
            print(f"error: cannot read {kind} file {path}: {exc}", file=sys.stderr)
            return 2
        records.extend(loaded)
        warnings.extend(load_warnings)

    shots, scan_warnings = scan_shots(shots_root, recursive=args.recursive)
    warnings.extend(scan_warnings)

    options = BoardOptions(
        group_by=args.group_by,
        embed=args.embed,
        max_embed_bytes=args.max_embed_bytes,
        thumb_width=args.thumb_width,
        min_dim=args.min_dim,
        scope=scope,
        previous=previous,
        redact=args.redact,
    )
    entries, groups, counts, warnings = build_board(records, shots, pattern, options, warnings)

    # Capture the learned joins before redaction replaces host and file
    # names: the emitted map is a local reproducibility file, like the
    # --map input it feeds back into.
    emit_rows: list[tuple[str, str, str]] = []
    if args.emit_map:
        for entry in entries:
            if entry.host and entry.shot is not None and "GONE_HOST" not in entry.flag_codes():
                emit_rows.append((entry.host, entry.shot.rel_path, entry.derived or "unknown"))
        emit_rows.sort(key=lambda row: (row[0].lower(), row[1].lower()))

    if args.redact:
        redact_entries(entries, warnings)
        groups = group_entries(entries, args.group_by)
        counts["groups"] = len(groups)

    out_path = Path(args.out)
    page = render_html(
        entries,
        groups,
        counts,
        warnings,
        options,
        out_path,
        shots_note=str(shots_root),
    )
    try:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(page, encoding="utf-8", errors="replace")
    except OSError as exc:
        print(f"error: cannot write board {args.out}: {exc}", file=sys.stderr)
        return 2

    index = build_index(entries, groups, counts, warnings, _embedded_map(entries, options))
    if args.index_out:
        try:
            index_path = Path(args.index_out)
            index_path.parent.mkdir(parents=True, exist_ok=True)
            index_path.write_text(
                json.dumps(index, indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8",
                errors="replace",
            )
        except OSError as exc:
            print(f"error: cannot write index {args.index_out}: {exc}", file=sys.stderr)
            return 2

    if args.emit_map:
        try:
            map_path = Path(args.emit_map)
            map_path.parent.mkdir(parents=True, exist_ok=True)
            with map_path.open("w", newline="", encoding="utf-8") as handle:
                writer = csv.writer(handle)
                writer.writerow(["host", "file", "derived"])
                writer.writerows(emit_rows)
        except OSError as exc:
            print(f"error: cannot write map {args.emit_map}: {exc}", file=sys.stderr)
            return 2

    for warning in warnings[:20]:
        print(f"warning: {warning}", file=sys.stderr)
    if len(warnings) > 20:
        print(f"warning: ... and {len(warnings) - 20} more (see board)", file=sys.stderr)

    if args.json_output:
        # ASCII-safe on stdout: the console encoding may be cp1252, and a
        # backslashreplace escape here would not be valid JSON. The
        # --index-out file above stays UTF-8 with ensure_ascii=False.
        print(json.dumps(index, indent=2, ensure_ascii=True))
    else:
        flagged = sum(1 for entry in entries if entry.flags)
        check_entries = sum(
            1 for entry in entries if any(flag.level == "check" for flag in entry.flags)
        )
        print(
            f"Verdict: {check_entries} entries need attention, {flagged} flagged in total."
        )
        if previous is not None:
            print(
                f"Diff vs previous board: {counts.get('diff_new', 0)} new, "
                f"{counts.get('diff_gone', 0)} gone, {counts.get('diff_changed', 0)} changed."
            )
        if args.redact:
            print("Redacted: hosts, URL paths, and titles replaced with pseudonyms.")
        print(
            f"Entries: {counts['entries']} "
            f"({counts['with_screenshot']} with screenshot, "
            f"{counts['orphans']} orphan, "
            f"{counts['missing_screenshot']} without screenshot, "
            f"{counts['corrupt']} corrupt)"
        )
        print(f"Groups ({args.group_by}): {counts['groups']}")
        flag_rows = [[code, str(count)] for code, count in sorted(counts["by_flag"].items())]
        print(format_table(["FLAG", "COUNT"], flag_rows))
        print(f"Board written: {args.out}")
        if args.emit_map:
            print(f"Map written: {args.emit_map}")

    if scope is not None:
        if any("OUT_OF_SCOPE" in entry.flag_codes() for entry in entries):
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
