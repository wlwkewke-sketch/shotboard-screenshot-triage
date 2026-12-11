"""Compare a board against the JSON index of a previous board."""

from __future__ import annotations

import json
import re
from collections import deque
from pathlib import Path

from shotboard import _safe_json as safe_json
from shotboard.model import Entry

__all__ = ["apply_diff", "load_previous_index"]


def load_previous_index(path: str | Path) -> list[dict]:
    """Load entries from a previous board index, or raise ValueError.

    The index is the JSON written by ``--index-out`` (or printed with
    ``--json``): an object with an ``entries`` list. A bare list of entry
    objects is accepted too. Anything else is a usage error, not a board
    with no history.
    """
    target = Path(path)
    text = target.read_text(encoding="utf-8-sig", errors="replace")
    try:
        parsed = safe_json.loads(text)
    except (json.JSONDecodeError, RecursionError) as exc:
        raise ValueError(f"previous index is not valid JSON ({exc})") from exc
    if isinstance(parsed, list):
        raw_entries = parsed
    elif isinstance(parsed, dict):
        raw_entries = parsed.get("entries")
        if not isinstance(raw_entries, list):
            raise ValueError(
                "previous index has no 'entries' list; pass a file written "
                "by --index-out or --json from an earlier run"
            )
    else:
        raise ValueError(
            "previous index must be a JSON object with an 'entries' list; "
            "pass a file written by --index-out or --json from an earlier run"
        )
    entries = [item for item in raw_entries if isinstance(item, dict)]
    return entries


def _norm_title(title: str) -> str:
    return re.sub(r"\s+", " ", title.strip())


def _prev_status(entry: dict) -> int | None:
    value = entry.get("status")
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    return None


def _prev_shot_sha(entry: dict) -> str:
    shot = entry.get("screenshot")
    if isinstance(shot, dict):
        value = shot.get("sha256")
        if isinstance(value, str):
            return value.strip().lower()
    return ""


def _prev_shot_name(entry: dict) -> str:
    shot = entry.get("screenshot")
    if isinstance(shot, dict):
        for key in ("file", "name"):
            value = shot.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip().lower().rsplit("/", 1)[-1]
    return ""


def _fmt_status(status: int | None) -> str:
    return str(status) if status is not None else "unknown"


def _fmt_sha(sha: str) -> str:
    return f"{sha[:12]}..." if sha else "none"


def apply_diff(entries: list[Entry], previous: list[dict]) -> list[Entry]:
    """Flag entries changed since ``previous`` and return gone-host stubs.

    Matching is by host (case-insensitive), falling back to the screenshot
    filename for entries with no host. Each previous entry matches at most
    one current entry; whatever is left over becomes a GONE_HOST stub.
    """
    by_host: dict[str, deque[dict]] = {}
    by_shot: dict[str, deque[dict]] = {}
    for prev in previous:
        host = str(prev.get("host") or "").strip().lower()
        if host:
            by_host.setdefault(host, deque()).append(prev)
        shot_name = _prev_shot_name(prev)
        if shot_name:
            by_shot.setdefault(shot_name, deque()).append(prev)

    matched_ids: set[int] = set()

    def take(queue_map: dict[str, deque[dict]], key: str) -> dict | None:
        queue = queue_map.get(key)
        while queue:
            candidate = queue.popleft()
            if id(candidate) not in matched_ids:
                matched_ids.add(id(candidate))
                return candidate
        return None

    for entry in entries:
        prev: dict | None = None
        if entry.host:
            prev = take(by_host, entry.host.strip().lower())
        if prev is None and entry.shot is not None:
            prev = take(by_shot, entry.shot.name.strip().lower())
        if prev is None:
            if entry.host:
                entry.add_flag(
                    "NEW_HOST",
                    "New since previous board",
                    "interest",
                    f"host {entry.host} was not in the previous index "
                    f"({len(previous)} entries); next: triage it as a new host",
                )
            continue

        prev_title = _norm_title(str(prev.get("title") or ""))
        cur_title = _norm_title(entry.title)
        if prev_title != cur_title:
            entry.add_flag(
                "TITLE_CHANGED",
                "Title changed since previous board",
                "interest",
                f"title {prev_title!r} -> {cur_title!r}; "
                "next: check whether the page was replaced or retitled",
            )
        prev_status = _prev_status(prev)
        if prev_status != entry.status:
            entry.add_flag(
                "STATUS_CHANGED",
                "Status changed since previous board",
                "interest",
                f"status {_fmt_status(prev_status)} -> {_fmt_status(entry.status)}; "
                "next: confirm the new status is expected",
            )
        prev_sha = _prev_shot_sha(prev)
        cur_sha = entry.shot.sha256.lower() if entry.shot is not None else ""
        if prev_sha != cur_sha:
            entry.add_flag(
                "SHOT_CHANGED",
                "Screenshot changed since previous board",
                "interest",
                f"screenshot sha256 {_fmt_sha(prev_sha)} -> {_fmt_sha(cur_sha)}; "
                "next: compare the captures before trusting either one",
            )

    gone: list[Entry] = []
    for prev in previous:
        if id(prev) in matched_ids:
            continue
        host = str(prev.get("host") or "").strip()
        url = str(prev.get("url") or "").strip()
        if not host and not url:
            continue
        stub = Entry(
            host=host,
            url=url,
            title=str(prev.get("title") or ""),
            status=_prev_status(prev),
            sources=["previous index"],
            derived="previous index",
        )
        stub.add_flag(
            "GONE_HOST",
            "Present in previous board, gone now",
            "check",
            f"{host or url} was in the previous index but not in this board; "
            "next: confirm it was decommissioned or that the capture was not missed",
        )
        gone.append(stub)
    return gone
