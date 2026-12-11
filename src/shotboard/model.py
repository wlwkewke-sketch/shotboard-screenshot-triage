"""Data model: one board entry per host/URL, plus triage flags."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

__all__ = ["Entry", "Flag", "ShotFile"]


@dataclass
class Flag:
    """One triage note on an entry. Levels: ``interest`` or ``check``."""

    code: str
    label: str
    level: str
    detail: str

    def to_dict(self) -> dict:
        return {
            "code": self.code,
            "label": self.label,
            "level": self.level,
            "detail": self.detail,
        }


@dataclass
class ShotFile:
    """A screenshot file found on disk, with header-level facts only."""

    path: Path
    rel_path: str  # POSIX-style path relative to the screenshots folder
    name: str
    size_bytes: int
    sha256: str
    mime: str  # sniffed from magic bytes, "" when unrecognized
    width: int | None
    height: int | None
    corrupt_reason: str = ""

    @property
    def corrupt(self) -> bool:
        return bool(self.corrupt_reason)


@dataclass
class Entry:
    """One host/URL row joined to (at most) one screenshot file."""

    host: str
    url: str = ""
    final_url: str = ""
    title: str = ""
    status: int | None = None
    content_length: int | None = None
    tech: list[str] = field(default_factory=list)
    webserver: str = ""
    favicon: str = ""
    issuer: str = ""
    error: str = ""
    screenshot_hint: str = ""  # filename/path named by metadata or a map row
    sources: list[str] = field(default_factory=list)
    derived: str = ""  # how the host/shcreenshot link was established
    shot: ShotFile | None = None
    claim_conflict: str = ""
    flags: list[Flag] = field(default_factory=list)

    def add_flag(self, code: str, label: str, level: str, detail: str) -> None:
        """Add a flag, merging detail into an existing flag with the same code."""
        for flag in self.flags:
            if flag.code == code:
                if detail and detail not in flag.detail:
                    flag.detail = f"{flag.detail}; {detail}" if flag.detail else detail
                return
        self.flags.append(Flag(code=code, label=label, level=level, detail=detail))

    def flag_codes(self) -> list[str]:
        return [flag.code for flag in self.flags]

    def to_dict(self, embedded: bool = False) -> dict:
        shot = None
        if self.shot is not None:
            shot = {
                "file": self.shot.rel_path,
                "name": self.shot.name,
                "bytes": self.shot.size_bytes,
                "sha256": self.shot.sha256,
                "mime": self.shot.mime,
                "width": self.shot.width,
                "height": self.shot.height,
                "embedded": embedded,
            }
        return {
            "host": self.host,
            "url": self.url,
            "final_url": self.final_url,
            "title": self.title,
            "status": self.status,
            "content_length": self.content_length,
            "tech": list(self.tech),
            "webserver": self.webserver,
            "favicon": self.favicon,
            "issuer": self.issuer,
            "error": self.error,
            "sources": list(self.sources),
            "derived": self.derived,
            "screenshot": shot,
            "flags": [flag.to_dict() for flag in self.flags],
        }
