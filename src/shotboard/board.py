"""Join screenshots to metadata, apply triage flags, render the board.

Join order is deliberate and documented in the README:

1. an explicit map row (``--map``) naming the file,
2. a screenshot filename named inside a metadata row,
3. a filename-variant match against the known host/URL set,
4. a user ``--pattern`` regex with a ``(?P<host>...)`` group.

Leftovers become orphan entries (file with no metadata) or stay as
metadata entries with no screenshot. One file is shown on at most one
entry; a second claim is reported as a flag, not silently duplicated.
"""

from __future__ import annotations

import base64
import hashlib
import html
import ipaddress
import os
import re
from collections import Counter, OrderedDict, deque
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote, unquote, urljoin, urlparse

from shotboard.images import IMAGE_EXTENSIONS, sniff_mime, thumbnail_bytes
from shotboard.model import Entry, ShotFile
from shotboard.scope import Scope, extract_host, normalize_host

__all__ = [
    "BoardOptions",
    "GROUP_BY_CHOICES",
    "build_board",
    "candidate_keys",
    "compile_pattern",
    "derive_host_from_filename",
    "group_entries",
    "redact_entries",
    "render_html",
    "stem_key",
]

GROUP_BY_CHOICES = ("title", "status", "redirect", "host", "tech", "cohort", "none")

_LOGIN_RE = re.compile(
    r"\b(login|log[-_ ]in|logon|log[-_ ]on|signin|sign[-_ ]in|signon|sign[-_ ]on|sso|"
    r"single[-_ ]sign[-_ ]on|authenticate|authentication|oauth2?|auth)\b",
    re.IGNORECASE,
)
# Standard HTTP reason phrases, as titles of error pages actually read.
_ERROR_TITLE_RE = re.compile(
    r"\bnot found\b|\bcould not be found\b|\bcouldn't be found\b|"
    r"\bforbidden\b|\baccess denied\b|\bunauthorized\b|"
    r"\bbad request\b|\bmethod not allowed\b|"
    r"\brequest[-_ ]timeout\b|\bgateway[-_ ]timeout\b|"
    r"\binternal server error\b|\bservice unavailable\b|\bbad gateway\b",
    re.IGNORECASE,
)
# A bare number is evidence only when the title is anchored on an error
# context: "404", "Error 404", "HTTP 404 - ...". "500 items for sale" and
# "Save 500 dollars" are product titles, not error pages.
_ERROR_CODE_RE = re.compile(
    r"(?:^|\b(?:error|http|status|response)\s*[:#-]?\s*)"
    r"(401|403|404|410|500|502|503|504)"
    r"(?:\s*[-|:]\s*|\s+(?:error|page|not|forbidden|denied|unavailable|"
    r"unauthorized|timeout|gone|internal|bad|service|access)\b|\s*$|[.):\]]+\s*$)",
    re.IGNORECASE,
)
# Anchored at the start of the title: a real autoindex title is exactly
# "Index of /path" (Apache/nginx), while an article merely mentioning
# directory listings is not a listing.
_LISTING_RE = re.compile(
    r"^\s*index of\s*(?:/|$)|"
    r"^\s*directory listing(?:\s+(?:for\b|denied\b)|[:/-]|\s*$)",
    re.IGNORECASE,
)
_COHORT_ORDER = (
    "LOGIN_LIKE",
    "ERROR_PAGE",
    "DIRECTORY_LISTING",
    "REDIRECT",
    "DUPLICATE_TITLE",
    "SHARED_FAVICON",
    "DUPLICATE_IMAGE",
    "TINY_IMAGE",
    "CORRUPT_IMAGE",
    "MISSING_SCREENSHOT",
    "CAPTURE_ERROR",
    "ORPHAN_SCREENSHOT",
    "SHOT_CONFLICT",
    "OUT_OF_SCOPE",
    "NEW_HOST",
    "TITLE_CHANGED",
    "STATUS_CHANGED",
    "SHOT_CHANGED",
    "GONE_HOST",
)


@dataclass
class BoardOptions:
    group_by: str = "title"
    embed: bool = True
    max_embed_bytes: int = 8 * 1024 * 1024
    thumb_width: int = 0
    min_dim: int = 32
    scope: Scope | None = None
    previous: list[dict] | None = None
    redact: bool = False


_DEFAULT_PORTS = {"http": 80, "https": 443, "ws": 80, "wss": 443, "ftp": 21}


_UNRESERVED = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"
)
_PERCENT_RE = re.compile(r"%([0-9A-Fa-f]{2})")


def _normalize_percent(text: str) -> str:
    """Decode %-escapes of unreserved bytes; uppercase the rest.

    ``%7Euser`` and ``~user`` are the same resource, and ``%2f`` versus
    ``%2F`` is only a spelling difference. Reserved escapes stay
    encoded: ``%2F`` is a different path segment than ``/``.
    """

    def replace(match: re.Match) -> str:
        char = chr(int(match.group(1), 16))
        return char if char in _UNRESERVED else "%" + match.group(1).upper()

    return _PERCENT_RE.sub(replace, text)


def _url_key(url: str) -> tuple:
    """Comparison key for redirect/merge equality.

    Scheme and host are case-insensitive (hosts are IDNA-normalised,
    so a Unicode spelling and its punycode form compare equal), a
    default port is no port, and the fragment never differs. Path case
    and the query are preserved: /Page and /page are different URLs on
    a case-sensitive server.
    """
    text = url.strip()
    if "://" in text:
        parsed = urlparse(text)
        try:
            host = parsed.hostname or ""
            port = parsed.port
        except ValueError:
            return ("raw", _normalize_percent(text).rstrip("/"))
        if host:
            scheme = parsed.scheme.lower()
            if port is None:
                port = _DEFAULT_PORTS.get(scheme)
            return (
                "url",
                scheme,
                normalize_host(host),
                port,
                _normalize_percent(parsed.path or "/"),
                _normalize_percent(parsed.query),
            )
    return ("raw", _normalize_percent(text).rstrip("/"))


def _same_url(first: str, second: str) -> bool:
    if _url_key(first) == _url_key(second):
        return True
    # A relative final URL ("/login?next=1") names a resource on the
    # requested origin; resolve it before deciding it differs.
    for base, relative in ((first, second), (second, first)):
        if (
            base
            and relative
            and "://" in base
            and "://" not in relative
            and relative.startswith(("/", "?", "#"))
        ):
            return _url_key(base) == _url_key(urljoin(base, relative))
    return False


def _compatible_urls(first: str, second: str) -> bool:
    """Same resource for merging duplicate rows, scheme spelling aside.

    One tool records http://host/ and another https://host/ for the same
    page and screenshot; those rows merge. Different paths (/one vs
    /two) do not, even when they name the same file.
    """
    if not first or not second or _same_url(first, second):
        return True
    key_a, key_b = _url_key(first), _url_key(second)
    if key_a[0] == "url" and key_b[0] == "url":
        return (
            key_a[2] == key_b[2]
            and key_a[4].rstrip("/") == key_b[4].rstrip("/")
            and key_a[5] == key_b[5]
        )
    return key_a == key_b


def compile_pattern(text: str) -> re.Pattern:
    """Compile a --pattern regex, requiring a named ``host`` group."""
    try:
        compiled = re.compile(text)
    except re.error as exc:
        raise ValueError(f"invalid --pattern regex: {exc}") from exc
    if "host" not in compiled.groupindex:
        raise ValueError(
            "--pattern must contain a named group (?P<host>...), "
            "for example --pattern '^(?P<host>.+)_\\d+\\.png$'"
        )
    return compiled


_IMAGE_SUFFIXES = tuple(sorted(IMAGE_EXTENSIONS, key=len, reverse=True))


def stem_key(filename: str) -> str:
    """Normal form of a filename stem for matching across tools.

    Only a known image suffix is stripped. Stripping any final dot would
    mangle a bare host hint ("api.example.com" -> "api.example") and let
    it claim an unrelated file.
    """
    name = Path(filename.replace("\\", "/")).name
    lowered = name.lower()
    stem = name
    for suffix in _IMAGE_SUFFIXES:
        if lowered.endswith(suffix):
            stem = name[: -len(suffix)]
            break
    return unquote(stem).lower().strip(" _-")


def _url_port(url: str) -> int | None:
    try:
        return urlparse(url).port
    except ValueError:
        return None


def _unicode_host_variant(host: str) -> str:
    """Decode a punycode host label-by-label back to Unicode, or "".

    Per-label punycode decoding (not the stdlib idna codec) keeps
    IDNA2008 characters such as ``ß`` intact, matching the Unicode
    filenames some capture tools write for the same host.
    """
    labels: list[str] = []
    for label in host.split("."):
        if label.startswith("xn--"):
            try:
                labels.append(label[4:].encode("ascii").decode("punycode"))
                continue
            except (UnicodeError, ValueError):
                return ""
        labels.append(label)
    return ".".join(labels)


def _aquatone_stems(raw_url: str) -> set[str]:
    """Filename stems Aquatone writes for a URL, per its BaseFilename.

    The name is ``scheme__host__hash``: the host with every ``.``
    replaced by ``_`` and an explicit port kept as ``__port``, then
    ``__`` plus the first 16 hex chars of sha1(path + fragment).
    A root URL fed to Aquatone with or without the trailing slash
    hashes differently (``""`` versus ``"/"``), so both spellings are
    generated for a root path; merged rows make that pair harmless.
    """
    parsed = urlparse(raw_url)
    scheme = parsed.scheme.lower()
    host = extract_host(raw_url)
    if not scheme or not host:
        return set()
    try:
        port = parsed.port
    except ValueError:
        return set()
    port_part = f"__{port}" if port is not None else ""
    paths = {parsed.path or ""}
    if parsed.path in ("", "/"):
        paths.update(("", "/"))
    stems: set[str] = set()
    host_variants = {host}
    unicode_host = _unicode_host_variant(host)
    if unicode_host:
        host_variants.add(unicode_host)
    for host_variant in host_variants:
        underscored_host = host_variant.replace(".", "_")
        for path in paths:
            # Go's URL.Path and URL.Fragment are the decoded forms.
            digest = hashlib.sha1(
                (unquote(path) + unquote(parsed.fragment)).encode("utf-8", "replace")
            ).hexdigest()[:16]
            stems.add(f"{scheme}__{underscored_host}{port_part}__{digest}")
    return stems


def candidate_keys(entry: Entry, include_final_url: bool = True) -> set[str]:
    """Filename-stem variants that capture tools have been seen to use.

    With include_final_url=False only the entry's own host/URL produce
    keys; the join uses that pass first so a redirect target's own entry
    wins its screenshot over the entry that merely redirects to it.
    """
    keys: set[str] = set()
    raw_urls = (entry.url, entry.final_url) if include_final_url else (entry.url,)
    hosts = {entry.host} if entry.host else set()
    for raw_url in raw_urls:
        if raw_url:
            host = extract_host(raw_url)
            if host:
                hosts.add(host)
    for host in hosts:
        keys.add(host)
        # Both spellings of an IDN host occur in screenshot folders:
        # the punycode A-label from metadata, and the Unicode form a
        # capture tool may write on disk (possibly %-encoded, which
        # stem_key undoes). No hyphen variant: api-example-com is a
        # different host than api.example.com, and generating it made
        # the two entries claim each other's screenshots.
        keys.add(normalize_host(host))
        unicode_host = _unicode_host_variant(host)
        if unicode_host:
            keys.add(unicode_host)
        keys.add(host.replace(".", "_"))
        keys.add(quote(host, safe=""))
    for raw_url in raw_urls:
        if not raw_url:
            continue
        core = raw_url.split("://", 1)[-1].rstrip("/")
        if not core:
            continue
        underscored = core.replace("/", "_").replace(":", "_")
        keys.add(core)
        keys.add(underscored)
        keys.add(core.replace("/", "_"))
        keys.add(underscored.replace(".", "_"))
        keys.add(quote(core, safe=""))
        keys.add(quote(underscored, safe=""))
        if "://" in raw_url:
            # Scheme-kept names: https___api.example.com_login.png.
            # Aquatone's own names use "__" after the scheme and end in
            # a path hash (see _aquatone_stems).
            scheme = raw_url.split("://", 1)[0]
            keys.add(f"{scheme}___{underscored}")
            keys.add(f"{scheme}___{underscored.replace('.', '_')}")
            keys.update(_aquatone_stems(raw_url))
        port = _url_port(raw_url if "://" in raw_url else f"//{raw_url}")
        if port is None and "://" in raw_url:
            # Tools that always spell the port (api.example.com_443.png
            # for a plain https URL) need the scheme's default port.
            port = _DEFAULT_PORTS.get(raw_url.split("://", 1)[0].lower())
        host = extract_host(raw_url)
        if port and host:
            keys.add(f"{host}_{port}")
            keys.add(f"{host.replace('.', '_')}_{port}")
    if entry.screenshot_hint:
        keys.add(stem_key(entry.screenshot_hint))
    return {unquote(key).lower().strip(" _-") for key in keys if key.strip()}


_SUFFIX_STRIP_RE = re.compile(r"(_|-)(thumb|thumbnail|small|full)$", re.IGNORECASE)
_SCHEME_PREFIX_RE = re.compile(r"^(https?|ftp)[_-]+", re.IGNORECASE)
_AQUATONE_HASH_RE = re.compile(r"__[0-9a-f]{16}$", re.IGNORECASE)
_PORT_SUFFIX_RE = re.compile(r"^(.*\.[a-z0-9-]+)_\d{2,5}$", re.IGNORECASE)
_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def _host_like(text: str) -> bool:
    """True when ``text`` is a plausible dotted hostname or IP literal.

    The text is IDNA-normalised first, so a Unicode spelling
    (``münchen.example.de``) is judged on its A-labels, and a punycode
    TLD (``example.xn--p1ai``) counts as a plausible final label.
    """
    text = normalize_host(text.strip("."))
    if not text or len(text) > 253:
        return False
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        pass
    labels = text.split(".")
    if len(labels) < 2:
        return False
    if any(not _LABEL_RE.match(label) for label in labels):
        return False
    final = labels[-1]
    return (final.isalpha() and len(final) >= 2) or final.startswith("xn--")


def _pattern_host(raw: str) -> str:
    """Host named by a --pattern capture, normalised, or "".

    A pattern commonly captures the underscore spelling
    (``api_example_com``); that converts to dotted form here instead
    of being presented as a hostname with underscores. A capture that
    is a URL or carries a port reduces to its host.
    """
    host = normalize_host(extract_host(raw))
    if not host:
        return ""
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    if _host_like(host):
        return host
    dotted = normalize_host(
        re.sub(r"\.+", ".", host.replace("_", ".")).strip(".")
    )
    port_match = re.match(r"^(.+)\.(\d{2,5})$", dotted)
    if port_match and int(port_match.group(2)) <= 65535 and _host_like(port_match.group(1)):
        return port_match.group(1)
    if _host_like(dotted):
        return dotted
    # A single-label capture (localhost, an intranet name) is a host
    # the user explicitly patterned for; trust it unless it is numeric.
    if re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", host) and not host.isdigit():
        return host
    return ""


def derive_host_from_filename(filename: str, pattern: re.Pattern | None = None) -> tuple[str, str]:
    """Best-effort host guess for an unmatched file. Returns (host, method).

    A dotted stem that looks like a hostname is used as-is. An
    underscore-only stem (``api_example_com``) is converted to dotted form
    but stays labelled unconfirmed: with no known host left to match it
    against, the conversion is still a guess. Anything else yields no
    host rather than presenting the raw filename stem as one.
    """
    name = Path(filename.replace("\\", "/")).name
    stem = name.rsplit(".", 1)[0] if "." in name else name
    stem = unquote(stem).strip()
    if pattern is not None:
        # Patterns are documented against the stem, but a pattern that
        # spells the extension ("(?P<host>[^.]+)_\\d+\\.png$") only
        # matches the full filename. Try the stem first, then the name.
        for candidate_text in (stem, unquote(name).strip()):
            match = pattern.search(candidate_text)
            if match:
                host = _pattern_host(match.group("host"))
                if host:
                    return host, "pattern"
    stem = _SUFFIX_STRIP_RE.sub("", stem)
    stem = _SCHEME_PREFIX_RE.sub("", stem)
    # Aquatone names end in "__" plus a 16-char path hash; without
    # stripping it the hash becomes a bogus final label and no host
    # can be derived from the name at all.
    stem = _AQUATONE_HASH_RE.sub("", stem)
    port_match = _PORT_SUFFIX_RE.match(stem)
    if port_match and "." in port_match.group(1):
        stem = port_match.group(1)
    lowered = stem.lower().rstrip(".")
    had_underscore = "_" in lowered
    dotted = normalize_host(
        re.sub(r"\.+", ".", lowered.replace("_", ".")).strip(".")
    )
    if "." in dotted and _host_like(dotted):
        return dotted, "filename (unconfirmed)" if had_underscore else "filename"
    # Underscore names keep their port as a final numeric label once the
    # underscores become dots: api_example_com_8443 -> api.example.com.8443.
    port_match = re.match(r"^(.+)\.(\d{2,5})$", dotted)
    if port_match and int(port_match.group(2)) <= 65535 and _host_like(port_match.group(1)):
        method = "filename (unconfirmed)" if had_underscore else "filename"
        return port_match.group(1), method
    return "", "filename (unconfirmed)"


def _merge_into(target: Entry, source: Entry) -> None:
    for attr in ("url", "final_url", "title", "webserver", "favicon", "issuer", "error"):
        if not getattr(target, attr) and getattr(source, attr):
            setattr(target, attr, getattr(source, attr))
    if target.status is None and source.status is not None:
        target.status = source.status
    if target.content_length is None and source.content_length is not None:
        target.content_length = source.content_length
    if not target.screenshot_hint and source.screenshot_hint:
        target.screenshot_hint = source.screenshot_hint
    for tech in source.tech:
        if tech.lower() not in {known.lower() for known in target.tech}:
            target.tech.append(tech)
    for label in source.sources:
        if label not in target.sources:
            target.sources.append(label)


def _merge_records(records: list[Entry]) -> list[Entry]:
    merged: list[Entry] = []
    by_url: dict[tuple[str, str], tuple[int, Entry]] = {}
    by_hint: dict[tuple[str, str], tuple[int, Entry]] = {}

    def register(entry: Entry, index: int, target: Entry | None = None) -> None:
        kept = target if target is not None else entry
        if entry.url:
            by_url.setdefault((entry.host.lower(), _url_key(entry.url)), (index, kept))
        if entry.screenshot_hint:
            by_hint.setdefault(
                (entry.host.lower(), entry.screenshot_hint.lower()), (index, kept)
            )

    for entry in records:
        candidates: list[tuple[int, Entry]] = []
        if entry.url:
            found = by_url.get((entry.host.lower(), _url_key(entry.url)))
            if found is not None:
                candidates.append(found)
        if entry.screenshot_hint:
            found = by_hint.get((entry.host.lower(), entry.screenshot_hint.lower()))
            # Same file, different page: two URLs that are not the same URL
            # are two entries claiming one screenshot (a conflict for the
            # join to report), not one entry to merge silently.
            compatible = found is not None and _compatible_urls(
                entry.url, found[1].url
            )
            if compatible and all(found[1] is not kept for _, kept in candidates):
                candidates.append(found)
        if not candidates:
            register(entry, len(merged))
            merged.append(entry)
            continue
        index, target = min(candidates, key=lambda item: item[0])
        _merge_into(target, entry)
        register(target, index)
        # Register the merged row's own keys too (pointing at the
        # target), or a third row repeating the https spelling of a
        # row that merged into its http twin would not find it.
        register(entry, index, target)
    return merged


def _claim_key(entry: Entry) -> tuple[int, str, str]:
    if "map" in entry.sources:
        rank = 0
    elif entry.screenshot_hint:
        rank = 1
    else:
        rank = 2
    return rank, entry.host.lower(), entry.url.lower()


def _join(
    entries: list[Entry],
    shots: list[ShotFile],
    pattern: re.Pattern | None,
    warnings: list[str],
) -> list[Entry]:
    claimed: dict[int, Entry] = {}

    def assign(entry: Entry, shot: ShotFile, how: str) -> None:
        entry.shot = shot
        entry.derived = how
        claimed[id(shot)] = entry

    # 1-2. Explicit file claims: map rows first, then metadata filenames.
    # Indexed once by rel path, name, and stem so this stays linear when
    # both rows and screenshots number in the thousands.
    by_rel: dict[str, list[ShotFile]] = {}
    by_name: dict[str, list[ShotFile]] = {}
    by_stem_all: dict[str, list[ShotFile]] = {}
    for shot in shots:
        by_rel.setdefault(shot.rel_path.lower(), []).append(shot)
        by_name.setdefault(shot.name.lower(), []).append(shot)
        by_stem_all.setdefault(stem_key(shot.name), []).append(shot)
    for entry in sorted(entries, key=_claim_key):
        if not entry.screenshot_hint:
            continue
        hint = entry.screenshot_hint.replace("\\", "/")
        hint_name = Path(hint).name.lower()
        # Rank the match tiers instead of pooling them: an exact
        # relative-path hit beats a bare-name hit, which beats a stem
        # hit. Pooling let a stem hit in an earlier-sorting folder
        # (a/a.jpg) win over the exact file the hint named (b/a.png).
        if by_rel.get(hint.lower()):
            matches = by_rel[hint.lower()]
        elif by_name.get(hint_name):
            matches = by_name[hint_name]
        else:
            matches = by_stem_all.get(stem_key(hint), [])
        matches = sorted(matches, key=lambda shot: shot.rel_path.lower())
        free = [shot for shot in matches if id(shot) not in claimed]
        how = "map" if "map" in entry.sources else "metadata file"
        if free:
            if len(free) > 1:
                warnings.append(
                    f"ambiguous screenshot {entry.screenshot_hint!r} for "
                    f"{entry.host}; using {free[0].rel_path}"
                )
            assign(entry, free[0], how)
        elif matches:
            owner = claimed[id(matches[0])]
            entry.claim_conflict = (
                f"{matches[0].name} already assigned to {owner.host or owner.url}"
            )

    # 3. Filename-variant matching against known hosts/URLs. Two sweeps:
    # an entry's own host/URL keys claim files before any entry may claim
    # a screenshot through its final (redirect-target) URL, so the SSO
    # portal's own entry wins sso.example.com.png over the host that
    # merely redirects to it.
    by_stem: dict[str, list[ShotFile]] = {}
    for shot in shots:
        by_stem.setdefault(stem_key(shot.name), []).append(shot)

    def variant_matches(entry: Entry, include_final: bool) -> list[ShotFile]:
        found: list[ShotFile] = []
        seen_shots: set[int] = set()
        for key in sorted(candidate_keys(entry, include_final_url=include_final)):
            for shot in by_stem.get(key, []):
                if id(shot) not in seen_shots:
                    seen_shots.add(id(shot))
                    found.append(shot)
        found.sort(key=lambda shot: shot.rel_path.lower())
        return found

    def assign_variant(entry: Entry, free: list[ShotFile]) -> None:
        if len(free) > 1:
            warnings.append(
                f"ambiguous filename match for {entry.host or entry.url}; "
                f"using {free[0].rel_path}"
            )
        assign(entry, free[0], "filename match")

    blocked_exact: dict[int, ShotFile] = {}
    for entry in sorted(entries, key=_claim_key):
        if entry.shot is not None:
            continue
        found = variant_matches(entry, include_final=False)
        free = [shot for shot in found if id(shot) not in claimed]
        if free:
            assign_variant(entry, free)
        elif found:
            blocked_exact[id(entry)] = found[0]
    for entry in sorted(entries, key=_claim_key):
        if entry.shot is not None:
            continue
        found = variant_matches(entry, include_final=True)
        free = [shot for shot in found if id(shot) not in claimed]
        if free:
            assign_variant(entry, free)
    for entry in entries:
        shot = blocked_exact.get(id(entry))
        if shot is not None and entry.shot is None and not entry.claim_conflict:
            owner = claimed.get(id(shot))
            if owner is not None:
                entry.claim_conflict = (
                    f"{shot.name} already assigned to {owner.host or owner.url}"
                )

    # 4. User pattern matching.
    if pattern is not None:
        waiting: dict[str, deque[Entry]] = {}
        for entry in sorted(entries, key=_claim_key):
            if entry.host:
                waiting.setdefault(entry.host, deque()).append(entry)
        for shot in shots:
            if id(shot) in claimed:
                continue
            host, _method = derive_host_from_filename(shot.name, pattern)
            if not host:
                continue
            queue = waiting.get(host)
            while queue:
                entry = queue[0]
                if entry.shot is None and not entry.claim_conflict:
                    assign(entry, shot, "pattern")
                    queue.popleft()
                    break
                queue.popleft()

    # 5. Orphan files become entries of their own. When no host could be
    # derived the entry keeps an empty host; the filename stays on the
    # card via the shot line instead of posing as a hostname.
    for shot in shots:
        if id(shot) in claimed:
            continue
        host, how = derive_host_from_filename(shot.name, pattern)
        orphan = Entry(
            host=host,
            sources=["scan"],
            derived=how,
            shot=shot,
        )
        claimed[id(shot)] = orphan
        entries.append(orphan)
    return entries


def _norm_title(title: str) -> str:
    return re.sub(r"\s+", " ", title.strip().lower())


def _is_redirect(entry: Entry) -> bool:
    if not entry.final_url:
        # 304 Not Modified is a cache response, not a redirect to follow.
        return (
            entry.status is not None
            and 300 <= entry.status < 400
            and entry.status != 304
        )
    if not entry.url:
        return False
    return not _same_url(entry.url, entry.final_url)


def _apply_flags(entries: list[Entry], options: BoardOptions) -> None:
    by_title: dict[str, set[str]] = {}
    by_favicon: dict[str, set[str]] = {}
    by_hash: dict[str, list[Entry]] = {}
    for entry in entries:
        title = _norm_title(entry.title)
        if len(title) >= 3 and entry.host:
            by_title.setdefault(title, set()).add(entry.host)
        favicon_key = entry.favicon.strip().lower()
        if (
            favicon_key
            and favicon_key not in {"-", "--", "none", "null", "n/a", "na", "unknown"}
            and entry.host
        ):
            by_favicon.setdefault(favicon_key, set()).add(entry.host)
        if entry.shot is not None:
            by_hash.setdefault(entry.shot.sha256, []).append(entry)

    # Sorted peer/name lists are built once per title and per hash; with
    # thousands of entries sharing one title, re-sorting per entry is the
    # quadratic case this avoids.
    title_peers: dict[str, list[str]] = {
        title: sorted(hosts) for title, hosts in by_title.items()
    }
    hash_names: dict[str, list[str]] = {}
    for digest, sharers in by_hash.items():
        names = sorted(
            {other.host or (other.shot.name if other.shot is not None else "") for other in sharers}
        )
        hash_names[digest] = [name for name in names if name]

    def first_others(sorted_names: list[str], own: str, limit: int = 4) -> list[str]:
        shown: list[str] = []
        for name in sorted_names:
            if name != own:
                shown.append(name)
                if len(shown) == limit:
                    break
        return shown

    for entry in entries:
        login_sources: list[str] = []
        url_text = " ".join(part for part in (entry.url, entry.final_url) if part)
        for label, text in (
            ("host", entry.host),
            ("title", entry.title),
            ("URL", url_text),
        ):
            term_match = _LOGIN_RE.search(text)
            if term_match:
                login_sources.append(f"{label} term {term_match.group(0)!r}")
        if login_sources:
            entry.add_flag(
                "LOGIN_LIKE",
                "Login-like page",
                "interest",
                "matched " + ", ".join(login_sources),
            )

        if entry.status is not None and entry.status >= 400:
            entry.add_flag(
                "ERROR_PAGE",
                "Error page",
                "interest",
                f"status {entry.status}",
            )
        error_match = _ERROR_TITLE_RE.search(entry.title)
        if error_match:
            entry.add_flag(
                "ERROR_PAGE",
                "Error page",
                "interest",
                f"title matches {error_match.group(0)!r}",
            )
        code_match = _ERROR_CODE_RE.search(entry.title)
        if code_match:
            entry.add_flag(
                "ERROR_PAGE",
                "Error page",
                "interest",
                f"title matches {code_match.group(0)!r}",
            )

        listing_match = _LISTING_RE.search(entry.title)
        if listing_match:
            entry.add_flag(
                "DIRECTORY_LISTING",
                "Directory listing",
                "interest",
                f"title matches {listing_match.group(0)!r}",
            )

        if _is_redirect(entry):
            if entry.final_url:
                entry.add_flag(
                    "REDIRECT",
                    "Redirects",
                    "interest",
                    f"{entry.url or entry.host} -> {entry.final_url}",
                )
            else:
                entry.add_flag(
                    "REDIRECT",
                    "Redirects",
                    "interest",
                    f"status {entry.status} with no final URL recorded",
                )

        title = _norm_title(entry.title)
        peers = title_peers.get(title, [])
        if len(title) >= 3 and len(peers) >= 2:
            shown_names = first_others(peers, entry.host)
            shown = ", ".join(shown_names)
            other_count = len(peers) - (1 if entry.host in by_title.get(title, set()) else 0)
            extra = f" and {other_count - 4} more" if other_count > 4 else ""
            entry.add_flag(
                "DUPLICATE_TITLE",
                "Same title on other hosts",
                "interest",
                f"title shared by {len(peers)} hosts: {shown}{extra}",
            )

        if entry.favicon:
            fav_hosts = by_favicon.get(entry.favicon.lower(), set())
            if len(fav_hosts) >= 2:
                entry.add_flag(
                    "SHARED_FAVICON",
                    "Shared favicon",
                    "interest",
                    f"favicon {entry.favicon!r} appears on {len(fav_hosts)} hosts",
                )

        shot = entry.shot
        if shot is not None:
            if shot.corrupt:
                # One root finding: identical corrupt bytes are not an
                # "identical screenshot", and a corrupt header has no
                # trustworthy dimensions to call tiny.
                entry.add_flag("CORRUPT_IMAGE", "Corrupt image file", "check", shot.corrupt_reason)
            else:
                sharers = by_hash.get(shot.sha256, [])
                if len(sharers) > 1:
                    own_name = entry.host or shot.name
                    names = ", ".join(first_others(hash_names.get(shot.sha256, []), own_name))
                    entry.add_flag(
                        "DUPLICATE_IMAGE",
                        "Identical screenshot",
                        "check",
                        f"sha256 {shot.sha256[:12]}... shared with: {names}",
                    )
            if not shot.corrupt and (
                shot.width is not None
                and shot.height is not None
                and (shot.width < options.min_dim or shot.height < options.min_dim)
            ):
                entry.add_flag(
                    "TINY_IMAGE",
                    "Tiny/blank screenshot",
                    "check",
                    f"{shot.width}x{shot.height} is below the "
                    f"{options.min_dim}px minimum for a real page capture",
                )
        else:
            if entry.claim_conflict:
                # SHOT_CONFLICT below is the root cause; the file exists
                # but belongs to another entry. Do not also say missing.
                pass
            elif entry.error:
                entry.add_flag("CAPTURE_ERROR", "Capture error in metadata", "check", entry.error)
            else:
                searched = entry.screenshot_hint or "no screenshot filename in metadata"
                entry.add_flag(
                    "MISSING_SCREENSHOT",
                    "No screenshot file",
                    "check",
                    f"no file matched ({searched})",
                )

        if "scan" in entry.sources:
            entry.add_flag(
                "ORPHAN_SCREENSHOT",
                "No metadata",
                "check",
                f"host taken from filename ({entry.derived}); nothing joined",
            )

        if entry.claim_conflict:
            entry.add_flag(
                "SHOT_CONFLICT", "Screenshot claimed twice", "check", entry.claim_conflict
            )

        if options.scope is not None and not entry.host:
            entry.add_flag(
                "OUT_OF_SCOPE",
                "Outside supplied scope",
                "check",
                "no host could be derived; cannot confirm it is inside "
                "the --scope allow-list",
            )
        elif (
            options.scope is not None
            and entry.host
            and not options.scope.is_in_scope(entry.host)
        ):
            entry.add_flag(
                "OUT_OF_SCOPE",
                "Outside supplied scope",
                "check",
                "host is outside the --scope allow-list; do not test it",
            )


def _host_suffix(host: str) -> str:
    if not host:
        return "(unknown host)"
    parts = host.split(".")
    if len(parts) == 4 and all(part.isdigit() for part in parts):
        return ".".join(parts[:3]) + ".x"
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return host


def _group_key(entry: Entry, group_by: str) -> str:
    if group_by == "status":
        return str(entry.status) if entry.status is not None else "unknown"
    if group_by == "redirect":
        if entry.final_url and _is_redirect(entry):
            if "://" in entry.final_url:
                return extract_host(entry.final_url) or entry.final_url
            # Relative final URL: group by its resolved path, not by
            # treating the first path segment as a hostname.
            return urljoin(entry.url, entry.final_url) if entry.url else entry.final_url
        return "(no redirect)"
    if group_by == "host":
        return _host_suffix(entry.host)
    if group_by == "tech":
        return "+".join(sorted(entry.tech)) if entry.tech else "(none)"
    if group_by == "none":
        return "(all entries)"
    return re.sub(r"\s+", " ", entry.title.strip()) or "(no title)"


def group_entries(entries: list[Entry], group_by: str) -> list[tuple[str, list[Entry]]]:
    """Group entries; in cohort mode an entry appears under each of its flags."""
    ordered = sorted(entries, key=lambda e: (e.host.lower(), e.url.lower(), e.title.lower()))
    if group_by == "cohort":
        grouped: OrderedDict[str, list[Entry]] = OrderedDict()
        for entry in ordered:
            present = set(entry.flag_codes())
            codes = [code for code in _COHORT_ORDER if code in present]
            codes += [flag.code for flag in entry.flags if flag.code not in codes]
            if not codes:
                grouped.setdefault("(no flags)", []).append(entry)
            for code in codes:
                grouped.setdefault(code, []).append(entry)
        return list(grouped.items())
    grouped_map: dict[str, list[Entry]] = {}
    display: dict[str, str] = {}
    for entry in ordered:
        key = _group_key(entry, group_by)
        lowered = key.lower()
        if lowered not in display:
            display[lowered] = key
            grouped_map[lowered] = []
        grouped_map[lowered].append(entry)
    keys = sorted(grouped_map, key=lambda k: (-len(grouped_map[k]), k))
    return [(display[k], grouped_map[k]) for k in keys]


def build_board(
    records: list[Entry],
    shots: list[ShotFile],
    pattern: re.Pattern | None,
    options: BoardOptions,
    warnings: list[str] | None = None,
) -> tuple[list[Entry], list[tuple[str, list[Entry]]], dict, list[str]]:
    """Merge, join, flag, and group. Returns (entries, groups, counts, warnings)."""
    warn = list(warnings or [])
    entries = _join(_merge_records(list(records)), list(shots), pattern, warn)
    entries.sort(key=lambda e: (e.host.lower(), e.url.lower(), e.title.lower()))
    _apply_flags(entries, options)
    if options.previous is not None:
        # Imported here to keep diff.py free of board internals.
        from shotboard.diff import apply_diff

        gone = apply_diff(entries, options.previous)
        entries.extend(gone)
        entries.sort(key=lambda e: (e.host.lower(), e.url.lower(), e.title.lower()))
    groups = group_entries(entries, options.group_by)
    flag_counts = Counter(flag.code for entry in entries for flag in entry.flags)
    status_counts = Counter(
        str(entry.status) if entry.status is not None else "unknown" for entry in entries
    )
    counts = {
        "entries": len(entries),
        "with_screenshot": sum(1 for e in entries if e.shot is not None),
        "orphans": sum(1 for e in entries if "scan" in e.sources),
        "missing_screenshot": sum(1 for e in entries if "MISSING_SCREENSHOT" in e.flag_codes()),
        "corrupt": sum(1 for e in entries if e.shot is not None and e.shot.corrupt),
        "groups": len(groups),
        "by_flag": dict(sorted(flag_counts.items())),
        "by_status": dict(sorted(status_counts.items())),
    }
    if options.previous is not None:
        changed_codes = {"TITLE_CHANGED", "STATUS_CHANGED", "SHOT_CHANGED"}
        counts["diff_new"] = flag_counts.get("NEW_HOST", 0)
        counts["diff_gone"] = flag_counts.get("GONE_HOST", 0)
        counts["diff_changed"] = sum(
            1 for entry in entries if changed_codes & set(entry.flag_codes())
        )
    return entries, groups, counts, warn


def redact_entries(entries: list[Entry], warnings: list[str]) -> None:
    """Replace hosts, URL paths, titles, and shot filenames in place.

    Pseudonyms are stable within the run: the same host always becomes
    the same ``host-NNN.invalid`` and the same title the same
    ``title-NNN``, so duplicate-title and shared-favicon cohorts still
    line up on a redacted board. Screenshot pixels are not touched; a
    redacted board still shows the captures themselves. Callers should
    regroup entries after this, since group keys derive from the fields
    replaced here.
    """
    host_map: dict[str, str] = {}

    def pseudo_for(host: str) -> str:
        key = host.strip().lower()
        if not key:
            return ""
        if key not in host_map:
            host_map[key] = f"host-{len(host_map) + 1:03d}.invalid"
        return host_map[key]

    for host in sorted({entry.host for entry in entries if entry.host}):
        pseudo_for(host)

    title_map: dict[str, str] = {}

    def pseudo_title(title: str) -> str:
        key = _norm_title(title)
        if not key:
            return ""
        if key not in title_map:
            title_map[key] = f"title-{len(title_map) + 1:03d}"
        return title_map[key]

    for norm in sorted({_norm_title(entry.title) for entry in entries if entry.title.strip()}):
        pseudo_title(norm)
    # A TITLE_CHANGED detail quotes the previous title, which may appear
    # on no current entry; register those quoted titles too.
    for entry in entries:
        for flag in entry.flags:
            for match in re.finditer(r"'([^']+)' -> '([^']*)'", flag.detail):
                pseudo_title(match.group(1))
                pseudo_title(match.group(2))

    url_map: dict[str, str] = {}

    def redacted_url(url: str) -> str:
        if not url:
            return ""
        if url in url_map:
            return url_map[url]
        if "://" in url:
            parsed = urlparse(url)
            pseudo = pseudo_for(parsed.hostname or "")
            if pseudo:
                path = "/[redacted]" if parsed.path not in ("", "/") else (parsed.path or "/")
                result = f"{parsed.scheme}://{pseudo}{path}"
            else:
                result = "[redacted url]"
        else:
            first, sep, rest = url.partition("/")
            pseudo = pseudo_for(first) if first and _host_like(first) else ""
            if pseudo:
                result = pseudo + ("/[redacted]" if sep and rest else sep)
            else:
                result = "[redacted url]"
        url_map[url] = result
        return result

    for entry in entries:
        redacted_url(entry.url)
        redacted_url(entry.final_url)

    shot_names: dict[int, str] = {}
    used_names: set[str] = set()
    for index, entry in enumerate(entries, start=1):
        if entry.shot is None:
            continue
        base = pseudo_for(entry.host) if entry.host else f"shot-{index:03d}"
        suffix = Path(entry.shot.name).suffix.lower()
        candidate = f"{base}{suffix}"
        counter = 2
        while candidate.lower() in used_names:
            candidate = f"{base}-{counter}{suffix}"
            counter += 1
        used_names.add(candidate.lower())
        shot_names[id(entry.shot)] = candidate

    replacements: list[tuple[str, str]] = []
    for key, pseudo in host_map.items():
        replacements.append((key, pseudo))
    for entry in entries:
        if entry.host:
            replacements.append((entry.host, host_map.get(entry.host.lower(), entry.host)))
        if entry.title.strip():
            replacements.append((entry.title, title_map.get(_norm_title(entry.title), "")))
        if entry.shot is not None:
            replacements.append((entry.shot.rel_path, shot_names.get(id(entry.shot), "")))
            replacements.append((entry.shot.name, shot_names.get(id(entry.shot), "")))
    for original, redacted in url_map.items():
        replacements.append((original, redacted))
    for entry in entries:
        for flag in entry.flags:
            for match in re.finditer(r"'([^']+)' -> '([^']*)'", flag.detail):
                for text in (match.group(1), match.group(2)):
                    if text.strip():
                        replacements.append((text, title_map.get(_norm_title(text), "")))
    replacements = [
        (old, new) for old, new in replacements if old and new and old != new
    ]
    replacements.sort(key=lambda pair: -len(pair[0]))

    def scrub(text: str) -> str:
        for old, new in replacements:
            if old in text:
                text = text.replace(old, new)
        return text

    def scrub_flag_detail(text: str) -> str:
        # Matched-term evidence quotes a fragment of the title, URL, or
        # host ("matched title term 'Sign in'", "title matches 'Index
        # of /'"). Replacing whole titles/URLs above misses those
        # fragments when a title is longer than the matched term, so
        # drop the quoted term itself. TITLE_CHANGED details quote full
        # titles and keep their pseudonyms; they do not use term/matches.
        return re.sub(r"\b(term|matches) '[^']*'", r"\1 '[redacted]'", scrub(text))

    for entry in entries:
        entry.host = host_map.get(entry.host.lower(), entry.host) if entry.host else ""
        entry.url = url_map.get(entry.url, entry.url)
        entry.final_url = url_map.get(entry.final_url, entry.final_url)
        entry.title = title_map.get(_norm_title(entry.title), "") if entry.title.strip() else ""
        entry.error = scrub(entry.error)
        entry.webserver = scrub(entry.webserver)
        entry.issuer = scrub(entry.issuer)
        entry.tech = [scrub(tech) for tech in entry.tech]
        entry.screenshot_hint = scrub(entry.screenshot_hint)
        entry.claim_conflict = scrub(entry.claim_conflict)
        for flag in entry.flags:
            flag.detail = scrub_flag_detail(flag.detail)
        if entry.shot is not None and id(entry.shot) in shot_names:
            entry.shot.name = shot_names[id(entry.shot)]
            entry.shot.rel_path = shot_names[id(entry.shot)]
    warnings[:] = [scrub(warning) for warning in warnings]


_EMBED_MIMES = {"image/png", "image/jpeg", "image/gif", "image/webp", "image/bmp"}


def _relative_src(shot: ShotFile, out_path: Path, redact: bool = False) -> str:
    if redact:
        # The real path usually contains the host; a redacted board must
        # not link to it even in --link mode. The display name carries
        # only the pseudonym assigned by redact_entries.
        return quote(shot.name, safe="")
    out_dir = out_path.resolve().parent
    try:
        rel = os.path.relpath(shot.path.resolve(), out_dir)
    except ValueError:
        # Different Windows drives: no relative path exists. An absolute
        # file URI at least points at the real file on this machine.
        return shot.path.resolve().as_uri()
    return "/".join(quote(part, safe="") for part in Path(rel).as_posix().split("/"))


def _image_src(
    entry: Entry,
    options: BoardOptions,
    out_path: Path,
    thumb_state: dict,
) -> tuple[str, bool]:
    """Return (src, embedded). Falls back to a relative link when too large."""
    shot = entry.shot
    if shot is None:
        return "", False
    if options.embed and shot.size_bytes <= options.max_embed_bytes and not shot.corrupt:
        try:
            data = shot.path.read_bytes()
        except OSError:
            thumb_state.setdefault("warnings", []).append(
                f"cannot read {shot.rel_path} for embedding"
            )
            return _relative_src(shot, out_path, redact=options.redact), False
        # Only sniffed image types may reach a data URI; anything else is
        # embedded as inert bytes, never as attacker-chosen markup types.
        mime = shot.mime if shot.mime in _EMBED_MIMES else "application/octet-stream"
        if options.thumb_width > 0:
            small = thumbnail_bytes(data, options.thumb_width)
            if small is not None:
                # thumbnail_bytes returns the original bytes unchanged when
                # the image is already narrow enough; the data URI must
                # carry the type of the bytes actually embedded.
                data = small
                sniffed = sniff_mime(small)
                if sniffed in _EMBED_MIMES:
                    mime = sniffed
            elif not thumb_state.get("warned"):
                thumb_state["warned"] = True
                thumb_state.setdefault("warnings", []).append(
                    "--thumb-width was set but Pillow is unavailable or failed; embedding originals"
                )
        encoded = base64.b64encode(data).decode("ascii")
        return f"data:{mime};base64,{encoded}", True
    return _relative_src(shot, out_path, redact=options.redact), False


_CSS = """
body{font-family:system-ui,sans-serif;margin:2rem;color:#1a1a1a;background:#fafafa}
h1{font-size:1.4rem} h2{margin-top:2rem;font-size:1.1rem}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(260px,1fr));gap:1rem}
.card{background:#fff;border:1px solid #ddd;border-radius:6px;padding:.6rem;
content-visibility:auto;contain-intrinsic-size:auto 340px}
.card img{width:100%;height:150px;object-fit:cover;background:#222;display:block}
.placeholder{height:150px;background:#eee;color:#666;display:flex;
align-items:center;justify-content:center;font-size:.85rem;text-align:center}
.host{font-weight:700;word-break:break-all} .url{word-break:break-all;font-size:.8rem;color:#444}
.title{font-size:.85rem;margin:.2rem 0}
.badge{display:inline-block;font-size:.7rem;padding:.05rem .4rem;border-radius:3px;
background:#e8e8e8;margin-right:.2rem}
.flag{font-size:.78rem;margin:.15rem 0}
.flag-interest{color:#7a5200} .flag-check{color:#8b1a1a}
.controls{position:sticky;top:0;background:#fafafa;padding:.5rem 0}
input,select{font-size:.95rem;padding:.3rem}
table{border-collapse:collapse} td,th{border:1px solid #ccc;padding:.2rem .6rem;font-size:.85rem}
footer{margin-top:3rem;font-size:.8rem;color:#555}
""".strip()

_SCRIPT = """
var q=document.getElementById('q'), c=document.getElementById('cohort');
var cards=[].slice.call(document.querySelectorAll('.card'));
var sections=[].slice.call(document.querySelectorAll('section'));
cards.forEach(function(card){
  card._search=card.dataset.search;
  card._cohorts=' '+card.dataset.cohorts+' ';
  card._section=card.closest('section');
});
function run(){
  var tokens=q.value.toLowerCase().split(/\\s+/).filter(Boolean), code=c.value;
  sections.forEach(function(s){s._any=false;});
  cards.forEach(function(card){
    var ok=true;
    tokens.forEach(function(t){
      if(card._search.indexOf(t)===-1) ok=false;
    });
    if(code && card._cohorts.indexOf(' '+code+' ')===-1) ok=false;
    card.style.display=ok?'':'none';
    if(ok && card._section) card._section._any=true;
  });
  sections.forEach(function(s){s.style.display=s._any?'':'none';});
}
q.addEventListener('input',run); c.addEventListener('change',run);
""".strip()


def render_html(
    entries: list[Entry],
    groups: list[tuple[str, list[Entry]]],
    counts: dict,
    warnings: list[str],
    options: BoardOptions,
    out_path: Path,
    shots_note: str = "",
) -> str:
    """Render one self-contained HTML page. No external references are emitted."""
    esc = html.escape
    thumb_state: dict = {"warnings": []}
    # Cohort grouping renders one entry under several flags; encode each
    # screenshot once instead of re-reading and re-encoding it per group.
    src_cache: dict[int, tuple[str, bool]] = {}
    flag_counts = counts.get("by_flag", {})
    status_counts = counts.get("by_status", {})

    parts: list[str] = []
    parts.append("<!DOCTYPE html>")
    parts.append('<html lang="en"><head><meta charset="utf-8">')
    parts.append("<title>shotboard</title>")
    parts.append(f"<style>{_CSS}</style></head><body>")
    parts.append("<h1>shotboard</h1>")
    summary = (
        f"{counts['entries']} entries, {counts['with_screenshot']} with a screenshot, "
        f"{counts['orphans']} orphan file(s), {counts['missing_screenshot']} "
        f"without a screenshot, {counts['corrupt']} corrupt file(s), "
        f"{counts['groups']} group(s)"
    )
    if shots_note:
        summary += f". Screenshots: {shots_note}"
    if "diff_new" in counts:
        summary += (
            f". Since the previous board: {counts.get('diff_new', 0)} new, "
            f"{counts.get('diff_gone', 0)} gone, {counts.get('diff_changed', 0)} changed"
        )
    if options.redact:
        summary += ". Redacted: hosts, URL paths, and titles replaced with pseudonyms."
    parts.append(f"<p>{esc(summary)}</p>")

    if status_counts:
        rows = "".join(
            f"<tr><td>{esc(code)}</td><td>{esc(str(n))}</td></tr>"
            for code, n in sorted(status_counts.items())
        )
        parts.append(f"<h2>Status counts</h2><table>{rows}</table>")
    if flag_counts:
        rows = "".join(
            f"<tr><td>{esc(code)}</td><td>{esc(str(n))}</td></tr>"
            for code, n in sorted(flag_counts.items())
        )
        parts.append(f"<h2>Flag counts</h2><table>{rows}</table>")

    codes = sorted({flag.code for entry in entries for flag in entry.flags})
    options_html = "".join(
        f'<option value="{esc(code, quote=True)}">{esc(code)}</option>' for code in codes
    )
    parts.append(
        '<div class="controls">'
        '<label>Search <input id="q" type="search" placeholder="host, title, tech..."></label> '
        '<label>Flag <select id="cohort"><option value="">any</option>'
        f"{options_html}</select></label></div>"
    )

    for group_name, group_entries_list in groups:
        parts.append(
            f'<section><h2>{esc(group_name)} ({len(group_entries_list)})</h2><div class="grid">'
        )
        for entry in group_entries_list:
            cache_key = id(entry.shot) if entry.shot is not None else None
            if cache_key is not None and cache_key in src_cache:
                src, embedded = src_cache[cache_key]
            else:
                src, embedded = _image_src(entry, options, out_path, thumb_state)
                if cache_key is not None:
                    src_cache[cache_key] = (src, embedded)
            search = " ".join(
                [
                    entry.host,
                    entry.url,
                    entry.final_url,
                    entry.title,
                    " ".join(entry.tech),
                    entry.webserver,
                    entry.shot.rel_path if entry.shot else "",
                ]
            ).lower()
            cohorts = " ".join(entry.flag_codes())
            parts.append(
                f'<article class="card" data-search="{esc(search, quote=True)}" '
                f'data-cohorts="{esc(cohorts, quote=True)}">'
            )
            if entry.shot is not None and src:
                alt = esc(entry.host or entry.shot.name, quote=True)
                shot = entry.shot
                dims_attr = ""
                if (
                    isinstance(shot.width, int)
                    and not isinstance(shot.width, bool)
                    and isinstance(shot.height, int)
                    and not isinstance(shot.height, bool)
                    and shot.width > 0
                    and shot.height > 0
                ):
                    dims_attr = f' width="{shot.width}" height="{shot.height}"'
                parts.append(
                    f'<img src="{esc(src, quote=True)}" loading="lazy" '
                    f'decoding="async"{dims_attr} alt="{alt}">'
                )
            else:
                parts.append('<div class="placeholder">no screenshot</div>')
            parts.append(f'<div class="host">{esc(entry.host or "(no host)")}</div>')
            if entry.url:
                parts.append(f'<div class="url">{esc(entry.url)}</div>')
            if entry.final_url and entry.final_url.lower() != entry.url.lower():
                parts.append(f'<div class="url">final: {esc(entry.final_url)}</div>')
            if entry.title:
                parts.append(f'<div class="title">{esc(entry.title)}</div>')
            badges = ""
            if entry.status is not None:
                badges += f'<span class="badge">HTTP {esc(str(entry.status))}</span>'
            if entry.tech:
                badges += f'<span class="badge">{esc(", ".join(entry.tech))}</span>'
            if entry.webserver:
                badges += f'<span class="badge">{esc(entry.webserver)}</span>'
            if badges:
                parts.append(f"<div>{badges}</div>")
            if entry.shot is not None:
                shot = entry.shot
                dims = (
                    f"{shot.width}x{shot.height} "
                    if isinstance(shot.width, int)
                    and isinstance(shot.height, int)
                    and not isinstance(shot.width, bool)
                    and not isinstance(shot.height, bool)
                    else ""
                )
                parts.append(
                    f'<div class="url">{esc(shot.rel_path)} '
                    f"({dims}{esc(str(shot.size_bytes))} bytes, "
                    f"sha256 {esc(shot.sha256[:12])})</div>"
                )
            for flag in entry.flags:
                parts.append(
                    f'<div class="flag flag-{esc(flag.level, quote=True)}">'
                    f"<strong>{esc(flag.code)}</strong> {esc(flag.detail)}</div>"
                )
            parts.append("</article>")
        parts.append("</div></section>")

    render_warnings = list(warnings) + list(thumb_state.get("warnings", []))
    if render_warnings:
        items = "".join(f"<li>{esc(w)}</li>" for w in render_warnings)
        parts.append(f"<h2>Warnings</h2><ul>{items}</ul>")

    parts.append(
        "<footer>Authorized use only: these screenshots come from targets you "
        "own or have explicit permission to test. This page makes no network "
        "requests; share it only inside the engagement.</footer>"
    )
    parts.append(f"<script>{_SCRIPT}</script></body></html>")
    return "\n".join(parts)


def build_index(
    entries: list[Entry],
    groups: list[tuple[str, list[Entry]]],
    counts: dict,
    warnings: list[str],
    embedded: dict[int, bool] | None = None,
) -> dict:
    """Machine-readable index mirroring the board."""
    embedded = embedded or {}
    return {
        "tool": "shotboard",
        "counts": counts,
        "warnings": list(warnings),
        "groups": [
            {
                "key": name,
                "count": len(members),
                "hosts": [entry.host for entry in members],
            }
            for name, members in groups
        ],
        "entries": [entry.to_dict(embedded=embedded.get(id(entry), False)) for entry in entries],
    }
