"""Typed parsers for httpx JSONL, generic metadata, and screenshot maps.

Formats are read defensively: keys are matched case-insensitively against a
small documented alias set, and everything else is ignored. A malformed line
or row produces exactly one warning and is skipped; it never turns into a
half-parsed entry.
"""

from __future__ import annotations

import csv
import io
import ipaddress
import json
import re
from pathlib import Path

from shotboard import _safe_json as safe_json
from shotboard.model import Entry
from shotboard.scope import extract_host, is_valid_hostname, normalize_host

__all__ = ["load_map", "load_metadata", "load_httpx", "load_records"]

_URL_KEYS = ("url", "web_address", "webaddress", "link")
_FINAL_KEYS = ("final_url", "finalurl", "redirect_url")
_HOST_KEYS = ("host", "hostname", "domain")
_TITLE_KEYS = ("title", "page_title", "pagetitle", "web_title")
# No bare "code": in third-party rows that column is just as often a
# product/SKU code, and a value like "SKU-200" must not become a status.
_STATUS_KEYS = ("status_code", "statuscode", "status", "response_code", "responsecode")
_TECH_KEYS = ("tech", "technologies", "technology", "technologies_detected")
_SCREENSHOT_KEYS = (
    "screenshot",
    "screenshot_path",
    "screenshotpath",
    "filename",
    "file",
    "image",
    "image_path",
    "filepath",
)
_FAVICON_KEYS = ("favicon", "favicon_hash", "favicon_md5", "faviconhash")
_LIST_KEYS = ("results", "urls", "hosts", "screenshots", "data", "entries", "items", "pages")
_NO_FILE_VALUES = frozenset({"-", "--", "none", "null", "n/a", "na", "unknown"})


def _norm_row(row: dict) -> dict:
    out: dict = {}
    for key, value in row.items():
        if key is None:
            continue
        out[str(key).strip().lower().replace(" ", "_")] = value
    return out


def _clean(text: str) -> str:
    # Lone surrogates from JSON "\ud800" escapes cannot be written as UTF-8,
    # and NUL bytes in display text only break downstream tools.
    return text.encode("utf-8", "replace").decode("utf-8").replace("\x00", "")


def _str(row: dict, *keys: str) -> str:
    for key in keys:
        value = row.get(key)
        if value is None or isinstance(value, (bool, list, dict)):
            continue
        text = str(value).strip()
        if text:
            return _clean(text)
    return ""


def _int(row: dict, *keys: str) -> int | None:
    # Status keys only: HTTP status codes are 100-599. Anything outside that
    # range is not a status, however numeric it looks.
    for key in keys:
        value = row.get(key)
        if value is None or isinstance(value, (bool, list, dict)):
            continue
        if isinstance(value, int):
            if 100 <= value <= 599:
                return value
            continue
        if isinstance(value, float):
            if value.is_integer() and 100 <= value <= 599:
                return int(value)
            continue
        text = str(value).strip()
        try:
            number = int(text)
        except ValueError:
            for match in re.finditer(r"(?<![0-9A-Za-z])(\d{3})(?!\d)", text):
                code = int(match.group(1))
                if 100 <= code <= 599:
                    return code
            continue
        if 100 <= number <= 599:
            return number
    return None


def _content_length(row: dict) -> int | None:
    for key in ("content_length", "contentlength"):
        value = row.get(key)
        if value is None or isinstance(value, (bool, list, dict)):
            continue
        number: int | None = None
        if isinstance(value, int):
            number = value
        elif isinstance(value, float) and value.is_integer():
            number = int(value)
        elif isinstance(value, str):
            try:
                number = int(value.strip().replace(",", ""))
            except ValueError:
                continue
        if number is not None and number >= 0:
            return number
    return None


def _dedupe(items: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        key = item.lower()
        if key not in seen:
            seen.add(key)
            out.append(item)
    return out


def _str_list(row: dict, *keys: str) -> list[str]:
    for key in keys:
        value = row.get(key)
        if isinstance(value, list):
            items = [
                _clean(str(item).strip())
                for item in value
                if item is not None
                and not isinstance(item, (bool, list, dict))
                and str(item).strip()
            ]
            if items:
                return _dedupe(items)
        elif isinstance(value, str) and value.strip():
            return _dedupe(
                [_clean(part.strip()) for part in re.split(r"[,;]", value) if part.strip()]
            )
    return []


def _is_ip_literal(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return False
    return True


def _clean_host(value: str) -> str:
    """A usable host identity from a metadata field, or "".

    extract_host strips any scheme, credentials, port, and path a writer
    put in a host column by mistake. What remains must still look like a
    hostname or an IP literal; "bad host" and "%zz.example.com" do not,
    and falling back to the URL host beats trusting them.
    """
    if not value.strip():
        return ""
    host = extract_host(value)
    if not host:
        return ""
    if _is_ip_literal(host) or is_valid_hostname(host):
        return host
    return ""


def _header_server(row: dict) -> str:
    for header_key in ("header", "headers"):
        header = row.get(header_key)
        if isinstance(header, dict):
            for key, value in header.items():
                if str(key).lower() != "server":
                    continue
                values = value if isinstance(value, list) else [value]
                for item in values:
                    if item is not None and not isinstance(item, (bool, list, dict)):
                        text = str(item).strip()
                        if text:
                            return _clean(text)
    return ""


def _lower_keys(mapping: dict) -> dict:
    return {str(key).strip().lower(): value for key, value in mapping.items()}


def _tls_issuer(row: dict) -> str:
    # Issuer CN only. The certificate subject CN is a different field and
    # must never be reported as the issuer. httpx writes the flat
    # tls.cert_issuer_cn / tls.issuer_cn keys; some tools nest it as
    # tls.issuer.subject.cn or tls.issuer.cn. Read what is present.
    tls = row.get("tls")
    if not isinstance(tls, dict):
        return ""
    tls = _lower_keys(tls)
    for key in ("cert_issuer_cn", "issuer_cn", "cert_issuer_common_name", "issuer_common_name"):
        value = tls.get(key)
        if isinstance(value, str) and value.strip():
            return _clean(value.strip())
    issuer = tls.get("issuer")
    if isinstance(issuer, str) and issuer.strip():
        text = issuer.strip()
        match = re.search(r"(?i)(?:^|,)\s*CN\s*=\s*([^,]+)", text)
        return _clean((match.group(1) if match else text).strip())
    if isinstance(issuer, dict):
        issuer = _lower_keys(issuer)
        subject = issuer.get("subject") if isinstance(issuer.get("subject"), dict) else issuer
        for node in (subject, issuer):
            if not isinstance(node, dict):
                continue
            lowered = _lower_keys(node)
            for key in ("cn", "common_name", "commonname", "cert_issuer_cn", "issuer_cn"):
                value = lowered.get(key)
                if isinstance(value, str) and value.strip():
                    return _clean(value.strip())
    return ""


def record_from_mapping(row: object, source: str, where: str, warnings: list[str]) -> Entry | None:
    """Build an Entry from one mapping, or warn once and return None."""
    if not isinstance(row, dict):
        warnings.append(f"{where}: expected an object, skipped")
        return None
    data = _norm_row(row)
    url = _str(data, *_URL_KEYS)
    final_url = _str(data, *_FINAL_KEYS)
    input_val = _str(data, "input")
    if not url and "://" in input_val:
        url = input_val
    # Real httpx JSON puts the resolved IP in "host" (and "a"/"aaaa"), with the
    # hostname in "url"/"input". Generic metadata uses "host" for the hostname.
    # Prefer a hostname-shaped "host", then hostname/domain, then the host
    # extracted from the URL/input; an IP is only a fallback identity.
    host_field = _clean_host(_str(data, "host"))
    explicit_host = _clean_host(_str(data, "hostname", "domain"))
    url_host = _clean_host(url or final_url or input_val)
    if host_field and not _is_ip_literal(host_field):
        host = host_field
    elif explicit_host and not _is_ip_literal(explicit_host):
        host = explicit_host
    elif url_host:
        host = url_host
    elif explicit_host:
        host = explicit_host
    elif host_field:
        host = host_field
    else:
        host = ""
        for key in ("a", "aaaa"):
            for address in _str_list(data, key):
                cleaned = _clean_host(address)
                if cleaned:
                    host = cleaned
                    break
            if host:
                break
    hint = _str(data, *_SCREENSHOT_KEYS)
    if hint.lower() in _NO_FILE_VALUES:
        hint = ""  # spreadsheet placeholder for "no screenshot", not a file
    if not host and not url and not hint:
        warnings.append(f"{where}: row has no URL, host, or screenshot file, skipped")
        return None
    return Entry(
        host=host,
        url=url,
        final_url=final_url,
        title=_str(data, *_TITLE_KEYS),
        status=_int(data, *_STATUS_KEYS),
        content_length=_content_length(data),
        tech=_str_list(data, *_TECH_KEYS),
        webserver=_str(data, "webserver", "server") or _header_server(data),
        favicon=_str(data, *_FAVICON_KEYS),
        issuer=_tls_issuer(data),
        error=_str(data, "error") if not isinstance(data.get("error"), bool) else "",
        screenshot_hint=hint,
        sources=[source],
    )


def _records_from_list(items: list, source: str, label: str, warnings: list[str]) -> list[Entry]:
    records: list[Entry] = []
    for index, item in enumerate(items, start=1):
        entry = record_from_mapping(item, source, f"{label}[{index}]", warnings)
        if entry is not None:
            records.append(entry)
    return records


def _records_from_object(obj: dict, source: str, label: str, warnings: list[str]) -> list[Entry]:
    for key in _LIST_KEYS:
        value = obj.get(key)
        if isinstance(value, list):
            return _records_from_list(value, source, f"{label} {key}", warnings)
    lowered = {str(k).strip().lower() for k in obj}
    record_keys = set(_URL_KEYS) | set(_HOST_KEYS) | set(_TITLE_KEYS) | set(_SCREENSHOT_KEYS)
    if lowered & record_keys:
        entry = record_from_mapping(obj, source, label, warnings)
        return [entry] if entry is not None else []
    # host -> filename mapping written as a JSON object.
    records: list[Entry] = []
    for key, value in obj.items():
        if isinstance(value, str) and ("." in key or "://" in key):
            hint = _clean(value.strip())
            if hint and hint.lower() in _NO_FILE_VALUES:
                hint = ""
            if hint:
                clean_key = _clean(str(key))
                records.append(
                    Entry(
                        host=extract_host(clean_key) or normalize_host(clean_key),
                        url=clean_key if "://" in clean_key else "",
                        screenshot_hint=hint,
                        sources=[source],
                    )
                )
    if records:
        return records
    # Key -> record mapping: {"0": {...}, "1": {...}} indices, or a
    # wrapper keyed by URL/host. Values that are not records are
    # ignored without a warning unless the shape as a whole parses.
    mapped: list[Entry] = []
    mapped_warnings: list[str] = []
    for key, value in obj.items():
        if not isinstance(value, dict):
            continue
        temp_warnings: list[str] = []
        entry = record_from_mapping(value, source, f"{label} {key}", temp_warnings)
        if entry is None and ("." in str(key) or "://" in str(key)):
            # The key carries the identity the value lacks.
            clean_key = _clean(str(key))
            augmented = dict(value)
            if "://" in clean_key:
                augmented.setdefault("url", clean_key)
            else:
                augmented.setdefault("host", clean_key)
            retry_warnings: list[str] = []
            entry = record_from_mapping(
                augmented, source, f"{label} {key}", retry_warnings
            )
            temp_warnings = retry_warnings
        if entry is None:
            mapped_warnings.extend(temp_warnings)
            continue
        mapped_warnings.extend(temp_warnings)
        if not entry.host and not entry.url and ("." in str(key) or "://" in str(key)):
            clean_key = _clean(str(key))
            entry.host = extract_host(clean_key) or normalize_host(clean_key)
            entry.url = clean_key if "://" in clean_key else entry.url
        mapped.append(entry)
    if mapped:
        warnings.extend(mapped_warnings)
        return mapped
    warnings.append(f"{label}: unrecognized JSON object shape, skipped")
    return []


def _json_records(text: str, source: str, label: str) -> tuple[list[Entry], list[str]]:
    warnings: list[str] = []
    stripped = text.strip()
    if not stripped:
        return [], [f"{label}: file is empty"]
    try:
        parsed = safe_json.loads(stripped)
    except (json.JSONDecodeError, RecursionError):
        parsed = None
    if isinstance(parsed, list):
        return _records_from_list(parsed, source, label, warnings), warnings
    if isinstance(parsed, dict):
        return _records_from_object(parsed, source, label, warnings), warnings
    # Fall back to JSON Lines: one object per line.
    records: list[Entry] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            item = safe_json.loads(line)
        except (json.JSONDecodeError, RecursionError):
            warnings.append(f"{label}:{lineno}: invalid JSON line, skipped")
            continue
        entry = record_from_mapping(item, source, f"{label}:{lineno}", warnings)
        if entry is not None:
            records.append(entry)
    return records, warnings


def _decode_bytes(data: bytes) -> str:
    # A UTF-16 BOM (Excel "Unicode text" and PowerShell exports) would
    # otherwise decode as NULs under UTF-8 and lose every row.
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", errors="replace")
    return data.decode("utf-8-sig", errors="replace")


def _read_text(target: Path) -> str:
    return _decode_bytes(target.read_bytes())


def _csv_records(path: Path, source: str, label: str) -> tuple[list[Entry], list[str]]:
    warnings: list[str] = []
    records: list[Entry] = []
    text = _read_text(path)
    sample = text[:8192]
    if not sample.strip():
        return [], [f"{label}: file is empty"]
    with io.StringIO(text, newline="") as handle:
        # Pick the delimiter from the header line alone. Sniffing a
        # sample that includes data rows lets semicolons or commas in
        # titles outvote the header, and a truncated sample can make
        # the sniffer give up on a semicolon file entirely.
        header_line = next(
            (line for line in sample.splitlines() if line.strip()), ""
        )
        delimiter = ","
        best = header_line.count(",")
        for candidate in ("\t", ";", "|"):
            if header_line.count(candidate) > best:
                best = header_line.count(candidate)
                delimiter = candidate
        reader = csv.DictReader(handle, delimiter=delimiter)
        try:
            for lineno, row in enumerate(reader, start=2):
                if row is None or all(v in (None, "") for v in row.values()):
                    continue
                entry = record_from_mapping(row, source, f"{label}:{lineno}", warnings)
                if entry is not None:
                    records.append(entry)
        except csv.Error as exc:
            # One root warning for the file (oversized field, NUL bytes),
            # keeping whatever rows parsed cleanly before it.
            warnings.append(f"{label}: invalid CSV ({exc}); rest of file skipped")
    return records, warnings


def _looks_like_csv(text: str) -> bool:
    """True when the first non-blank line is a delimited header row."""
    for line in text.splitlines():
        if not line.strip():
            continue
        if line.lstrip()[:1] in ("{", "["):
            return False
        return any(char in line for char in ",;\t|")
    return False


def _load_text_records(target: Path, source: str) -> tuple[list[Entry], list[str]]:
    """Route a metadata/map file by content, then by suffix.

    Content starting with ``{`` or ``[`` is JSON whatever the suffix:
    a JSON export renamed ``.csv`` must not be fed to the CSV reader,
    where a one-line document is a header with no rows and is lost
    silently. Otherwise a ``.csv`` suffix (or a delimited first line,
    for renamed exports) means CSV, and anything else is JSON/JSONL.
    """
    text = _read_text(target)
    if text.lstrip()[:1] in ("{", "["):
        return _json_records(text, source, target.name)
    if target.suffix.lower() == ".csv" or _looks_like_csv(text):
        return _csv_records(target, source, target.name)
    return _json_records(text, source, target.name)


def load_httpx(path: str | Path) -> tuple[list[Entry], list[str]]:
    """Parse httpx JSONL (or a JSON array of the same objects)."""
    target = Path(path)
    text = _read_text(target)
    return _json_records(text, "httpx", target.name)


def load_metadata(path: str | Path) -> tuple[list[Entry], list[str]]:
    """Parse a generic metadata file: CSV, JSON array/object, or JSONL."""
    return _load_text_records(Path(path), "meta")


def load_map(path: str | Path) -> tuple[list[Entry], list[str]]:
    """Parse an explicit screenshot map (CSV, or JSON/JSONL with same fields).

    Columns are matched against the same aliases as metadata; the columns
    that matter here are host and the screenshot file column.
    """
    target = Path(path)
    records, warnings = _load_text_records(target, "map")
    kept: list[Entry] = []
    for entry in records:
        if not entry.screenshot_hint:
            warnings.append(
                f"{target.name}: map row for {entry.host or entry.url!r} "
                "names no screenshot file, skipped"
            )
            continue
        kept.append(entry)
    return kept, warnings


def load_records(path: str | Path, kind: str) -> tuple[list[Entry], list[str]]:
    if kind == "httpx":
        return load_httpx(path)
    if kind == "map":
        return load_map(path)
    return load_metadata(path)
