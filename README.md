# shotboard

[![CI](https://github.com/kayal-cyber/shotboard-screenshot-triage/actions/workflows/ci.yml/badge.svg)](https://github.com/kayal-cyber/shotboard-screenshot-triage/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
[![Made by KAYAL](https://img.shields.io/badge/made%20by-KAYAL-0b7285)](https://github.com/kayal-cyber)
[![GitHub stars](https://img.shields.io/github/stars/kayal-cyber/shotboard-screenshot-triage?style=social)](https://github.com/kayal-cyber/shotboard-screenshot-triage)

> Turn a folder of web screenshots plus the httpx/metadata you already have
> into one offline HTML triage board: grouped, searchable, and flagged.

Screenshot recon leaves you with hundreds of PNGs named by whatever tool
took them. shotboard joins that folder to your httpx output and/or a
metadata or map file, groups the hosts (by title, status, redirect target,
tech, host suffix, or flag cohort), and flags the interesting pages so you
do not open images one by one: login-like pages, error pages, directory
listings, redirect clusters, plus data problems like missing, corrupt, or
duplicate screenshots. The result is a single HTML file you can keep with
the engagement artifacts. No server, no CDN, no network calls.

## Why another tool?

Aquatone and gowitness capture screenshots and ship their own viewers, but
those viewers only understand their own capture run and file naming.
shotboard starts from whatever folder you already have, joins it to
httpx JSONL, a generic metadata file, or an explicit CSV map, and adds
cross-host checks those viewers do not do: redirect clustering, duplicate
titles/images/favicons across hosts, and corrupt or implausibly tiny
captures. The board is one self-contained HTML file (images embedded as
data URIs unless `--link` is used or a file is oversized or corrupt)
with a matching JSON index for scripts.

## Features

- Offline and file-only: reads a screenshots folder and local metadata,
  writes one HTML board. Nothing is fetched.
- Tolerant parsers for httpx JSONL/JSON, EyeWitness-style CSV/JSON
  metadata, and an explicit host-to-file CSV map. A malformed line is
  reported once on stderr and skipped.
- Documented screenshot join order (below), with an explicit map override
  and a `--pattern` regex escape hatch for odd filename conventions.
- Cohorts with evidence on every flag: `LOGIN_LIKE`, `ERROR_PAGE`,
  `DIRECTORY_LISTING`, and `REDIRECT` for triage; `DUPLICATE_TITLE`,
  `DUPLICATE_IMAGE`, `SHARED_FAVICON`, `TINY_IMAGE`, `CORRUPT_IMAGE`,
  `CAPTURE_ERROR`, `MISSING_SCREENSHOT`, `ORPHAN_SCREENSHOT`, and
  `SHOT_CONFLICT` for data quality. Repeated evidence merges into one flag
  per code per entry.
- All titles, URLs, and filenames are HTML-escaped in the board, including
  the image `src` attribute, and only sniffed image types are embedded
  (hostile page titles are a real input here). In embed mode the page
  makes no external requests, and images lazy-load so a board with 2,000
  screenshots stays usable.
- `--json` index on stdout (or `--index-out FILE`) mirrors the board for
  pipelines; an optional `--scope` file marks hosts you must not test.
- `--against PREV_INDEX.json` diffs the board against the index from an
  earlier run: `NEW_HOST`, `GONE_HOST`, `TITLE_CHANGED`, `STATUS_CHANGED`,
  and `SHOT_CHANGED` (screenshot SHA-256), with the old and new values in
  the flag detail.
- `--redact` replaces hosts, URL paths, and titles with stable pseudonyms
  (`host-001.invalid`, `title-001`) in the board and the JSON index, so a
  board can be shared without host names in its text. Screenshot pixels
  are not changed.
- `--emit-map FILE` writes the host-to-file joins the run learned, as a
  CSV map (host, file, derived) a later run can read back with `--map`.
- Standard-library runtime. Pillow is optional (`pip install ".[thumb]"`)
  and only downscales embedded images when `--thumb-width` is set.

## Installation

With [pipx](https://pipx.pypa.io/) (recommended for CLI tools):

```bash
pipx install git+https://github.com/kayal-cyber/shotboard-screenshot-triage
```

Or from a clone:

```bash
git clone https://github.com/kayal-cyber/shotboard-screenshot-triage
cd shotboard-screenshot-triage
pip install .
# optional, only for --thumb-width downscaling:
pip install ".[thumb]"
```

## Usage

```bash
# Board from a gowitness/Aquatone-style screenshots folder + httpx output
shotboard ~/recon/shots --httpx httpx.jsonl --out board.html

# Add EyeWitness-style metadata and an explicit map that pins files to hosts
shotboard ~/recon/shots --httpx httpx.jsonl --meta eyewitness.json --map map.csv

# Group by redirect target instead of title; link files instead of embedding
shotboard ~/recon/shots --httpx httpx.jsonl --group-by redirect --link

# Machine-readable index on stdout; board still written (board.html by default)
shotboard ~/recon/shots --httpx httpx.jsonl --json --out board.html

# Retest: diff against the index from the previous run, and save the joins
shotboard ~/recon/shots --httpx httpx2.jsonl --against prev-index.json \
    --emit-map learned.csv --out board2.html --index-out index2.json

# Shareable board: hosts, URL paths, and titles become pseudonyms
shotboard ~/recon/shots --httpx httpx.jsonl --redact --out board-shared.html

shotboard --help     # full option list
shotboard --version
```

Exit codes: `0` board written, `1` board written but at least one host is
outside the optional `--scope` allow-list, `2` usage or file error.
Scope entries may be bare hosts, `host:port`, `*.domain`, IPs/CIDRs, or
full URLs; only the host is kept. Entries with no derivable host are
flagged `OUT_OF_SCOPE` rather than silently trusted.

### Screenshot-to-host joining

Capture tools name files differently, so the join is explicit and runs in
this order:

1. **Map claim.** A `--map` row naming the file (`host,file` columns)
   wins over everything.
2. **Metadata claim.** A screenshot filename stored inside a metadata row
   (`screenshot`, `filename`, `file`, `image`, ... columns).
3. **Filename variants.** The file stem is matched against variants of
   every known host/URL: `api.example.com.png`, `api_example_com.png`,
   `api.example.com_8443.png`, `api.example.com_443.png` for a plain
   https URL, scheme-kept names such as
   `https___api.example.com_login.png`, URL-underscored names such as
   `old_example_com_start.png`, and IDN hosts in either their Unicode
   or punycode spelling.
4. **Pattern.** `--pattern` regex with a named `(?P<host>...)` group,
   matched against the filename stem, then the full filename, for
   conventions none of the above fit.

Files still unmatched become orphan entries (host derived from the
filename and labelled unconfirmed when it had to guess; an
underscore-only name is converted to dotted form, and a stem that is not
host-shaped gets no host at all). Metadata rows with no file are kept and
flagged `MISSING_SCREENSHOT`. One file appears on at most one entry; a
second claim is flagged `SHOT_CONFLICT`.

### Input fields read

httpx JSONL (`--httpx`) and generic metadata (`--meta`, CSV/JSON/JSONL)
share one tolerant reader. A CSV file is recognised by its delimited
header line whatever its suffix; other content is read as JSON/JSONL.
Columns/keys are matched case-insensitively;
the ones used are: URL (`url`, `web_address`, `webaddress`, `link`, else
a URL-shaped `input`), final URL (`final_url`, `finalurl`,
`redirect_url`), host (`host` when hostname-shaped, `hostname`,
`domain`, else extracted from the URL/`input` — real httpx JSON puts
the resolved IP in `host`/`a`, and those are only used when no hostname
exists), title (`title`, `page_title`, `pagetitle`, `web_title`),
status (`status_code`, `statuscode`, `status`, `response_code`,
`responsecode`; values outside 100-599 are dropped), content length
(`content_length`, `contentlength`, JSON index only), tech (`tech`,
`technologies`, `technology`, `technologies_detected`), server
(`webserver`, `server`, or `header.Server`), favicon hash (`favicon`,
`favicon_hash`, `favicon_md5`, `faviconhash`), TLS issuer CN
(`tls.cert_issuer_cn`, `tls.issuer_cn`, else a nested
`tls.issuer.subject.cn`/`tls.issuer.cn`; the certificate subject CN is
never reported as the issuer), capture error (`error`, string only),
and the screenshot filename columns above. The map (`--map`) uses the
same aliases; its file column is required.

### Flags

| Flag | Meaning |
|---|---|
| `LOGIN_LIKE` | Title, URL, or host contains a whole-word login/sign-in/SSO term |
| `ERROR_PAGE` | HTTP status 400+, or an error title/reason phrase/code |
| `DIRECTORY_LISTING` | Title is `Index of /...` or a directory listing heading |
| `REDIRECT` | Final URL differs from the requested URL (cluster by it) |
| `DUPLICATE_TITLE` | Same title on two or more hosts |
| `DUPLICATE_IMAGE` | Byte-identical screenshot SHA-256 on more than one entry |
| `SHARED_FAVICON` | Same favicon hash on more than one host |
| `TINY_IMAGE` | Image header says the capture is implausibly small (`--min-dim`) |
| `CORRUPT_IMAGE` | Extension and magic bytes disagree, or the header/body framing is truncated or malformed |
| `MISSING_SCREENSHOT` | Metadata row with no matching file |
| `CAPTURE_ERROR` | The metadata recorded a capture error and no screenshot joined |
| `ORPHAN_SCREENSHOT` | File with no metadata joined |
| `SHOT_CONFLICT` | Two entries claimed the same file; shown once |
| `OUT_OF_SCOPE` | Host outside the optional `--scope` allow-list |
| `NEW_HOST` | With `--against`: host was not in the previous index |
| `GONE_HOST` | With `--against`: host was in the previous index, not in this board (stub card, no screenshot) |
| `TITLE_CHANGED` | With `--against`: title differs from the previous index; detail shows both titles |
| `STATUS_CHANGED` | With `--against`: HTTP status differs from the previous index |
| `SHOT_CHANGED` | With `--against`: screenshot SHA-256 differs from the previous index |

Diff matching is by host, then by screenshot filename for host-less
entries; each previous entry matches at most one current entry. Diff
against an index from a normal (unredacted) run: pseudonym hosts will not
match real hosts. `--redact` changes text fields only: a redacted board
still displays the screenshot pixels, and a `--link` redacted board shows
the pseudonym filename instead of the real path. The map written by
`--emit-map` holds the unredacted joins, since it is meant to be read back
by `--map` on the next run; keep it with the engagement files.

## Example output

The committed fixtures under `tests/fixtures/` are small synthetic PNGs
and a matching httpx file (one line is deliberately not JSON). Running:

```bash
shotboard tests/fixtures/shots --httpx tests/fixtures/httpx.jsonl --out board.html
```

prints this summary on stdout (the warning about the malformed line 8
goes to stderr):

```text
Verdict: 6 entries need attention, 9 flagged in total.
Entries: 9 (7 with screenshot, 1 orphan, 2 without screenshot, 1 corrupt)
Groups (title): 8
FLAG                COUNT
------------------  -----
CORRUPT_IMAGE       1
DIRECTORY_LISTING   1
DUPLICATE_IMAGE     2
DUPLICATE_TITLE     2
ERROR_PAGE          1
LOGIN_LIKE          2
MISSING_SCREENSHOT  2
ORPHAN_SCREENSHOT   1
REDIRECT            1
SHARED_FAVICON      2
Board written: board.html
```

`board.html` then holds the nine cards grouped by title: the sign-in page
and the SSO redirect under `LOGIN_LIKE`, the `Index of /` host under
`DIRECTORY_LISTING`, the 404 host with a `no screenshot` placeholder, the
two identical `Welcome` captures cross-linked, the text file masquerading
as a PNG flagged `CORRUPT_IMAGE`, and the stray file as an orphan. A
search box and flag filter in the page narrow the cards without a server.

## Development

```bash
pip install -e ".[dev]"
ruff check .
python -m pytest -q
```

Tests build their screenshots folder in a temp directory with a
stdlib-only PNG writer and run fully offline on the synthetic fixtures.

## Disclaimer: legal and ethical use

This software is provided as is, without warranty of any kind. Use it
only for authorized security testing and education on systems you own
or have explicit permission to test. The author takes no responsibility
for misuse or damage arising from its use. You are responsible for
confirming that you have permission and for complying with applicable
laws.

shotboard itself sends no traffic; it reorganizes screenshots and
metadata you captured under authorization. Keep the board inside the
engagement: it can contain sensitive page content. When in doubt, ask
the asset owner first and document the authorization and scope before
running anything.

## License

MIT - see [LICENSE](LICENSE).

---

If shotboard helped you, please give it a star on GitHub to support the project: https://github.com/kayal-cyber/shotboard-screenshot-triage

Made by [KAYAL](https://github.com/kayal-cyber)
