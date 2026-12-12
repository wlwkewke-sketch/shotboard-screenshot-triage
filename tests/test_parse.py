"""Parser tests: alias handling, malformed rows, format variants."""

import json

import pytest
from conftest import FIXTURES

from shotboard.parse import load_httpx, load_map, load_metadata, load_records


def test_httpx_fixture_parses_and_warns_once_on_the_bad_line():
    records, warnings = load_httpx(FIXTURES / "httpx.jsonl")
    assert len(records) == 8
    assert len(warnings) == 1
    assert "httpx.jsonl:8" in warnings[0]
    by_host = {record.host: record for record in records}
    api = by_host["api.example.com"]
    assert api.title == "Sign in | Example"
    assert api.status == 200
    assert api.tech == ["nginx", "PHP"]
    assert api.webserver == "nginx"
    old = by_host["old.example.com"]
    assert old.final_url == "https://sso.example.com/login"
    app = by_host["app.example.com"]
    assert app.screenshot_hint == "app_example_com.png"


def test_httpx_json_array_and_status_string(tmp_path):
    path = tmp_path / "array.json"
    path.write_text(
        json.dumps(
            [
                {"url": "https://a.example.com/", "title": "A", "status_code": "201"},
                {"input": "https://b.example.com/x", "status": 404},
            ]
        ),
        encoding="utf-8",
    )
    records, warnings = load_records(path, "httpx")
    assert warnings == []
    assert [record.status for record in records] == [201, 404]
    assert records[1].host == "b.example.com"


def test_header_server_tech_string_and_tls_issuer(tmp_path):
    path = tmp_path / "row.jsonl"
    path.write_text(
        json.dumps(
            {
                "url": "https://c.example.com/",
                "header": {"server": "Apache/2.4"},
                "tls": {"issuer": {"subject": {"cn": "Example CA"}}},
                "tech": "nginx, PHP",
                "favicon_md5": "abc123",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    records, warnings = load_metadata(path)
    assert warnings == []
    record = records[0]
    assert record.webserver == "Apache/2.4"
    assert record.issuer == "Example CA"
    assert record.tech == ["nginx", "PHP"]
    assert record.favicon == "abc123"


def test_meta_json_eyewitness_style():
    records, warnings = load_metadata(FIXTURES / "meta.json")
    assert warnings == []
    assert len(records) == 1
    record = records[0]
    assert record.host == "eye.example.com"
    assert record.title == "Eye Witness"
    assert record.screenshot_hint == "eye_example_com.png"
    assert record.sources == ["meta"]


def test_meta_csv_error_column_kept():
    records, warnings = load_metadata(FIXTURES / "meta.csv")
    assert warnings == []
    by_host = {record.host: record for record in records}
    assert by_host["err.example.com"].error == "capture timeout"
    assert by_host["ok.example.com"].screenshot_hint == "ok_example_com.png"


def test_map_csv_rows_and_missing_file_warning(tmp_path):
    records, warnings = load_map(FIXTURES / "map.csv")
    assert warnings == []
    assert [record.host for record in records] == ["app.example.com", "eye.example.com"]
    assert all(record.sources == ["map"] for record in records)

    loose = tmp_path / "loose.csv"
    loose.write_text("host,url\nnope.example.com,https://nope.example.com/\n", encoding="utf-8")
    records, warnings = load_map(loose)
    assert records == []
    assert len(warnings) == 1 and "names no screenshot file" in warnings[0]


def test_row_without_any_identity_is_one_warning(tmp_path):
    path = tmp_path / "junk.jsonl"
    path.write_text('{"comment": "nothing useful"}\n42\n', encoding="utf-8")
    records, warnings = load_metadata(path)
    assert records == []
    assert len(warnings) == 2


def test_empty_and_whitespace_files(tmp_path):
    path = tmp_path / "empty.jsonl"
    path.write_text("\n\n", encoding="utf-8")
    records, warnings = load_metadata(path)
    assert records == []
    assert len(warnings) == 1


def test_json_object_host_to_file_map(tmp_path):
    path = tmp_path / "hosts.json"
    path.write_text(
        json.dumps(
            {
                "https://mapped.example.com/": "mapped.png",
                "other.example.com": "other_example_com.png",
            }
        ),
        encoding="utf-8",
    )
    records, warnings = load_metadata(path)
    assert warnings == []
    by_host = {record.host: record for record in records}
    assert by_host["mapped.example.com"].screenshot_hint == "mapped.png"
    assert by_host["other.example.com"].screenshot_hint == "other_example_com.png"


def test_json_object_with_results_list(tmp_path):
    path = tmp_path / "wrapped.json"
    path.write_text(
        json.dumps({"results": [{"url": "https://w.example.com/", "title": "W"}]}),
        encoding="utf-8",
    )
    records, _warnings = load_metadata(path)
    assert [record.host for record in records] == ["w.example.com"]


def test_bom_and_semicolon_csv(tmp_path):
    path = tmp_path / "semi.csv"
    path.write_bytes(b"\xef\xbb\xbfurl;title;status_code\nhttps://semi.example.com/;Semi;200\n")
    records, warnings = load_metadata(path)
    assert warnings == []
    assert records[0].host == "semi.example.com"
    assert records[0].title == "Semi"
    assert records[0].status == 200


def test_bool_error_is_not_stringified(tmp_path):
    path = tmp_path / "boolerr.jsonl"
    path.write_text(
        '{"url":"https://bool.example.com/","error":false,"status_code":200}\n',
        encoding="utf-8",
    )
    records, _warnings = load_metadata(path)
    assert records[0].error == ""


def test_real_httpx_row_host_field_is_the_resolved_ip(tmp_path):
    # Shape of real `httpx -json` output: "host" and "a" carry resolved IPs,
    # the hostname lives in "url"/"input". The IP must not become the host.
    row = {
        "timestamp": "2026-01-01T00:00:00Z",
        "port": "443",
        "url": "https://api.example.com/",
        "input": "api.example.com",
        "scheme": "https",
        "webserver": "nginx/1.24.0",
        "title": "API",
        "status_code": 200,
        "content_length": 1234,
        "content_type": "text/html",
        "tech": ["Nginx"],
        "host": "192.0.2.10",
        "a": ["192.0.2.10"],
        "aaaa": ["2001:db8::1"],
    }
    path = tmp_path / "real.jsonl"
    path.write_text(json.dumps(row) + "\r\n", encoding="utf-8")
    records, warnings = load_httpx(path)
    assert warnings == []
    record = records[0]
    assert record.host == "api.example.com"
    assert record.url == "https://api.example.com/"
    assert record.status == 200
    assert record.webserver == "nginx/1.24.0"
    assert record.tech == ["Nginx"]
    assert record.content_length == 1234


def test_input_url_fallback_and_bare_input_host(tmp_path):
    path = tmp_path / "input.jsonl"
    path.write_text(
        json.dumps({"input": "https://svc.example.com:8443/x", "host": "192.0.2.20"}) + "\n"
        + json.dumps({"input": "svc2.example.com", "a": ["192.0.2.21"]}) + "\n",
        encoding="utf-8",
    )
    records, warnings = load_httpx(path)
    assert warnings == []
    assert records[0].host == "svc.example.com"
    assert records[0].url == "https://svc.example.com:8443/x"
    # Bare input is a host, not a URL: no fake redirect against an empty scheme.
    assert records[1].host == "svc2.example.com"
    assert records[1].url == ""


def test_ip_only_rows_keep_the_ip_as_fallback_host(tmp_path):
    path = tmp_path / "ips.jsonl"
    path.write_text(
        json.dumps({"host": "192.0.2.30"}) + "\n"
        + json.dumps({"a": ["192.0.2.31", "192.0.2.32"]}) + "\n"
        + json.dumps({"host": "plain.example.com"}) + "\n",
        encoding="utf-8",
    )
    records, warnings = load_httpx(path)
    assert warnings == []
    assert [record.host for record in records] == [
        "192.0.2.30",
        "192.0.2.31",
        "plain.example.com",
    ]


def test_unexpected_value_types_do_not_become_strings(tmp_path):
    path = tmp_path / "types.jsonl"
    path.write_text(
        json.dumps(
            {
                "url": ["https://typed.example.com/"],
                "host": {"name": "typed.example.com"},
                "title": ["Not a title"],
                "status_code": [200],
                "tech": [["nginx"], "PHP"],
                "content_length": -5,
            }
        )
        + "\n"
        + json.dumps(
            {"url": "https://ok.example.com/", "tech": [None, {}, ["x"], "PHP"]}
        )
        + "\n",
        encoding="utf-8",
    )
    records, warnings = load_metadata(path)
    # No usable identity survives the type guards on line 1: one warning,
    # no entry from it, and no stringified dict/list/None leaking into fields.
    assert len(records) == 1
    assert records[0].host == "ok.example.com"
    assert records[0].tech == ["PHP"]
    assert len(warnings) == 1


@pytest.mark.parametrize("missing_ok", [True])
def test_missing_input_file_raises(tmp_path, missing_ok):
    with pytest.raises(OSError):
        load_httpx(tmp_path / "does-not-exist.jsonl")


def test_response_code_alias_and_flat_tls_issuer(tmp_path):
    path = tmp_path / "eye.jsonl"
    path.write_text(
        json.dumps(
            {
                "web_address": "https://eye2.example.com/",
                "page_title": "Eye",
                "response_code": "404",
                "tls": {"cert_issuer_cn": "Flat CA", "cert_subject_cn": "eye2.example.com"},
            }
        )
        + "\n"
        + json.dumps(
            {
                "url": "https://subj.example.com/",
                "tls": {"cert_subject_cn": "subj.example.com"},
            }
        )
        + "\n",
        encoding="utf-8",
    )
    records, warnings = load_metadata(path)
    assert warnings == []
    eye, subj = records
    assert eye.status == 404  # EyeWitness-style Response Code column
    assert eye.issuer == "Flat CA"
    # The subject CN is not the issuer and must not be reported as one.
    assert subj.issuer == ""


def test_out_of_range_status_values_are_dropped(tmp_path):
    rows = [
        {"url": "https://a.example.com/", "status_code": 999},
        {"url": "https://b.example.com/", "status_code": 600},
        {"url": "https://c.example.com/", "status_code": "2000"},
        {"url": "https://d.example.com/", "status_code": "abc200xyz"},
        {"url": "https://e.example.com/", "status_code": "200 OK"},
    ]
    path = tmp_path / "statuses.jsonl"
    path.write_text(
        "\n".join(json.dumps(row) for row in rows) + "\n", encoding="utf-8"
    )
    records, warnings = load_metadata(path)
    assert warnings == []
    assert [record.status for record in records] == [None, None, None, None, 200]


def test_invalid_host_field_falls_back_to_the_url_host(tmp_path):
    rows = [
        {"host": "bad host.example.com", "url": "https://good.example.com/"},
        {"hostname": "bad host", "url": "https://good2.example.com/"},
        {"host": "EXAMPLE.com:8443", "url": "https://x.example.com/"},
        {"url": "https://exa mple.com/", "a": ["192.0.2.9"]},
    ]
    path = tmp_path / "hosts.jsonl"
    path.write_text(
        "\n".join(json.dumps(row) for row in rows) + "\n", encoding="utf-8"
    )
    records, warnings = load_metadata(path)
    assert warnings == []
    assert [record.host for record in records] == [
        "good.example.com",
        "good2.example.com",
        "example.com",
        "192.0.2.9",
    ]


def test_deep_json_and_huge_csv_field_do_not_raise(tmp_path):
    deep = tmp_path / "deep.json"
    deep.write_text("[" * 5000 + "]" * 5000, encoding="utf-8")
    records, warnings = load_metadata(deep)
    assert records == []
    assert len(warnings) == 1

    huge = tmp_path / "huge.csv"
    huge.write_text(
        "url,title\nhttps://a.example.com/," + "x" * 200000 + "\n", encoding="utf-8"
    )
    records, warnings = load_metadata(huge)
    assert records == []
    assert len(warnings) == 1 and "invalid CSV" in warnings[0]

    empty = tmp_path / "empty.csv"
    empty.write_bytes(b"")
    records, warnings = load_metadata(empty)
    assert records == []
    assert len(warnings) == 1 and "file is empty" in warnings[0]


def test_lone_surrogate_in_a_title_is_sanitized(tmp_path):
    path = tmp_path / "surrogate.jsonl"
    path.write_bytes(
        b'{"url":"https://s.example.com/","title":"bad \\ud800 \\u0000 title"}\n'
    )
    records, warnings = load_metadata(path)
    assert warnings == []
    records[0].title.encode("utf-8")  # must not raise
    assert "?" in records[0].title  # lone surrogate replaced, not kept
    assert "\x00" not in records[0].title


def test_placeholder_screenshot_value_is_not_a_filename(tmp_path):
    path = tmp_path / "placeholder.jsonl"
    path.write_text(
        json.dumps(
            {"url": "https://p.example.com/", "screenshot": "-", "title": "P"}
        )
        + "\n",
        encoding="utf-8",
    )
    records, warnings = load_metadata(path)
    assert warnings == []
    assert records[0].screenshot_hint == ""


def test_json_object_keyed_by_index_or_url_holds_records(tmp_path):
    path = tmp_path / "indexed.json"
    path.write_text(
        json.dumps(
            {
                "0": {"url": "https://a.example.com/", "title": "A"},
                "1": {"url": "https://b.example.com/", "title": "B"},
            }
        ),
        encoding="utf-8",
    )
    records, warnings = load_metadata(path)
    assert warnings == []
    assert [record.host for record in records] == ["a.example.com", "b.example.com"]

    keyed = tmp_path / "keyed.json"
    keyed.write_text(
        json.dumps({"https://c.example.com/": {"title": "C", "status_code": 200}}),
        encoding="utf-8",
    )
    records, warnings = load_metadata(keyed)
    assert warnings == []
    assert records[0].host == "c.example.com"
    assert records[0].url == "https://c.example.com/"


def test_pages_wrapper_and_plural_headers(tmp_path):
    path = tmp_path / "session.json"
    path.write_text(
        json.dumps(
            {
                "pages": [
                    {
                        "url": "https://p.example.com/",
                        "headers": {"Server": "nginx"},
                        "tls": {"Issuer_CN": "Example CA"},
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    records, warnings = load_metadata(path)
    assert warnings == []
    assert records[0].host == "p.example.com"
    assert records[0].webserver == "nginx"
    assert records[0].issuer == "Example CA"


def test_bare_code_and_final_columns_are_not_status_or_final_url(tmp_path):
    path = tmp_path / "ambiguous.jsonl"
    path.write_text(
        json.dumps({"url": "https://a.example.com/", "code": "SKU-200"}) + "\n"
        + json.dumps(
            {"url": "https://b.example.com/", "code": "PROD-404-XYZ", "response_code": 200}
        )
        + "\n"
        + json.dumps({"url": "https://c.example.com/", "final": "done"})
        + "\n",
        encoding="utf-8",
    )
    records, warnings = load_metadata(path)
    assert warnings == []
    assert [record.status for record in records] == [None, 200, None]
    assert records[2].final_url == ""


def test_csv_content_loads_whatever_the_suffix(tmp_path):
    path = tmp_path / "export.txt"
    path.write_text(
        "url,title,status_code\nhttps://a.example.com/,Title,200\n", encoding="utf-8"
    )
    records, warnings = load_metadata(path)
    assert warnings == []
    assert records[0].host == "a.example.com"
    assert records[0].status == 200


def test_csv_delimiter_comes_from_the_header_not_the_titles(tmp_path):
    path = tmp_path / "semi.csv"
    # Comma header; semicolons are thick in the data rows.
    path.write_text(
        "url,title\n"
        'https://a.example.com/,"One; two; three; four; five"\n'
        'https://b.example.com/,"Six; seven; eight; nine"\n',
        encoding="utf-8",
    )
    records, warnings = load_metadata(path)
    assert warnings == []
    assert [record.title for record in records] == [
        "One; two; three; four; five",
        "Six; seven; eight; nine",
    ]


def test_map_object_surrogate_values_are_sanitized(tmp_path):
    path = tmp_path / "hosts.json"
    path.write_bytes(b'{"https://a.example.com/": "a\\ud800.png"}')
    records, warnings = load_metadata(path)
    assert warnings == []
    hint = records[0].screenshot_hint
    assert "\ud800" not in hint
    hint.encode("utf-8")  # must not raise


def test_invalid_ipv6_url_row_does_not_raise(tmp_path):
    path = tmp_path / "bracket.jsonl"
    path.write_text(
        json.dumps({"url": "https://[::1", "title": "T"}) + "\n", encoding="utf-8"
    )
    records, warnings = load_httpx(path)
    assert warnings == []
    assert records[0].host == ""


def test_json_content_in_csv_named_file_loads_as_json(tmp_path):
    # Content wins over the suffix: a JSON export renamed .csv used to
    # be read as a one-line CSV header and lost with no warning.
    array = tmp_path / "meta.csv"
    array.write_text(
        '[{"url":"https://api.example.com/","title":"T","status_code":200}]',
        encoding="utf-8",
    )
    records, warnings = load_metadata(array)
    assert warnings == []
    assert [record.host for record in records] == ["api.example.com"]
    assert records[0].status == 200

    lines = tmp_path / "lines.csv"
    lines.write_text(
        '{"url":"https://api.example.com/","title":"T"}\n', encoding="utf-8"
    )
    records, warnings = load_metadata(lines)
    assert warnings == []
    assert [record.host for record in records] == ["api.example.com"]


def test_utf16_meta_and_httpx_files_parse(tmp_path):
    # BOM + UTF-16LE is the Excel "Unicode text" / PowerShell spelling.
    csv_path = tmp_path / "meta.csv"
    csv_path.write_bytes(
        "web_address,page_title,filename\n"
        "https://api.example.com/,Hi,api.example.com.png\n".encode("utf-16")
    )
    records, warnings = load_metadata(csv_path)
    assert warnings == []
    assert records[0].host == "api.example.com"
    assert records[0].screenshot_hint == "api.example.com.png"

    httpx_path = tmp_path / "httpx.jsonl"
    httpx_path.write_bytes(
        b"\xfe\xff"
        + '{"url":"https://api.example.com/","title":"T"}\n'.encode("utf-16-be")
    )
    records, warnings = load_httpx(httpx_path)
    assert warnings == []
    assert records[0].host == "api.example.com"
