"""Tests for the log reader module."""

import os
import tracemalloc

import pytest

from npm_mcp.exceptions import NpmLogError
from npm_mcp.logs import (
    CHUNK_SIZE,
    MAX_LINES,
    _count_lines,
    _read_tail_lines,
    is_log_dir_configured,
    list_available_logs,
    read_log_lines,
)

SAMPLE_ACCESS_LOG = (
    "[22/May/2025:10:00:01 +0000] - 200 200 - GET https app.example.com"
    ' "/" [Client 10.0.0.1] [Length 1542] "Mozilla/5.0" "-"\n'
    "[22/May/2025:10:00:02 +0000] - 301 301 - GET http app.example.com"
    ' "/old-path" [Client 10.0.0.2] [Length 0] "curl/7.88" "-"\n'
    "[22/May/2025:10:00:03 +0000] - 404 404 - GET https app.example.com"
    ' "/missing" [Client 10.0.0.1] [Length 548] "Mozilla/5.0" "-"\n'
    "[22/May/2025:10:00:04 +0000] - 200 200 - POST https app.example.com"
    ' "/api/data" [Client 10.0.0.3] [Length 256] "python-requests/2.31" "-"\n'
    "[22/May/2025:10:00:05 +0000] - 502 502 - GET https app.example.com"
    ' "/health" [Client 10.0.0.1] [Length 166] "kube-probe/1.28" "-"\n'
)

SAMPLE_ERROR_LOG = (
    "2025/05/22 10:00:05 [error] 42#42: *123 connect() failed"
    " (111: Connection refused) while connecting to upstream,"
    " client: 10.0.0.1, server: app.example.com\n"
)


@pytest.fixture
def log_dir(tmp_path, monkeypatch):
    """Create a temp log directory with sample log files."""
    logs = tmp_path / "logs"
    logs.mkdir()

    (logs / "proxy-host-5_access.log").write_text(SAMPLE_ACCESS_LOG)
    (logs / "proxy-host-5_error.log").write_text(SAMPLE_ERROR_LOG)
    (logs / "proxy-host-12_access.log").write_text("")
    (logs / "fallback_error.log").write_text("global error\n")

    monkeypatch.setattr("npm_mcp.logs.settings.log_dir", str(logs))
    return logs


@pytest.fixture
def no_log_dir(monkeypatch):
    """Ensure log_dir is unconfigured."""
    monkeypatch.setattr("npm_mcp.logs.settings.log_dir", "")


class TestReadLogLines:
    def test_read_access_log(self, log_dir):
        result = read_log_lines(host_id=5, log_type="access")
        assert result["host_id"] == 5
        assert result["log_type"] == "access"
        assert result["file"] == "proxy-host-5_access.log"
        assert result["returned_lines"] == 5
        assert result["total_lines_in_file"] == 5
        assert "app.example.com" in result["lines"][0]

    def test_read_error_log(self, log_dir):
        result = read_log_lines(host_id=5, log_type="error")
        assert result["log_type"] == "error"
        assert result["returned_lines"] == 1
        assert "Connection refused" in result["lines"][0]

    def test_lines_limit(self, log_dir):
        result = read_log_lines(host_id=5, log_type="access", lines=2)
        assert result["returned_lines"] == 2
        assert "10:00:04" in result["lines"][0]
        assert "10:00:05" in result["lines"][1]

    def test_lines_capped_at_max(self, log_dir):
        result = read_log_lines(host_id=5, log_type="access", lines=9999)
        assert result["returned_lines"] == 5

    def test_search_filter(self, log_dir):
        result = read_log_lines(host_id=5, log_type="access", search="404")
        assert result["returned_lines"] == 1
        assert result["matched_lines"] == 1
        assert result["total_lines_in_file"] is None
        assert "/missing" in result["lines"][0]

    def test_search_case_insensitive(self, log_dir):
        result = read_log_lines(host_id=5, log_type="access", search="MOZILLA")
        assert result["returned_lines"] == 2

    def test_search_by_ip(self, log_dir):
        result = read_log_lines(host_id=5, log_type="access", search="10.0.0.1")
        assert result["returned_lines"] == 3

    def test_nonexistent_host(self, log_dir):
        with pytest.raises(NpmLogError, match="Log file not found"):
            read_log_lines(host_id=999, log_type="access")

    def test_empty_log_file(self, log_dir):
        with pytest.raises(NpmLogError, match="Log file not found"):
            read_log_lines(host_id=12, log_type="error")

    def test_invalid_log_type(self, log_dir):
        with pytest.raises(NpmLogError, match="Invalid log type"):
            read_log_lines(host_id=5, log_type="combined")

    def test_no_log_dir_configured(self, no_log_dir):
        with pytest.raises(NpmLogError, match="not configured"):
            read_log_lines(host_id=5, log_type="access")

    def test_nonexistent_log_dir(self, monkeypatch):
        monkeypatch.setattr("npm_mcp.logs.settings.log_dir", "/nonexistent/path")
        with pytest.raises(NpmLogError, match="does not exist"):
            read_log_lines(host_id=5, log_type="access")

    def test_empty_file_plain_and_search(self, log_dir):
        plain = read_log_lines(host_id=12, log_type="access")
        assert plain["total_lines_in_file"] == 0
        assert plain["matched_lines"] is None
        assert plain["returned_lines"] == 0
        assert plain["lines"] == []

        searched = read_log_lines(host_id=12, log_type="access", search="404")
        assert searched["total_lines_in_file"] is None
        assert searched["matched_lines"] == 0
        assert searched["returned_lines"] == 0
        assert searched["lines"] == []

    def test_empty_search_string_follows_plain_branch(self, log_dir):
        result = read_log_lines(host_id=5, log_type="access", search="")
        assert result["total_lines_in_file"] == 5
        assert result["matched_lines"] is None
        assert result["returned_lines"] == 5

    def test_crlf_and_missing_trailing_newline(self, log_dir):
        crlf_path = log_dir / "proxy-host-20_access.log"
        crlf_bytes = b"line-1 GET /a\r\nline-2 GET /b\r\nline-3 GET /c"
        crlf_path.write_bytes(crlf_bytes)
        expected = crlf_path.read_text(errors="replace").splitlines()

        plain_all = read_log_lines(host_id=20, log_type="access", lines=10)
        assert plain_all["total_lines_in_file"] == 3
        assert plain_all["lines"] == expected

        plain_tail = read_log_lines(host_id=20, log_type="access", lines=2)
        assert plain_tail["total_lines_in_file"] == 3
        assert plain_tail["lines"] == expected[-2:]

        searched = read_log_lines(host_id=20, log_type="access", lines=2, search="get")
        assert searched["matched_lines"] == 3
        assert searched["returned_lines"] == 2
        assert searched["lines"] == expected[-2:]

    def test_invalid_utf8_and_multibyte_boundaries(self, log_dir):
        log_path = log_dir / "proxy-host-21_access.log"
        raw = (
            b"first line valid\n"
            b"bad bytes \xff\xfe here\n"
            + "café résumé 日本語\n".encode()
            + b"tail \x80\x81 invalid"
        )
        log_path.write_bytes(raw)
        expected = log_path.read_text(errors="replace").splitlines()

        plain = read_log_lines(host_id=21, log_type="access", lines=3)
        assert plain["total_lines_in_file"] == 4
        assert plain["lines"] == expected[-3:]

        searched_ascii = read_log_lines(host_id=21, log_type="access", search="invalid")
        assert searched_ascii["matched_lines"] == 1
        assert searched_ascii["lines"] == [expected[-1]]

    def test_lines_longer_than_chunk_size(self, log_dir):
        log_path = log_dir / "proxy-host-22_access.log"
        long_a = "A" * (CHUNK_SIZE + 512) + " needle"
        long_b = "B" * (CHUNK_SIZE + 1024) + " NEEDLE"
        long_c = "C" * 100
        log_path.write_text(f"{long_a}\n{long_b}\n{long_c}\n", encoding="utf-8")

        plain = read_log_lines(host_id=22, log_type="access", lines=2)
        assert plain["total_lines_in_file"] == 3
        assert plain["lines"] == [long_b, long_c]

        searched = read_log_lines(host_id=22, log_type="access", lines=1, search="needle")
        assert searched["matched_lines"] == 2
        assert searched["lines"] == [long_b]

    def test_ascii_search_multiple_matches_per_line_and_bounded_tail(self, log_dir):
        log_path = log_dir / "proxy-host-23_access.log"
        lines_data = [
            "foo bar FOO 1",
            "no match here",
            "foo FOO foo 2",
            "FOO 3",
            "foo 4",
        ]
        log_path.write_text("\n".join(lines_data) + "\n", encoding="utf-8")

        result = read_log_lines(host_id=23, log_type="access", lines=2, search="foo")
        assert result["total_lines_in_file"] is None
        assert result["matched_lines"] == 4
        assert result["returned_lines"] == 2
        assert result["lines"] == ["FOO 3", "foo 4"]

    def test_non_ascii_search_case_insensitive(self, log_dir):
        log_path = log_dir / "proxy-host-24_access.log"
        lines_data = [
            "GET /café/1 200",
            "GET /plain 200",
            "GET /CAFÉ/2 404",
            "GET /Über/3 500",
            "GET /café/4 200",
        ]
        log_path.write_text("\n".join(lines_data) + "\n", encoding="utf-8")

        result = read_log_lines(host_id=24, log_type="access", lines=2, search="CAFÉ")
        assert result["total_lines_in_file"] is None
        assert result["matched_lines"] == 3
        assert result["returned_lines"] == 2
        assert result["lines"] == ["GET /CAFÉ/2 404", "GET /café/4 200"]

    def test_max_lines_cap_enforced_for_plain_and_search(self, log_dir):
        log_path = log_dir / "proxy-host-25_access.log"
        total = MAX_LINES + 100
        all_lines = [f"entry-{i} match" for i in range(total)]
        log_path.write_text("\n".join(all_lines) + "\n", encoding="utf-8")

        plain = read_log_lines(host_id=25, log_type="access", lines=MAX_LINES + 500)
        assert plain["total_lines_in_file"] == total
        assert plain["returned_lines"] == MAX_LINES
        assert plain["lines"] == all_lines[-MAX_LINES:]

        searched = read_log_lines(
            host_id=25, log_type="access", lines=MAX_LINES + 500, search="match"
        )
        assert searched["matched_lines"] == total
        assert searched["returned_lines"] == MAX_LINES
        assert searched["lines"] == all_lines[-MAX_LINES:]

    def test_max_file_size_rejected(self, log_dir, monkeypatch):
        monkeypatch.setattr("npm_mcp.logs.MAX_FILE_SIZE", 100)
        with pytest.raises(NpmLogError, match="Log file is too large"):
            read_log_lines(host_id=5, log_type="access")

    def test_peak_memory_does_not_scale_with_file_size(self, log_dir):
        log_path = log_dir / "proxy-host-26_access.log"
        line = (
            "[22/May/2025:10:00:01 +0000] - 200 200 - GET https app.example.com"
            ' "/api/v1/resource" [Client 10.0.0.1] [Length 1542] "Mozilla/5.0" "-"\n'
        )
        rare = (
            "[22/May/2025:10:00:59 +0000] - 502 502 - GET https app.example.com"
            ' "/api/v1/error" [Client 10.0.0.9] [Length 166] "kube-probe/1.28" "-"\n'
        )
        # ~8 MiB log file
        num_lines = 60_000
        with log_path.open("w", encoding="utf-8") as f:
            for i in range(num_lines):
                f.write(rare if i % 500 == 0 else line)

        file_size = log_path.stat().st_size
        assert file_size > 7 * 1024 * 1024

        tracemalloc.start()
        try:
            plain = read_log_lines(host_id=26, log_type="access", lines=100)
            _, plain_peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()

        assert plain["total_lines_in_file"] == num_lines
        assert plain["returned_lines"] == 100
        assert plain_peak < 2 * 1024 * 1024, (
            f"Plain tail peak memory {plain_peak} bytes scaled with file size {file_size}"
        )

        tracemalloc.start()
        try:
            searched = read_log_lines(host_id=26, log_type="access", lines=100, search="502")
            _, search_peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()

        assert searched["matched_lines"] == num_lines // 500
        assert searched["returned_lines"] == 100
        assert search_peak < 2 * 1024 * 1024, (
            f"Search peak memory {search_peak} bytes scaled with file size {file_size}"
        )

    def test_count_and_tail_use_consistent_snapshot_on_concurrent_append(
        self, log_dir, monkeypatch
    ):
        log_path = log_dir / "proxy-host-27_access.log"
        log_path.write_bytes(b"old\n")

        # Simulate nginx appending a new line immediately after fstat captures the snapshot size.
        real_fstat = os.fstat
        appended = False

        def fstat_with_append(fd):
            nonlocal appended
            st = real_fstat(fd)
            if not appended:
                appended = True
                with log_path.open("ab") as writer:
                    writer.write(b"new\n")
            return st

        monkeypatch.setattr("npm_mcp.logs.os.fstat", fstat_with_append)

        result = read_log_lines(host_id=27, log_type="access", lines=10)
        assert result["total_lines_in_file"] == 1
        assert result["returned_lines"] == 1
        assert result["lines"] == ["old"]

        # Also verify the helpers directly honor an explicit byte bound.
        with log_path.open("rb") as f:
            bound = len(b"old\n")
            assert _count_lines(f, bound) == 1
            assert _read_tail_lines(f, bound, lines=10) == ["old"]

    def test_lf_only_line_boundaries_consistent_across_count_tail_and_search(self, log_dir):
        log_path = log_dir / "proxy-host-28_access.log"
        raw = b"old\rnew\nerror\x0berror\na\xc2\x85b\xe2\x80\xa8c\xe2\x80\xa9d\r\n"
        log_path.write_bytes(raw)

        expected = ["old\rnew", "error\x0berror", "a\x85b\u2028c\u2029d"]

        plain_all = read_log_lines(host_id=28, log_type="access", lines=10)
        assert plain_all["total_lines_in_file"] == 3
        assert plain_all["returned_lines"] == 3
        assert plain_all["lines"] == expected

        plain_tail = read_log_lines(host_id=28, log_type="access", lines=2)
        assert plain_tail["total_lines_in_file"] == 3
        assert plain_tail["returned_lines"] == 2
        assert plain_tail["lines"] == expected[-2:]

        searched_vtab = read_log_lines(host_id=28, log_type="access", search="error")
        assert searched_vtab["matched_lines"] == 1
        assert searched_vtab["returned_lines"] == 1
        assert searched_vtab["lines"] == ["error\x0berror"]

        searched_cr = read_log_lines(host_id=28, log_type="access", search="old\rnew")
        assert searched_cr["matched_lines"] == 1
        assert searched_cr["returned_lines"] == 1
        assert searched_cr["lines"] == ["old\rnew"]

    def test_unicode_case_folding_matches_ascii_search_query(self, log_dir):
        log_path = log_dir / "proxy-host-29_access.log"
        log_path.write_text("upstream \u212a\nno match\nUPPER K\n", encoding="utf-8")

        result = read_log_lines(host_id=29, log_type="access", lines=10, search="k")
        assert result["total_lines_in_file"] is None
        assert result["matched_lines"] == 2
        assert result["returned_lines"] == 2
        assert result["lines"] == ["upstream \u212a", "UPPER K"]

    def test_unterminated_tail_does_not_scan_whole_file(self, log_dir):
        log_path = log_dir / "proxy-host-30_access.log"
        # 8 MiB first line followed by an unterminated final line (no trailing '\n').
        with log_path.open("wb") as f:
            f.write(b"A" * (8 * 1024 * 1024))
            f.write(b"\nlast")

        tracemalloc.start()
        try:
            result = read_log_lines(host_id=30, log_type="access", lines=1)
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()

        assert result["total_lines_in_file"] == 2
        assert result["returned_lines"] == 1
        assert result["lines"] == ["last"]
        assert peak < 2 * 1024 * 1024, (
            f"Unterminated tail peak memory {peak} bytes scaled with 8 MiB leading line"
        )


class TestIsLogDirConfigured:
    def test_configured(self, log_dir):
        assert is_log_dir_configured() is True

    def test_not_configured(self, no_log_dir):
        assert is_log_dir_configured() is False

    def test_configured_but_missing(self, monkeypatch):
        monkeypatch.setattr("npm_mcp.logs.settings.log_dir", "/nonexistent")
        assert is_log_dir_configured() is False


class TestListAvailableLogs:
    def test_lists_proxy_host_logs_only(self, log_dir):
        results = list_available_logs()
        files = {r["file"] for r in results}
        assert "proxy-host-5_access.log" in files
        assert "proxy-host-5_error.log" in files
        assert "proxy-host-12_access.log" in files
        assert "fallback_error.log" not in files

    def test_correct_metadata(self, log_dir):
        results = list_available_logs()
        access_5 = next(r for r in results if r["file"] == "proxy-host-5_access.log")
        assert access_5["host_id"] == 5
        assert access_5["log_type"] == "access"
        assert access_5["size_bytes"] > 0

    def test_not_configured(self, no_log_dir):
        with pytest.raises(NpmLogError, match="not configured"):
            list_available_logs()
