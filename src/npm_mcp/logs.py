"""Log file reader for Nginx Proxy Manager proxy host logs."""

from __future__ import annotations

import io
import os
import re
from collections import deque
from pathlib import Path
from typing import BinaryIO, TextIO

from .config import settings
from .exceptions import NpmLogError

LOG_FILE_PATTERN = re.compile(r"^proxy-host-(\d+)_(access|error)\.log$")

MAX_LINES = 500
MAX_FILE_SIZE = 50 * 1024 * 1024  # 50 MB safety cap
CHUNK_SIZE = 64 * 1024  # 64 KiB chunk size for streaming reads


def _split_lf_lines(text: str) -> list[str]:
    """Split decoded text on LF only, stripping a single trailing CR per line."""
    if not text:
        return []
    if text.endswith("\n"):
        text = text[:-1]
    return [line.removesuffix("\r") for line in text.split("\n")]


def _count_lines(f: BinaryIO, file_size: int, chunk_size: int = CHUNK_SIZE) -> int:
    """Count total LF-delimited lines in the first `file_size` bytes of a binary file."""
    if file_size <= 0:
        return 0
    f.seek(0)
    remaining = file_size
    newline_count = 0
    last_byte = b""
    while remaining > 0:
        chunk = f.read(min(chunk_size, remaining))
        if not chunk:
            break
        remaining -= len(chunk)
        newline_count += chunk.count(b"\n")
        last_byte = chunk[-1:]
    if not last_byte:
        return 0
    return newline_count + (0 if last_byte == b"\n" else 1)


def _read_tail_lines(
    f: BinaryIO,
    file_size: int,
    lines: int,
    chunk_size: int = CHUNK_SIZE,
) -> list[str]:
    """Read the last N LF-delimited lines from the first `file_size` bytes of a binary file."""
    if file_size <= 0:
        return []

    target_newlines: int | None = None
    chunks: list[bytes] = []
    newlines_found = 0
    offset = file_size

    while offset > 0:
        read_size = min(chunk_size, offset)
        offset -= read_size
        f.seek(offset)
        chunk = f.read(read_size)
        if not chunk:
            break

        if target_newlines is None:
            target_newlines = lines + 1 if chunk.endswith(b"\n") else lines

        chunk_newlines = chunk.count(b"\n")
        if newlines_found + chunk_newlines >= target_newlines:
            needed = target_newlines - newlines_found
            pos = len(chunk)
            for _ in range(needed):
                pos = chunk.rfind(b"\n", 0, pos)
            # Slice immediately after the boundary '\n' so UTF-8 decoding
            # starts on a guaranteed valid character boundary.
            chunks.append(chunk[pos + 1 :])
            break

        chunks.append(chunk)
        newlines_found += chunk_newlines

    chunks.reverse()
    raw_tail = b"".join(chunks)
    return _split_lf_lines(raw_tail.decode("utf-8", errors="replace"))[-lines:]


def _search_log_lines(
    f: TextIO,
    search: str,
    lines: int,
) -> tuple[int, list[str]]:
    """Stream-search a text log stream, keeping at most `lines` matching lines in memory."""
    if "\n" in search:
        return 0, []

    search_lower = search.lower()
    matched_lines = 0
    text_tail: deque[str] = deque(maxlen=lines)

    for line in f:
        stripped_line = line.removesuffix("\n").removesuffix("\r")
        if search_lower in stripped_line.lower():
            matched_lines += 1
            text_tail.append(stripped_line)

    return matched_lines, list(text_tail)


def _get_log_dir(log_dir: str | None = None) -> Path:
    """Resolve and validate the configured log directory."""
    # Prevent falling back to global settings.log_dir when multi-instance mode is active.
    d = log_dir if settings.instances else (log_dir or settings.log_dir)
    if not d:
        raise NpmLogError(
            "Log directory is not configured. Mount NPM's /data/logs volume "
            "and set NPM_LOG_DIR (or instance log_dir). See README for details."
        )
    path = Path(d)
    if not path.is_dir():
        raise NpmLogError(f"Log directory does not exist: {d}")
    return path


def _log_file_path(host_id: int, log_type: str, log_dir: str | None = None) -> Path:
    if log_type not in ("access", "error"):
        raise NpmLogError(f"Invalid log type: {log_type!r} (must be 'access' or 'error')")
    d = _get_log_dir(log_dir)
    return d / f"proxy-host-{host_id}_{log_type}.log"


def read_log_lines(
    host_id: int,
    log_type: str = "access",
    lines: int = 100,
    search: str | None = None,
    log_dir: str | None = None,
) -> dict:
    """Read the last N lines from a proxy host log file.

    Args:
        host_id: NPM proxy host ID.
        log_type: "access" or "error".
        lines: Number of most recent lines to return (capped at MAX_LINES).
        search: Optional substring filter applied to each line.
        log_dir: Override log directory (for multi-instance support).
    """
    lines = max(1, min(lines, MAX_LINES))
    log_path = _log_file_path(host_id, log_type, log_dir)

    if not log_path.is_file():
        raise NpmLogError(
            f"Log file not found: {log_path.name}. "
            "The proxy host may not have received any traffic yet, "
            "or the log directory mount is incorrect."
        )

    with log_path.open("rb") as f:
        file_size = os.fstat(f.fileno()).st_size
        if file_size > MAX_FILE_SIZE:
            raise NpmLogError(
                f"Log file is too large ({file_size / 1024 / 1024:.1f} MB). "
                "Consider using an external log aggregation tool."
            )

        if file_size == 0:
            return {
                "host_id": host_id,
                "log_type": log_type,
                "file": log_path.name,
                "total_lines_in_file": 0 if not search else None,
                "matched_lines": 0 if search else None,
                "returned_lines": 0,
                "lines": [],
            }

        if search:
            with io.TextIOWrapper(
                f, encoding="utf-8", errors="replace", newline="\n"
            ) as text_stream:
                matched_lines, tail = _search_log_lines(text_stream, search, lines)
            total_lines = None
        else:
            total_lines = _count_lines(f, file_size)
            tail = _read_tail_lines(f, file_size, lines)
            matched_lines = None

    return {
        "host_id": host_id,
        "log_type": log_type,
        "file": log_path.name,
        "total_lines_in_file": total_lines,
        "matched_lines": matched_lines,
        "returned_lines": len(tail),
        "lines": tail,
    }


def is_log_dir_configured(log_dir: str | None = None) -> bool:
    """Check whether the log directory is configured and accessible."""
    # Prevent falling back to global settings.log_dir when multi-instance mode is active.
    d = log_dir if settings.instances else (log_dir or settings.log_dir)
    if not d:
        return False
    return Path(d).is_dir()


def list_available_logs(log_dir: str | None = None) -> list[dict]:
    """List all proxy-host log files present in the log directory."""
    d = _get_log_dir(log_dir)
    results = []
    for entry in sorted(d.iterdir()):
        match = LOG_FILE_PATTERN.match(entry.name)
        if match and entry.is_file():
            results.append(
                {
                    "host_id": int(match.group(1)),
                    "log_type": match.group(2),
                    "file": entry.name,
                    "size_bytes": entry.stat().st_size,
                }
            )
    return results
