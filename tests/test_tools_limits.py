from __future__ import annotations

from recon_asm.tools import MAX_SCANNER_FILE_BYTES, MAX_TOOL_STREAM_BYTES, _isolated_argv


def test_scanner_file_limit_allows_bounded_tool_state() -> None:
    argv = _isolated_argv(["/bin/true"])

    assert MAX_TOOL_STREAM_BYTES == 32 * 1024 * 1024
    assert MAX_SCANNER_FILE_BYTES == 128 * 1024 * 1024
    assert f"--fsize={MAX_SCANNER_FILE_BYTES}:{MAX_SCANNER_FILE_BYTES}" in argv
    assert f"--fsize={MAX_TOOL_STREAM_BYTES}:{MAX_TOOL_STREAM_BYTES}" not in argv
