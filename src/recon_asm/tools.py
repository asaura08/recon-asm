from __future__ import annotations

import json
import logging
import os
import shutil
import signal
import stat
import subprocess
import tempfile
import threading
import time
from collections.abc import Iterable
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .config import ProgramConfig
from .evidence import EvidenceStore, StoredEvidence

log = logging.getLogger(__name__)
MAX_TOOL_STREAM_BYTES = 32 * 1024 * 1024
# Scanner tools may need to maintain bounded local state larger than their
# captured stdout/stderr.  httpx's DIT page-classifier model is currently
# about 97 MB, so keep the process file limit separate from the stream cap.
MAX_SCANNER_FILE_BYTES = 128 * 1024 * 1024
SCANNER_UID = int(os.getenv("ASM_SCANNER_UID", "10002"))
SCANNER_GID = int(os.getenv("ASM_SCANNER_GID", "10002"))


def _isolated_argv(argv: list[str]) -> list[str]:
    return [
        "/usr/bin/setpriv",
        f"--reuid={SCANNER_UID}",
        f"--regid={SCANNER_GID}",
        "--clear-groups",
        "--bounding-set=-all",
        "--inh-caps=-all",
        "--ambient-caps=-all",
        "--no-new-privs",
        "/usr/bin/prlimit",
        f"--fsize={MAX_SCANNER_FILE_BYTES}:{MAX_SCANNER_FILE_BYTES}",
        "--",
        *argv,
    ]


def scanner_writable_directory(path: Path) -> None:
    os.chown(path, SCANNER_UID, SCANNER_GID)
    path.chmod(0o700)


def controller_readable_directory(path: Path) -> None:
    os.chown(path, os.geteuid(), os.getegid())
    path.chmod(0o700)


@contextmanager
def scanner_workspace(prefix: str):
    """Create a scanner-owned handoff below a controller-owned parent.

    The scanner can write inside ``work`` but cannot rename or replace the
    handoff directory itself. Cleanup runs as the scanner UID first so nested
    modes cannot strand attacker-controlled files in the controller's tmpfs.
    """
    outer = Path(tempfile.mkdtemp(prefix=f"{prefix}outer-", dir=os.getenv("TMPDIR")))
    work = outer / "work"
    try:
        outer.chmod(0o711)
        work.mkdir(mode=0o700)
        scanner_writable_directory(work)
        yield work
    finally:
        if work.exists() and not work.is_symlink():
            try:
                scanner_writable_directory(work)
                subprocess.run(
                    _isolated_argv(["/usr/bin/find", str(work), "-mindepth", "1", "-delete"]),
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=30,
                    check=False,
                )
                controller_readable_directory(work)
            except Exception:
                log.exception("could not clean scanner workspace %s", work)
        try:
            outer.chmod(0o700)
            shutil.rmtree(outer)
        except OSError:
            log.exception("could not remove scanner workspace %s", outer)


def read_regular_file(path: Path, max_bytes: int) -> bytes | None:
    """Read one scanner artifact without following symlinks or special files."""
    flags = os.O_RDONLY | os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(path, flags)
    except (FileNotFoundError, PermissionError, OSError):
        return None
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > max_bytes:
            return None
        chunks: list[bytes] = []
        remaining = max_bytes + 1
        while remaining > 0:
            chunk = os.read(descriptor, min(1024 * 1024, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        data = b"".join(chunks)
        return data if len(data) <= max_bytes else None
    finally:
        os.close(descriptor)


@dataclass(frozen=True)
class ToolResult:
    tool: str
    argv: tuple[str, ...]
    exit_code: int
    duration_seconds: float
    stdout: bytes
    stderr: bytes
    evidence: StoredEvidence


class ToolError(RuntimeError):
    def __init__(self, result: ToolResult):
        tail = result.stderr.decode(errors="replace")[-1000:]
        super().__init__(f"{result.tool} exited {result.exit_code}: {tail}")
        self.result = result


class ToolCancelled(RuntimeError):
    """Raised when the controller revokes the current scanner job."""


class ToolRunner:
    def __init__(self, evidence: EvidenceStore):
        self.evidence = evidence
        self._cancelled = threading.Event()
        self._process_lock = threading.Lock()
        self._current_process: subprocess.Popen[bytes] | None = None

    def begin_job(self) -> None:
        """Clear cancellation state before claiming a new single-worker job."""
        with self._process_lock:
            if self._current_process is not None and self._current_process.poll() is None:
                raise RuntimeError("cannot begin a job while a scanner process is active")
            self._cancelled.clear()

    def cancel_current(self) -> None:
        """Cancel the current process group and prevent later tools in this job."""
        self._cancelled.set()
        with self._process_lock:
            process = self._current_process
        if process is not None and process.poll() is None:
            try:
                os.killpg(process.pid, signal.SIGTERM)
            except ProcessLookupError:
                return
            for _ in range(10):
                if process.poll() is not None:
                    return
                time.sleep(0.1)
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass

    def run(
        self,
        argv: list[str],
        *,
        stdin: bytes | None = None,
        timeout: int = 900,
        check: bool = True,
        env: dict[str, str] | None = None,
    ) -> ToolResult:
        if not argv or not Path(argv[0]).name:
            raise ValueError("empty tool argv")
        if self._cancelled.is_set():
            raise ToolCancelled("scanner job was cancelled before tool execution")
        safe_env = os.environ.copy()
        for key in tuple(safe_env):
            if key.startswith(
                ("ASM_API_", "ASM_DATABASE_", "ASM_REDIS_", "ASM_WEBHOOK_", "POSTGRES_")
            ):
                safe_env.pop(key, None)
        safe_env["HOME"] = os.getenv("ASM_SCANNER_HOME", "/home/scanner")
        safe_env["PATH"] = "/usr/local/bin:/usr/bin:/bin:/home/scanner/.local/bin"
        if env:
            safe_env.update(env)
        started = time.monotonic()
        log.info("running %s", " ".join(_display_arg(value) for value in argv))
        with (
            tempfile.TemporaryFile(dir=os.getenv("TMPDIR")) as stdout_file,
            tempfile.TemporaryFile(dir=os.getenv("TMPDIR")) as stderr_file,
        ):
            process = subprocess.Popen(
                _isolated_argv(argv),
                stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,
                stdout=stdout_file,
                stderr=stderr_file,
                env=safe_env,
                start_new_session=True,
            )
            with self._process_lock:
                self._current_process = process
                cancelled_after_start = self._cancelled.is_set()
            if cancelled_after_start:
                try:
                    os.killpg(process.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
            timed_out = False
            try:
                process.communicate(input=stdin, timeout=timeout)
            except subprocess.TimeoutExpired:
                timed_out = True
                try:
                    os.killpg(process.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
                try:
                    process.communicate(timeout=5)
                except subprocess.TimeoutExpired:
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    process.communicate()
            finally:
                with self._process_lock:
                    if self._current_process is process:
                        self._current_process = None
            _terminate_scanner_processes()
            exit_code = 124 if timed_out else process.returncode
            stdout_file.seek(0)
            stderr_file.seek(0)
            stdout = stdout_file.read(MAX_TOOL_STREAM_BYTES)
            stderr = stderr_file.read(MAX_TOOL_STREAM_BYTES)
            if timed_out:
                stderr += f"\ntimeout after {timeout}s".encode()
        duration = time.monotonic() - started
        if self._cancelled.is_set():
            raise ToolCancelled("scanner job was cancelled during tool execution")
        combined = (
            json.dumps(
                {
                    "tool": Path(argv[0]).name,
                    "argv": [_display_arg(value) for value in argv],
                    "exit_code": exit_code,
                    "duration_seconds": round(duration, 3),
                },
                sort_keys=True,
            ).encode()
            + b"\n--- stdout ---\n"
            + stdout
            + b"\n--- stderr ---\n"
            + stderr
        )
        evidence = self.evidence.put_bytes(combined, "application/vnd.recon-asm.tool-output")
        result = ToolResult(
            Path(argv[0]).name, tuple(argv), exit_code, duration, stdout, stderr, evidence
        )
        if check and exit_code != 0:
            raise ToolError(result)
        return result


def _scanner_processes() -> list[int]:
    result: list[int] = []
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        try:
            status_text = (entry / "status").read_text(encoding="utf-8", errors="replace")
        except (FileNotFoundError, PermissionError, ProcessLookupError):
            continue
        for line in status_text.splitlines():
            if line.startswith("Uid:"):
                fields = line.split()
                if len(fields) >= 2 and int(fields[1]) == SCANNER_UID:
                    result.append(int(entry.name))
                break
    return result


def _terminate_scanner_processes() -> None:
    """Kill detached scanner descendants, including children that called setsid."""
    for sig in (signal.SIGTERM, signal.SIGKILL):
        pids = _scanner_processes()
        if not pids:
            return
        for pid in pids:
            try:
                os.kill(pid, sig)
            except (ProcessLookupError, PermissionError):
                continue
        if sig == signal.SIGTERM:
            time.sleep(0.5)


def _display_arg(value: str) -> str:
    lowered = value.lower()
    if any(marker in lowered for marker in ("authorization:", "cookie:", "x-api-key:")):
        return value.split(":", 1)[0] + ":[REDACTED]"
    return value


def parse_jsonl(data: bytes) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for line in data.decode(errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            value = json.loads(line)
        except json.JSONDecodeError:
            log.warning("ignoring non-JSON tool output line")
            continue
        if isinstance(value, dict):
            rows.append(value)
    return rows


def headers_argv(config: ProgramConfig, flag: str = "-H") -> list[str]:
    result: list[str] = []
    for key, value in sorted(config.headers.items()):
        result.extend([flag, f"{key}: {value}"])
    return result


@contextmanager
def temporary_input(values: Iterable[str]):
    handle = tempfile.NamedTemporaryFile(
        "w", encoding="utf-8", delete=False, dir=os.getenv("TMPDIR")
    )
    try:
        for value in values:
            handle.write(value + "\n")
        handle.close()
        os.chown(handle.name, SCANNER_UID, SCANNER_GID)
        os.chmod(handle.name, 0o600)
        yield Path(handle.name)
    finally:
        try:
            Path(handle.name).unlink()
        except FileNotFoundError:
            pass
