"""Sandboxed workspace materialisation and command execution.

Safety properties:
  * artifact files are written only inside a fresh temp workspace;
    every path is validated (no absolute paths, no ``..`` escape) and
    the resolved destination must stay under the workspace root;
  * diffs are applied by the pure-Python applier only -- there is no
    fallback to the system ``patch`` binary, so a traversal or garbage
    diff can never reach a less-strict parser;
  * commands run with a scrubbed environment (no inherited secrets),
    a hard timeout and cancellation (whole process group killed),
    cwd confined to the workspace, streaming output caps (output is
    discarded past the cap, never buffered whole), and POSIX rlimits
    (CPU, open files, virtual memory, file size);
  * Docker execution is used when requested *and* available
    (``--network none``, workspace mounted read-write at /workspace);
    when requested but unavailable the check is inconclusive, never
    silently downgraded to local execution.

Known limit: a child that calls setsid() itself escapes the process
group and cannot be group-killed; the timeout still frees the worker
(pipes are closed, not waited on). Docker mode is the hard boundary.
"""
from __future__ import annotations

import math
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

from .patch_apply import PatchError, apply_diff_to_workspace, parse_diff
from .utils import scrub_secrets, truncate, validate_relative_path

OUTPUT_CAP = 65536
DEFAULT_TIMEOUT = 60.0
# Fractional timeouts are honoured; the clamp is [MIN_TIMEOUT,
# MAX_TIMEOUT] seconds (documented bounds, not int truncation).
MIN_TIMEOUT = 0.1
MAX_TIMEOUT = 300.0
# RLIMIT_NPROC (ulimit -u): bounds fork bombs. It counts processes per
# real uid, so it is set generously; Docker mode uses --pids-limit.
RLIMIT_NPROC = 1024
# rlimits: virtual memory (KB) and max file size (1024-byte blocks).
# 4 GiB VSZ bounds runaway allocation without breaking common runtimes
# that reserve large virtual ranges; 64 MiB file size bounds disk fill.
RLIMIT_VMEM_KB = 4 * 1024 * 1024
RLIMIT_FSIZE_BLOCKS = 64 * 1024

_docker_cache: bool | None = None


def docker_image() -> str:
    return os.environ.get("AVE_DOCKER_IMAGE", "python:3.12-slim")


def docker_available(refresh: bool = False) -> bool:
    global _docker_cache
    if _docker_cache is not None and not refresh:
        return _docker_cache
    ok = False
    if shutil.which("docker"):
        try:
            proc = subprocess.run(
                ["docker", "info", "--format", "{{.ServerVersion}}"],
                capture_output=True, text=True, timeout=5)
            ok = proc.returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            ok = False
    _docker_cache = ok
    return ok


def scrubbed_env(workspace: Path) -> dict[str, str]:
    """Minimal environment: PATH + locale + workspace-local HOME/tmp.

    Nothing is inherited from the server process, so API keys and other
    secrets in the server environment never reach claim commands.
    """
    return {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": str(workspace),
        "TMPDIR": str(workspace / ".tmp"),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONUNBUFFERED": "1",
        "CI": "true",
        "NO_COLOR": "1",
        "TERM": "dumb",
    }


@dataclass
class Workspace:
    root: Path
    files_written: list[str]
    diff_applied: bool
    diff_error: str | None
    diff_paths: list[str]

    def _confined(self, rel_path: str) -> Path | None:
        p = (self.root / validate_relative_path(rel_path)).resolve()
        root = self.root.resolve()
        if root not in p.parents and p != root:
            return None  # symlink escape
        return p

    def read_bytes(self, rel_path: str) -> bytes | None:
        p = self._confined(rel_path)
        if p is None or not p.is_file():
            return None
        return p.read_bytes()

    def read(self, rel_path: str) -> str | None:
        raw = self.read_bytes(rel_path)
        if raw is None:
            return None
        # Decode bytes directly: no universal-newline translation, so
        # CRLF content is preserved exactly for contains/hash checks.
        return raw.decode("utf-8", errors="replace")

    def exists(self, rel_path: str) -> bool:
        p = self._confined(rel_path)
        return bool(p and p.is_file())


@contextmanager
def materialize_workspace(
    files: dict[str, str] | None,
    diff: str | None = None,
) -> Iterator[Workspace]:
    """Write artifact files (and apply the diff) in a temp workspace.

    A diff that fails to apply does not raise: ``diff_error`` records
    why, file-based checks then see the unpatched files (with the error
    in their evidence), and command checks treat the patch failure as
    a failing check. A non-string diff is a diff_error, never ignored.
    """
    root = Path(tempfile.mkdtemp(prefix="ave-ws-"))
    try:
        (root / ".tmp").mkdir(exist_ok=True)
        written: list[str] = []
        if files is not None and not isinstance(files, dict):
            raise ValueError("artifacts.files must be an object")
        for raw_path, content in (files or {}).items():
            if not isinstance(content, str):
                raise ValueError(
                    f"artifact file {raw_path!r} content must be a string")
            rel = validate_relative_path(raw_path)
            dest = (root / rel).resolve()
            if root.resolve() not in dest.parents and dest != root.resolve():
                raise ValueError(f"path escapes workspace: {raw_path!r}")
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(content.encode("utf-8"))  # CRLF preserved
            written.append(rel)

        diff_applied = False
        diff_error: str | None = None
        touched: list[str] = []
        if diff is not None and not isinstance(diff, str):
            diff_error = f"diff must be a string, got {type(diff).__name__}"
        elif diff and diff.strip():
            try:
                touched = list(dict.fromkeys(
                    p for fp in parse_diff(diff)
                    for p in (fp.old_path, fp.new_path) if p))
                apply_diff_to_workspace(root, diff)
                diff_applied = True
            except (PatchError, ValueError) as exc:
                diff_error = f"diff could not be applied: {exc}"
        yield Workspace(
            root=root, files_written=written,
            diff_applied=diff_applied, diff_error=diff_error,
            diff_paths=touched)
    finally:
        shutil.rmtree(root, ignore_errors=True)


@dataclass
class CommandResult:
    command: str
    exit_code: int | None
    stdout: str
    stderr: str
    timed_out: bool
    truncated: bool
    mode: str  # "local" | "docker"
    note: str | None = None
    cancelled: bool = False

    @property
    def combined_output(self) -> str:
        parts = []
        if self.stdout:
            parts.append(self.stdout)
        if self.stderr:
            parts.append(self.stderr)
        return "\n".join(parts)


class _StreamCap:
    """Reader thread target: keep first OUTPUT_CAP bytes, discard rest."""

    def __init__(self, stream):
        self.stream = stream
        self.buf = bytearray()
        self.total = 0
        self.thread = threading.Thread(target=self._run, daemon=True)

    def _run(self):
        try:
            while True:
                chunk = self.stream.read1(65536) \
                    if hasattr(self.stream, "read1") else self.stream.read(65536)
                if not chunk:
                    break
                self.total += len(chunk)
                room = OUTPUT_CAP - len(self.buf)
                if room > 0:
                    self.buf.extend(chunk[:room])
        except (OSError, ValueError):
            pass

    def start(self):
        self.thread.start()

    def finish(self, timeout: float = 2.0) -> tuple[str, bool]:
        self.thread.join(timeout=timeout)
        if self.thread.is_alive():
            # A detached grandchild still holds the pipe; close our end
            # instead of waiting on it (worker must be freed).
            try:
                self.stream.close()
            except (OSError, ValueError):
                pass
            self.thread.join(timeout=1.0)
        text = bytes(self.buf).decode("utf-8", errors="replace")
        truncated = self.total > OUTPUT_CAP
        if truncated:
            text += f"\n... [output truncated at {OUTPUT_CAP} bytes; " \
                    f"{self.total} bytes produced]"
        return text, truncated


def _kill_group(proc: subprocess.Popen) -> None:
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError):
        try:
            proc.kill()
        except OSError:
            pass


def _run_streaming(argv, *, shell: bool, cwd: Path, env: dict,
                   timeout: float, cancel_event=None,
                   on_kill=None) -> tuple[int | None, str, str, bool, bool, bool]:
    """Run, streaming-capped. Returns (exit, out, err, timed_out,
    truncated, cancelled). Polls so cancellation kills promptly."""
    proc = subprocess.Popen(
        argv, shell=shell, cwd=cwd, env=env,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        start_new_session=True)
    out_cap, err_cap = _StreamCap(proc.stdout), _StreamCap(proc.stderr)
    out_cap.start(); err_cap.start()
    deadline = time.monotonic() + timeout
    timed_out = cancelled = False
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            timed_out = True
            break
        try:
            proc.wait(timeout=min(0.05, remaining))
            break
        except subprocess.TimeoutExpired:
            pass
        if cancel_event is not None and cancel_event.is_set():
            cancelled = True
            break
    if not (timed_out or cancelled):
        # Normal completion: still kill the process group so background
        # grandchildren (``(sleep 5; touch x) &``) do not outlive the
        # check or keep holding the output pipes.
        _kill_group(proc)
    if timed_out or cancelled:
        if on_kill is not None:
            try:
                on_kill()
            except Exception:
                pass
        _kill_group(proc)
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass
    stdout, t1 = out_cap.finish()
    stderr, t2 = err_cap.finish()
    exit_code = None if (timed_out or cancelled) else proc.returncode
    return exit_code, stdout, stderr, timed_out, t1 or t2, cancelled


# Tiny launcher that sets rlimits then execs /bin/sh -c <command>
# (same pid/pgid/exit code as shell=True). preexec_fn is unsafe in the
# multithreaded server, and dash's ulimit rejects both multiple options
# in one call and -u entirely, so shell ulimit alone cannot set
# RLIMIT_NPROC on common /bin/sh. Limits are ints formatted here; the
# command travels as an argv element, never interpolated.
_LIMIT_LAUNCHER = (
    "import os,resource,sys\n"
    "for res,val in %r:\n"
    "    try:\n"
    "        soft,hard=resource.getrlimit(res)\n"
    "        cap=val if hard==resource.RLIM_INFINITY else min(val,hard)\n"
    "        resource.setrlimit(res,(cap,hard))\n"
    "    except Exception:\n"
    "        pass\n"
    "os.execvp('/bin/sh',['sh','-c',sys.argv[1]])\n"
)


def _run_local(command: str, cwd: Path, timeout: float,
               cancel_event=None) -> CommandResult:
    env = scrubbed_env(cwd)
    env["PATH"] = str(Path(sys.executable).parent) + os.pathsep + env["PATH"]
    display = command
    if os.name == "posix":
        # ulimit -u where the shell supports it (bash/zsh/ksh; dash
        # silently ignores it and the launcher enforces nproc anyway).
        command = f"ulimit -u {RLIMIT_NPROC} 2>/dev/null; " + command
        try:
            import resource
            limits = [
                (resource.RLIMIT_CPU, math.ceil(timeout) + 5),
                (resource.RLIMIT_NOFILE, 512),
                (resource.RLIMIT_AS, RLIMIT_VMEM_KB * 1024),
                (resource.RLIMIT_FSIZE, RLIMIT_FSIZE_BLOCKS * 1024),
            ]
            if hasattr(resource, "RLIMIT_NPROC"):
                limits.append((resource.RLIMIT_NPROC, RLIMIT_NPROC))
            argv: list[str] | str = [
                sys.executable, "-I", "-c",
                _LIMIT_LAUNCHER % (limits,), command]
            shell = False
        except Exception:
            argv, shell = command, True
    else:
        argv, shell = command, True
    exit_code, stdout, stderr, timed_out, truncated, cancelled = \
        _run_streaming(argv, shell=shell, cwd=cwd, env=env,
                       timeout=timeout, cancel_event=cancel_event)
    out, _ = truncate(scrub_secrets(stdout), OUTPUT_CAP + 200)
    err, _ = truncate(scrub_secrets(stderr), OUTPUT_CAP + 200)
    return CommandResult(
        command=display, exit_code=exit_code, stdout=out, stderr=err,
        timed_out=timed_out, truncated=truncated, mode="local",
        cancelled=cancelled,
        note="cancelled" if cancelled else None)


def _run_docker(command: str, cwd: Path, timeout: float,
                cancel_event=None) -> CommandResult:
    container = f"ave-sandbox-{uuid.uuid4().hex[:12]}"
    image = docker_image()
    argv = [
        "docker", "run", "--rm", "--name", container,
        "--network", "none", "--memory", "512m", "--cpus", "1",
        "--pids-limit", "256", "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges", "--read-only",
        "--tmpfs", "/tmp:rw,size=64m",
        "-v", f"{cwd}:/workspace", "-w", "/workspace",
        "-e", "HOME=/workspace", "-e", "PYTHONDONTWRITEBYTECODE=1",
        image, "sh", "-c", command,
    ]

    def kill_container():
        try:
            subprocess.run(["docker", "kill", container],
                           capture_output=True, timeout=10)
        except (OSError, subprocess.TimeoutExpired):
            pass

    try:
        exit_code, stdout, stderr, timed_out, truncated, cancelled = \
            _run_streaming(argv, shell=False, cwd=cwd,
                           env=scrubbed_env(cwd), timeout=timeout + 30,
                           cancel_event=cancel_event, on_kill=kill_container)
    except OSError as exc:
        return CommandResult(
            command=command, exit_code=None, stdout="", stderr="",
            timed_out=False, truncated=False, mode="docker",
            note=f"INFRA: Docker execution failed to start: {exc}")
    out, _ = truncate(scrub_secrets(stdout), OUTPUT_CAP + 200)
    err, _ = truncate(scrub_secrets(stderr), OUTPUT_CAP + 200)
    if cancelled:
        return CommandResult(
            command=command, exit_code=None, stdout=out, stderr=err,
            timed_out=False, truncated=truncated, mode="docker",
            cancelled=True, note="cancelled; container killed")
    if timed_out:
        return CommandResult(
            command=command, exit_code=None, stdout=out, stderr=err,
            timed_out=True, truncated=truncated, mode="docker",
            note=f"Docker run exceeded {timeout:g}s; container killed")
    if exit_code in (125, 126, 127):
        return CommandResult(
            command=command, exit_code=None, stdout=out, stderr=err,
            timed_out=False, truncated=truncated, mode="docker",
            note=f"INFRA: Docker failed to start container (exit {exit_code})")
    return CommandResult(
        command=command, exit_code=exit_code, stdout=out, stderr=err,
        timed_out=False, truncated=truncated, mode="docker",
        note=f"ran in Docker image {image} with --network none")


def run_command(
    command: str,
    cwd: Path,
    timeout: float = DEFAULT_TIMEOUT,
    use_docker: bool = False,
    cancel_event=None,
) -> CommandResult:
    """Run ``command`` with a fractional timeout honoured as given,
    clamped to [MIN_TIMEOUT, MAX_TIMEOUT] = [0.1, 300] seconds.
    Non-numeric/bool/NaN/inf timeouts fall back to DEFAULT_TIMEOUT."""
    if isinstance(timeout, bool):
        timeout = DEFAULT_TIMEOUT
    try:
        timeout = float(timeout)
    except (TypeError, ValueError):
        timeout = DEFAULT_TIMEOUT
    if not math.isfinite(timeout):
        timeout = DEFAULT_TIMEOUT
    timeout = max(MIN_TIMEOUT, min(timeout, MAX_TIMEOUT))
    if use_docker:
        if docker_available():
            return _run_docker(command, cwd, timeout, cancel_event)
        return CommandResult(
            command=command, exit_code=None, stdout="", stderr="",
            timed_out=False, truncated=False, mode="docker",
            note="INFRA: Docker requested but not available; not run locally")
    return _run_local(command, cwd, timeout, cancel_event)
