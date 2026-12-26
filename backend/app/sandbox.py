"""Sandboxed workspace materialisation and command execution.

Safety properties:
  * artifact files are written only inside a fresh temp workspace;
    every path is validated (no absolute paths, no ``..`` escape) and the
    resolved destination must stay under the workspace root;
  * commands run with a scrubbed environment (no inherited secrets),
    a hard timeout (whole process group killed), cwd confined to the
    workspace, and output capped;
  * Docker execution is used when requested *and* available
    (``--network none``, workspace mounted read-write at /workspace);
    otherwise execution falls back to local with an explicit note.
"""
from __future__ import annotations

import os
import shutil
import signal
import subprocess
import sys
import tempfile
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

from .patch_apply import PatchError, apply_diff_to_workspace, parse_diff
from .utils import scrub_secrets, truncate, validate_relative_path

OUTPUT_CAP = 65536
DEFAULT_TIMEOUT = 60
MAX_TIMEOUT = 300
DOCKER_IMAGE = os.environ.get("AVE_DOCKER_IMAGE", "python:3.12-slim")

_docker_cache: bool | None = None


def docker_available(refresh: bool = False) -> bool:
    global _docker_cache
    if _docker_cache is not None and not refresh:
        return _docker_cache
    ok = False
    if shutil.which("docker"):
        try:
            proc = subprocess.run(
                ["docker", "info", "--format", "{{.ServerVersion}}"],
                capture_output=True,
                text=True,
                timeout=5,
            )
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

    def read(self, rel_path: str) -> str | None:
        p = self.root / validate_relative_path(rel_path)
        if not p.is_file():
            return None
        return p.read_text(encoding="utf-8", errors="replace")

    def exists(self, rel_path: str) -> bool:
        return (self.root / validate_relative_path(rel_path)).is_file()


@contextmanager
def materialize_workspace(
    files: dict[str, str] | None,
    diff: str | None = None,
) -> Iterator[Workspace]:
    """Write artifact files (and apply the diff) in a temp workspace.

    A diff that fails to apply does not raise: ``diff_error`` records why,
    file-based checks then see the unpatched files, and tests_pass treats
    the patch failure as a failing check.
    """
    root = Path(tempfile.mkdtemp(prefix="ave-ws-"))
    try:
        (root / ".tmp").mkdir(exist_ok=True)
        written: list[str] = []
        for raw_path, content in (files or {}).items():
            rel = validate_relative_path(raw_path)
            dest = (root / rel).resolve()
            if root.resolve() not in dest.parents and dest != root.resolve():
                raise ValueError(f"path escapes workspace: {raw_path!r}")
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(content if isinstance(content, str) else str(content),
                            encoding="utf-8")
            written.append(rel)

        diff_applied = False
        diff_error: str | None = None
        touched: list[str] = []
        if diff and diff.strip():
            try:
                touched = [fp.target_path for fp in parse_diff(diff) if fp.target_path]
                apply_diff_to_workspace(root, diff)
                diff_applied = True
            except (PatchError, ValueError) as exc:
                # Fallback: system `patch`, still confined to the workspace.
                diff_error = f"pure-python patch failed: {exc}"
                if shutil.which("patch"):
                    try:
                        proc = subprocess.run(
                            ["patch", "-p1", "--batch", "--forward",
                             "--no-backup-if-mismatch"],
                            input=diff,
                            cwd=root,
                            env=scrubbed_env(root),
                            capture_output=True,
                            text=True,
                            timeout=30,
                        )
                        if proc.returncode == 0:
                            diff_applied = True
                            diff_error = None
                        else:
                            diff_error += (
                                "; system patch also failed: "
                                + scrub_secrets((proc.stdout + proc.stderr).strip())[:500]
                            )
                    except (OSError, subprocess.TimeoutExpired) as pexc:
                        diff_error += f"; system patch error: {pexc}"
        yield Workspace(
            root=root,
            files_written=written,
            diff_applied=diff_applied,
            diff_error=diff_error,
            diff_paths=touched,
        )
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

    @property
    def combined_output(self) -> str:
        parts = []
        if self.stdout:
            parts.append(self.stdout)
        if self.stderr:
            parts.append(self.stderr)
        return "\n".join(parts)


def _run_local(command: str, cwd: Path, timeout: int) -> CommandResult:
    env = scrubbed_env(cwd)
    # Make `python` resolve to the server interpreter inside the sandbox.
    env["PATH"] = str(Path(sys.executable).parent) + os.pathsep + env["PATH"]
    proc = subprocess.Popen(
        command,
        shell=True,
        cwd=cwd,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    timed_out = False
    try:
        stdout, stderr = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError, OSError):
            proc.kill()
        try:
            stdout, stderr = proc.communicate(timeout=10)
        except subprocess.TimeoutExpired:  # pragma: no cover
            stdout, stderr = "", ""
    out, t1 = truncate(scrub_secrets(stdout or ""), OUTPUT_CAP)
    err, t2 = truncate(scrub_secrets(stderr or ""), OUTPUT_CAP)
    return CommandResult(
        command=command,
        exit_code=None if timed_out else proc.returncode,
        stdout=out,
        stderr=err,
        timed_out=timed_out,
        truncated=t1 or t2,
        mode="local",
    )


def _run_docker(command: str, cwd: Path, timeout: int) -> CommandResult:
    argv = [
        "docker", "run", "--rm",
        "--network", "none",
        "--memory", "512m",
        "--cpus", "1",
        "-v", f"{cwd}:/workspace",
        "-w", "/workspace",
        "-e", "HOME=/workspace",
        "-e", "PYTHONDONTWRITEBYTECODE=1",
        DOCKER_IMAGE,
        "sh", "-c", command,
    ]
    try:
        proc = subprocess.run(
            argv, capture_output=True, text=True, timeout=timeout + 30
        )
        out, t1 = truncate(scrub_secrets(proc.stdout or ""), OUTPUT_CAP)
        err, t2 = truncate(scrub_secrets(proc.stderr or ""), OUTPUT_CAP)
        return CommandResult(
            command=command,
            exit_code=proc.returncode,
            stdout=out,
            stderr=err,
            timed_out=False,
            truncated=t1 or t2,
            mode="docker",
            note=f"ran in Docker image {DOCKER_IMAGE} with --network none",
        )
    except subprocess.TimeoutExpired:
        return CommandResult(
            command=command, exit_code=None, stdout="", stderr="",
            timed_out=True, truncated=False, mode="docker",
            note=f"Docker run exceeded {timeout}s",
        )


def run_command(
    command: str,
    cwd: Path,
    timeout: int = DEFAULT_TIMEOUT,
    use_docker: bool = False,
) -> CommandResult:
    timeout = max(1, min(int(timeout or DEFAULT_TIMEOUT), MAX_TIMEOUT))
    if use_docker:
        if docker_available():
            return _run_docker(command, cwd, timeout)
        result = _run_local(command, cwd, timeout)
        result.note = "Docker requested but not available; ran locally in sandbox"
        return result
    return _run_local(command, cwd, timeout)
