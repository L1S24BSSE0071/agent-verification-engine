"""Pure-Python unified-diff parser/applier (with ``patch`` as fallback).

Supports git-style diffs: file creation, deletion, modification, multiple
hunks, ``\\ No newline at end of file``. Paths are validated against
workspace confinement before anything is written.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from .utils import UnsafePathError, validate_relative_path


class PatchError(ValueError):
    pass


@dataclass
class FilePatch:
    old_path: str | None
    new_path: str | None
    hunks: list[list[str]] = field(default_factory=list)  # raw hunk body lines
    hunk_headers: list[tuple[int, int, int, int]] = field(default_factory=list)

    @property
    def target_path(self) -> str | None:
        return self.new_path or self.old_path

    @property
    def is_creation(self) -> bool:
        return self.old_path is None

    @property
    def is_deletion(self) -> bool:
        return self.new_path is None


_HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


def _clean_diff_path(raw: str) -> str | None:
    p = raw.strip().split("\t")[0].strip()
    if p == "/dev/null":
        return None
    # strip a/ b/ prefixes used by git
    if p.startswith(("a/", "b/")):
        p = p[2:]
    if p.startswith("./"):
        p = p[2:]
    try:
        return validate_relative_path(p)
    except UnsafePathError as exc:
        raise PatchError(str(exc)) from exc


def parse_diff(diff: str) -> list[FilePatch]:
    """Parse a unified diff into file patches. Raises PatchError."""
    patches: list[FilePatch] = []
    current: FilePatch | None = None
    lines = (diff or "").splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        if line.startswith("diff --git "):
            current = None  # wait for ---/+++ headers
            i += 1
            continue
        if line.startswith("--- "):
            old = _clean_diff_path(line[4:])
            if i + 1 >= len(lines) or not lines[i + 1].startswith("+++ "):
                raise PatchError("malformed diff: '---' without following '+++'")
            new = _clean_diff_path(lines[i + 1][4:])
            current = FilePatch(old_path=old, new_path=new)
            patches.append(current)
            i += 2
            continue
        m = _HUNK_RE.match(line)
        if m and current is not None:
            old_start = int(m.group(1))
            old_count = int(m.group(2)) if m.group(2) is not None else 1
            new_start = int(m.group(3))
            new_count = int(m.group(4)) if m.group(4) is not None else 1
            current.hunk_headers.append((old_start, old_count, new_start, new_count))
            body: list[str] = []
            i += 1
            seen_old = seen_new = 0
            while i < len(lines) and (seen_old < old_count or seen_new < new_count):
                hl = lines[i]
                if hl.startswith("\\"):
                    body.append(hl)
                    i += 1
                    continue
                if hl == "":
                    hl = " "  # some tools strip the leading space on blank context
                tag = hl[0]
                if tag == " ":
                    seen_old += 1
                    seen_new += 1
                elif tag == "-":
                    seen_old += 1
                elif tag == "+":
                    seen_new += 1
                else:
                    break
                body.append(hl)
                i += 1
            # trailing "\ No newline" marker
            if i < len(lines) and lines[i].startswith("\\"):
                body.append(lines[i])
                i += 1
            current.hunks.append(body)
            continue
        i += 1
    return patches


def diff_paths(diff: str) -> list[str]:
    """All paths touched by a diff (new path preferred, old for deletions)."""
    paths: list[str] = []
    for fp in parse_diff(diff):
        for p in (fp.old_path, fp.new_path):
            if p and p not in paths:
                paths.append(p)
    return paths


def _apply_hunks(original: list[str], fp: FilePatch) -> list[str]:
    """Apply hunks to original lines (without trailing newlines kept simple).

    Lines are kept with their original endings via splitlines(keepends=True)
    by the caller; hunk content lines get '\\n' appended unless followed by
    the no-newline marker.
    """
    result = list(original)
    offset = 0  # line-count delta from earlier hunks
    for (old_start, old_count, _new_start, _new_count), body in zip(
        fp.hunk_headers, fp.hunks
    ):
        # index in `result` where this hunk starts (old_start is 1-based;
        # for creations old_start is 0)
        idx = (old_start - 1 if old_start > 0 else 0) + offset
        if idx < 0 or idx > len(result):
            raise PatchError(
                f"hunk @@ -{old_start},{old_count} @@ does not fit file "
                f"({len(result)} lines)"
            )
        new_block: list[str] = []
        cursor = idx
        j = 0
        while j < len(body):
            hl = body[j]
            if hl.startswith("\\"):
                # previous emitted line has no trailing newline
                if new_block:
                    new_block[-1] = new_block[-1].rstrip("\n")
                j += 1
                continue
            tag, content = hl[0], hl[1:]
            no_newline = j + 1 < len(body) and body[j + 1].startswith("\\")
            rendered = content if no_newline else content + "\n"
            if tag == " ":
                if cursor >= len(result) or result[cursor].rstrip("\n") != content:
                    raise PatchError(
                        f"context mismatch at line {cursor + 1}: expected "
                        f"{content!r}, found "
                        f"{result[cursor].rstrip(chr(10))!r}" if cursor < len(result)
                        else f"context mismatch: file ends before line {cursor + 1}"
                    )
                new_block.append(result[cursor])
                cursor += 1
            elif tag == "-":
                if cursor >= len(result) or result[cursor].rstrip("\n") != content:
                    raise PatchError(
                        f"removed line mismatch at line {cursor + 1}: {content!r}"
                    )
                cursor += 1
            elif tag == "+":
                new_block.append(rendered)
            else:  # pragma: no cover - parser only emits +-space
                raise PatchError(f"unexpected hunk line: {hl!r}")
            j += 1
        result[idx:cursor] = new_block
        offset += len(new_block) - (cursor - idx)
    return result


def apply_diff_to_files(files: dict[str, str], diff: str) -> dict[str, str]:
    """Return a new {path: content} dict with the diff applied (in memory)."""
    out = dict(files)
    for fp in parse_diff(diff):
        if fp.is_deletion:
            out.pop(fp.old_path, None)  # type: ignore[arg-type]
            continue
        assert fp.new_path is not None
        base = "" if fp.is_creation else out.get(fp.old_path or fp.new_path, "")
        if not fp.is_creation and (fp.old_path or fp.new_path) not in out and fp.hunks:
            # modifying a file we were not given: only works if hunks are
            # pure additions against an empty base, which _apply_hunks checks
            base = ""
        original_lines = base.splitlines(keepends=True)
        new_lines = _apply_hunks(original_lines, fp)
        if fp.old_path and fp.old_path != fp.new_path:
            out.pop(fp.old_path, None)
        out[fp.new_path] = "".join(new_lines)
    return out


def apply_diff_to_workspace(workspace: Path, diff: str) -> list[str]:
    """Apply diff on disk inside ``workspace``; returns touched paths."""
    touched: list[str] = []
    for fp in parse_diff(diff):
        if fp.is_deletion:
            assert fp.old_path is not None
            target = workspace / fp.old_path
            if target.exists():
                target.unlink()
            touched.append(fp.old_path)
            continue
        assert fp.new_path is not None
        src = workspace / (fp.old_path or fp.new_path)
        base = ""
        if not fp.is_creation and src.exists():
            base = src.read_text(encoding="utf-8", errors="replace")
        new_content = "".join(
            _apply_hunks(base.splitlines(keepends=True), fp)
        )
        dest = workspace / fp.new_path
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(new_content, encoding="utf-8")
        if fp.old_path and fp.old_path != fp.new_path and src.exists():
            src.unlink()
        touched.append(fp.new_path)
    return touched
