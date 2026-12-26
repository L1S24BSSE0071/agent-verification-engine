"""Pure-Python unified-diff parser/applier (fail closed).

Supports git-style diffs: creation, deletion, modification, rename,
mode-only changes, binary-file markers, multiple hunks,
``\\ No newline at end of file``, C-quoted paths and paths with spaces.
Paths are validated against workspace confinement before any write.

Fail-closed rules (a diff that cannot be understood must never look
like "nothing changed"):
* garbage / non-diff text raises PatchError instead of zero patches;
* binary patches are recognised (diff-scope sees the paths) but
  applying one raises -- never silently skipped or written as text;
* symlink mode (120000) applying raises -- never silently a regular
  file, never created on disk;
* create-over-existing, delete-missing, rename-onto-existing,
  modify-unsupplied, and hunk counts that lie all raise.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from .utils import UnsafePathError, validate_relative_path


class PatchError(ValueError):
    pass


SYMLINK_MODE = "120000"
GITLINK_MODE = "160000"
# Bounds that keep parsing linear: a single path (schema cap is also
# 1024) and the number of file patches in one diff.
MAX_DIFF_PATH_CHARS = 1024
MAX_FILE_PATCHES = 5000


@dataclass
class FilePatch:
    old_path: str | None
    new_path: str | None
    hunks: list[list[str]] = field(default_factory=list)
    hunk_headers: list[tuple[int, int, int, int]] = field(default_factory=list)
    binary: bool = False
    copy: bool = False
    old_mode: str | None = None
    new_mode: str | None = None
    line_ending: str = "\n"

    @property
    def target_path(self) -> str | None:
        return self.new_path or self.old_path

    @property
    def is_creation(self) -> bool:
        return self.old_path is None

    @property
    def is_deletion(self) -> bool:
        return self.new_path is None

    @property
    def is_rename(self) -> bool:
        return bool(self.old_path and self.new_path
                    and self.old_path != self.new_path)

    @property
    def is_symlink(self) -> bool:
        return SYMLINK_MODE in (self.old_mode, self.new_mode)


_HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
_EXTENDED_PREFIXES = (
    "index ", "similarity index ", "dissimilarity index ",
    "rename from ", "rename to ", "copy from ", "copy to ",
    "old mode ", "new mode ", "new file mode ", "deleted file mode ",
    "GIT binary patch", "Binary files ",
)


def _decode_c_quoted(text: str) -> str:
    out = bytearray()
    i = 0
    escapes = {"n": 10, "t": 9, '"': 34, "\\": 92, "a": 7, "b": 8,
               "f": 12, "r": 13, "v": 11}
    while i < len(text):
        ch = text[i]
        if ch == "\\" and i + 1 < len(text):
            nxt = text[i + 1]
            if nxt in escapes:
                out.append(escapes[nxt]); i += 2; continue
            if nxt in "01234567":
                j = i + 1
                while j < len(text) and j < i + 4 and text[j] in "01234567":
                    j += 1
                out.append(int(text[i + 1:j], 8) & 0xFF); i = j; continue
            out.extend(nxt.encode("utf-8")); i += 2; continue
        out.extend(ch.encode("utf-8")); i += 1
    return out.decode("utf-8", errors="replace")


def _split_quoted_token(text: str) -> tuple[str, str]:
    text = text.lstrip()
    if text.startswith('"'):
        i = 1
        while i < len(text):
            if text[i] == "\\":
                i += 2; continue
            if text[i] == '"':
                return _decode_c_quoted(text[1:i]), text[i + 1:].strip()
            i += 1
        raise PatchError(f"unterminated quoted path in diff: {text!r}")
    parts = text.split(None, 1)
    return parts[0], (parts[1].strip() if len(parts) > 1 else "")


def _clean_diff_path(raw: str) -> str | None:
    if len(raw) > MAX_DIFF_PATH_CHARS + 16:
        raise PatchError(
            f"diff path exceeds {MAX_DIFF_PATH_CHARS} chars")
    p = raw.strip()
    if p.startswith('"'):
        p, _ = _split_quoted_token(p)
    else:
        p = p.split("\t")[0].strip()
    if p == "/dev/null":
        return None
    if p.startswith(("a/", "b/")):
        p = p[2:]
    if p.startswith("./"):
        p = p[2:]
    try:
        return validate_relative_path(p)
    except UnsafePathError as exc:
        raise PatchError(str(exc)) from exc


def _parse_git_header_paths(rest: str) -> tuple[str | None, str | None]:
    """Parse ``a/<old> b/<new>`` (paths may contain spaces).

    Linear/bounded: the header length is capped up front (two max-size
    paths), and at most 16 split candidates are tried from the right
    (the historical preference), each validation O(header). The old
    code tried every `` b/`` occurrence, re-validating the whole
    prefix each time -- quadratic on an 80 KB crafted header."""
    rest = rest.strip()
    if len(rest) > 2 * MAX_DIFF_PATH_CHARS + 16:
        raise PatchError(
            f"diff --git header exceeds {2 * MAX_DIFF_PATH_CHARS + 16} chars")
    if rest.startswith('"'):
        first, remainder = _split_quoted_token(rest)
        second, _ = _split_quoted_token(remainder) if remainder else ("", "")
        return _clean_diff_path(first), _clean_diff_path(second)
    positions = [m.start() for m in re.finditer(r" b/", rest)]
    for pos in reversed(positions[-16:]):
        try:
            return _clean_diff_path(rest[:pos]), _clean_diff_path(rest[pos + 1:])
        except PatchError:
            continue
    parts = rest.split()
    if len(parts) == 2:
        return _clean_diff_path(parts[0]), _clean_diff_path(parts[1])
    return None, None


def parse_diff(diff: str) -> list[FilePatch]:
    """Parse a unified diff. Raises PatchError on garbage/malformed input.

    Empty/whitespace input parses to [] (callers decide acceptability);
    any other unrecognisable text raises instead of being ignored.
    """
    if not isinstance(diff, str):
        raise PatchError(f"diff must be a string, got {type(diff).__name__}")
    if not diff.strip():
        return []
    line_ending = "\r\n" if "\r\n" in diff else "\n"
    patches: list[FilePatch] = []
    pending: dict = {}
    current: FilePatch | None = None
    garbage: list[str] = []
    lines = diff.splitlines()
    i = 0

    def flush_pending() -> None:
        nonlocal pending, current
        if pending.get("git_paths") or pending.get("binary") or \
                pending.get("rename_from") or pending.get("old_mode") \
                or pending.get("new_mode"):
            git = pending.get("git_paths") or (None, None)
            old = pending.get("rename_from") or git[0]
            new = pending.get("rename_to") or git[1]
            if pending.get("new_file_mode"):
                old = None
            if pending.get("deleted_file_mode"):
                new = None
            if old is not None or new is not None or pending.get("binary"):
                fp = FilePatch(
                    old_path=old, new_path=new,
                    binary=bool(pending.get("binary")), copy=bool(pending.get("copy")),
                    old_mode=pending.get("old_mode") or pending.get("deleted_file_mode"),
                    new_mode=pending.get("new_mode") or pending.get("new_file_mode"),
                    line_ending=line_ending)
                patches.append(fp)
                current = fp
        pending = {}

    while i < len(lines):
        if len(patches) > MAX_FILE_PATCHES:
            raise PatchError(
                f"diff has more than {MAX_FILE_PATCHES} file patches")
        line = lines[i]
        if line.startswith("diff --git "):
            flush_pending()
            current = None
            pending = {"git_paths": _parse_git_header_paths(line[11:])}
            i += 1
            continue
        if line.startswith(("diff --cc ", "diff --combined ")):
            raise PatchError("combined (merge) diffs are not supported")
        if line.startswith(_EXTENDED_PREFIXES):
            if line.startswith("rename from "):
                pending["rename_from"] = _clean_diff_path(line[12:])
            elif line.startswith("rename to "):
                pending["rename_to"] = _clean_diff_path(line[10:])
            elif line.startswith("copy from "):
                pending["rename_from"] = _clean_diff_path(line[10:])
                pending["copy"] = True
            elif line.startswith("copy to "):
                pending["rename_to"] = _clean_diff_path(line[8:])
                pending["copy"] = True
            elif line.startswith("old mode "):
                pending["old_mode"] = line[9:].strip()
            elif line.startswith("new mode "):
                pending["new_mode"] = line[9:].strip()
            elif line.startswith("new file mode "):
                pending["new_file_mode"] = line[14:].strip()
            elif line.startswith("deleted file mode "):
                pending["deleted_file_mode"] = line[18:].strip()
            elif line.startswith("Binary files "):
                pending["binary"] = True
                m = re.match(r"Binary files (.+) and (.+) differ$", line) \
                    if len(line) <= 2 * MAX_DIFF_PATH_CHARS + 64 else None
                if m:
                    try:
                        pending["git_paths"] = (_clean_diff_path(m.group(1)),
                                                _clean_diff_path(m.group(2)))
                    except PatchError:
                        pass
            elif line.startswith("GIT binary patch"):
                pending["binary"] = True
                i += 1
                while i < len(lines) and lines[i] and \
                        not lines[i].startswith(("diff --git ", "--- ")):
                    i += 1
                continue
            i += 1
            continue
        if line.startswith("--- "):
            if i + 1 >= len(lines) or not lines[i + 1].startswith("+++ "):
                raise PatchError("malformed diff: '---' without following '+++'")
            old = _clean_diff_path(line[4:])
            new = _clean_diff_path(lines[i + 1][4:])
            fp = FilePatch(
                old_path=old, new_path=new,
                binary=bool(pending.get("binary")), copy=bool(pending.get("copy")),
                old_mode=pending.get("old_mode") or pending.get("deleted_file_mode"),
                new_mode=pending.get("new_mode") or pending.get("new_file_mode"),
                line_ending=line_ending)
            if pending.get("copy"):
                fp.old_path = pending.get("rename_from") or old
                fp.new_path = pending.get("rename_to") or new
            patches.append(fp)
            current = fp
            pending = {}
            i += 2
            continue
        m = _HUNK_RE.match(line)
        if m and any(len(g or "") > 9 for g in m.groups()):
            raise PatchError("hunk header number is implausibly large")
        if m:
            if current is None:
                raise PatchError("hunk header without a preceding file header")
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
                    body.append(hl); i += 1; continue
                if hl == "":
                    hl = " "
                tag = hl[0]
                if tag == " ":
                    seen_old += 1; seen_new += 1
                elif tag == "-":
                    seen_old += 1
                elif tag == "+":
                    seen_new += 1
                else:
                    break
                body.append(hl); i += 1
            if seen_old != old_count or seen_new != new_count:
                raise PatchError(
                    f"hunk @@ -{old_start},{old_count} +{new_start},{new_count} @@ "
                    f"declares {old_count}/{new_count} old/new lines but body "
                    f"has {seen_old}/{seen_new}")
            if i < len(lines) and lines[i].startswith("\\"):
                body.append(lines[i]); i += 1
            current.hunks.append(body)
            continue
        if line.strip() == "":
            i += 1
            continue
        if len(garbage) < 3:
            garbage.append(line[:300])
        i += 1
    flush_pending()
    if garbage:
        raise PatchError(
            "diff contains unrecognised content (not a valid unified diff): "
            + "; ".join(garbage[:3])[:300])
    if not patches:
        raise PatchError("diff contains no file patches")
    return patches


def diff_paths(diff: str) -> list[str]:
    """All paths touched (both rename sides, binary and mode changes),
    deduplicated in first-seen order (set-backed, not O(n^2))."""
    seen: set[str] = set()
    paths: list[str] = []
    for fp in parse_diff(diff):
        for p in (fp.old_path, fp.new_path):
            if p and p not in seen:
                seen.add(p)
                paths.append(p)
    return paths


def _apply_hunks(original: list[str], fp: FilePatch) -> list[str]:
    ending = fp.line_ending
    for ln in original:
        if ln.endswith("\r\n"):
            ending = "\r\n"; break
        if ln.endswith("\n"):
            ending = "\n"; break
    result = list(original)
    offset = 0
    for (old_start, old_count, new_start, new_count), body in zip(
            fp.hunk_headers, fp.hunks):
        # Zero-context pure insertion (old_count == 0): old_start is
        # the line *after which* the new lines go, so @@ -1,0 +2 @@
        # inserts after line 1 (index 1), @@ -0,0 +1 @@ at the very
        # start, and @@ -N,0 +N+1 @@ at EOF. Otherwise old_start is
        # the first old line of the hunk (1-based).
        if old_count == 0:
            idx = old_start + offset
        else:
            idx = (old_start - 1 if old_start > 0 else 0) + offset
        if idx < 0 or idx > len(result):
            raise PatchError(
                f"hunk @@ -{old_start},{old_count} @@ does not fit file "
                f"({len(result)} lines)")
        expected_new_start = (idx + 1) if new_count else idx
        if new_start != expected_new_start:
            raise PatchError(
                f"hunk header +{new_start} does not match computed "
                f"position {expected_new_start}")
        new_block: list[str] = []
        cursor = idx
        prev_tag: str | None = None
        j = 0
        while j < len(body):
            hl = body[j]
            if hl.startswith("\\"):
                # "\ No newline at end of file" describes only the
                # line it follows. After a removed line it is an
                # old-side fact and must not strip the newline of a
                # preceding context/added line in the new block;
                # after a context/added line the new side has no
                # trailing newline (added lines already render that
                # way via the lookahead below, so this is idempotent
                # for them and decisive for context lines).
                if prev_tag in (" ", "+") and new_block:
                    new_block[-1] = new_block[-1].rstrip("\r\n")
                j += 1; continue
            tag, content = hl[0], hl[1:]
            no_newline = j + 1 < len(body) and body[j + 1].startswith("\\")
            rendered = content if no_newline else content + ending
            if tag in (" ", "-"):
                if cursor >= len(result) or \
                        result[cursor].rstrip("\r\n") != content:
                    raise PatchError(
                        f"{'context' if tag == ' ' else 'removed line'} "
                        f"mismatch at line {cursor + 1}: {content!r}")
                if tag == " ":
                    new_block.append(result[cursor])
                cursor += 1
            elif tag == "+":
                new_block.append(rendered)
            else:  # pragma: no cover
                raise PatchError(f"unexpected hunk line: {hl!r}")
            prev_tag = tag
            j += 1
        result[idx:cursor] = new_block
        offset += len(new_block) - (cursor - idx)
    return result


def _check_applicable(fp: FilePatch, exists) -> None:
    if fp.binary:
        raise PatchError(
            f"binary diff for {fp.target_path!r} cannot be applied or "
            "verified as text; submit the resulting file as an artifact")
    if fp.is_symlink:
        raise PatchError(
            f"diff creates/changes a symlink at {fp.target_path!r} "
            "(mode 120000); symlinks are not materialised")
    if GITLINK_MODE in (fp.old_mode, fp.new_mode):
        raise PatchError(
            f"diff touches a submodule/gitlink at {fp.target_path!r}; "
            "not materialised")
    if fp.is_creation:
        if fp.new_path and exists(fp.new_path):
            raise PatchError(
                f"diff creates {fp.new_path!r} but that file already exists")
        return
    if fp.old_path and not exists(fp.old_path):
        raise PatchError(
            f"diff modifies/deletes {fp.old_path!r} but that file was "
            "not supplied")
    if fp.is_rename and fp.new_path and exists(fp.new_path):
        raise PatchError(
            f"diff {'copies' if fp.copy else 'renames'} {fp.old_path!r} "
            f"onto existing {fp.new_path!r}")


def _apply_patches_to_map(contents: dict[str, str],
                          patches: list[FilePatch], exists_extra=None):
    result = dict(contents)

    def exists(p):
        return p in result or bool(exists_extra and exists_extra(p))

    for fp in patches:
        _check_applicable(fp, exists)
        if fp.is_deletion:
            assert fp.old_path is not None
            base = result.get(fp.old_path, "")
            remaining = "".join(_apply_hunks(base.splitlines(keepends=True), fp))
            if fp.hunks and remaining != "":
                raise PatchError(
                    f"deletion diff for {fp.old_path!r} does not remove "
                    "the whole file content")
            result.pop(fp.old_path, None)
            continue
        assert fp.new_path is not None
        base = "" if fp.is_creation else result[fp.old_path or fp.new_path]
        new_content = "".join(_apply_hunks(base.splitlines(keepends=True), fp)) \
            if fp.hunks else base
        if fp.old_path and fp.old_path != fp.new_path and not fp.copy:
            result.pop(fp.old_path, None)
        result[fp.new_path] = new_content
    return result


def apply_diff_to_files(files: dict[str, str], diff: str) -> dict[str, str]:
    """Return a new {path: content} dict with the diff applied."""
    return _apply_patches_to_map(dict(files), parse_diff(diff))


def apply_diff_to_workspace(workspace: Path, diff: str) -> list[str]:
    """Apply diff on disk; all patches validated in memory first, so a
    failing diff writes nothing (no half-applied workspace)."""
    patches = parse_diff(diff)
    contents: dict[str, str] = {}
    for fp in patches:
        for p in (fp.old_path, fp.new_path):
            if p and p not in contents:
                target = workspace / p
                if target.is_file() and not target.is_symlink():
                    contents[p] = target.read_bytes().decode(
                        "utf-8", errors="surrogateescape")
    result = _apply_patches_to_map(
        contents, patches,
        exists_extra=lambda p: (workspace / p).exists()
        or (workspace / p).is_symlink())
    touched: list[str] = []
    for fp in patches:
        if fp.is_deletion:
            assert fp.old_path is not None
            target = workspace / fp.old_path
            if target.exists() or target.is_symlink():
                target.unlink()
            touched.append(fp.old_path)
            continue
        assert fp.new_path is not None
        dest = workspace / fp.new_path
        dest.parent.mkdir(parents=True, exist_ok=True)
        if dest.is_symlink():
            dest.unlink()
        dest.write_bytes(result[fp.new_path].encode(
            "utf-8", errors="surrogateescape"))
        if fp.new_mode in ("100755", "100644") and os.name == "posix":
            os.chmod(dest, 0o755 if fp.new_mode == "100755" else 0o644)
        if fp.old_path and fp.old_path != fp.new_path and not fp.copy:
            src = workspace / fp.old_path
            if src.exists() or src.is_symlink():
                src.unlink()
            touched.append(fp.old_path)
        touched.append(fp.new_path)
    return touched
