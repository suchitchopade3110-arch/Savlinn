"""The repository walker (M3.1, T6, T10, goal item 3).

Every repository is hostile. The walker is the **only** source of file lists: no parser, rule
or external tool is ever given a path that did not come out of ``walk``.

* Directories are opened with ``O_NOFOLLOW | O_DIRECTORY`` relative to their parent's file
  descriptor, so a symlink swapped in during the walk cannot redirect it; every entry is
  ``lstat``'ed and a symlink (to a file or a directory) is recorded as skipped, never read.
* ``.git`` (any case) is skipped. Archives and wheels are never opened. FIFOs, sockets and
  devices are never opened (opening a FIFO blocks). Files with more than one hard link are
  skipped and reported: the inode may also be reachable from outside the repository.
* No in-repo ignore file (``.gitignore``, ``.semgrepignore``, ``.bandit`` ...) is read or
  honoured.
* Caps (all configurable, all defaulted): per-file bytes, total bytes, file count, directory
  depth, path length. Hitting one never skips silently: an ``Incomplete`` entry with the path
  (escaped) is returned and the engine turns it into an INCOMPLETE marker.
* ``read_file`` is the one way file content is read: it re-opens the path component by
  component with ``O_NOFOLLOW``, checks it is still the regular file that was listed, and reads
  at most the per-file cap
  (``filecaps.file_cap``).
"""

from __future__ import annotations

import contextlib
import os
import stat
from collections.abc import Iterator
from dataclasses import dataclass, field

from svalinn.filecaps import FILE_BYTES, file_cap

ARCHIVE_SUFFIXES = frozenset(
    {
        ".zip", ".whl", ".egg", ".jar", ".war", ".tar", ".tgz", ".gz", ".bz2", ".xz", ".zst",
        ".7z", ".rar", ".lz", ".lzma", ".cab", ".deb", ".rpm", ".apk", ".pkg", ".dmg", ".iso",
    }
)  # fmt: skip
#: Suffixes whose content is read (source, config, notebooks, lock files, requirements).
SCAN_SUFFIXES = frozenset(
    {
        ".py", ".pyi", ".pyw", ".ipynb", ".json", ".jsonc", ".yaml", ".yml", ".toml", ".cfg", ".ini",
        ".lock", ".env", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".sh", ".txt", ".md",
        ".dockerfile", ".conf", ".properties",
    }
)  # fmt: skip
#: Names (no or other suffix) that are read too.
SCAN_NAMES = frozenset(
    {
        "dockerfile",
        ".gitignore",
        ".semgrepignore",
        "pipfile",
        "pipfile.lock",
        "poetry.lock",
        "uv.lock",
        "makefile",
        ".env",
        ".bandit",
    }
)
_CONTROL = (
    frozenset(chr(c) for c in range(32))
    | frozenset(chr(c) for c in range(0x7F, 0xA0))
    | frozenset(
        "\u200b\u200c\u200d\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069\ufeff"
    )
    | {"\\"}
)


#: Source languages Svalinn does not parse: listed as skipped, and the detectors count them as
#: unparsed relevant paths (so "not detected" is withheld where they could matter).
LANG_SUFFIXES = frozenset(
    {
        ".go", ".rs", ".java", ".kt", ".kts", ".scala", ".rb", ".php", ".cs", ".swift", ".c", ".cc",
        ".cpp", ".h", ".hpp", ".lua", ".r", ".jl", ".ex", ".exs", ".dart", ".pl", ".pyx",
        ".vue", ".svelte", ".ps1", ".bat", ".cmd",
    }
)  # fmt: skip


@dataclass(frozen=True)
class WalkLimits:
    max_file_bytes: int = FILE_BYTES  # lock files get more: ``filecaps.file_cap``
    max_total_bytes: int = 512 * 1024 * 1024
    max_files: int = 100_000
    max_depth: int = 40
    max_path_chars: int = 1024
    max_entries: int = 400_000  # all directory entries seen, scanned or not
    max_script_bytes: int = 256 * 1024  # extensionless files (possible shebang scripts)
    #: Directory names the *caller* (never the repository) asks to leave out, e.g. ".venv".
    exclude_dirs: frozenset[str] = frozenset()
    max_unread: int = 20_000


DEFAULT_LIMITS = WalkLimits()


@dataclass(frozen=True)
class FileEntry:
    path: str  # repository-relative, POSIX separators
    size: int
    device: int
    inode: int

    @property
    def suffix(self) -> str:
        return os.path.splitext(self.path)[1].lower()

    @property
    def name(self) -> str:
        return self.path.rsplit("/", 1)[-1]


@dataclass(frozen=True)
class Skipped:
    path: str
    reason: str  # symlink | git | archive | special | hardlink | other_filesystem | type | name


@dataclass(frozen=True)
class Incomplete:
    path: str
    reason: str  # cap_files | cap_total_bytes | cap_depth | cap_path | cap_file_bytes | ...
    detail: str


@dataclass
class WalkResult:
    files: list[FileEntry] = field(default_factory=list)
    skipped: list[Skipped] = field(default_factory=list)
    incomplete: list[Incomplete] = field(default_factory=list)
    #: Regular, singly-linked files that were *not* read (other types, unsupported languages,
    #: too large): only a plain byte search may look at them (the TORCH env-var check).
    unread: list[FileEntry] = field(default_factory=list)
    entries_seen: int = 0
    total_bytes: int = 0

    @property
    def paths(self) -> list[str]:
        return [f.path for f in self.files]

    def skipped_count(self, reason: str) -> int:
        return sum(1 for s in self.skipped if s.reason == reason)


class WalkError(Exception):
    """The root itself cannot be walked (not a directory, a symlink, unreadable)."""


def escape(path: str, limit: int = 200) -> str:
    """A path made safe to print or store: control characters and non-printables escaped."""
    text = path.encode("unicode_escape", "backslashreplace").decode("ascii")
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _must_read(name: str) -> bool:
    """Files whose content a rule, detector or version check needs: too large is INCOMPLETE."""
    lower = name.lower()
    suffix = os.path.splitext(lower)[1]
    return suffix not in (".txt", ".md") or lower.startswith("requirements")


def is_scannable(name: str) -> bool:
    lower = name.lower()
    return (
        os.path.splitext(lower)[1] in SCAN_SUFFIXES
        or lower in SCAN_NAMES
        or lower.startswith(("requirements", ".env", "docker-compose", "compose.", "dockerfile"))
    )


def is_extensionless(name: str) -> bool:
    """A name with no suffix that is not a known config name: a possible shebang script."""
    return not name.startswith(".") and "." not in name and not is_scannable(name)


def classify_entry(name: str, mode: int) -> str | None:
    """Why an entry is never entered or read (``None``: look at it further). Symlinks come
    first: a link is never followed, whatever it points to or is called."""
    if stat.S_ISLNK(mode):
        return "symlink"
    if name.lower() == ".git":
        return "git"
    return None


def _is_archive(name: str) -> bool:
    lower = name.lower()
    return os.path.splitext(lower)[1] in ARCHIVE_SUFFIXES or lower.endswith(
        (".tar.gz", ".tar.bz2", ".tar.xz")
    )


_O_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


def _open_dir(name: str, dir_fd: int | None = None) -> int:
    return os.open(name, _O_DIR, dir_fd=dir_fd)


def walk(root: str | os.PathLike[str], limits: WalkLimits = DEFAULT_LIMITS) -> WalkResult:
    """Walk ``root`` and return the files to scan plus everything skipped or incomplete."""
    root_path = os.fspath(root)
    try:
        info = os.lstat(root_path)
    except OSError as exc:
        raise WalkError(f"cannot stat the scan root ({exc.strerror})") from None
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise WalkError("the scan root must be a real directory, not a symlink")
    try:
        root_fd = _open_dir(root_path)
    except OSError as exc:
        raise WalkError(f"cannot open the scan root ({exc.strerror})") from None
    result = WalkResult()
    state = _State(limits, result, os.fstat(root_fd).st_dev)
    try:
        _walk_dir(root_fd, [], 0, state)
    finally:
        os.close(root_fd)
    result.files.sort(key=lambda f: f.path.encode("utf-8", "surrogateescape"))
    result.skipped.sort(key=lambda s: (s.path, s.reason))
    return result


@dataclass
class _State:
    limits: WalkLimits
    result: WalkResult
    device: int
    stopped: bool = False
    seen_dirs: set[tuple[int, int]] = field(default_factory=set)

    def stop(self, path: str, reason: str, detail: str) -> None:
        if not self.stopped:
            self.result.incomplete.append(Incomplete(path, reason, detail))
        self.stopped = True


def _rel(parts: list[str], name: str) -> str:
    return "/".join([*parts, name])


def _walk_dir(dir_fd: int, parts: list[str], depth: int, state: _State) -> None:
    limits, result = state.limits, state.result
    ident = os.fstat(dir_fd)
    key = (ident.st_dev, ident.st_ino)
    if key in state.seen_dirs:  # a bind-mount loop
        state.stop("/".join(parts) or ".", "dir_cycle", "directory visited twice")
        return
    state.seen_dirs.add(key)
    try:
        with os.scandir(dir_fd) as iterator:
            entries = sorted(iterator, key=lambda e: e.name.encode("utf-8", "surrogateescape"))
    except OSError as exc:
        result.incomplete.append(
            Incomplete(
                "/".join(parts) or ".", "read_error", f"cannot list a directory: {exc.strerror}"
            )
        )
        return
    for entry in entries:
        if state.stopped:
            return
        result.entries_seen += 1
        if result.entries_seen > limits.max_entries:
            state.stop(_rel(parts, entry.name), "cap_entries", "too many directory entries")
            return
        name = entry.name
        rel = _rel(parts, name)
        if len(rel) > limits.max_path_chars:
            result.incomplete.append(
                Incomplete(rel[:200], "cap_path", f"path longer than {limits.max_path_chars}")
            )
            continue
        try:
            info = entry.stat(follow_symlinks=False)
        except OSError as exc:
            result.incomplete.append(Incomplete(rel, "read_error", f"cannot stat: {exc.strerror}"))
            continue
        mode = info.st_mode
        reason = classify_entry(name, mode)
        if reason is not None:
            result.skipped.append(Skipped(rel, reason))
            if reason == "git" and parts:  # a nested .git (e.g. from a tarball) is unscanned
                result.incomplete.append(
                    Incomplete(rel, "nested_git", "a nested .git directory was not scanned")
                )
            continue
        if stat.S_ISDIR(mode) and name in limits.exclude_dirs:
            result.skipped.append(Skipped(rel, "excluded"))
            continue
        if stat.S_ISDIR(mode):
            _descend(dir_fd, name, parts, depth, info, state)
            continue
        if not stat.S_ISREG(mode):
            result.skipped.append(Skipped(rel, "special"))
            continue
        _file(rel, name, info, state)


def _descend(
    dir_fd: int, name: str, parts: list[str], depth: int, info: os.stat_result, state: _State
) -> None:
    rel = _rel(parts, name)
    if depth + 1 > state.limits.max_depth:
        state.result.incomplete.append(
            Incomplete(rel, "cap_depth", f"deeper than {state.limits.max_depth} levels")
        )
        return
    if info.st_dev != state.device:
        state.result.skipped.append(Skipped(rel, "other_filesystem"))
        state.result.incomplete.append(
            Incomplete(
                rel, "other_filesystem", "a mount point inside the repository was not entered"
            )
        )
        return
    try:
        child = _open_dir(name, dir_fd)
    except OSError as exc:  # also: swapped for a symlink since the lstat (ELOOP)
        state.result.incomplete.append(
            Incomplete(rel, "read_error", f"cannot open: {exc.strerror}")
        )
        return
    try:
        _walk_dir(child, [*parts, name], depth + 1, state)
    finally:
        os.close(child)


def _file(rel: str, name: str, info: os.stat_result, state: _State) -> None:
    limits, result = state.limits, state.result
    if any(ch in _CONTROL for ch in rel):
        result.skipped.append(Skipped(escape(rel), "name"))
        result.incomplete.append(
            Incomplete(escape(rel), "bad_name", "a path with control characters or a backslash")
        )
        return
    if _is_archive(name):
        result.skipped.append(Skipped(rel, "archive"))
        return
    suffix = os.path.splitext(name.lower())[1]
    extensionless = is_extensionless(name)
    if not is_scannable(name) and not (extensionless and info.st_size <= limits.max_script_bytes):
        reason = "unsupported_language" if suffix in LANG_SUFFIXES else "type"
        result.skipped.append(Skipped(rel, reason))
        if info.st_nlink <= 1 and len(result.unread) < limits.max_unread:
            result.unread.append(FileEntry(rel, info.st_size, info.st_dev, info.st_ino))
        return
    if info.st_nlink > 1:
        result.skipped.append(Skipped(rel, "hardlink"))
        result.incomplete.append(
            Incomplete(rel, "hardlink", "a file with several hard links was not read")
        )
        return
    if len(result.files) >= limits.max_files:
        state.stop(rel, "cap_files", f"more than {limits.max_files} files to scan")
        return
    cap = file_cap(name, limits.max_file_bytes)
    if info.st_size > cap:
        result.skipped.append(Skipped(rel, "too_large"))
        if info.st_nlink <= 1 and len(result.unread) < limits.max_unread:
            result.unread.append(FileEntry(rel, info.st_size, info.st_dev, info.st_ino))
        if _must_read(name):  # a log or a doc that is too big hides no rule's input
            result.incomplete.append(
                Incomplete(rel, "cap_file_bytes", f"{info.st_size} bytes > {cap}")
            )
        return
    if result.total_bytes + info.st_size > limits.max_total_bytes:
        state.stop(rel, "cap_total_bytes", f"more than {limits.max_total_bytes} bytes to scan")
        return
    result.total_bytes += info.st_size
    result.files.append(FileEntry(rel, info.st_size, info.st_dev, info.st_ino))


# ---- reading --------------------------------------------------------------------------------


class ReadError(Exception):
    """A listed file could not be read as listed (changed, swapped, too large)."""


def _same_file(info: os.stat_result, entry: FileEntry) -> bool:
    """The opened file is still the regular, singly-linked file that was listed."""
    return (
        stat.S_ISREG(info.st_mode)
        and info.st_nlink <= 1
        and (info.st_dev, info.st_ino) == (entry.device, entry.inode)
    )


def _open_listed(root: str | os.PathLike[str], entry: FileEntry) -> int:
    """A descriptor for ``entry``, opened component by component with ``O_NOFOLLOW``."""
    parts = entry.path.split("/")
    fds: list[int] = []
    try:
        current = _open_dir(os.fspath(root))
        fds.append(current)
        for part in parts[:-1]:
            current = _open_dir(part, current)
            fds.append(current)
        return os.open(
            parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=current
        )
    except OSError as exc:
        raise ReadError(f"cannot open {escape(entry.path)} ({exc.strerror})") from None
    finally:
        for opened in fds:
            with contextlib.suppress(OSError):
                os.close(opened)


def read_file(
    root: str | os.PathLike[str], entry: FileEntry, max_bytes: int | None = None
) -> bytes:
    """The bytes of ``entry``, opened component by component with ``O_NOFOLLOW`` and checked to
    be the same regular, singly-linked file that ``walk`` listed. Raises ``ReadError``."""
    cap = file_cap(entry.name) if max_bytes is None else max_bytes
    fd = _open_listed(root, entry)
    try:
        info = os.fstat(fd)
        if not _same_file(info, entry):
            raise ReadError(f"{escape(entry.path)} changed since it was listed")
        if info.st_size > cap:
            raise ReadError(f"{escape(entry.path)} is larger than {cap} bytes")
        chunks: list[bytes] = []
        remaining = cap + 1
        while remaining > 0:
            chunk = os.read(fd, min(65536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        data = b"".join(chunks)
        if len(data) > cap:
            raise ReadError(f"{escape(entry.path)} grew beyond {cap} bytes while reading")
        return data
    except OSError as exc:
        raise ReadError(f"cannot read {escape(entry.path)} ({exc.strerror})") from None
    finally:
        os.close(fd)


def stream_file(
    root: str | os.PathLike[str],
    entry: FileEntry,
    max_bytes: int,
    chunk_bytes: int = 1024 * 1024,
) -> Iterator[bytes]:
    """The content of ``entry`` in pieces, for a file too large for ``read_file`` (a plain search
    for key words never needs it whole). Same safe open and same-file check as ``read_file``;
    refuses a file larger than ``max_bytes`` (also when it grows while being read). Constant
    memory. Raises ``ReadError``."""
    fd = _open_listed(root, entry)
    try:
        info = os.fstat(fd)
        if not _same_file(info, entry):
            raise ReadError(f"{escape(entry.path)} changed since it was listed")
        if info.st_size > max_bytes:
            raise ReadError(f"{escape(entry.path)} is larger than {max_bytes} bytes")
        seen = 0
        while True:
            chunk = os.read(fd, chunk_bytes)
            if not chunk:
                return
            seen += len(chunk)
            if seen > max_bytes:
                raise ReadError(f"{escape(entry.path)} grew beyond {max_bytes} bytes while reading")
            yield chunk
    except OSError as exc:
        raise ReadError(f"cannot read {escape(entry.path)} ({exc.strerror})") from None
    finally:
        os.close(fd)


def iter_files(result: WalkResult) -> Iterator[FileEntry]:
    yield from result.files
