"""Bounded readers and validators shared by the offline planner and private store."""

import hashlib
import json
import os
import re
import stat
from pathlib import Path

VERSION = "1.4.0"
MAX_JSON = 1024 * 1024
MAX_REPORT = 1024 * 1024
MAX_DEPTH = 16
MAX_STRING = 4096
MAX_DEPENDENCIES = 128
MAX_EXE = 2 * 1024**3
ID = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}\Z", re.ASCII)
SHA256 = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)


class Invalid(ValueError):
    """An input cannot be interpreted safely."""


def require(condition, message):
    if not condition:
        raise Invalid(message)


def checked(stage, function, *args, **kwargs):
    """Attach a fixed caller-defined diagnostic stage without echoing input data."""
    try:
        return function(*args, **kwargs)
    except (OSError, ValueError, TypeError, KeyError) as error:
        if not hasattr(error, "preparation_check"):
            error.preparation_check = stage
        raise


def fields(value, required, optional=()):
    require(type(value) is dict, "expected object")
    require(set(required) <= value.keys() <= set(required) | set(optional), "unknown or missing fields")


def string(value):
    require(type(value) is str and 0 < len(value.encode("utf-8")) <= MAX_STRING, "invalid string")
    return value


def identifier(value):
    require(type(value) is str and ID.fullmatch(value), "invalid identifier")
    return value


def revision(value):
    require(type(value) is int and 1 <= value <= 0x7FFFFFFF, "invalid revision")


def app_id(value):
    if type(value) is str:
        require(re.fullmatch(r"(?:0|[1-9][0-9]{0,9}|-[1-9][0-9]{0,9})", value), "invalid app ID")
        value = int(value)
    require(type(value) is int and -0x80000000 <= value <= 0xFFFFFFFF and value != 0, "invalid app ID")
    return str(value & 0xFFFFFFFF)


def folder_pin(path):
    """Identity and change times of what is at ``path`` (links not followed), or None when absent.

    Compared between a confirmation and the first change: a folder deleted and made again can get
    the same inode, so its times are part of the pin (design: lifecycle 13.2)."""
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return None
    return {"device": info.st_dev, "inode": info.st_ino, "ctime_ns": info.st_ctime_ns, "mtime_ns": info.st_mtime_ns}


def same_folder(pin, path):
    """Whether ``path`` is the folder ``pin`` names by identity (its times may differ)."""
    found = folder_pin(path)
    return found is not None and pin is not None and \
        (found["device"], found["inode"]) == (pin["device"], pin["inode"])


def safe_path(value, root=None):
    path = Path(string(str(value)))
    require(path.is_absolute() and ".." not in path.parts, "absolute path without '..' required")
    require(not any(part == ".env" or part.startswith(".env.") for part in path.parts), "environment files forbidden")
    if root is not None:
        require(path != root and path.is_relative_to(root), "path outside allowed root")
    for part in reversed([path, *path.parents]):
        try:
            mode = part.lstat().st_mode
        except FileNotFoundError:
            continue
        require(not stat.S_ISLNK(mode), "symlink in input path")
    return path


def regular_open(path, limit):
    path = safe_path(path)
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    stream = os.fdopen(descriptor, "rb")
    try:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "single-link regular file required")
        require(info.st_size <= limit, "input file too large")
    except BaseException:
        stream.close()
        raise
    return stream


def unchanged(before, after, timestamps=True):
    """Same file before and after a read. ``timestamps=False`` is only for operator asset-folder reads
    whose bytes are hashed against a declaration (Android shared storage changes timestamps while reading).
    The names of the differing fields (never their values) are part of the error."""
    names = ("st_ino", "st_dev", "st_size") + (("st_mtime_ns", "st_ctime_ns") if timestamps else ())
    differing = [name[3:] for name in names if getattr(before, name) != getattr(after, name)]
    require(not differing, "input changed during read (" + ",".join(differing) + ")")


CHANGED_DURING_READ = "input changed during read ("


def input_change(error):
    """For a stop by ``unchanged``: the fixed reason and the names of the differing fields, else {}."""
    text = str(error)
    if type(error) is not Invalid or not text.startswith(CHANGED_DURING_READ) or not text.endswith(")"):
        return {}
    return {"reason": "input-changed-during-read", "changed_fields": text[len(CHANGED_DURING_READ):-1].split(",")}


def read_bytes(path, limit=MAX_JSON):
    with regular_open(path, limit) as stream:
        before = os.fstat(stream.fileno())
        data = stream.read(limit + 1)
        unchanged(before, os.fstat(stream.fileno()))
    require(len(data) <= limit, "input file too large")
    return data


def pairs(items):
    result = {}
    for key, value in items:
        require(key not in result, "duplicate JSON key")
        result[key] = value
    return result


def bounded(value, depth=0):
    require(depth <= MAX_DEPTH, "input nesting too deep")
    if type(value) is str:
        require(len(value.encode("utf-8")) <= MAX_STRING, "string too long")
    elif type(value) is dict:
        for key, item in value.items():
            bounded(key, depth + 1)
            bounded(item, depth + 1)
    elif type(value) is list:
        for item in value:
            bounded(item, depth + 1)
    else:
        require(value is None or type(value) in (int, bool), "unsupported JSON scalar")


def load_json(path):
    raw = read_bytes(path)
    try:
        value = json.loads(raw, object_pairs_hook=pairs)
        bounded(value)
    except (ValueError, UnicodeError, RecursionError) as error:
        raise Invalid("invalid or excessive JSON") from error
    return value, hashlib.sha256(raw).hexdigest()


# DroidDeck's run without proot ("NativeGuest", design: app update 8). Its hook reports getuid() as 0
# and stat owners as 0, while fstat (not hooked) reports the real owner. Every change below works only
# when DDNATV_ROOT is set; under proot nothing changes.
GUEST_LOADERS = ("/lib/ld-linux-aarch64.so.1", "/usr/lib/ld-linux-aarch64.so.1")
NATIVE_HOOK = "/usr/lib/libddnatv-hook.so"
_KERNEL_FSTAT = os.fstat
_KERNEL_STAT = os.stat
_OWNER_VIEW = []


def without_proot(environment=None):
    return "DDNATV_ROOT" in (os.environ if environment is None else environment)


def root_user():
    """getuid() is 0: without proot, or a fake root under proot (sudo, su, pkexec)."""
    return os.getuid() == 0


def kernel_fstat(descriptor):
    """fstat as the kernel answers it, never adjusted: /proc owners are compared with this."""
    return _KERNEL_FSTAT(descriptor)


def _adjusted(result, real, shown):
    cls, (values, extra) = result.__reduce__()
    values = list(values)
    if values[4] == real[0]:
        values[4] = shown[0]
    if values[5] == real[1]:
        values[5] = shown[1]
    return cls(values, extra)


def adjust_owner_view(environment=None):
    """Without proot, make fstat report the owners stat reports (the hook's view): the real uid and gid
    become getuid() and getgid(). Done once, at the start of a script, and only when DDNATV_ROOT is
    set and getresuid() differs from getuid(). Returns whether the view is adjusted."""
    if _OWNER_VIEW:
        return True
    if not without_proot(environment):
        return False
    real, shown = (os.getresuid()[0], os.getresgid()[0]), (os.getuid(), os.getgid())
    if real[0] == shown[0]:
        return False

    def fstat(descriptor):
        return _adjusted(_KERNEL_FSTAT(descriptor), real, shown)

    def stat_(path, *arguments, **keywords):
        result = _KERNEL_STAT(path, *arguments, **keywords)
        return _adjusted(result, real, shown) if isinstance(path, int) else result

    os.fstat, os.stat = fstat, stat_
    _OWNER_VIEW.append((real, shown))
    return True


def proc_entry_owner(directory_fd):
    """The owner of an opened /proc entry as the kernel reports it."""
    return kernel_fstat(directory_fd).st_uid


def loader_identities(environment=None):
    """The guest loaders' stats when running without proot (every process stats as one of them), else None."""
    environment = os.environ if environment is None else environment
    if not without_proot(environment):
        return None
    found = []
    for path in (*GUEST_LOADERS, environment.get("DDNATV_EXEC", "")):
        if path:
            try:
                found.append(os.stat(path))
            except OSError:
                continue
    return found


def process_executable_id(directory_fd, loaders=None):
    """``device:inode`` of a /proc entry's program, or None when it cannot be known. Without proot
    (``loaders`` given) ``exe`` stats as the loader; the program is the path its readlink names, and a
    path that is a loader itself is not known, nor is any program when no loader could be read."""
    if loaders is not None and not loaders:
        return None
    try:
        if loaders is None:
            info = os.stat("exe", dir_fd=directory_fd)
        else:
            info = os.stat(os.readlink("exe", dir_fd=directory_fd))
            if any(os.path.samestat(info, loader) for loader in loaders):
                return None
    except OSError:
        return None
    return f"{info.st_dev}:{info.st_ino}"


def _glibc(name, argtypes):
    import ctypes
    try:
        function = getattr(ctypes.CDLL(None, use_errno=True), name)
    except (OSError, AttributeError):
        return None, ctypes
    function.argtypes = argtypes(ctypes)
    function.restype = ctypes.c_int
    return function, ctypes


def _glibc_call(name, argtypes, arguments, error):
    function, ctypes = _glibc(name, argtypes)
    if function is None:
        raise error
    result = function(*arguments)
    if result < 0:
        number = ctypes.get_errno()
        raise OSError(number, os.strerror(number))
    return result


def pidfd_open(pid):
    """os.pidfd_open; glibc's only when Python's answers ENOSYS (without proot, the hook does)."""
    import errno
    try:
        return os.pidfd_open(pid, 0)
    except OSError as error:
        if error.errno != errno.ENOSYS:
            raise
        return _glibc_call("pidfd_open", lambda c: (c.c_int, c.c_uint), (pid, 0), error)


def pidfd_send_signal(descriptor, signum):
    """signal.pidfd_send_signal; glibc's only when Python's answers ENOSYS."""
    import errno
    import signal
    try:
        signal.pidfd_send_signal(descriptor, signum, None, 0)
    except OSError as error:
        if error.errno != errno.ENOSYS:
            raise
        _glibc_call("pidfd_send_signal", lambda c: (c.c_int, c.c_int, c.c_void_p, c.c_uint),
                    (descriptor, signum, None, 0), error)


def guest_path(value, environment=None):
    """A path the runtime gave as the host sees it, as seen inside the runtime: without proot, a value
    under DDNATV_ROOT loses that part. Anything else is returned unchanged."""
    environment = os.environ if environment is None else environment
    root = environment.get("DDNATV_ROOT", "") if without_proot(environment) else ""
    root = root.rstrip("/")
    if root and type(value) is str and value.startswith(root + "/"):
        return value[len(root):]
    return value
