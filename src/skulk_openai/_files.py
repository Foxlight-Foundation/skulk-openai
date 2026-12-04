"""Cross-platform link-safe owner-only files, directories, and advisory/byte locks.

Uses only the Python standard library so standalone ``skulk-openai`` imports no
capability SDK modules outside its opt-in managed entrypoints.
"""

import ctypes
import errno
import os
import stat
import sys
from pathlib import Path

if sys.platform == "win32":
    import ctypes.wintypes as wt

    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

    _GENERIC_READ = 0x80000000
    _GENERIC_WRITE = 0x40000000
    _FILE_SHARE_ALL = 0x00000001 | 0x00000002 | 0x00000004
    _CREATE_NEW = 1
    _OPEN_EXISTING = 3
    _OPEN_ALWAYS = 4
    _FILE_ATTRIBUTE_NORMAL = 0x00000080
    _FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
    _FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000
    _FILE_TYPE_DISK = 0x0001
    _SE_FILE_OBJECT = 1
    _OWNER_SECURITY_INFORMATION = 0x00000001
    _DACL_SECURITY_INFORMATION = 0x00000004
    _SE_DACL_PROTECTED = 0x1000
    _SDDL_REVISION_1 = 1
    _ACL_SIZE_INFORMATION = 2
    _ACCESS_ALLOWED_ACE_TYPE = 0
    _ACCESS_DENIED_ACE_TYPE = 1
    _TOKEN_QUERY = 0x0008
    _TOKEN_ADJUST_DEFAULT = 0x0080
    _TOKEN_USER = 1
    _TOKEN_OWNER = 4
    _LOCKFILE_FAIL_IMMEDIATELY = 0x00000001
    _LOCKFILE_EXCLUSIVE_LOCK = 0x00000002
    _ERROR_LOCK_VIOLATION = 33
    _ERROR_IO_PENDING = 997
    _SYSTEM_SID = "S-1-5-18"
    _INVALID_HANDLE = ctypes.c_void_p(-1).value

    class _SecurityAttributes(ctypes.Structure):
        _fields_ = [
            ("nLength", wt.DWORD),
            ("lpSecurityDescriptor", wt.LPVOID),
            ("bInheritHandle", wt.BOOL),
        ]

    class _Overlapped(ctypes.Structure):
        _fields_ = [
            ("Internal", ctypes.c_size_t),
            ("InternalHigh", ctypes.c_size_t),
            ("Offset", wt.DWORD),
            ("OffsetHigh", wt.DWORD),
            ("hEvent", wt.HANDLE),
        ]

    class _TokenOwner(ctypes.Structure):
        _fields_ = [("Owner", wt.LPVOID)]

    _kernel32.GetCurrentProcess.argtypes = []
    _kernel32.GetCurrentProcess.restype = wt.HANDLE
    _advapi32.OpenProcessToken.argtypes = [
        wt.HANDLE,
        wt.DWORD,
        ctypes.POINTER(wt.HANDLE),
    ]
    _advapi32.OpenProcessToken.restype = wt.BOOL
    _advapi32.GetTokenInformation.argtypes = [
        wt.HANDLE,
        ctypes.c_int,
        wt.LPVOID,
        wt.DWORD,
        ctypes.POINTER(wt.DWORD),
    ]
    _advapi32.GetTokenInformation.restype = wt.BOOL
    _kernel32.CreateDirectoryW.argtypes = [
        wt.LPCWSTR,
        ctypes.POINTER(_SecurityAttributes),
    ]
    _kernel32.CreateDirectoryW.restype = wt.BOOL
    _kernel32.CreateFileW.argtypes = [
        wt.LPCWSTR,
        wt.DWORD,
        wt.DWORD,
        ctypes.POINTER(_SecurityAttributes),
        wt.DWORD,
        wt.DWORD,
        wt.HANDLE,
    ]
    _kernel32.CreateFileW.restype = wt.HANDLE
    _kernel32.GetFileType.argtypes = [wt.HANDLE]
    _kernel32.GetFileType.restype = wt.DWORD
    _kernel32.LockFileEx.argtypes = [
        wt.HANDLE,
        wt.DWORD,
        wt.DWORD,
        wt.DWORD,
        wt.DWORD,
        ctypes.POINTER(_Overlapped),
    ]
    _kernel32.LockFileEx.restype = wt.BOOL
    _kernel32.CloseHandle.argtypes = [wt.HANDLE]
    _kernel32.CloseHandle.restype = wt.BOOL
    _kernel32.LocalFree.argtypes = [wt.HLOCAL]
    _kernel32.LocalFree.restype = wt.HLOCAL

    _advapi32.ConvertSidToStringSidW.argtypes = [
        wt.LPVOID,
        ctypes.POINTER(wt.LPWSTR),
    ]
    _advapi32.ConvertSidToStringSidW.restype = wt.BOOL
    _advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        wt.LPCWSTR,
        wt.DWORD,
        ctypes.POINTER(wt.LPVOID),
        ctypes.POINTER(wt.ULONG),
    ]
    _advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wt.BOOL
    _advapi32.GetSecurityInfo.argtypes = [
        wt.HANDLE,
        ctypes.c_int,
        wt.DWORD,
        ctypes.POINTER(wt.LPVOID),
        ctypes.POINTER(wt.LPVOID),
        ctypes.POINTER(wt.LPVOID),
        ctypes.POINTER(wt.LPVOID),
        ctypes.POINTER(wt.LPVOID),
    ]
    _advapi32.GetSecurityInfo.restype = wt.DWORD
    _advapi32.GetSecurityDescriptorControl.argtypes = [
        wt.LPVOID,
        ctypes.POINTER(wt.WORD),
        ctypes.POINTER(wt.DWORD),
    ]
    _advapi32.GetSecurityDescriptorControl.restype = wt.BOOL
    _advapi32.GetAclInformation.argtypes = [
        wt.LPVOID,
        wt.LPVOID,
        wt.DWORD,
        ctypes.c_int,
    ]
    _advapi32.GetAclInformation.restype = wt.BOOL
    _advapi32.GetAce.argtypes = [
        wt.LPVOID,
        wt.DWORD,
        ctypes.POINTER(wt.LPVOID),
    ]
    _advapi32.GetAce.restype = wt.BOOL

    _advapi32.SetTokenInformation.argtypes = [
        wt.HANDLE,
        ctypes.c_int,
        wt.LPVOID,
        wt.DWORD,
    ]
    _advapi32.SetTokenInformation.restype = wt.BOOL

    def _sid_str(sid_ptr: int) -> str | None:
        out = wt.LPWSTR()
        if not _advapi32.ConvertSidToStringSidW(sid_ptr, ctypes.byref(out)):
            return None
        try:
            return out.value
        finally:
            _kernel32.LocalFree(ctypes.cast(out, wt.HLOCAL))

    def _align_default_token_owner() -> None:
        token = wt.HANDLE()
        if not _advapi32.OpenProcessToken(
            _kernel32.GetCurrentProcess(),
            _TOKEN_QUERY | _TOKEN_ADJUST_DEFAULT,
            ctypes.byref(token),
        ):
            return
        try:
            needed = wt.DWORD(0)
            _advapi32.GetTokenInformation(
                token, _TOKEN_USER, None, 0, ctypes.byref(needed)
            )
            if needed.value == 0:
                return
            buf = ctypes.create_string_buffer(needed.value)
            if not _advapi32.GetTokenInformation(
                token, _TOKEN_USER, buf, needed.value, ctypes.byref(needed)
            ):
                return
            sid_ptr = ctypes.c_void_p.from_buffer_copy(buf).value
            if not sid_ptr:
                return
            owner = _TokenOwner(sid_ptr)
            _advapi32.SetTokenInformation(
                token, _TOKEN_OWNER, ctypes.byref(owner), ctypes.sizeof(_TokenOwner)
            )
        finally:
            _kernel32.CloseHandle(token)

    _align_default_token_owner()

    def _current_sid() -> str:
        token = wt.HANDLE()
        if not _advapi32.OpenProcessToken(
            _kernel32.GetCurrentProcess(), _TOKEN_QUERY, ctypes.byref(token)
        ):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            needed = wt.DWORD(0)
            _advapi32.GetTokenInformation(
                token, _TOKEN_USER, None, 0, ctypes.byref(needed)
            )
            buf = ctypes.create_string_buffer(needed.value)
            if not _advapi32.GetTokenInformation(
                token, _TOKEN_USER, buf, needed.value, ctypes.byref(needed)
            ):
                raise ctypes.WinError(ctypes.get_last_error())
            sid_ptr = ctypes.c_void_p.from_buffer_copy(buf).value
            if not sid_ptr:
                raise OSError("missing token user SID")
            text = _sid_str(sid_ptr)
            if not text:
                raise OSError("unable to format token user SID")
            return text
        finally:
            _kernel32.CloseHandle(token)

    def _handle_is_owner_only(handle: int) -> bool:
        sid = _current_sid()
        allowed = {sid, _SYSTEM_SID}
        owner_sid = wt.LPVOID()
        dacl = wt.LPVOID()
        sd = wt.LPVOID()
        rc = _advapi32.GetSecurityInfo(
            handle,
            _SE_FILE_OBJECT,
            _OWNER_SECURITY_INFORMATION | _DACL_SECURITY_INFORMATION,
            ctypes.byref(owner_sid),
            None,
            ctypes.byref(dacl),
            None,
            ctypes.byref(sd),
        )
        if rc != 0:
            return False
        try:
            if not sd.value or not owner_sid.value or not dacl.value:
                return False
            if _sid_str(owner_sid.value) != sid:
                return False
            size_buf = ctypes.create_string_buffer(12)
            if not _advapi32.GetAclInformation(
                dacl.value, size_buf, 12, _ACL_SIZE_INFORMATION
            ):
                return False
            ace_count = int.from_bytes(size_buf.raw[:4], sys.byteorder)
            for index in range(ace_count):
                ace = wt.LPVOID()
                if (
                    not _advapi32.GetAce(dacl.value, index, ctypes.byref(ace))
                    or not ace.value
                ):
                    return False
                kind = ctypes.c_ubyte.from_address(ace.value).value
                if kind == _ACCESS_DENIED_ACE_TYPE:
                    continue
                if kind != _ACCESS_ALLOWED_ACE_TYPE:
                    return False
                if _sid_str(ace.value + 8) not in allowed:
                    return False
            return True
        finally:
            if sd.value:
                _kernel32.LocalFree(sd.value)


def is_private_path(path: Path, *, directory: bool = False) -> bool:
    """Return True when ``path`` is an owner-only non-symlink file or directory."""
    try:
        info = path.lstat()
    except OSError:
        return False
    expected = stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)
    if not expected:
        return False
    if sys.platform == "win32":
        if (info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT) != 0:
            return False
        flags = _FILE_FLAG_OPEN_REPARSE_POINT | (
            _FILE_FLAG_BACKUP_SEMANTICS if directory else 0
        )
        handle = _kernel32.CreateFileW(
            str(path),
            0x00020000,  # READ_CONTROL
            _FILE_SHARE_ALL,
            None,
            _OPEN_EXISTING,
            flags,
            None,
        )
        if handle is None or handle == _INVALID_HANDLE:
            return False
        try:
            return _handle_is_owner_only(handle)
        finally:
            _kernel32.CloseHandle(handle)
    return info.st_uid == os.geteuid() and (stat.S_IMODE(info.st_mode) & 0o077) == 0


def create_private_directory(
    path: Path, *, parents: bool = True, exist_ok: bool = True
) -> None:
    """Create an owner-only directory without weakening an existing path."""
    if sys.platform == "win32":
        import ctypes.wintypes as wt

        if path.exists() or path.is_symlink():
            if not exist_ok:
                raise FileExistsError(str(path))
            return
        if parents:
            path.parent.mkdir(parents=True, exist_ok=True)
        elif not path.parent.exists():
            raise FileNotFoundError(str(path.parent))
        sid = _current_sid()
        sddl = f"O:{sid}D:P(A;OICI;FA;;;{sid})(A;OICI;FA;;;SY)"
        sd = wt.LPVOID()
        if not _advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl, _SDDL_REVISION_1, ctypes.byref(sd), None
        ):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            sa = _SecurityAttributes(
                ctypes.sizeof(_SecurityAttributes), sd.value, False
            )
            if not _kernel32.CreateDirectoryW(str(path), ctypes.byref(sa)):
                err = ctypes.get_last_error()
                if err == 183 and exist_ok:  # ERROR_ALREADY_EXISTS
                    return
                raise ctypes.WinError(err)
        finally:
            if sd.value:
                _kernel32.LocalFree(sd.value)
        return
    path.mkdir(mode=0o700, parents=parents, exist_ok=exist_ok)


def open_private_create_fd(path: Path, *, exclusive: bool = True) -> int:
    """Create or open an owner-only binary file without following links."""
    if sys.platform == "win32":
        import ctypes.wintypes as wt
        import msvcrt

        sid = _current_sid()
        sddl = f"O:{sid}D:P(A;;FA;;;{sid})(A;;FA;;;SY)"
        sd = wt.LPVOID()
        if not _advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl, _SDDL_REVISION_1, ctypes.byref(sd), None
        ):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            sa = _SecurityAttributes(
                ctypes.sizeof(_SecurityAttributes), sd.value, False
            )
            handle = _kernel32.CreateFileW(
                str(path),
                _GENERIC_READ | _GENERIC_WRITE,
                _FILE_SHARE_ALL,
                ctypes.byref(sa),
                _CREATE_NEW if exclusive else _OPEN_ALWAYS,
                _FILE_ATTRIBUTE_NORMAL | _FILE_FLAG_OPEN_REPARSE_POINT,
                None,
            )
            if handle is None or handle == _INVALID_HANDLE:
                raise ctypes.WinError(ctypes.get_last_error())
        finally:
            if sd.value:
                _kernel32.LocalFree(sd.value)
        try:
            descriptor = msvcrt.open_osfhandle(handle, os.O_RDWR | os.O_BINARY)
        except BaseException:
            _kernel32.CloseHandle(handle)
            raise
        try:
            info = os.fstat(descriptor)
            if (
                not stat.S_ISREG(info.st_mode)
                or (info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT) != 0
                or not _handle_is_owner_only(msvcrt.get_osfhandle(descriptor))
            ):
                raise PermissionError("file is not owner-only")
            return descriptor
        except BaseException:
            os.close(descriptor)
            raise
    flags = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | (os.O_EXCL if exclusive else 0)
    return os.open(path, flags, 0o600)


def open_regular_read_fd(
    path: Path, *, require_private: bool = True
) -> tuple[int, os.stat_result]:
    """Open an existing regular file without following links."""
    if sys.platform == "win32":
        import msvcrt

        handle = _kernel32.CreateFileW(
            str(path),
            _GENERIC_READ,
            _FILE_SHARE_ALL,
            None,
            _OPEN_EXISTING,
            _FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )
        if handle is None or handle == _INVALID_HANDLE:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            if _kernel32.GetFileType(handle) != _FILE_TYPE_DISK:
                raise ValueError("not a regular disk file")
            descriptor = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
        except BaseException:
            _kernel32.CloseHandle(handle)
            raise
        try:
            info = os.fstat(descriptor)
            if (info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT) != 0:
                raise OSError(
                    errno.ELOOP, "Too many levels of symbolic links", str(path)
                )
            if not stat.S_ISREG(info.st_mode):
                raise ValueError("not a regular file")
            if require_private and not _handle_is_owner_only(
                msvcrt.get_osfhandle(descriptor)
            ):
                raise ValueError("file must be owner-only")
            return descriptor, info
        except BaseException:
            os.close(descriptor)
            raise

    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or (
            require_private
            and (
                info.st_uid != os.geteuid() or (stat.S_IMODE(info.st_mode) & 0o077) != 0
            )
        ):
            raise ValueError("file must be owner-only")
        return descriptor, info
    except BaseException:
        os.close(descriptor)
        raise


def try_lock_exclusive_fd(descriptor: int) -> None:
    """Acquire a non-blocking exclusive file lock or raise ``BlockingIOError``."""
    if sys.platform == "win32":
        import msvcrt

        handle = msvcrt.get_osfhandle(descriptor)
        overlapped = _Overlapped(0, 0, 0xFFFFFFFF, 0x7FFFFFFF, None)
        if not _kernel32.LockFileEx(
            handle,
            _LOCKFILE_EXCLUSIVE_LOCK | _LOCKFILE_FAIL_IMMEDIATELY,
            0,
            1,
            0,
            ctypes.byref(overlapped),
        ):
            err = ctypes.get_last_error()
            if err in {_ERROR_LOCK_VIOLATION, _ERROR_IO_PENDING}:
                raise BlockingIOError(err, "resource temporarily unavailable")
            raise ctypes.WinError(err)
        return
    import fcntl

    fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)


def sync_directory(path: Path) -> None:
    """Flush directory entries on POSIX; Windows metadata flushes on handle close."""
    if sys.platform == "win32":
        return
    directory = os.open(path, os.O_RDONLY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)
